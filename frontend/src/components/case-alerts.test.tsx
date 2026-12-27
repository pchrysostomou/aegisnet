import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import type { Alert } from "@/lib/api/schemas";
import { groupCaseAlerts } from "@/lib/beacon-evidence";
import { BeaconEvidence } from "./beacon-evidence";
import { CaseAlerts } from "./case-alerts";

const peer = "203.0.113.24:443";
function observation(id: string, changes: Partial<Alert> = {}): Alert {
  return {
    id, rule_id: "D-004", entity_type: "src_ip", entity_value: "192.0.2.10",
    severity: 3, confidence: 0.8, status: "correlated", event_count: 20,
    first_seen: "2026-09-05T12:00:00Z", last_seen: "2026-09-05T12:05:00Z",
    evidence: { destination: peer }, ...changes,
  };
}

describe("case alert rows", () => {
  it("keeps each original link once and exposes a group's time range and peak severity while collapsed", () => {
    const early = observation("early", { last_seen: "2026-09-05T16:00:00Z" });
    const later = observation("later", {
      first_seen: "2026-09-05T18:00:00+05:00", last_seen: "2026-09-05T18:10:00+05:00", severity: 5,
    });
    const single = observation("single", { rule_id: "D-005" });
    const html = renderToStaticMarkup(<CaseAlerts alerts={[later, single, early]} />);
    const summary = html.match(/<summary>(.*?)<\/summary>/s)?.[1] ?? "";
    expect(summary).toContain("D-004 · 2 alerts");
    expect(summary).toContain("5 critical");
    expect(summary).toContain("2026-09-05 12:00:00Z");
    expect(summary).toContain("2026-09-05 16:00:00Z");
    expect(html).not.toMatch(/<details[^>]*\bopen\b/);
    for (const id of ["early", "later", "single"]) {
      expect(html.split(`href="/alerts/${id}"`)).toHaveLength(2);
    }
    expect(html.indexOf('href="/alerts/single"')).toBeGreaterThan(html.indexOf("</details>"));
  });

  it("groups only the primary endpoint of a source within the supplied case", () => {
    const members = [
      observation("a", { evidence: { destination: peer, beaconing_destinations: ["203.0.113.5:80"] } }),
      observation("b"), observation("port", { evidence: { destination: "203.0.113.24:8443" } }),
      observation("source", { entity_value: "192.0.2.11" }),
      observation("secondary", { evidence: { destination: "203.0.113.5:80" } }),
      observation("legacy", { evidence: {} }), observation("unknown", { evidence: { destination: {} } }),
      observation("wrong-rule", { rule_id: "D-001" }), observation("bad-port", { evidence: { destination: "203.0.113.24:80000" } }),
      observation("wrong-entity", { entity_type: "asset" }),
    ];
    expect(groupCaseAlerts(members).map(g => g.alerts.map(a => a.id))).toEqual([
      ["a", "b"], ["port"], ["source"], ["secondary"], ["legacy"], ["unknown"], ["wrong-rule"], ["bad-port"], ["wrong-entity"],
    ]);
    expect(renderToStaticMarkup(<CaseAlerts alerts={[members[1]]} />)).not.toContain("<details");
    expect(renderToStaticMarkup(<CaseAlerts alerts={[]} />)).toContain("No alert is linked");
  });

  it("reads the detector's IPv6 endpoint and a bracketed representation", () => {
    const groups = groupCaseAlerts([
      observation("legacy", { evidence: { destination: "2001:db8::24:443" } }),
      observation("bracketed", { evidence: { destination: "[2001:db8::24]:443" } }),
    ]);
    expect(groups).toHaveLength(1);
    expect(groups[0].primaryDestination).toBe("[2001:db8::24]:443");
  });
});

describe("periodic connection evidence", () => {
  it("separates measurements for the primary endpoint from additional recorded destinations", () => {
    const html = renderToStaticMarkup(<BeaconEvidence alert={observation("one", {
      evidence: { destination: peer, connections: 14, mean_interval_seconds: 61.2,
        beaconing_destinations: [peer, "203.0.113.9:443", "203.0.113.9:443", "<script>"] },
    })} />);
    expect(html).toContain("14</dd>");
    expect(html).toContain("61.2 s");
    expect(html.split(peer)).toHaveLength(2);
    expect(html.split("203.0.113.9:443")).toHaveLength(2);
    expect(html).not.toContain("script");
  });

  it("says which rhythm was recognised, over which hour, and when the last contact was", () => {
    const evidence = {
      destination: peer, connections: 81, mean_interval_seconds: 11, regular_share: 0.975,
      window_start: "2026-09-05T12:00:00+00:00", window_end: "2026-09-05T13:00:00+00:00",
    };
    const shown = (pattern: string) => renderToStaticMarkup(<BeaconEvidence alert={observation(pattern, {
      last_seen: "2026-09-05T21:40:00Z", evidence: { ...evidence, pattern },
    })} />);
    const even = shown("regular");
    expect(even).toContain("Evenly spaced connections");
    expect(even).toContain("Intervals close to the usual one</dt><dd>97.5 %");
    expect(even).toContain("2026-09-05 12:00:00Z to 2026-09-05 13:00:00Z");
    expect(even).toContain("2026-09-05 21:40:00Z");
    expect(shown("<b>made up</b>")).not.toContain("made up");
    expect(shown("<b>made up</b>")).not.toContain("97.5 %");
  });

  it("says what each measurement is a measurement of", () => {
    const shown = (pattern: string) => renderToStaticMarkup(<BeaconEvidence alert={observation(pattern, {
      evidence: { destination: peer, connections: 201, unanswered_connections: 198, mean_interval_seconds: 15,
        regular_share: 0.4, pattern },
    })} />);
    expect(shown("regular_pauses")).toContain("Mean pause</dt><dd>15 s");
    expect(shown("regular_pauses")).toContain("Pauses close to the usual one</dt><dd>40 %");
    expect(shown("regular_among_others")).toContain("Connections on the beat</dt><dd>40 %");
    const knocking = shown("unanswered");
    expect(knocking).toContain("nobody answers");
    expect(knocking).toContain("Unanswered or refused</dt><dd>198");
    // There is no beat in it, so a share of intervals on one would be a number about nothing.
    expect(knocking).not.toContain("40 %");
  });

  it("still reads the alerts that version 2 of the rule raised", () => {
    const shown = (pattern: string) => renderToStaticMarkup(<BeaconEvidence alert={observation(pattern, {
      evidence: { destination: peer, connections: 81, mean_interval_seconds: 11, regular_share: 0.975, pattern },
    })} />);
    expect(shown("regular_pairs")).toContain("pairs of connections");
    expect(shown("regular_pairs")).toContain("97.5 %");
    expect(shown("steady_rate")).toContain("no fixed interval");
    expect(shown("steady_rate")).not.toContain("97.5 %");
    expect(shown("steady_rate")).not.toContain("Unanswered");
  });

  it("keeps historical alerts readable when measurements are missing", () => {
    const html = renderToStaticMarkup(<BeaconEvidence alert={observation("old", { evidence: {} })} />);
    expect(html).toContain("Unavailable");
    expect(html).not.toContain("Other recorded destinations");
    expect(html).not.toContain("Rhythm");
    expect(html).not.toContain("Measured over");
    expect(renderToStaticMarkup(<BeaconEvidence alert={observation("other", { rule_id: "D-003" })} />)).toBe("");
  });
});
