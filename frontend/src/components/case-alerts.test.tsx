import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import type { AddressName, Alert, Rule, SignatureName } from "@/lib/api/schemas";
import { groupCaseAlerts } from "@/lib/beacon-evidence";
import { CaseAlerts } from "./case-alerts";

const peer = "203.0.113.24:443";
const rules: Rule[] = [
  { rule_id: "D-004", name: "Periodic beaconing", description: "…", mitre_hint: null },
];
const shown = (
  alerts: readonly Alert[],
  names: readonly AddressName[] = [],
  signatures: readonly SignatureName[] = [],
) =>
  renderToStaticMarkup(
    <CaseAlerts alerts={alerts} names={names} signatures={signatures} rules={rules} />,
  );

function observation(id: string, changes: Partial<Alert> = {}): Alert {
  return {
    id, rule_id: "D-004", entity_type: "src_ip", entity_value: "192.0.2.10",
    severity: 3, confidence: 0.8, status: "correlated", event_count: 20,
    first_seen: "2026-09-05T12:00:00Z", last_seen: "2026-09-05T12:05:00Z",
    evidence: { destination: peer }, ...changes,
  };
}

describe("case alert rows", () => {
  it("say what the rule is called and what the machine did, with the name of the other side", () => {
    const html = shown(
      [observation("one", { evidence: { destination: peer, connections: 14 } })],
      [{ address: "203.0.113.24", name: "cloud.example", source: "tls" }],
    );
    expect(html).toContain("Periodic beaconing");
    // A line may end in front of the port and behind a dot of the name, and nowhere inside them.
    expect(html.split('<wbr aria-hidden="true"/>')).toEqual([
      expect.stringMatching(/called 203\.0\.113\.24$/), ":443 (cloud.",
      expect.stringMatching(/^example\) 14 times/),
    ]);
    expect(html).toContain(
      'aria-label="D-004 Periodic beaconing, alert first seen 2026-09-05 12:00:00Z"',
    );
  });

  it("call malware by the name that its signature has", () => {
    const evidence = { signature_ids: [2022952], distinct_signatures: 1, matches: 4 };
    const html = shown(
      [observation("one", { rule_id: "D-006", evidence })],
      [],
      [{ id: 2022952, text: "Ransomware <b>Locky</b>" }],
    );
    expect(html).toContain("matched “Ransomware &lt;b&gt;Locky&lt;/b&gt;”, a signature for malware");
  });

  it("does without the name of a rule that is not in the registry any more", () => {
    const html = shown([observation("one", { rule_id: "D-099" })]);
    expect(html).toContain("matched this rule");
    expect(html).toContain('aria-label="D-099, alert first seen 2026-09-05 12:00:00Z"');
  });

  it("keeps each original link once and exposes a group's time range and peak severity while collapsed", () => {
    const early = observation("early", { last_seen: "2026-09-05T16:00:00Z" });
    const later = observation("later", {
      first_seen: "2026-09-05T18:00:00+05:00", last_seen: "2026-09-05T18:10:00+05:00", severity: 5,
    });
    const single = observation("single", { rule_id: "D-005" });
    const html = shown([later, single, early]);
    const summary = html.match(/<summary>(.*?)<\/summary>/s)?.[1].replace(/<[^>]*>/g, "") ?? "";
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
    expect(shown([members[1]])).not.toContain("<details");
    expect(shown([])).toContain("No alert is linked");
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
