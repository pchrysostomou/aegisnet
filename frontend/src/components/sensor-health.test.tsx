import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import {
  sensorProblem, unfinished, type Sensor, type SensorHealth as Health,
} from "@/lib/api/schemas";

import { SensorHealth } from "./sensor-health";

const now = new Date("2026-12-28T12:00:00Z");
const well: Sensor = {
  id: "0b0f8a4e-9c1e-4a43-a4b2-1f2a5d9b6c01", name: "sensor-1",
  heard_at: "2026-12-28T11:58:00Z", token_expires_at: "2027-03-01T00:00:00Z", problems: [],
  report: {
    received_at: "2026-12-28T11:52:00Z", seconds: 600, packets: 182_334, lost: 12,
    signatures: 53_754, signatures_failed: 1,
  },
};
const ran: Health["rules"] = {
  ran_at: "2026-12-28T11:55:00Z", stopped: false, unfinished: null, without_case: 0,
};

const show = (sensors: Sensor[], rules: Partial<Health["rules"]> = {}) =>
  renderToStaticMarkup(<SensorHealth health={{ sensors, rules: { ...ran, ...rules } }} now={now} />);
/** What it warns of, without the tags. */
const warnings = (html: string) =>
  [...html.matchAll(/<li>(.*?)<\/li>/g)].map((found) => found[1].replaceAll(/<[^>]+>/g, ""));

describe("how the sensors are doing", () => {
  it("takes one line while all is well, and the numbers are one click away", () => {
    const html = show([well]);
    expect(html).toContain(
      "<summary>1 sensor, heard 2 minutes ago. The rules ran 5 minutes ago.</summary>",
    );
    expect(html).toContain("182,334 in 10 minutes");
    expect(html).toContain("0.0 %");
    expect(html).toContain("53,754");
    expect(warnings(html)).toEqual([]);
  });

  it("speaks of the one that has been quiet the longest", () => {
    const other = { ...well, id: "0b0f8a4e-9c1e-4a43-a4b2-1f2a5d9b6c02", heard_at: "2026-12-28T11:46:00Z" };
    expect(show([well, other])).toContain("2 sensors, all heard in the last 14 minutes.");
  });

  it("takes no room where there is no sensor", () => {
    expect(show([], { ran_at: null })).toBe("");
  });

  it("does not pass for good news when nobody could ask", () => {
    const html = renderToStaticMarkup(<SensorHealth health={null} now={now} />);
    expect(html).toContain("How the sensors are doing could not be loaded.");
  });

  it.each(sensorProblem.options)("says what to do about %s, and which sensor it is", (problem) => {
    const [said, ...more] = warnings(show([{ ...well, name: "attic", problems: [problem] }]));
    expect(said).toContain("attic");
    expect(more).toEqual([]);
  });

  it("says since when a sensor is silent, and what that means here", () => {
    const quiet: Sensor = { ...well, heard_at: "2026-12-26T12:00:00Z", problems: ["silent"] };
    const html = show([quiet]);
    expect(warnings(html)[0]).toMatch(
      /^Nothing has been heard from sensor-1 since 2026-12-26 12:00:00Z\. .* is missing here\./,
    );
    expect(html).toContain("heard 2 days ago");
  });

  it("gives the lost packets as a share, and never more than all of them", () => {
    const losing = (packets: number, lost: number): Sensor => ({
      ...well, problems: ["loses_packets"], report: { ...well.report, packets, lost },
    });
    expect(warnings(show([losing(1000, 123)]))[0]).toContain("lost 12.3 % of the packets of the last 10 minutes");
    expect(warnings(show([losing(1000, 4000)]))[0]).toContain("lost 100.0 %");
  });

  it("says when the rules have stopped, with or without a time", () => {
    expect(warnings(show([well], { stopped: true }))[0]).toContain("anything since 2026-12-28 11:55:00Z");
    const never = show([well], { stopped: true, ran_at: null });
    expect(warnings(never)[0]).toContain("have not examined anything yet");
    expect(never).toContain("heard 2 minutes ago.</summary>");
  });

  it.each(unfinished.options)("names the hours that are %s, also where there is no sensor", (why) => {
    const hours = {
      rule_id: "D-004", window_start: "2026-12-28T09:00:00Z", window_end: "2026-12-28T10:00:00Z",
    };
    const time = "2026-12-28 09:00:00Z to 2026-12-28 10:00:00Z";
    const said = {
      failed: `D-004 failed while it was examining ${time}`,
      too_many_records: `Nobody has examined ${time}`,
      too_many_alerts: `D-004 found far too much in ${time}, so only the clearest of it is here`,
    };
    const [first, ...more] = warnings(show([], { unfinished: { ...hours, why } }));
    expect(first).toContain(said[why]);
    expect(more).toEqual([]);
  });

  it("counts the alerts that nobody sees in the queue", () => {
    const [one] = warnings(show([], { without_case: 1 }));
    expect(one).toMatch(/^1 alert of the last week has no case after more than an hour/);
    const [many] = warnings(show([well], { without_case: 1234 }));
    expect(many).toMatch(/^1,234 alerts of the last week have no case/);
  });

  it("shows a name as text, whatever somebody called the sensor", () => {
    const html = show([{ ...well, name: "<b>attic</b>\u202E", problems: ["silent"] }]);
    expect(html).toContain("&lt;b&gt;attic&lt;/b&gt;&lt;U+202E&gt;");
    expect(html).not.toContain("<b>");
  });
});
