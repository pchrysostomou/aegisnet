import { describe, expect, it } from "vitest";

import type { AddressName, Alert, SignatureName } from "@/lib/api/schemas";

import { evidenceOf } from "./evidence";

const hour = {
  window_start: "2026-09-05T12:00:00+00:00",
  window_end: "2026-09-05T13:00:00+00:00",
};
const cloud: AddressName = { address: "203.0.113.24", name: "cloud.example", source: "tls" };

function read(
  rule: string,
  evidence: Alert["evidence"],
  names: AddressName[] = [],
  signatures: SignatureName[] = [],
) {
  const { finding, measurements, note } = evidenceOf(
    {
      id: "a", rule_id: rule, entity_type: "src_ip", entity_value: "10.10.0.42",
      severity: 3, confidence: 0.8, status: "correlated", event_count: 1200,
      first_seen: "2026-09-05T12:00:00Z", last_seen: "2026-09-05T12:55:00Z", evidence,
    },
    names,
    signatures,
  );
  const table = Object.fromEntries(
    measurements.map(({ what, value, needed }) => [what, needed ? `${value} | ${needed}` : value]),
  );
  return { finding, table, note };
}

describe("a port scan", () => {
  const scan = {
    distinct_dest_ports: 43, distinct_dest_hosts: 1, distinct_targets: 43, flows: 50,
    unanswered_flows: 41, threshold_ports: 20, threshold_hosts: 20,
    sample_dest_ports: [22, 80, 443], sample_dest_hosts: ["10.10.0.5"], ...hour,
  };

  it("says how many ports of which machine, next to what the rule asks for", () => {
    const inventory: AddressName = { address: "10.10.0.5", name: "nas", source: "inventory" };
    const { finding, table, note } = read("D-001", scan, [inventory]);
    expect(finding).toBe("tried 43 ports of 10.10.0.5 (nas); 41 of 50 connections had no answer");
    expect(table).toEqual({
      "Ports tried on one machine": "43 | at least 20",
      "Machines tried on one port": "1 | at least 20",
      "Different targets, each a machine and a port": "43",
      Connections: "50",
      "Connections without an answer": "41",
      "Most tried ports": "22, 80, 443",
      "Most tried machines": "10.10.0.5 (nas)",
      "Measured over": "2026-09-05 12:00:00Z to 2026-09-05 13:00:00Z",
    });
    expect(note).toContain("from 20 connections on");
  });

  it("says one port on many machines when that is what is far over the mark", () => {
    const wide = { ...scan, distinct_dest_ports: 2, distinct_dest_hosts: 50 };
    expect(read("D-001", { ...wide, sample_dest_ports: [445] }).finding).toContain(
      "tried port 445 on 50 machines",
    );
    // With several ports in the sample nobody can say which of them it was.
    expect(read("D-001", wide).finding).toContain("tried one port on 50 machines");
  });
});

describe("attempts to sign in", () => {
  const burst = {
    failures: 14, max_burst: 12, burst_seconds: 120, threshold: 10, distinct_targets: 1,
    sample_targets: ["10.10.0.5:22"], signature_ids: [9200006], sample_categories: ["Misc activity"],
    ...hour,
  };

  it("says how many, where, and how close together", () => {
    const { finding, table } = read("D-002", burst);
    expect(finding).toBe("tried to sign in 14 times at 10.10.0.5:22, 12 of them within 120 s");
    expect(table).toMatchObject({
      "Attempts that a signature saw": "14",
      "The most within 120 s": "12 | at least 10",
      "Signatures that matched": "9200006",
      "What the sensor calls them": "Misc activity",
    });
  });

  it("counts the services when there are several, and reads one that has no port", () => {
    const several = { ...burst, distinct_targets: 2, sample_targets: ["10.10.0.5:22", "10.10.0.6"] };
    expect(read("D-002", several).finding).toContain("14 times at 2 services");
    expect(read("D-002", several).table["Some of them"]).toBe("10.10.0.5:22, 10.10.0.6");
  });
});

describe("strange look-ups", () => {
  const lookups = {
    signals: ["tunnel"], distinct_names: 130, query_records: 260, answers: 240,
    nxdomain_answers: 3, nxdomain_ratio: 0.0125, top_domain: "exfil.example",
    top_domain_names: 120, top_domain_suspicious: 118, long_names: 0,
    threshold_unique_subdomains: 50, threshold_nxdomain: 50, threshold_long_queries: 20, ...hour,
  };

  it("says only what gave it away", () => {
    expect(read("D-003", lookups).finding).toBe(
      "looked up 120 names under exfil.example, 118 of which look random",
    );
    const missing = { ...lookups, signals: ["nxdomain"], nxdomain_answers: 200 };
    expect(read("D-003", missing).finding).toBe(
      "asked 200 times for a name that does not exist (of 240 answers)",
    );
    const all = { ...lookups, signals: ["long_labels", "nxdomain", "tunnel"], long_names: 1 };
    expect(read("D-003", all).finding).toContain("; looked up 1 name with very long parts");
  });

  it("puts each number next to the mark that belongs to it", () => {
    expect(read("D-003", lookups).table).toMatchObject({
      "Domain that stands out": "exfil.example",
      "Different names under it": "120 | at least 50",
      "Of these, names that look random": "118 | at least half",
      "Answers that say “no such name”": "3 | at least 50",
      "Their share of all answers": "1.3 % | at least half",
      "Names with a very long part": "0 | at least 20",
    });
  });
});

describe("regular connections", () => {
  const plug = {
    destination: "203.0.113.24:443", connections: 58, pattern: "regular",
    mean_interval_seconds: 61.2, jitter: 0.021, regular_share: 0.975, bytes_out: 41_200,
    app_proto: "tls", beaconing_destinations: ["203.0.113.24:443", "203.0.113.9:443", "<script>"],
    threshold_connections: 10, max_jitter: 0.15, ...hour,
  };

  it("says where to, by name, how often and how regularly", () => {
    const { finding, table } = read("D-004", plug, [cloud]);
    expect(finding).toBe("called 203.0.113.24:443 (cloud.example) 58 times, about every 61.2 s");
    expect(table).toEqual({
      "Primary destination": "203.0.113.24:443 (cloud.example)",
      "Connections to it": "58 | at least 10",
      Rhythm: "Evenly spaced connections",
      "Mean interval": "61.2 s",
      "How much that varies": "2.1 % | at most 15 %",
      "Intervals close to the usual one": "97.5 %",
      "Sent to it": "41.2 kB",
      Protocol: "tls",
      "Other regular destinations": "203.0.113.9:443",
      "Measured over": "2026-09-05 12:00:00Z to 2026-09-05 13:00:00Z",
    });
  });

  it("counts a pair once, and asks it to vary by less", () => {
    const { finding, table } = read("D-004", { ...plug, pattern: "regular_pairs" });
    expect(finding).toContain("in pairs about every 61.2 s");
    expect(table).toMatchObject({
      "Connections to it": "58 | at least 22",
      "How much that varies": "2.1 % | at most 10.6 %",
    });
  });

  it("says nothing about a beat when there is none", () => {
    const { finding, table } = read("D-004", { ...plug, pattern: "steady_rate" });
    expect(finding).toBe("called 203.0.113.24:443 58 times in a steady stream");
    expect(table["Intervals close to the usual one"]).toBeUndefined();
    expect(table["Connections to it"]).toBe("58");
  });

  it("does not repeat a pattern that it does not know", () => {
    const { table } = read("D-004", { ...plug, pattern: "<b>made up</b>" });
    expect(JSON.stringify(table)).not.toContain("made up");
  });
});

it("a volume is read next to the machine's own usual hour", () => {
  const { finding, table } = read("D-005", {
    bytes_out: 415_236_096, threshold_bytes: 52_428_800, ratio: 7.92, baseline_mean: 1_204_000.5,
    baseline_stddev: 301_000, baseline_p95: 1_900_000, baseline_samples: 168,
    baseline_window_days: 7, flows: 12, distinct_destinations: 1,
    sample_destinations: ["203.0.113.24"], ...hour,
  }, [cloud]);
  expect(finding).toBe("sent 415.2 MB in one hour; its usual hour is 1.2 MB");
  expect(table).toMatchObject({
    "Sent in the hour": "415.2 MB | at least 52.4 MB",
    "Compared with what the rule asks for": "7.92 times",
    "Sampled baseline hours": "168, from the last 7 days",
    "Some of them": "203.0.113.24 (cloud.example)",
  });
});

describe("known malware", () => {
  const known = {
    threat: "command_and_control", matches: 3, threshold_matches: 1, distinct_signatures: 1,
    signature_ids: [2022952], distinct_targets: 1, sample_targets: ["203.0.113.24:443"], ...hour,
  };
  const locky = { id: 2022952, text: "ET MALWARE Ransomware Locky CnC Beacon" };
  const said = (evidence: Alert["evidence"], ...signatures: SignatureName[]) =>
    read("D-006", { ...known, ...evidence }, [], signatures).finding;

  it("is called by the name that the signature gives it", () => {
    const { finding, table, note } = read("D-006", known, [], [locky]);
    expect(finding).toBe(
      "matched “ET MALWARE Ransomware Locky CnC Beacon”, " +
        "a signature for malware’s command and control, 3 times within one hour",
    );
    expect(table).toMatchObject({
      Matches: "3 | at least 1", "Signature numbers": "2022952", "Addresses at the other end": "1",
    });
    expect(note).toContain("name server");
  });

  it("is called by two of its names when there are many", () => {
    const three = { distinct_signatures: 3, signature_ids: [2022952, 2024218, 2024297] };
    const [blue, pulsar] = [{ id: 2024218, text: "ETERNALBLUE" }, { id: 2024297, text: "DOUBLEPULSAR" }];
    const start = "matched 3 signatures for malware’s command and control, 3 times within one hour";
    expect(said(three, blue, pulsar)).toBe(`${start}: “ETERNALBLUE”, “DOUBLEPULSAR” and 1 other`);
    expect(said(three, blue)).toBe(`${start}: “ETERNALBLUE” and 2 others`);
    expect(said({ ...three, distinct_signatures: 2 }, blue, pulsar)).toMatch(
      /: “ETERNALBLUE” and “DOUBLEPULSAR”$/,
    );
  });

  it("says when it is about what the machine answered somebody outside", () => {
    const by = (opener: string) => read("D-006", { ...known, opened_by: opener }, [], [locky]);
    expect(by("outsider").finding).toMatch(/3 times within one hour, in what it answered somebody outside$/);
    expect(by("outsider").note).toContain("repeats what it is sent");
    expect(by("outsider").table).toMatchObject({ "Who opened the connection": "somebody outside" });
    expect(by("itself").finding).toMatch(/3 times within one hour$/);
    expect(by("itself").note).toContain("mail server");
    expect(by("itself").table).toMatchObject({ "Who opened the connection": "this machine" });
  });

  it("is still said when the records behind it are deleted, or belong to another alert", () => {
    const bare = "matched 1 signature for malware’s command and control, 3 times within one hour";
    expect(said({})).toBe(bare);
    expect(said({}, { id: 1, text: "somebody else's" })).toBe(bare);
  });

  it("shows what nobody would see in a signature that somebody made up", () => {
    expect(said({}, { id: 2022952, text: "Bot\u202Etxt.exe" })).toContain("“Bot<U+202E>txt.exe”");
  });
});

describe("an alert that lacks some numbers", () => {
  it.each(["D-001", "D-002", "D-003", "D-004", "D-005", "D-006"])(
    "from an older %s is still a sentence, with a table of what there is",
    (rule) => {
      const { finding, table } = read(rule, {});
      expect(finding).not.toMatch(/undefined|NaN|null/);
      expect(JSON.stringify(table)).not.toMatch(/undefined|NaN|null/);
    },
  );

  it("from a rule that this dashboard does not know says how many events there were", () => {
    expect(read("D-099", { anything: 1 })).toEqual({
      finding: "matched this rule with 1,200 events",
      table: {},
      note: undefined,
    });
    expect(read("constructor", {}).table).toEqual({});
  });

  it("shows no value of a kind that it does not expect", () => {
    const { finding, table } = read("D-004", {
      destination: { a: 1 }, connections: "many", mean_interval_seconds: -1, jitter: Infinity,
      app_proto: ["tls"], beaconing_destinations: "x",
    });
    expect(finding).toBe("called one destination");
    expect(table).toEqual({});
  });
});

it("text from the network cannot hide in a sentence", () => {
  const evil: AddressName = { address: "203.0.113.24", name: "evil\u202Emoc.elppa", source: "dns" };
  const { finding } = read("D-004", { destination: "203.0.113.24:443" }, [evil]);
  expect(finding).toBe("called 203.0.113.24:443 (evil<U+202E>moc.elppa)");
});
