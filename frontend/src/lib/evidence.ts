/**
 * What a rule measured, in words that somebody who does not know the rule can read (ADR-049).
 *
 * `evidenceOf` turns the evidence of one alert into a sentence that says what happened, and a table
 * of every number behind it, next to the number that the rule asks for. An alert that an older
 * version of a rule raised lacks some of them, so each is read with care and left out when it is
 * not there. `backend/tests/unit/test_dashboard_contract.py` compares the names read here with
 * those that each rule writes: none may be missing on either side.
 */
import { isIP } from "node:net";

import { formatUtc } from "@/components/timestamp";
import type { AddressName, Alert, SignatureName } from "@/lib/api/schemas";
import { visible } from "@/lib/visible";

import { beaconEndpoint } from "./beacon-evidence";
import { nameFinder } from "./names";

export interface Measurement {
  what: string;
  value: string;
  /** What the rule asks for, where it compares this number with one. */
  needed?: string;
  /** Addresses, ports and signature numbers. */
  mono?: boolean;
}

export interface Evidence {
  /** What the machine did, to be read after its address: "tried port 445 on 50 machines". */
  finding: string;
  measurements: Measurement[];
  /** What a reader has to know to read the numbers right. */
  note?: string;
}

const decimals = new Intl.NumberFormat("en-GB", { maximumFractionDigits: 2 });
const oneDecimal = new Intl.NumberFormat("en-GB", { maximumFractionDigits: 1 });
const list = new Intl.ListFormat("en-GB");

export function bytes(value: number): string {
  for (const [unit, size] of [["GB", 1e9], ["MB", 1e6], ["kB", 1e3]] as const) {
    if (value >= size) return `${oneDecimal.format(value / size)} ${unit}`;
  }
  return `${oneDecimal.format(value)} bytes`;
}

const count = (value = 0, one: string) =>
  `${decimals.format(value)} ${value === 1 ? one : `${one}s`}`;
const percent = (share: number) => `${oneDecimal.format(share * 100)} %`;
const seconds = (value: number) => `${decimals.format(value)} s`;
const plain = (value: number) => decimals.format(value);

const isAddress = (value: unknown): value is string => typeof value === "string" && isIP(value) > 0;

/** The evidence of one alert. Every read says which kind of value it expects. */
class Fields {
  private readonly nameOf: (address: string) => string | undefined;

  constructor(
    private readonly raw: Alert["evidence"],
    names: readonly AddressName[],
    private readonly signatures: readonly SignatureName[],
  ) {
    this.nameOf = nameFinder(names);
  }

  number(key: string): number | undefined {
    const value = this.raw[key];
    return typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : undefined;
  }

  text(key: string): string | undefined {
    const value = this.raw[key];
    return typeof value === "string" && value !== "" ? visible(value) : undefined;
  }

  list(key: string): string[] {
    const value = this.raw[key];
    return Array.isArray(value)
      ? value
          .filter((item) => typeof item === "string" || typeof item === "number")
          .map((item) => visible(String(item)))
      : [];
  }

  /** `address:port`, with the name of the address behind it when there is one. */
  endpoint(key: string): string | undefined {
    return this.named(beaconEndpoint(this.raw[key]));
  }

  endpoints(key: string): string[] {
    const value: unknown = this.raw[key];
    if (!Array.isArray(value)) return [];
    // A signature that is not about a port leaves the address alone.
    const read = value.map((each) => beaconEndpoint(each) ?? (isAddress(each) ? each : undefined));
    return [...new Set(read)].map((each) => this.named(each)).filter((each) => each !== undefined);
  }

  /** What the signatures of these numbers say, as far as that is on record. */
  sayings(key: string): string[] {
    const numbers = new Set(this.list(key));
    return this.signatures.filter(({ id }) => numbers.has(String(id))).map(({ text }) => visible(text));
  }

  addresses(key: string): string[] {
    return this.list(key).map((address) => this.withName(address, address));
  }

  private named(endpoint: string | undefined): string | undefined {
    return endpoint && this.withName(endpoint, endpoint.replace(/:\d+$/, "").replace(/^\[|\]$/g, ""));
  }

  private withName(shown: string, address: string): string {
    const name = this.nameOf(address);
    return name === undefined ? shown : `${shown} (${name})`;
  }
}

/** One row, or none when there is no value. */
function row<T>(
  what: string,
  value: T | undefined,
  show: (value: T) => string,
  more: Pick<Measurement, "needed" | "mono"> = {},
): Measurement[] {
  return value === undefined ? [] : [{ what, value: show(value), ...more }];
}

const samples = (what: string, values: readonly string[]): Measurement[] =>
  values.length === 0 ? [] : [{ what, value: values.join(", "), mono: true }];

const atLeast = (value: number | undefined, show = plain) =>
  value === undefined ? undefined : `at least ${show(value)}`;
const atMost = (value: number | undefined, show = plain) =>
  value === undefined ? undefined : `at most ${show(value)}`;

function portScan(f: Fields): Evidence {
  const ports = f.number("distinct_dest_ports");
  const machines = f.number("distinct_dest_hosts");
  const portsNeeded = f.number("threshold_ports");
  const machinesNeeded = f.number("threshold_hosts");
  const flows = f.number("flows");
  const unanswered = f.number("unanswered_flows");
  const triedPorts = f.list("sample_dest_ports");
  const triedMachines = f.addresses("sample_dest_hosts");
  const wide = (machines ?? 0) / (machinesNeeded || 1) > (ports ?? 0) / (portsNeeded || 1);
  const tried = wide
    ? `tried ${triedPorts.length === 1 ? `port ${triedPorts[0]}` : "one port"} on ${count(machines, "machine")}`
    : `tried ${count(ports, "port")} of ${triedMachines.length === 1 ? triedMachines[0] : "one machine"}`;
  const answers =
    flows === undefined || unanswered === undefined
      ? ""
      : `; ${plain(unanswered)} of ${count(flows, "connection")} had no answer`;
  return {
    finding: tried + answers,
    note: "Either of the first two numbers is enough, from 20 connections on.",
    measurements: [
      ...row("Ports tried on one machine", ports, plain, { needed: atLeast(portsNeeded) }),
      ...row("Machines tried on one port", machines, plain, { needed: atLeast(machinesNeeded) }),
      ...row("Different targets, each a machine and a port", f.number("distinct_targets"), plain),
      ...row("Connections", flows, plain),
      ...row("Connections without an answer", unanswered, plain),
      ...samples("Most tried ports", triedPorts),
      ...samples("Most tried machines", triedMachines),
    ],
  };
}

function failedSignIns(f: Fields): Evidence {
  const failures = f.number("failures");
  const burst = f.number("max_burst");
  const span = f.number("burst_seconds");
  const services = f.number("distinct_targets");
  const where = f.endpoints("sample_targets");
  const at = services === 1 && where.length === 1 ? where[0] : services && count(services, "service");
  return {
    finding:
      `tried to sign in ${count(failures, "time")}${at ? ` at ${at}` : ""}` +
      (burst !== undefined && span !== undefined
        ? `, ${plain(burst)} of them within ${seconds(span)}`
        : ""),
    measurements: [
      ...row("Attempts that a signature saw", failures, plain),
      ...row(`The most within ${span === undefined ? "a short time" : seconds(span)}`, burst, plain, {
        needed: atLeast(f.number("threshold")),
      }),
      ...row("Services tried, each a machine and a port", services, plain),
      ...samples("Some of them", where),
      ...samples("Signatures that matched", f.list("signature_ids")),
      ...samples("What the sensor calls them", f.list("sample_categories")),
    ],
  };
}

function strangeLookups(f: Fields): Evidence {
  const signals = f.list("signals");
  const names = f.number("top_domain_names");
  const random = f.number("top_domain_suspicious");
  const missing = f.number("nxdomain_answers");
  const answers = f.number("answers");
  const long = f.number("long_names");
  const domain = f.text("top_domain");
  const share = f.number("nxdomain_ratio");
  const found = [
    signals.includes("tunnel") &&
      `looked up ${count(names, "name")} under ${domain ?? "one domain"}, ` +
        `${plain(random ?? 0)} of which look random`,
    signals.includes("nxdomain") &&
      `asked ${count(missing, "time")} for a name that does not exist (of ${count(answers, "answer")})`,
    signals.includes("long_labels") && `looked up ${count(long, "name")} with very long parts`,
  ].filter((each) => each !== false);
  return {
    finding: found.length === 0 ? "looked up names in an unusual way" : found.join("; "),
    note:
      "Any one of three things is enough: many random-looking names under one domain, many names " +
      "that do not exist, or many names with very long parts.",
    measurements: [
      ...samples("Domain that stands out", domain === undefined ? [] : [domain]),
      ...row("Different names under it", names, plain, {
        needed: atLeast(f.number("threshold_unique_subdomains")),
      }),
      ...row("Of these, names that look random", random, plain, { needed: "at least half" }),
      ...row("Answers that say “no such name”", missing, plain, {
        needed: atLeast(f.number("threshold_nxdomain")),
      }),
      ...row("Their share of all answers", share, percent, { needed: "at least half" }),
      ...row("Answers", answers, plain),
      ...row("Names with a very long part", long, plain, {
        needed: atLeast(f.number("threshold_long_queries")),
      }),
      ...row("Different names in all", f.number("distinct_names"), plain),
      ...row("Questions", f.number("query_records"), plain),
    ],
  };
}

/** What the rule recognised. Alerts raised by its first version carry no pattern. */
const rhythms = new Map<string | undefined, string>([
  ["regular", "Evenly spaced connections"],
  ["regular_pairs", "Evenly spaced pairs of connections"],
  ["steady_rate", "A steady stream of connections with no fixed interval"],
]);

function beacon(f: Fields): Evidence {
  const to = f.endpoint("destination");
  const pattern = f.text("pattern");
  const connections = f.number("connections");
  const interval = f.number("mean_interval_seconds");
  const needed = f.number("threshold_connections");
  const jitter = f.number("max_jitter");
  const steady = pattern === "steady_rate";
  // `beat_rhythm` in the rule itself: a pair counts once, and its time may vary by less.
  const pairs = pattern === "regular_pairs";
  const every =
    interval === undefined || steady
      ? ""
      : `, ${pairs ? "in pairs " : ""}about every ${seconds(interval)}`;
  const others = f.endpoints("beaconing_destinations").filter((each) => each !== to);
  return {
    finding:
      `called ${to ?? "one destination"}` +
      (connections === undefined ? "" : ` ${count(connections, "time")}`) +
      (steady ? " in a steady stream" : every),
    measurements: [
      ...samples("Primary destination", to === undefined ? [] : [to]),
      ...row("Connections to it", connections, plain, {
        needed: steady ? undefined : atLeast(needed && (pairs ? 2 * (needed + 1) : needed)),
      }),
      ...row("Rhythm", rhythms.get(pattern), String),
      ...row(pairs ? "Mean time from pair to pair" : "Mean interval", interval, seconds),
      ...row("How much that varies", f.number("jitter"), percent, {
        needed: steady ? undefined : atMost(jitter && jitter / (pairs ? Math.SQRT2 : 1), percent),
      }),
      ...(steady ? [] : row("Intervals close to the usual one", f.number("regular_share"), percent)),
      ...row("Sent to it", f.number("bytes_out"), bytes),
      ...row("Protocol", f.text("app_proto"), String),
      ...samples("Other regular destinations", others),
    ],
  };
}

function volume(f: Fields): Evidence {
  const sent = f.number("bytes_out");
  const usual = f.number("baseline_mean");
  const days = f.number("baseline_window_days");
  return {
    finding:
      (sent === undefined ? "sent far more than usual" : `sent ${bytes(sent)} in one hour`) +
      (usual === undefined ? "" : `; its usual hour is ${bytes(usual)}`),
    measurements: [
      ...row("Sent in the hour", sent, bytes, { needed: atLeast(f.number("threshold_bytes"), bytes) }),
      ...row("Compared with what the rule asks for", f.number("ratio"), (each) => `${plain(each)} times`),
      ...row("Its usual hour (mean)", usual, bytes),
      ...row("How much that varies (standard deviation)", f.number("baseline_stddev"), bytes),
      ...row("95 % of its hours stay below", f.number("baseline_p95"), bytes),
      ...row("Sampled baseline hours", f.number("baseline_samples"), (hours) =>
        days === undefined ? plain(hours) : `${plain(hours)}, from the last ${count(days, "day")}`,
      ),
      ...row("Connections", f.number("flows"), plain),
      ...row("Different destinations", f.number("distinct_destinations"), plain),
      ...samples("Some of them", f.addresses("sample_destinations")),
    ],
  };
}

const threats = new Map<string | undefined, string>([
  ["malware", "malware"],
  ["command_and_control", "malware’s command and control"],
  ["targeted_attack", "a targeted attack"],
  ["coin_mining", "coin mining"],
]);

const openers = new Map<string | undefined, string>([
  ["itself", "this machine"],
  ["outsider", "somebody outside"],
]);

/** The words of the first two signatures, and how many more there are. */
function inWords(said: readonly string[], total = said.length): string {
  if (said.length === 0) return "";
  const shown = said.slice(0, 2).map((each) => `“${each}”`);
  const left = total - shown.length;
  return `: ${list.format(left > 0 ? [...shown, count(left, "other")] : shown)}`;
}

function knownMalware(f: Fields): Evidence {
  const threat = threats.get(f.text("threat")) ?? "malware";
  const matches = f.number("matches");
  const answered = f.text("opened_by") === "outsider";
  const signatures = f.number("distinct_signatures");
  const said = f.sayings("signature_ids");
  const times = matches === undefined ? "" : `, ${count(matches, "time")} within one hour`;
  const where = answered ? ", in what it answered somebody outside" : "";
  const many = signatures === undefined ? "a signature" : count(signatures, "signature");
  return {
    finding:
      signatures === 1 && said.length === 1
        ? `matched “${said[0]}”, a signature for ${threat}${times}${where}`
        : `matched ${many} for ${threat}${times}${where}${inWords(said, signatures)}`,
    note:
      answered
        ? "A back door answers whoever calls it, and so does a server that repeats what it is sent. " +
          "The server’s own log says what the caller had asked for."
        : "If this machine looks up names for others, as a name server, a router or a mail server " +
          "does, then its own log says who made it ask.",
    measurements: [
      ...row("Known as", threat, String),
      ...row("Matches", matches, plain, { needed: atLeast(f.number("threshold_matches")) }),
      ...row("Who opened the connection", openers.get(f.text("opened_by")), String),
      ...row("Different signatures", signatures, plain),
      ...samples("Signature numbers", f.list("signature_ids")),
      ...row("Addresses at the other end", f.number("distinct_targets"), plain),
      ...samples("Some of them", f.endpoints("sample_targets")),
    ],
  };
}

/** Each rule on a line of its own: the contract test reads this list. */
const readers: Record<string, (fields: Fields) => Evidence> = {
  "D-001": portScan,
  "D-002": failedSignIns,
  "D-003": strangeLookups,
  "D-004": beacon,
  "D-005": volume,
  "D-006": knownMalware,
};

export function evidenceOf(
  alert: Alert,
  names: readonly AddressName[] = [],
  signatures: readonly SignatureName[] = [],
): Evidence {
  const read = Object.hasOwn(readers, alert.rule_id) ? readers[alert.rule_id] : undefined;
  if (read === undefined) {
    return { finding: `matched this rule with ${count(alert.event_count, "event")}`, measurements: [] };
  }
  const fields = new Fields(alert.evidence, names, signatures);
  const evidence = read(fields);
  const [from, until] = [fields.text("window_start"), fields.text("window_end")];
  if (from !== undefined && until !== undefined) {
    // An alert that is still going has a last contact later than this.
    evidence.measurements.push({
      what: "Measured over", value: `${formatUtc(from)} to ${formatUtc(until)}`, mono: true,
    });
  }
  return evidence;
}
