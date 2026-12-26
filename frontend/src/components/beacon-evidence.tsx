import type { Alert } from "@/lib/api/schemas";
import { beaconEndpoint } from "@/lib/beacon-evidence";
import { formatUtc, Timestamp } from "./timestamp";

const numbers = new Intl.NumberFormat("en-GB", { maximumFractionDigits: 2 });
/** What the rule recognised. Alerts raised by version 1 of the rule carry no pattern. */
const rhythms = new Map<unknown, string>([
  ["regular", "Evenly spaced connections"],
  ["regular_pairs", "Evenly spaced pairs of connections, as when a server does not answer"],
  ["steady_rate", "A steady stream of connections with no fixed interval"],
]);

function amount(value: unknown, suffix = "") {
  return typeof value === "number" && Number.isFinite(value) && value >= 0
    ? numbers.format(value) + suffix
    : "Unavailable";
}

function share(value: unknown) {
  return typeof value === "number" && value >= 0 && value <= 1 ? `${numbers.format(value * 100)} %` : undefined;
}

/** The measurements describe one hour. An alert that is still going has a later last contact. */
function measured(evidence: Alert["evidence"]) {
  const { window_start: from, window_end: until } = evidence;
  return typeof from === "string" && typeof until === "string" ? `${formatUtc(from)} to ${formatUtc(until)}` : undefined;
}

export function BeaconEvidence({ alert }: Readonly<{ alert: Alert }>) {
  if (alert.rule_id !== "D-004") return null;
  const evidence = alert.evidence;
  const primary = beaconEndpoint(evidence.destination);
  const recorded: unknown[] = Array.isArray(evidence.beaconing_destinations) ? evidence.beaconing_destinations : [];
  const others = new Set(recorded.map(beaconEndpoint).filter((dest): dest is string => !!dest && dest !== primary));
  const rhythm = rhythms.get(evidence.pattern);
  const onBeat = evidence.pattern === "steady_rate" ? undefined : share(evidence.regular_share);
  const hour = measured(evidence);
  return (
    <section aria-labelledby="periodic-heading">
      <h3 id="periodic-heading">Periodic connections</h3>
      <dl className="facts">
        <div><dt>Primary destination</dt><dd className="mono">{primary ?? "Unavailable"}</dd></div>
        <div><dt>Connections to primary destination</dt><dd>{amount(evidence.connections)}</dd></div>
        <div><dt>Mean interval</dt><dd>{amount(evidence.mean_interval_seconds, " s")}</dd></div>
        {rhythm && <div><dt>Rhythm</dt><dd>{rhythm}</dd></div>}
        {onBeat && <div><dt>Intervals close to the usual one</dt><dd>{onBeat}</dd></div>}
        {hour && <div><dt>Measured over</dt><dd className="mono">{hour}</dd></div>}
        <div><dt>Last contact</dt><dd><Timestamp value={alert.last_seen} /></dd></div>
        {others.size > 0 && (
          <div><dt>Other recorded destinations</dt><dd className="mono">{Array.from(others).join(", ")}</dd></div>
        )}
      </dl>
    </section>
  );
}
