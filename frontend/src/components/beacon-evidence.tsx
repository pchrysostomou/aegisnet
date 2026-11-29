import type { Alert } from "@/lib/api/schemas";
import { beaconEndpoint } from "@/lib/beacon-evidence";

const numbers = new Intl.NumberFormat("en-GB", { maximumFractionDigits: 2 });

function amount(value: unknown, suffix = "") {
  return typeof value === "number" && Number.isFinite(value) && value >= 0
    ? numbers.format(value) + suffix
    : "Unavailable";
}

export function BeaconEvidence({ alert }: Readonly<{ alert: Alert }>) {
  if (alert.rule_id !== "D-004") return null;
  const evidence = alert.evidence;
  const primary = beaconEndpoint(evidence.destination);
  const recorded: unknown[] = Array.isArray(evidence.beaconing_destinations) ? evidence.beaconing_destinations : [];
  const others = new Set(recorded.map(beaconEndpoint).filter((dest): dest is string => !!dest && dest !== primary));
  return (
    <section aria-labelledby="periodic-heading">
      <h3 id="periodic-heading">Periodic connections</h3>
      <dl className="facts">
        <div><dt>Primary destination</dt><dd className="mono">{primary ?? "Unavailable"}</dd></div>
        <div><dt>Connections to primary destination</dt><dd>{amount(evidence.connections)}</dd></div>
        <div><dt>Mean interval</dt><dd>{amount(evidence.mean_interval_seconds, " s")}</dd></div>
        {others.size > 0 && (
          <div><dt>Other recorded destinations</dt><dd className="mono">{Array.from(others).join(", ")}</dd></div>
        )}
      </dl>
    </section>
  );
}
