import Link from "next/link";

import type { AddressName, Alert, Rule, SignatureName } from "@/lib/api/schemas";
import { groupCaseAlerts } from "@/lib/beacon-evidence";
import { evidenceOf } from "@/lib/evidence";
import { SeverityBadge } from "./badges";
import { NetworkText } from "./network-text";
import { formatUtc, Timestamp } from "./timestamp";

/** What the alerts of a case are read with. */
interface Known {
  names: readonly AddressName[];
  signatures: readonly SignatureName[];
  rules: readonly Rule[];
}

function AlertColumns() {
  return (
    <thead>
      <tr>
        <th scope="col">Rule</th>
        <th scope="col">Severity</th>
        <th scope="col">What this machine did</th>
        <th scope="col">First seen</th>
        <th scope="col">Last seen</th>
      </tr>
    </thead>
  );
}

function AlertRow({ alert, names, signatures, rules }: Readonly<{ alert: Alert } & Known>) {
  const rule = rules.find((each) => each.rule_id === alert.rule_id);
  return (
    <tr>
      <td>
        <Link
          href={`/alerts/${alert.id}`}
          aria-label={`${alert.rule_id}${rule ? ` ${rule.name}` : ""}, alert first seen ${formatUtc(alert.first_seen)}`}
        >
          <span className="mono">{alert.rule_id}</span>
          {rule ? <span className="rule-name"> {rule.name}</span> : null}
        </Link>
      </td>
      <td><SeverityBadge value={alert.severity} /></td>
      <td className="wide finding">
        <NetworkText text={evidenceOf(alert, names, signatures).finding} />
      </td>
      <td data-label="First seen"><Timestamp value={alert.first_seen} /></td>
      <td data-label="Last seen"><Timestamp value={alert.last_seen} /></td>
    </tr>
  );
}

function RepeatedBeacons({
  alerts,
  destination,
  ...known
}: Readonly<{ alerts: Alert[]; destination: string } & Known>) {
  const source = alerts[0].entity_value;
  let first = alerts[0].first_seen;
  let last = alerts[0].last_seen;
  let severity = alerts[0].severity;
  for (const alert of alerts) {
    if (Date.parse(alert.first_seen) < Date.parse(first)) first = alert.first_seen;
    if (Date.parse(alert.last_seen) > Date.parse(last)) last = alert.last_seen;
    severity = Math.max(severity, alert.severity);
  }
  return (
    <tr>
      <td colSpan={5} className="wide">
        <details className="beacon-repeat">
          <summary>
            <strong>D-004 · {alerts.length} alerts</strong>{" "}
            <span>
              Source <span className="mono">{source}</span> → primary destination{" "}
              <span className="mono">{destination}</span>
            </span>
            <span className="repeat-range">
              Peak severity <SeverityBadge value={severity} /> · First seen{" "}
              <Timestamp value={first} /> · Last seen <Timestamp value={last} />
            </span>
          </summary>
          <table
            className="stacks"
            aria-label={`Individual D-004 alerts from ${source} to ${destination}`}
          >
            <AlertColumns />
            <tbody>
              {alerts.map((alert) => <AlertRow key={alert.id} alert={alert} {...known} />)}
            </tbody>
          </table>
        </details>
      </td>
    </tr>
  );
}

export function CaseAlerts({ alerts, ...known }: Readonly<{ alerts: readonly Alert[] } & Known>) {
  if (alerts.length === 0) return <p className="empty">No alert is linked to this case.</p>;
  return (
    <div className="table-scroll">
      <table className="stacks" aria-label="Case alerts">
        <AlertColumns />
        <tbody>
          {groupCaseAlerts(alerts).map((group) => {
            const first = group.alerts[0];
            return group.alerts.length > 1 && group.primaryDestination ? (
              <RepeatedBeacons
                key={first.id}
                alerts={group.alerts}
                destination={group.primaryDestination}
                {...known}
              />
            ) : (
              <AlertRow key={first.id} alert={first} {...known} />
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
