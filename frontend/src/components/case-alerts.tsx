import Link from "next/link";

import type { Alert } from "@/lib/api/schemas";
import { groupCaseAlerts } from "@/lib/beacon-evidence";
import { visible } from "@/lib/visible";
import { SeverityBadge } from "./badges";
import { formatUtc, Timestamp } from "./timestamp";
import { VolumeEvidence } from "./volume-evidence";

function AlertColumns() {
  return (
    <thead><tr>
      <th scope="col">Rule</th><th scope="col">Severity</th><th scope="col">Entity</th>
      <th scope="col">Events</th><th scope="col">First seen</th><th scope="col">Last seen</th>
    </tr></thead>
  );
}

function AlertRow({ alert }: Readonly<{ alert: Alert }>) {
  return (
    <tr>
      <td>
        <Link href={`/alerts/${alert.id}`} className="mono" aria-label={`${alert.rule_id} alert first seen ${formatUtc(alert.first_seen)}`}>
          {alert.rule_id}
        </Link>
        <VolumeEvidence alert={alert} />
      </td>
      <td><SeverityBadge value={alert.severity} /></td>
      <td className="mono">{alert.entity_type}={visible(alert.entity_value)}</td>
      <td className="numeric">{alert.event_count}</td>
      <td><Timestamp value={alert.first_seen} /></td>
      <td><Timestamp value={alert.last_seen} /></td>
    </tr>
  );
}

function RepeatedBeacons({ alerts, destination }: Readonly<{ alerts: Alert[]; destination: string }>) {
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
    <tr><td colSpan={6}>
      <details className="beacon-repeat">
        <summary>
          <strong>D-004 · {alerts.length} alerts</strong>{" "}
          <span>Source <span className="mono">{source}</span> → primary destination <span className="mono">{destination}</span></span>
          <span className="repeat-range">
            Peak severity <SeverityBadge value={severity} /> · First seen <Timestamp value={first} /> · Last seen <Timestamp value={last} />
          </span>
        </summary>
        <table aria-label={`Individual D-004 alerts from ${source} to ${destination}`}>
          <AlertColumns />
          <tbody>{alerts.map(alert => <AlertRow key={alert.id} alert={alert} />)}</tbody>
        </table>
      </details>
    </td></tr>
  );
}

export function CaseAlerts({ alerts }: Readonly<{ alerts: readonly Alert[] }>) {
  if (alerts.length === 0) return <p className="empty">No alert is linked to this case.</p>;
  return (
    <div className="table-scroll">
      <table aria-label="Case alerts">
        <AlertColumns />
        <tbody>{groupCaseAlerts(alerts).map(group => {
          const first = group.alerts[0];
          return group.alerts.length > 1 && group.primaryDestination
            ? <RepeatedBeacons key={first.id} alerts={group.alerts} destination={group.primaryDestination} />
            : <AlertRow key={first.id} alert={first} />;
        })}</tbody>
      </table>
    </div>
  );
}
