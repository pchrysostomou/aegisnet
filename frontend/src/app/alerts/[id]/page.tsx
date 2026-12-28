import Link from "next/link";
import { notFound } from "next/navigation";

import { BeaconEvidence } from "@/components/beacon-evidence";
import { Timestamp } from "@/components/timestamp";
import { VolumeEvidence } from "@/components/volume-evidence";
import { ApiError } from "@/lib/api/client";
import { getAlert } from "@/lib/api/incidents";
import { serviceText } from "@/lib/service-text";
import { signInAgainIfEnded } from "@/lib/session-ended";
import { visible } from "@/lib/visible";

const sensorNames = { suricata_eve: "Suricata EVE", zeek_conn: "Zeek conn.log", zeek_dns: "Zeek dns.log" };

function endpoint(address: string | null, port: number | null) {
  if (!address) return "Unknown";
  if (port === null) return address;
  return address.includes(":") ? `[${address}]:${port}` : `${address}:${port}`;
}

export default async function AlertPage({ params }: Readonly<{ params: Promise<{ id: string }> }>) {
  const { id } = await params;
  let alert;
  try {
    alert = await getAlert(id);
  } catch (error) {
    signInAgainIfEnded(error);
    if (error instanceof ApiError && (error.isNotFound || error.status === 422)) notFound();
    throw error;
  }
  const known = alert.known_service;
  return (
    <main>
      <p className="crumb"><Link href="/incidents">← Incidents</Link></p>
      <h2>{alert.rule_id} · Alert evidence</h2>
      <p>{visible(alert.entity_value)} · Severity {alert.severity} · {alert.event_count} detector events</p>
      {known ? (
        <p className="notice">
          This alert opened no case, because <span className="mono">{serviceText(known)}</span> is
          a <Link href="/known-services">known service</Link>:{" "}
          <Link href={`/incidents/${known.incident_id}`}>{known.case_number}</Link> was closed as
          benign on <Timestamp value={known.created_at} />
          {known.closure_reason ? ` (“${visible(known.closure_reason)}”)` : ""}.
          {known.removed_at ? (
            <>
              {" "}It has been reported again since <Timestamp value={known.removed_at} />.
            </>
          ) : null}
        </p>
      ) : null}
      <VolumeEvidence alert={alert} />
      <BeaconEvidence alert={alert} />
      <h3>Sensor observations</h3>
      <p>Each group starts with a Suricata sample used by the detector. Up to five Zeek observations with matching endpoints, protocol and timestamps within 1 ms follow it. DNS matches also require the same question and type.</p>
      {alert.observations.length === 0 ? <p>No sensor samples are available for this alert.</p> : (
        <div className="table-scroll"><table>
          <thead><tr><th>Sensor / source</th><th>Time (UTC)</th><th>Origin → destination</th><th>Observation</th></tr></thead>
          <tbody>{alert.observations.map(row => (
            <tr key={`${row.sample_id}/${row.event_id}`}>
              <td><strong>{sensorNames[row.source_type]}</strong><br />{visible(row.source_label)}</td>
              <td><time dateTime={row.event_time}>{row.event_time}</time></td>
              <td className="mono">{endpoint(row.src_ip, row.src_port)} → {endpoint(row.dest_ip, row.dest_port)} {row.proto && visible(row.proto)}</td>
              <td>{row.dns_query ? visible(row.dns_query) : row.event_type}
                {row.bytes_toserver !== null && <div>{row.bytes_toserver.toLocaleString("en-GB")} {row.source_type === "zeek_conn" ? "origin IP bytes" : "bytes to server"}</div>}
                {row.sensor_uid && <div className="mono">UID {visible(row.sensor_uid)}</div>}
                <details><summary>Record IDs</summary><div>Event {row.event_id}</div><div>Batch {row.batch_id}</div></details>
              </td>
            </tr>
          ))}</tbody>
        </table></div>
      )}
    </main>
  );
}
