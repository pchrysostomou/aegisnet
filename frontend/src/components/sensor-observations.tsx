import { Timestamp } from "@/components/timestamp";
import type { SensorObservation } from "@/lib/api/schemas";
import { visible } from "@/lib/visible";

const sensorNames: Record<SensorObservation["source_type"], string> = {
  suricata_eve: "Suricata EVE",
  zeek_conn: "Zeek conn.log",
  zeek_dns: "Zeek dns.log",
};

function endpoint(address: string | null, port: number | null) {
  if (!address) return "Unknown";
  if (port === null) return address;
  return address.includes(":") ? `[${address}]:${port}` : `${address}:${port}`;
}

/** What was seen. A signature speaks for itself, and a look-up is about its name. */
function what(row: SensorObservation) {
  if (row.sig_signature !== null) return visible(row.sig_signature);
  return row.dns_query === null ? row.event_type : visible(row.dns_query);
}

/** The transfer that made the volume, ahead of all the small ones around it. */
function largestFirst(rows: readonly SensorObservation[]): SensorObservation[] {
  const size = (row: SensorObservation) => (row.event_id === row.sample_id && row.bytes_toserver) || 0;
  const largest = rows.reduce((best, row) => (size(row) > size(best) ? row : best)).sample_id;
  const isLargest = (row: SensorObservation) => row.sample_id === largest;
  return [...rows.filter(isLargest), ...rows.filter((row) => !isLargest(row))];
}

interface Props {
  rows: readonly SensorObservation[];
  /** For a rule about size. The others read better in the order of time. */
  bySize?: boolean;
}

export function SensorObservations({ rows: inTime, bySize = false }: Readonly<Props>) {
  const rows = bySize && inTime.length > 0 ? largestFirst(inTime) : inTime;
  return (
    <section aria-labelledby="observations-heading">
      <h3 id="observations-heading">Sensor observations</h3>
      {rows.length === 0 ? (
        <p>No sensor samples are available for this alert.</p>
      ) : (
        <>
          <p>
            Samples of what the rule judged,{" "}
            {bySize ? "the largest first, then the rest in" : "in"} the order of time. When Zeek saw the same
            connection or question within 1 ms, up to five of its records follow the sample.
          </p>
          <div className="table-scroll">
            <table className="stacks" aria-labelledby="observations-heading">
              <thead>
                <tr>
                  <th scope="col">Sensor / source</th>
                  <th scope="col">Time (UTC)</th>
                  <th scope="col">Origin → destination</th>
                  <th scope="col">Observation</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => (
                  <tr key={`${row.sample_id}/${row.event_id}`}>
                    <td>
                      <strong>{sensorNames[row.source_type]}</strong>
                      <br />
                      {visible(row.source_label)}
                    </td>
                    <td><Timestamp value={row.event_time} exact /></td>
                    <td className="wide mono">
                      {endpoint(row.src_ip, row.src_port)} → {endpoint(row.dest_ip, row.dest_port)}{" "}
                      {row.proto && visible(row.proto)}
                    </td>
                    <td className="wide finding">
                      {what(row)}
                      {row.sig_signature_id === null ? null : (
                        <div className="mono">Signature {row.sig_signature_id}</div>
                      )}
                      {row.bytes_toserver === null ? null : (
                        <div>
                          {row.bytes_toserver.toLocaleString("en-GB")}{" "}
                          {row.source_type === "zeek_conn" ? "origin IP bytes" : "bytes to server"}
                        </div>
                      )}
                      {row.sensor_uid && <div className="mono">UID {visible(row.sensor_uid)}</div>}
                      <details>
                        <summary>Record IDs</summary>
                        <div>Event {row.event_id}</div>
                        <div>Batch {row.batch_id}</div>
                      </details>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}
