import { NetworkText } from "@/components/network-text";
import type { AddressName, Alert, FirstContact, SignatureName } from "@/lib/api/schemas";
import { evidenceOf } from "@/lib/evidence";
import { firstContactText } from "@/lib/service-text";
import { visible } from "@/lib/visible";

interface Props {
  alert: Alert;
  names: readonly AddressName[];
  firstContact: FirstContact | null;
}

/** Every number behind an alert, next to the one that the rule asks for. */
export function AlertEvidence({ alert, names, firstContact }: Readonly<Props>) {
  const { measurements, note } = evidenceOf(alert, names);
  if (measurements.length === 0) return null;
  return (
    <section aria-labelledby="evidence-heading">
      <h3 id="evidence-heading">What the rule measured</h3>
      <div className="table-scroll">
        <table aria-labelledby="evidence-heading" className="evidence">
          <thead>
            <tr>
              <th scope="col">Measured</th>
              <th scope="col">Value</th>
              <th scope="col">The rule asks for</th>
            </tr>
          </thead>
          <tbody>
            {measurements.map(({ what, value, needed, mono }) => (
              <tr key={what}>
                <th scope="row">{what}</th>
                <td className={mono ? "mono address" : "numeric"}>
                  {mono ? <NetworkText text={value} /> : value}
                </td>
                <td className="numeric">{needed ?? ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {note ? <p className="control-note">{note}</p> : null}
      {firstContact ? <p className="control-note">{firstContactText(firstContact)}</p> : null}
    </section>
  );
}

/** What each signature behind the alert recognises. Its publisher wrote that, and may write anything. */
export function SignatureNames({ signatures }: Readonly<{ signatures: readonly SignatureName[] }>) {
  if (signatures.length === 0) return null;
  return (
    <section aria-labelledby="signatures-heading">
      <h3 id="signatures-heading">What the signatures recognise</h3>
      <div className="table-scroll">
        <table aria-labelledby="signatures-heading">
          <thead>
            <tr>
              <th scope="col">Number</th>
              <th scope="col">In the words of its publisher</th>
            </tr>
          </thead>
          <tbody>
            {signatures.map(({ id, text }) => (
              <tr key={id}>
                <td className="mono whole">{id}</td>
                <td className="finding">{visible(text)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

const sources: Record<AddressName["source"], string> = {
  inventory: "The inventory of assets",
  tls: "Asked for by the device (TLS)",
  http: "Asked for by the device (HTTP)",
  dns: "Looked up by the device (DNS)",
};

/** What the addresses are called. The names are text from the network and may be anything. */
export function AddressNames({ names }: Readonly<{ names: readonly AddressName[] }>) {
  if (names.length === 0) return null;
  return (
    <section aria-labelledby="names-heading">
      <h3 id="names-heading">What the addresses are called</h3>
      <div className="table-scroll">
        <table aria-labelledby="names-heading">
          <thead>
            <tr>
              <th scope="col">Address</th>
              <th scope="col">Name</th>
              <th scope="col">Where the name comes from</th>
            </tr>
          </thead>
          <tbody>
            {names.map(({ address, name, source }) => (
              <tr key={`${address}/${source}/${name}`}>
                <td className="mono address">{address}</td>
                <td className="mono host"><NetworkText text={name} /></td>
                <td>{sources[source]}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="control-note">
        A name helps you recognise a service. It is what the device asked for, and it does not prove
        who answered.
      </p>
    </section>
  );
}
