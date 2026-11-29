import type { Alert } from "@/lib/api/schemas";

const numbers = new Intl.NumberFormat("en-GB", { maximumFractionDigits: 1 });

export function VolumeEvidence({ alert }: Readonly<{ alert: Alert }>) {
  if (alert.rule_id !== "D-005") return null;
  const fields = [
    ["Observed outbound bytes", alert.evidence.bytes_out],
    ["Usual hourly mean (bytes)", alert.evidence.baseline_mean],
    ["Alert threshold (bytes)", alert.evidence.threshold_bytes],
    ["Sampled baseline hours", alert.evidence.baseline_samples],
  ] as const;
  return (
    <dl className="facts">
      {fields.map(([name, value]) => (
        <div key={name}>
          <dt>{name}</dt>
          <dd>{typeof value === "number" && Number.isFinite(value) ? numbers.format(value) : "Unavailable"}</dd>
        </div>
      ))}
    </dl>
  );
}
