import { SEVERITY_WORDS } from "./badges";

export function SeverityProfile({ values }: Readonly<{ values: number[] }>) {
  const totals = [0, 0, 0, 0, 0];
  for (const value of values) totals[value - 1]++;
  const peak = Math.max(1, ...totals);

  return (
    <figure className="severity-profile">
      <figcaption>Severity on this page</figcaption>
      <ol>
        {totals.map((count, index) => (
          <li key={SEVERITY_WORDS[index + 1]} className={`sev-${index + 1}`}>
            <span className="profile-count">{count}</span>
            <meter aria-hidden="true" value={count} max={peak} />
            <span>{index === 0 ? <abbr title="Informational">Info</abbr> : SEVERITY_WORDS[index + 1]}</span>
          </li>
        ))}
      </ol>
    </figure>
  );
}
