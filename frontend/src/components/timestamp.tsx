/** One timestamp format everywhere, in UTC.
 *
 * Deliberately not the reader's locale: an analyst comparing a case against a packet capture
 * or an audit row is comparing against UTC, and a dashboard that quietly shifted times would
 * make them do the arithmetic in their head at the wrong moment. */
export function formatUtc(iso: string): string {
  const moment = new Date(iso);
  if (Number.isNaN(moment.getTime())) return iso;
  return `${moment.toISOString().slice(0, 19).replace("T", " ")}Z`;
}

/** In a narrow column the hour goes below the day, and neither is cut. `exact` keeps the parts of a
 * second, because what two sensors saw of one connection may lie less than a millisecond apart. */
export function Timestamp({ value, exact = false }: { value: string; exact?: boolean }) {
  const [day, hour] = (exact ? value.replace("T", " ") : formatUtc(value)).split(" ");
  return (
    <time dateTime={value} className="mono">
      <span className="whole">{day}</span>
      {hour ? <> <span className="whole">{hour}</span></> : null}
    </time>
  );
}
