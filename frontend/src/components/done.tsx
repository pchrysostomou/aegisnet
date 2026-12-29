/** Says that something worked to whoever has the page read to them. Everybody else sees it: the
 * note stands in the list, the case has another status. The region is there from the start and
 * empty, because a screen reader says what is written into one that it knows, and passes over one
 * that is new. */
export function Done({ when, children }: Readonly<{ when: boolean; children: string }>) {
  return (
    <p role="status" className="unseen">
      {when ? children : null}
    </p>
  );
}
