import Link from "next/link";

/** The way to the next page of a list, which is the same list: its filters stay in the address. */
export function Pager({
  path,
  filters,
  cursor,
  children,
}: Readonly<{
  path: string;
  filters: Readonly<Record<string, string | undefined>>;
  cursor: string | null;
  children: string;
}>) {
  if (cursor === null) return null;
  const query = new URLSearchParams();
  for (const [name, value] of Object.entries(filters)) if (value) query.set(name, value);
  query.set("cursor", cursor);
  return (
    <nav className="pager" aria-label="Pagination">
      <Link className="button secondary" href={`${path}?${query.toString()}`}>
        {children}
      </Link>
    </nav>
  );
}
