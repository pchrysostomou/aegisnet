import type { Metadata } from "next";
import Link from "next/link";

export const metadata: Metadata = { title: "Not found — AegisNet" };

/** For an address that leads nowhere, and for a section that this account may not open: the page
 * does not say which of the two it was. */
export default function NotFound() {
  return (
    <main>
      <h2>Nothing to see here</h2>
      <p className="empty">There is no such page, or this account may not open it.</p>
      <p>
        <Link href="/incidents">Go to the incidents</Link>
      </p>
    </main>
  );
}
