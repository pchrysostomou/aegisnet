"use client";

import { unstable_isUnrecognizedActionError } from "next/navigation";

/**
 * For what no page expected. When the API does not answer, the page says so itself.
 *
 * Every build of the dashboard gives its forms new names. A page that was open while AegisNet was
 * updated sends one that nobody knows any more, and only loading it again brings the new one.
 */
export default function Failed({ error, reset }: Readonly<{ error: Error; reset: () => void }>) {
  const outdated = unstable_isUnrecognizedActionError(error);
  return (
    <main>
      <h2>{outdated ? "This page is out of date" : "This page could not be shown"}</h2>
      <p className="error" role="alert">
        {outdated
          ? "AegisNet was updated while it was open, so nothing was sent."
          : "Something went wrong while it was drawn. The log of the dashboard says what it was."}
      </p>
      <button type="button" onClick={outdated ? () => window.location.reload() : reset}>
        {outdated ? "Load it again" : "Try again"}
      </button>
    </main>
  );
}
