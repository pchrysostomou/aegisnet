"use client";

/** For what no page expected. When the API does not answer, the page says so itself. */
export default function Failed({ reset }: Readonly<{ error: Error; reset: () => void }>) {
  return (
    <main>
      <h2>This page could not be shown</h2>
      <p className="error" role="alert">
        Something went wrong while it was drawn, and nothing was changed. The log of the dashboard
        says what it was.
      </p>
      <button type="button" onClick={reset}>
        Try again
      </button>
    </main>
  );
}
