import { ApiError } from "@/lib/api/client";

/** Why a page has nothing to show, in the same words on every page. */
export function LoadError({ error, what, forbidden }: Readonly<{
  error: unknown;
  /** What is missing, as the subject of a sentence. */
  what: string;
  forbidden?: string;
}>) {
  const status = error instanceof ApiError ? error.status : null;
  let why = `${what} could not be loaded. The API may be unavailable: load the page again in a moment.`;
  if (status === 403 && forbidden) why = forbidden;
  if (status === 429) {
    why = `${what} could not be loaded: this account asked for more in the last minute than AegisNet allows. Wait a minute and load the page again.`;
  }
  return (
    <p className="error" role="alert">
      {why}
    </p>
  );
}
