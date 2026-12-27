import { redirect } from "next/navigation";

import { ApiError } from "./api/client";
import { isWorthRemembering, safeNext } from "./safe-path";
import { NotAuthenticated } from "./session";

/** Whether `error` is the API refusing the session, or there being none to show it. */
export function hasEnded(error: unknown): boolean {
  return error instanceof NotAuthenticated || (error instanceof ApiError && error.isUnauthenticated);
}

/**
 * Go and sign in, if the session is over.
 *
 * `proxy.ts` only sees whether there is a cookie. A session can also be ended from somewhere
 * else, by a new password or by turning two-step sign-in on (ADR-040), and then the cookie is
 * still here and good for nothing. A page has nothing useful to say at that point.
 *
 * Call it first in a `catch`, never inside the `try`: Next redirects by throwing.
 */
export function signInAgainIfEnded(error: unknown, from = "/"): void {
  if (!hasEnded(error)) return;
  const query = new URLSearchParams({ expired: "1" });
  if (isWorthRemembering(from)) query.set("next", safeNext(from));
  redirect(`/login?${query.toString()}`);
}
