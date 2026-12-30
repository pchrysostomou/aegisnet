import { ApiError } from "@/lib/api/client";
import { hasEnded } from "@/lib/session-ended";

import { UNANSWERED } from "./action-state";

/** A case id only ever comes from a link this app rendered, but it arrives through a form, so
 * it is checked against the shape the API will accept rather than passed on trust. */
export const CASE_ID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

const ENDED =
  "Your session has ended. Sign in again in another tab, then press the button here once more.";

/** What the API said, when it is safe to repeat. A `409` is the workflow refusing a move and
 * its message is written for an analyst; anything else gets a generic line, because an API
 * error message is not a channel this app should widen (T-2.7).
 *
 * A session that has ended is said here as well. Everywhere else it leads to the sign-in page,
 * and from here that would throw away the note somebody is writing. */
export function explain(error: unknown, fallback: string): string {
  if (hasEnded(error)) return ENDED;
  if (!(error instanceof ApiError)) return UNANSWERED;
  if (error.isConflict) return sentence(error.message);
  if (error.isForbidden) return "This account may not change a case.";
  if (error.isNotFound) return "That case no longer exists.";
  if (error.status === 422) {
    return sentence(error.details[0]?.issue ?? "the server would not accept that");
  }
  return fallback;
}

/** The server words a refusal like the rest of a line in a log. */
function sentence(words: string): string {
  return `${words.charAt(0).toUpperCase()}${words.slice(1)}${words.endsWith(".") ? "" : "."}`;
}
