"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";

import { ApiError } from "@/lib/api/client";
import { addNote, changeStatus, generateBrief } from "@/lib/api/incidents";
import { incidentStatus } from "@/lib/api/schemas";
import { isClosed } from "@/lib/case-status";
import { text } from "@/lib/form";
import { hasEnded } from "@/lib/session-ended";

import { UNANSWERED, type ActionState } from "./action-state";

/** A case id only ever comes from a link this app rendered, but it arrives through a form, so
 * it is checked against the shape the API will accept rather than passed on trust. */
const CASE_ID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

const ENDED =
  "Your session has ended. Sign in again in another tab, then press the button here once more.";

/** What the API said, when it is safe to repeat. A `409` is the workflow refusing a move and
 * its message is written for an analyst; anything else gets a generic line, because an API
 * error message is not a channel this app should widen (T-2.7).
 *
 * A session that has ended is said here as well. Everywhere else it leads to the sign-in page,
 * and from here that would throw away the note somebody is writing. */
function explain(error: unknown, fallback: string): string {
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

/** The refusals that are over when the case has been read again. */
const LOOK_AGAIN: ReadonlySet<string> = new Set(["case_has_grown", "status_changed_concurrently"]);

/** The server words a refusal like the rest of a line in a log. */
function sentence(words: string): string {
  return `${words.charAt(0).toUpperCase()}${words.slice(1)}${words.endsWith(".") ? "" : "."}`;
}

export async function moveStatus(_previous: ActionState, form: FormData): Promise<ActionState> {
  const id = text(form, "id");
  if (!CASE_ID.test(id)) return { error: "That case reference is not valid.", ok: false };

  const parsed = incidentStatus.safeParse(text(form, "status"));
  if (!parsed.success) return { error: "Choose a status to move to.", ok: false };

  const reason = text(form, "closure_reason").trim();
  if (reason && !isClosed(parsed.data)) {
    return { error: "A closure reason belongs on a closing status.", ok: false };
  }

  // What this page showed. Nobody closes an alert that joined the case behind it (T-2.9), and
  // nobody undoes what somebody else has decided since (T-2.3).
  const from = incidentStatus.safeParse(text(form, "from_status"));
  const revision = z.coerce.number().int().positive().safeParse(text(form, "revision"));
  if (!from.success || !revision.success) {
    return { error: "That case reference is not valid.", ok: false };
  }

  try {
    const rememberServices = form.has("remember_services");
    await changeStatus(
      id,
      { from: from.data, to: parsed.data },
      { reason, rememberServices, revision: revision.data },
    );
  } catch (error) {
    // Whoever is asked to look again finds what is new on the page, beside what they typed.
    if (error instanceof ApiError && LOOK_AGAIN.has(error.code)) {
      revalidatePath(`/incidents/${id}`);
    }
    return { error: explain(error, "The case could not be moved."), ok: false };
  }
  revalidatePath(`/incidents/${id}`);
  revalidatePath("/incidents");
  return { error: null, ok: true };
}

export async function writeNote(_previous: ActionState, form: FormData): Promise<ActionState> {
  const id = text(form, "id");
  if (!CASE_ID.test(id)) return { error: "That case reference is not valid.", ok: false };

  const body = text(form, "body");
  if (!body.trim()) return { error: "A note needs something in it.", ok: false };

  try {
    await addNote(id, body);
  } catch (error) {
    return { error: explain(error, "The note could not be saved."), ok: false };
  }
  revalidatePath(`/incidents/${id}`);
  return { error: null, ok: true };
}

/** Ask for a brief. The API answers `201` even when it could not produce one — a failure is a
 * stored brief with a reason (ADR-031) — so the only thing to do here is re-render and let the
 * panel show whichever of the two happened. */
export async function requestBrief(_previous: ActionState, form: FormData): Promise<ActionState> {
  const id = text(form, "id");
  if (!CASE_ID.test(id)) return { error: "That case reference is not valid.", ok: false };

  try {
    await generateBrief(id);
  } catch (error) {
    return { error: explain(error, "The brief could not be requested."), ok: false };
  }
  revalidatePath(`/incidents/${id}`);
  return { error: null, ok: true };
}
