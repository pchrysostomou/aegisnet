"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";

import { ApiError } from "@/lib/api/client";
import { addNote, changeStatus } from "@/lib/api/incidents";
import { incidentStatus } from "@/lib/api/schemas";
import { isClosed } from "@/lib/case-status";
import { text } from "@/lib/form";

import type { ActionState } from "./action-state";
import { CASE_ID, explain } from "./explain";

/** The refusals that are over when the case has been read again. */
const LOOK_AGAIN: ReadonlySet<string> = new Set(["case_has_grown", "status_changed_concurrently"]);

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
