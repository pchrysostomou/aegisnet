"use client";

import { Done } from "@/components/done";

import { writeNote } from "./actions";
import { useCaseForm } from "./use-case-form";

/** Notes are never edited or deleted, which is why the form says so before it is used rather
 * than after (ADR-024). */
export function NoteForm({ id }: { id: string }) {
  const { state, pending, done, form } = useCaseForm(writeNote);
  return (
    <form {...form} className="note-form" aria-labelledby="note-heading">
      <h3 id="note-heading" className="control-heading">
        Write a note
      </h3>
      {state.error ? (
        <p className="error" role="alert">
          {state.error}
        </p>
      ) : null}
      <input type="hidden" name="id" value={id} />
      <label htmlFor="body">
        What you found. Markdown for emphasis, lists and `code`; links are not rendered. A note
        cannot be edited or deleted once written.
      </label>
      {/* Read-only on its way, because what is added then would be emptied with the rest. */}
      <textarea id="body" name="body" rows={5} maxLength={8000} readOnly={pending} required />
      <button type="submit" aria-disabled={pending}>
        {pending ? "Saving…" : "Add note"}
      </button>
      <Done when={done}>The note is saved.</Done>
    </form>
  );
}
