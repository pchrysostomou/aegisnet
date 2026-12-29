"use client";

import { Done } from "@/components/done";
import type { BriefSource } from "@/lib/api/schemas";

import { requestBrief } from "./actions";
import { useCaseForm } from "./use-case-form";

/** What a press of the button does, said *before* it is pressed: with the feature configured it is
 * an outbound request, and afterwards is the wrong time to learn that. */
const WORDS = {
  perplexity: {
    first: "Ask for a brief",
    again: "Ask again",
    note:
      "Sends a redacted summary of this case — derived numbers and opaque tokens, never " +
      "addresses or log text — to the configured model, and keeps whatever comes back as a new " +
      "version. Nothing is edited or replaced.",
    button: "Generate brief",
    buttonAgain: "Generate a new version",
    pending: "Asking…",
  },
  offline_fixture: {
    first: "Store the sample brief",
    again: "Store the sample again",
    note:
      "Briefs are switched off here, and this case comes from a data set that AegisNet brings " +
      "along. So that you can see what a brief looks like, a sample is stored on it. A person wrote " +
      "it about the demonstration's attack in four steps. On any other case its figures come out " +
      "marked, because that case does not bear them out. Nothing leaves this machine.",
    button: "Store the sample",
    buttonAgain: "Store it once more",
    pending: "Storing…",
  },
} as const;

/** Only an analyst sees this: reading a brief is a viewer's business, asking for one spends a
 * budget and sends an evidence packet outside the deployment (ADR-031). */
export function BriefForm({
  id,
  existing,
  offer,
}: Readonly<{ id: string; existing: number; offer: BriefSource | null }>) {
  const { state, pending, done, form } = useCaseForm(requestBrief);
  if (offer === null) {
    return (
      <p className="notice">
        Briefs are switched off in this installation, so there is nobody to ask. Whoever runs it can
        switch them on with <code>BRIEF_ENABLED</code> and a key of their own; a case is complete
        without one.
      </p>
    );
  }
  const words = WORDS[offer];
  return (
    <form {...form} className="note-form" aria-labelledby="brief-request-heading">
      <h3 id="brief-request-heading" className="control-heading">
        {existing === 0 ? words.first : words.again}
      </h3>
      {state.error ? (
        <p className="error" role="alert">
          {state.error}
        </p>
      ) : null}
      <input type="hidden" name="id" value={id} />
      {/* A <p>, not a <label>: a label attached to a button *becomes* its accessible name,
        which would leave a screen reader announcing this whole paragraph instead of "Generate
        brief" — and there is no field here to label. The browser suite caught it. */}
      <p className="control-note">{words.note}</p>
      <button type="submit" aria-disabled={pending}>
        {pending ? words.pending : existing === 0 ? words.button : words.buttonAgain}
      </button>
      <Done when={done}>The answer is on this page, above the button.</Done>
    </form>
  );
}
