"use client";

import { useRouter } from "next/navigation";
import { startTransition, useEffect, useState, type FormEvent } from "react";

import { BY_SCRIPT } from "@/lib/form";

import { UNANSWERED, idle, type ActionState } from "./action-state";

async function askFor(id: string): Promise<ActionState> {
  try {
    const sent = { method: "POST", headers: { [BY_SCRIPT]: "fetch" } };
    const answer = await fetch(`/incidents/${id}/brief`, sent);
    if (answer.ok) return (await answer.json()) as ActionState;
  } catch {
    // Nobody answered, and that is what the form says.
  }
  return { error: UNANSWERED, ok: false };
}

/** The briefs that are on their way, by case. Kept beside the page: whoever asked for one can leave
 * and come back before it is there, and to ask again would cost again. */
const onItsWay = new Map<string, Promise<ActionState>>();

/**
 * The form that asks for a brief. It is not sent like the others on a case (`use-case-form.ts`),
 * because everything else on the page would wait for the model (`brief/route.ts`).
 */
export function useBrief(id: string) {
  const router = useRouter();
  const [{ state, pending }, show] = useState({ state: idle, pending: onItsWay.has(id) });

  useEffect(() => {
    void onItsWay.get(id)?.then((state) => {
      startTransition(() => show({ state, pending: false }));
    });
  }, [id]);

  const ask = () => {
    if (onItsWay.has(id)) return;
    const answer = askFor(id);
    onItsWay.set(id, answer);
    show({ state, pending: true });
    void answer.then((state) => {
      onItsWay.delete(id);
      startTransition(() => {
        show({ state, pending: false });
        // Also for whoever has left: the page they come back to is not the one from before.
        if (state.ok) router.refresh();
      });
    });
  };
  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    ask();
  };
  // The action is for a button that was pressed before the scripts of the page were there.
  return { state, pending, done: state.ok && !pending, form: { action: ask, onSubmit } };
}
