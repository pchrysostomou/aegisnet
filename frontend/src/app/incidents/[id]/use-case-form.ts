"use client";

import { unstable_rethrow } from "next/navigation";
import { startTransition, useActionState, useEffect, useRef, type FormEvent } from "react";

import { idle, type ActionState } from "./action-state";

type CaseAction = (previous: ActionState, form: FormData) => Promise<ActionState>;

const UNANSWERED: ActionState = {
  error:
    "AegisNet did not answer. Open this case in another tab to see whether that was saved. " +
    "What you typed is still here.",
  ok: false,
};

/**
 * A form on a case keeps what somebody typed until it is stored.
 *
 * React empties a form when its action is over, whatever the answer was, and an action without an
 * answer takes the page down with every form on it. So the form is sent by hand, which empties
 * nothing, and a request that nobody answered ends like one that was refused.
 */
export function useCaseForm(send: CaseAction) {
  const [state, action, pending] = useActionState(
    async (previous: ActionState, typed: FormData): Promise<ActionState> => {
      try {
        return await send(previous, typed);
      } catch (error) {
        unstable_rethrow(error);
        return UNANSWERED;
      }
    },
    idle,
  );

  const ref = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (state.ok) ref.current?.reset();
  }, [state]);

  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const typed = new FormData(event.currentTarget);
    startTransition(() => {
      action(typed);
    });
  };
  return { state, pending, form: { ref, action, onSubmit } };
}
