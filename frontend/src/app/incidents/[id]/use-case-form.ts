"use client";

import { unstable_isUnrecognizedActionError, unstable_rethrow } from "next/navigation";
import { startTransition, useActionState, useEffect, useRef, type FormEvent } from "react";

import { OUTDATED, UNANSWERED, idle, type ActionState } from "./action-state";

type CaseAction = (previous: ActionState, form: FormData) => Promise<ActionState>;

/**
 * A form on a case keeps what somebody typed until it is stored.
 *
 * React empties a form when its action is over, whatever the answer was, and an action without an
 * answer takes the page down with every form on it. So the form is sent by hand, which empties
 * nothing, and a request that nobody answered ends like one that was refused.
 *
 * Its button says `aria-disabled` while the answer is on its way, and is not switched off: that
 * would take the keyboard away from it, and whoever hears the page would lose their place.
 */
export function useCaseForm(send: CaseAction) {
  const [state, action, pending] = useActionState(
    async (previous: ActionState, typed: FormData): Promise<ActionState> => {
      try {
        return await send(previous, typed);
      } catch (error) {
        unstable_rethrow(error);
        return {
          error: unstable_isUnrecognizedActionError(error) ? OUTDATED : UNANSWERED,
          ok: false,
        };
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
    if (pending) return;
    const typed = new FormData(event.currentTarget);
    startTransition(() => {
      action(typed);
    });
  };
  return { state, pending, done: state.ok && !pending, form: { ref, action, onSubmit } };
}
