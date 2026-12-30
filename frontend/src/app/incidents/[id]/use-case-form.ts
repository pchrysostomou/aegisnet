"use client";

import { unstable_isUnrecognizedActionError, unstable_rethrow } from "next/navigation";
import { startTransition, useActionState, useEffect, useRef, type FormEvent } from "react";

import { OUTDATED, UNANSWERED, idle, type ActionState } from "./action-state";

type CaseAction = (previous: ActionState, form: FormData) => Promise<ActionState>;

/**
 * A form on a case keeps what somebody typed until it is stored, and sends it once.
 *
 * React empties a form when its action is over, whatever the answer was, and an action without an
 * answer takes the page down with every form on it. So the form is sent by hand, which empties
 * nothing, and a request that nobody answered ends like one that was refused.
 *
 * On a slow line the button is pressed before the scripts of the page are there. React then calls
 * the action for every press there was, and empties the form after all. So the first call sends
 * the form as it stands by then, the others send nothing, and a text that was not stored is put
 * back into its box.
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
  const onItsWay = useRef<FormData>(null);
  useEffect(() => {
    if (state === idle) return;
    const typed = onItsWay.current;
    onItsWay.current = null;
    if (state.ok) {
      ref.current?.reset();
      return;
    }
    for (const box of ref.current?.querySelectorAll("textarea") ?? []) {
      const text = typed?.get(box.name);
      if (box.value === "" && typeof text === "string") box.value = text;
    }
  }, [state]);

  const sendOnce = () => {
    if (onItsWay.current || !ref.current) return;
    const typed = new FormData(ref.current);
    onItsWay.current = typed;
    startTransition(() => {
      action(typed);
    });
  };
  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    sendOnce();
  };
  const form = { ref, action: sendOnce, onSubmit };
  return { state, pending, done: state.ok && !pending, form };
}
