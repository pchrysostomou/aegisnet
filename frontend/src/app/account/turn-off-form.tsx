"use client";

import { useActionState } from "react";

import { Submit } from "@/components/submit";

import { turnOffTwoStep } from "./actions";

export function TurnOffForm() {
  const [error, action, pending] = useActionState(turnOffTwoStep, null);
  return (
    <form action={action} className="settings-form" aria-labelledby="two-step">
      {error ? (
        <p className="error" role="alert">
          {error}
        </p>
      ) : null}
      <div className="field">
        <label htmlFor="two-step-password">Password</label>
        <input
          id="two-step-password"
          name="password"
          type="password"
          autoComplete="current-password"
          required
        />
      </div>
      <div className="field">
        <label htmlFor="code">Code from your phone, or a recovery code</label>
        <input
          id="code"
          name="code"
          type="text"
          autoComplete="one-time-code"
          autoCapitalize="characters"
          spellCheck={false}
          maxLength={64}
          required
        />
      </div>
      <Submit pending={pending} className="secondary">
        {pending ? "Turning off…" : "Turn off two-step sign-in"}
      </Submit>
    </form>
  );
}
