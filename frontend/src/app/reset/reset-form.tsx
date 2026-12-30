"use client";

import { useActionState } from "react";

import { NewPassword } from "@/components/new-password";
import { Submit } from "@/components/submit";

import { choosePassword } from "./actions";

export function ResetForm() {
  const [error, action, pending] = useActionState(choosePassword, null);
  return (
    <form action={action} className="login">
      <h2>New password</h2>
      <p className="lede" id="reset-help">
        Ask your AegisNet administrator for a reset code. It works once, for an hour unless they
        chose otherwise.
      </p>
      {error ? (
        <p className="error" role="alert">
          {error}
        </p>
      ) : null}
      <div className="field">
        <label htmlFor="code">Reset code</label>
        <input
          id="code"
          name="code"
          type="text"
          autoComplete="off"
          autoCapitalize="characters"
          spellCheck={false}
          aria-describedby="reset-help"
          maxLength={64}
          required
        />
      </div>
      <NewPassword />
      <Submit pending={pending}>{pending ? "Changing…" : "Change password"}</Submit>
      <p className="login-aside">
        <a href="/login">Back to sign in</a>
      </p>
    </form>
  );
}
