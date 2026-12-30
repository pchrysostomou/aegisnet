"use client";

import { useActionState } from "react";

import { NewPassword } from "@/components/new-password";
import { Submit } from "@/components/submit";

import { replacePassword } from "./actions";

export function PasswordForm() {
  const [error, action, pending] = useActionState(replacePassword, null);
  return (
    <form action={action} className="settings-form" aria-labelledby="password">
      {error ? (
        <p className="error" role="alert">
          {error}
        </p>
      ) : null}
      <div className="field">
        <label htmlFor="current_password">Current password</label>
        <input
          id="current_password"
          name="current_password"
          type="password"
          autoComplete="current-password"
          required
        />
      </div>
      <NewPassword />
      <Submit pending={pending}>{pending ? "Changing…" : "Change password"}</Submit>
    </form>
  );
}
