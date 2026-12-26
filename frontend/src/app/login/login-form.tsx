"use client";

import { useActionState } from "react";

import { signIn } from "./actions";
import { start } from "./state";

export function LoginForm({ next }: { next: string }) {
  const [state, action, pending] = useActionState(signIn, start);
  const code = state.step === "code";
  return (
    <form action={action} className="login">
      <h2>{code ? "Your code" : "Sign in"}</h2>
      <p className="lede" id="login-help">
        {code
          ? "Enter the six digits your authenticator app shows for AegisNet. Without your phone, a recovery code works too."
          : "Sign in with the account your AegisNet administrator created."}
      </p>
      {state.error ? (
        <p className="error" role="alert">
          {state.error}
        </p>
      ) : null}
      <input type="hidden" name="next" value={next} />
      <input type="hidden" name="step" value={state.step} />
      {code ? (
        <div className="field">
          <label htmlFor="code">Code</label>
          <input
            id="code"
            name="code"
            type="text"
            autoComplete="one-time-code"
            autoCapitalize="characters"
            spellCheck={false}
            aria-describedby="login-help"
            maxLength={64}
            autoFocus
            required
          />
        </div>
      ) : (
        <>
          <div className="field">
            <label htmlFor="email">Email</label>
            <input id="email" name="email" type="email" autoComplete="username" required />
          </div>
          <div className="field">
            <label htmlFor="password">Password</label>
            <input
              id="password"
              name="password"
              type="password"
              autoComplete="current-password"
              required
            />
          </div>
        </>
      )}
      <button type="submit" disabled={pending}>
        {pending ? "Signing in…" : code ? "Continue" : "Sign in"}
      </button>
      <p className="login-aside">
        {/* Plain links: a full load is what puts the form back at its first step. */}
        {code ? (
          <a href={`/login?next=${encodeURIComponent(next)}`}>Start again</a>
        ) : (
          <a href="/reset">Forgotten your password?</a>
        )}
      </p>
    </form>
  );
}
