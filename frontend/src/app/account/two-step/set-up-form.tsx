"use client";

import { useActionState, useEffect } from "react";

import { Submit } from "@/components/submit";

import { setUpTwoStep } from "./actions";
import { start, type SetUp } from "./state";

/** Four at a time to read, and nothing between them to copy by accident. */
function Secret({ value }: Readonly<{ value: string }>) {
  return (
    <code className="secret">
      {[...value.matchAll(/.{1,4}/g)].map((group) => (
        <span key={group.index}>{group[0]}</span>
      ))}
    </code>
  );
}

function Scan({ secret, qr }: Readonly<Extract<SetUp, { step: "code" }>>) {
  return (
    <>
      <p className="measure">
        Scan this with an authenticator app, such as Google Authenticator, Microsoft Authenticator
        or 1Password.
      </p>
      <svg className="qr" viewBox={`0 0 ${qr.size} ${qr.size}`} role="img" aria-label="QR code">
        <path d={qr.path} />
      </svg>
      <p className="measure">
        If you cannot scan it, type this key into the app: <Secret value={secret} />
      </p>
      <div className="field">
        <label htmlFor="code">The six digits the app shows now</label>
        <input
          id="code"
          name="code"
          type="text"
          inputMode="numeric"
          autoComplete="one-time-code"
          maxLength={7}
          required
        />
      </div>
    </>
  );
}

function RecoveryCodes({ codes }: Readonly<{ codes: string[] }>) {
  // Safari keeps the page for its Back button with the codes on it. Nobody gets to see them twice.
  useEffect(() => {
    const forget = (event: PageTransitionEvent) => {
      if (event.persisted) window.location.reload();
    };
    window.addEventListener("pageshow", forget);
    return () => window.removeEventListener("pageshow", forget);
  }, []);
  return (
    <section>
      {/* The form that had the focus is gone, so the heading takes it and is read out. */}
      <h3 tabIndex={-1} ref={(heading) => heading?.focus()}>
        It is on. Save your recovery codes
      </h3>
      <p className="measure">
        Each of these signs you in once if you are without your phone. They are shown only now.
        Keep them somewhere other than this computer: on paper, or in a password manager.
      </p>
      <ul className="recovery-codes">
        {codes.map((code) => (
          <li key={code}>{code}</li>
        ))}
      </ul>
      <p>
        <a className="button" href="/login?changed=mfa-on">
          I have saved them
        </a>
      </p>
    </section>
  );
}

export function SetUpForm() {
  const [state, action, pending] = useActionState(setUpTwoStep, start);
  if (state.step === "done") return <RecoveryCodes codes={state.codes} />;
  const label = state.step === "code" ? "Turn it on" : "Continue";
  return (
    <form action={action} className="settings-form">
      {state.error ? (
        <p className="error" role="alert">
          {state.error}
        </p>
      ) : null}
      {state.step === "code" ? (
        <Scan {...state} />
      ) : (
        <div className="field">
          <label htmlFor="password">Your password, to begin</label>
          <input
            id="password"
            name="password"
            type="password"
            autoComplete="current-password"
            required
          />
        </div>
      )}
      <Submit pending={pending}>{pending ? "Checking…" : label}</Submit>
    </form>
  );
}
