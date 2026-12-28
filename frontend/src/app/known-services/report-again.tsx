"use client";

import { useActionState } from "react";

import { reportAgain } from "./actions";

export function ReportAgain({ id, service }: Readonly<{ id: string; service: string }>) {
  const [error, action, pending] = useActionState(reportAgain, null);
  return (
    <form action={action}>
      <input type="hidden" name="id" value={id} />
      <button type="submit" className="secondary" disabled={pending} aria-label={`Report again: ${service}`}>
        {pending ? "Saving…" : "Report again"}
      </button>
      {error ? (
        <p className="error" role="alert">
          {error}
        </p>
      ) : null}
    </form>
  );
}
