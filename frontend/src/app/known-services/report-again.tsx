"use client";

import { useActionState } from "react";

import { Submit } from "@/components/submit";

import { reportAgain } from "./actions";

export function ReportAgain({ id, service }: Readonly<{ id: string; service: string }>) {
  const [error, action, pending] = useActionState(reportAgain, null);
  return (
    <form action={action}>
      <input type="hidden" name="id" value={id} />
      <Submit pending={pending} className="secondary" label={`Report again: ${service}`}>
        {pending ? "Saving…" : "Report again"}
      </Submit>
      {error ? (
        <p className="error" role="alert">
          {error}
        </p>
      ) : null}
    </form>
  );
}
