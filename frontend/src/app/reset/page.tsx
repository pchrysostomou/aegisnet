import type { Metadata } from "next";

import { ResetForm } from "./reset-form";

export const metadata: Metadata = { title: "New password — AegisNet" };
export const dynamic = "force-dynamic";

export default function ResetPage() {
  return (
    <main className="login-page">
      <div className="login-spread">
        <ResetForm />
        <div className="login-picture" aria-hidden="true" />
      </div>
    </main>
  );
}
