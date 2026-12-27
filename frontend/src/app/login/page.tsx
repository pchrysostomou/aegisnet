import type { Metadata } from "next";

import { LoginForm } from "./login-form";

export const metadata: Metadata = { title: "Sign in — AegisNet" };
export const dynamic = "force-dynamic";

/** Why somebody who was signed in is being asked again, by the key a redirect carries. */
const CHANGED = new Map([
  ["password", "Your password is changed. Sign in with the new one."],
  ["mfa-on", "Two-step sign-in is on. Sign in with your password and a code from your phone."],
  ["mfa-off", "Two-step sign-in is off. Sign in with your password."],
]);

export default async function LoginPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const params = await searchParams;
  const next = typeof params.next === "string" ? params.next : "/incidents";
  const changed = typeof params.changed === "string" ? CHANGED.get(params.changed) : undefined;
  const notice =
    changed ??
    (params.expired === "1" ? "That session had ended. Sign in again to continue." : null);
  return (
    <main className="login-page">
      {notice ? (
        <p className="notice" role="status">
          {notice}
        </p>
      ) : null}
      <div className="login-spread">
        <LoginForm next={next} />
        <div className="login-picture" aria-hidden="true" />
      </div>
    </main>
  );
}
