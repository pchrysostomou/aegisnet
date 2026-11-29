import type { Metadata } from "next";

import { LoginForm } from "./login-form";

export const metadata: Metadata = { title: "Sign in — AegisNet" };
export const dynamic = "force-dynamic";

export default async function LoginPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const params = await searchParams;
  const next = typeof params.next === "string" ? params.next : "/incidents";
  const expired = params.expired === "1";
  return (
    <main className="login-page">
      {expired ? (
        <p className="notice" role="status">
          That session had ended. Sign in again to continue.
        </p>
      ) : null}
      <div className="login-spread">
        <LoginForm next={next} />
        <div className="login-photo" aria-hidden="true" />
      </div>
    </main>
  );
}
