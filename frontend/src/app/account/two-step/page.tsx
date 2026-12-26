import type { Metadata } from "next";
import Link from "next/link";

import { SetUpForm } from "./set-up-form";

export const metadata: Metadata = { title: "Two-step sign-in — AegisNet" };
export const dynamic = "force-dynamic";

/**
 * Asks the API nothing, on purpose. The last step ends the session, and Next can render this
 * page again in that same answer, when `proxy.ts` happened to rotate the cookies on the way in.
 * A page that needed the session would turn into the sign-in form there and take the recovery
 * codes with it.
 */
export default function TwoStepPage() {
  return (
    <main>
      <p className="crumb">
        <Link href="/account">← Your account</Link>
      </p>
      <h2>Two-step sign-in</h2>
      <p className="lede">After your password, a code from your phone.</p>
      <SetUpForm />
    </main>
  );
}
