import type { Metadata } from "next";
import Link from "next/link";

import { Timestamp } from "@/components/timestamp";
import { getMfaStatus } from "@/lib/api/account";
import { signInAgainIfEnded } from "@/lib/session-ended";

import { PasswordForm } from "./password-form";
import { TurnOffForm } from "./turn-off-form";

export const metadata: Metadata = { title: "Your account — AegisNet" };
export const dynamic = "force-dynamic";

/** Few enough that the next lost phone could be a problem. */
const RUNNING_LOW = 3;

export default async function AccountPage() {
  let twoStep;
  try {
    twoStep = await getMfaStatus();
  } catch (error) {
    signInAgainIfEnded(error, "/account");
    return (
      <main>
        <h2>Your account</h2>
        <p className="error" role="alert">
          Your account settings could not be loaded. The API may be unavailable.
        </p>
      </main>
    );
  }
  const left = twoStep.recovery_codes_left;

  return (
    <main>
      <h2>Your account</h2>
      <p className="lede">
        A change to how you sign in signs you out everywhere, this browser included.
      </p>

      <section>
        <h3 id="two-step">Two-step sign-in</h3>
        {twoStep.enabled_at ? (
          <>
            <p>
              On since <Timestamp value={twoStep.enabled_at} />, with {left} recovery{" "}
              {left === 1 ? "code" : "codes"} left.
            </p>
            {left < RUNNING_LOW ? (
              <p className="notice">
                You are running out of recovery codes. Turn two-step sign-in off and set it up
                again to get ten new ones.
              </p>
            ) : null}
            <TurnOffForm />
          </>
        ) : (
          <>
            <p className="measure">
              Off: your password alone signs you in. Turn it on and signing in also takes a code
              from an app on your phone, so a stolen password is not enough.
            </p>
            <Link className="button" href="/account/two-step">
              Set up two-step sign-in
            </Link>
          </>
        )}
      </section>

      <section>
        <h3 id="password">Password</h3>
        <PasswordForm />
      </section>
    </main>
  );
}
