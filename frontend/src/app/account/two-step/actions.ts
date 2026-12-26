"use server";

import { beginMfa, enableMfa, explainAttempt } from "@/lib/api/account";
import { ApiError } from "@/lib/api/client";
import { text } from "@/lib/form";
import { qrCode } from "@/lib/qr";
import { signInAgainIfEnded } from "@/lib/session-ended";

import type { SetUp } from "./state";

/**
 * Set two-step sign-in up: the password, then a first code from the phone.
 *
 * The last step ends the session it runs in and returns the recovery codes, which nobody can
 * read again. So it must not write a cookie or revalidate anything: Next would render the page
 * anew in the same answer, and the codes have to outlive that session on the screen.
 */
export async function setUpTwoStep(previous: SetUp, form: FormData): Promise<SetUp> {
  if (previous.step !== "code") {
    try {
      const { secret, uri } = await beginMfa(text(form, "password"));
      return { step: "code", error: null, secret, qr: qrCode(uri) };
    } catch (error) {
      signInAgainIfEnded(error, "/account");
      return { step: "password", error: explainAttempt(error, "That password was not accepted.") };
    }
  }
  try {
    return { step: "done", codes: await enableMfa(text(form, "code").trim()) };
  } catch (error) {
    signInAgainIfEnded(error, "/account");
    if (error instanceof ApiError && error.isConflict) {
      return { step: "password", error: "This was started again somewhere else. Begin again here." };
    }
    return {
      ...previous,
      error: explainAttempt(
        error,
        "That code was not accepted. Enter the one your phone shows now, and check its clock.",
      ),
    };
  }
}
