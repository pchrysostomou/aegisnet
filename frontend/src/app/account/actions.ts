"use server";

import { cookies } from "next/headers";
import { redirect } from "next/navigation";

import { changePassword, disableMfa, explainAttempt } from "@/lib/api/account";
import { text } from "@/lib/form";
import { ACCESS_COOKIE, SESSION_COOKIE } from "@/lib/session";
import { signInAgainIfEnded } from "@/lib/session-ended";

/** The API ended this session along with every other. Drop its cookies and say why. */
async function signInAgain(changed: "password" | "mfa-off"): Promise<never> {
  const jar = await cookies();
  jar.delete(ACCESS_COOKIE);
  jar.delete(SESSION_COOKIE);
  redirect(`/login?changed=${changed}`);
}

export async function replacePassword(
  _previous: string | null,
  form: FormData,
): Promise<string | null> {
  const password = text(form, "new_password");
  if (password !== text(form, "repeated")) return "The two new passwords are not the same.";
  try {
    await changePassword(text(form, "current_password"), password);
  } catch (error) {
    signInAgainIfEnded(error, "/account");
    return explainAttempt(error, "The current password was not accepted.");
  }
  return signInAgain("password");
}

export async function turnOffTwoStep(
  _previous: string | null,
  form: FormData,
): Promise<string | null> {
  try {
    await disableMfa(text(form, "password"), text(form, "code").trim());
  } catch (error) {
    signInAgainIfEnded(error, "/account");
    return explainAttempt(error, "The password or the code was not accepted.");
  }
  return signInAgain("mfa-off");
}
