"use server";

import { cookies } from "next/headers";
import { redirect } from "next/navigation";

import { explainAttempt, resetPassword } from "@/lib/api/account";
import { text } from "@/lib/form";
import { ACCESS_COOKIE, SESSION_COOKIE } from "@/lib/session";

export async function choosePassword(
  _previous: string | null,
  form: FormData,
): Promise<string | null> {
  const code = text(form, "code").trim();
  const password = text(form, "new_password");
  if (!code) return "Enter the reset code.";
  if (password !== text(form, "repeated")) return "The two passwords are not the same.";
  try {
    await resetPassword(code, password);
  } catch (error) {
    return explainAttempt(
      error,
      "That code was not accepted. It may be too old, or used already. Ask for a new one.",
    );
  }
  const jar = await cookies();
  jar.delete(ACCESS_COOKIE);
  jar.delete(SESSION_COOKIE);
  redirect("/login?changed=password");
}
