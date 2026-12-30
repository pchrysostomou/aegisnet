"use server";

import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";

import { explainAttempt } from "@/lib/api/account";
import { ApiError } from "@/lib/api/client";
import { text } from "@/lib/form";
import { safeNext } from "@/lib/safe-path";
import {
  ACCESS_COOKIE,
  CHALLENGE_COOKIE,
  SESSION_COOKIE,
  addressOf,
  cookieOptions,
  finishLogin,
  login,
  revoke,
  type SessionCookie,
} from "@/lib/session";

import type { SignInState } from "./state";

async function write(written: readonly SessionCookie[]): Promise<void> {
  const jar = await cookies();
  const address = addressOf(await headers());
  for (const cookie of written) {
    jar.set(cookie.name, cookie.value, cookieOptions(cookie.maxAge, address));
  }
}

async function passwordStep(form: FormData): Promise<SignInState | null> {
  const email = text(form, "email").trim();
  const password = text(form, "password");
  if (!email || !password) {
    return { step: "password", error: "Enter an email address and a password." };
  }
  try {
    const { signedIn, cookies: written } = await login(email, password);
    await write(written);
    return signedIn ? null : { step: "code", error: null };
  } catch (error) {
    // The API says the same thing for a wrong password, an unknown account and a locked one
    // (T-2.1). Saying more here would undo that.
    return {
      step: "password",
      error: explainAttempt(error, "Those credentials were not accepted."),
    };
  }
}

const TOO_LATE: SignInState = {
  step: "password",
  error: "That took too long. Enter your password again.",
};

async function codeStep(form: FormData): Promise<SignInState | null> {
  const jar = await cookies();
  const challenge = jar.get(CHALLENGE_COOKIE)?.value;
  if (!challenge) return TOO_LATE;
  const code = text(form, "code").trim();
  if (!code) return { step: "code", error: "Enter the code." };
  try {
    await write(await finishLogin(challenge, code));
  } catch (error) {
    if (!(error instanceof ApiError && error.code === "challenge_expired")) {
      return {
        step: "code",
        error: explainAttempt(
          error,
          "That code was not accepted. Each code works once, so wait for the next one.",
        ),
      };
    }
    jar.delete(CHALLENGE_COOKIE);
    return TOO_LATE;
  }
  // The challenge is spent, and it goes by itself within minutes. Until then the same form, sent
  // once more, still needs it to be given this same answer.
  return null;
}

export async function signIn(previous: SignInState, form: FormData): Promise<SignInState> {
  const code = text(form, "step") === "code";
  const unfinished = code ? await codeStep(form) : await passwordStep(form);
  if (unfinished) return { ...unfinished, email: code ? previous.email : text(form, "email") };
  redirect(safeNext(text(form, "next")));
}

export async function signOut(): Promise<void> {
  const jar = await cookies();
  await revoke(jar.get(ACCESS_COOKIE)?.value ?? null, jar.get(SESSION_COOKIE)?.value ?? null);
  jar.delete(ACCESS_COOKIE);
  jar.delete(SESSION_COOKIE);
  redirect("/login");
}
