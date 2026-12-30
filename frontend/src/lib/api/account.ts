/**
 * How the signed-in user signs in: the second step and the password (ADR-040).
 *
 * Every change here ends the session it was made with, so a caller that succeeds has nothing
 * left to ask the API and sends the user to `/login`. A form that is sent twice would be told the
 * second time that the session is over, so each change is asked for once (`requestOnce`).
 */
import { z } from "zod";

import { requireAccessToken } from "@/lib/session";

import { ApiError, apiRequest, requestOnce } from "./client";
import { mfaSetup, mfaStatus, recoveryCodes, type MfaSetup, type MfaStatus } from "./schemas";

const nothing = z.undefined();

export async function getMfaStatus(): Promise<MfaStatus> {
  const { data } = await apiRequest("/api/v1/account/mfa", {
    schema: mfaStatus,
    accessToken: await requireAccessToken(),
  });
  return data;
}

export async function beginMfa(password: string): Promise<MfaSetup> {
  const { data } = await requestOnce("/api/v1/account/mfa/setup", {
    schema: mfaSetup,
    method: "POST",
    accessToken: await requireAccessToken(),
    body: { password },
  });
  return data;
}

export async function enableMfa(code: string): Promise<string[]> {
  const { data } = await requestOnce("/api/v1/account/mfa/enable", {
    schema: recoveryCodes,
    method: "POST",
    accessToken: await requireAccessToken(),
    body: { code },
  });
  return data.recovery_codes;
}

export async function disableMfa(password: string, code: string): Promise<void> {
  await requestOnce("/api/v1/account/mfa/disable", {
    schema: nothing,
    method: "POST",
    accessToken: await requireAccessToken(),
    body: { password, code },
  });
}

export async function changePassword(current: string, replacement: string): Promise<void> {
  await requestOnce("/api/v1/account/password", {
    schema: nothing,
    method: "POST",
    accessToken: await requireAccessToken(),
    body: { current_password: current, new_password: replacement },
  });
}

/** For somebody who cannot sign in. The code is the credential, so no token goes with it. */
export async function resetPassword(code: string, replacement: string): Promise<void> {
  await requestOnce("/api/v1/account/password/reset", {
    schema: nothing,
    method: "POST",
    body: { code, new_password: replacement },
  });
}

/** Why an attempt failed, for the person who made it. `refused` is the one thing the API leaves
 * open on purpose, a wrong password or code, in the words of the form that sent it. */
export function explainAttempt(error: unknown, refused: string): string {
  if (error instanceof ApiError) {
    if (error.status === 429) return "Too many attempts. Wait a few minutes and try again.";
    if (error.code === "reauthentication_failed" || error.code === "invalid_credentials") {
      return refused;
    }
    if (error.isConflict) return "This was changed somewhere else meanwhile. Reload the page.";
    const issue = error.status === 422 ? error.details[0]?.issue : undefined;
    if (issue) return `${issue.charAt(0).toUpperCase()}${issue.slice(1)}.`;
    if (error.code === "database_not_migrated") {
      return "The database does not have this version's tables yet. Run make migrate, then try again.";
    }
    if (error.status >= 500) return "AegisNet cannot do this right now. Try again in a moment.";
  }
  return "The API could not be reached. Try again.";
}
