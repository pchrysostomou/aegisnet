import { beforeEach, describe, expect, it, vi } from "vitest";

import type * as account from "@/lib/api/account";
import { ApiError } from "@/lib/api/client";
import { ACCESS_COOKIE, SESSION_COOKIE } from "@/lib/session";

const deleted = vi.hoisted(() => vi.fn());
vi.mock("next/headers", () => ({ cookies: () => Promise.resolve({ delete: deleted }) }));
vi.mock("next/navigation", () => ({
  redirect: (to: string) => {
    throw new Error(`redirect ${to}`);
  },
}));
const api = vi.hoisted(() => ({
  changePassword: vi.fn(),
  disableMfa: vi.fn(),
  resetPassword: vi.fn(),
}));
vi.mock("@/lib/api/account", async (original) => ({
  ...(await original<typeof account>()),
  ...api,
}));

const { replacePassword, turnOffTwoStep } = await import("./actions");
const { choosePassword } = await import("../reset/actions");

function form(fields: Record<string, string>): FormData {
  const data = new FormData();
  for (const [key, value] of Object.entries(fields)) data.set(key, value);
  return data;
}

const CHANGE = {
  current_password: "correct horse battery",
  new_password: "a different long password",
  repeated: "a different long password",
};
const RESET = { ...CHANGE, code: " ABCD-EFGH " };
const wrong = new ApiError(422, "reauthentication_failed", "x");
const ended = new ApiError(401, "not_authenticated", "x");

beforeEach(() => {
  deleted.mockReset();
  for (const call of Object.values(api)) call.mockReset();
});

describe("what ends every session also drops this browser's cookies and says why", () => {
  it.each([
    ["a new password", () => replacePassword(null, form(CHANGE)), "password"],
    ["a reset", () => choosePassword(null, form(RESET)), "password"],
    [
      "turning two-step sign-in off",
      () => turnOffTwoStep(null, form({ password: "p", code: " 123456 " })),
      "mfa-off",
    ],
  ])("%s", async (_what, act, changed) => {
    await expect(act()).rejects.toThrow(`redirect /login?changed=${changed}`);
    expect(deleted.mock.calls.flat()).toEqual([ACCESS_COOKIE, SESSION_COOKIE]);
  });

  it("with what was typed, and nothing round a code", async () => {
    await replacePassword(null, form(CHANGE)).catch(() => undefined);
    expect(api.changePassword).toHaveBeenCalledWith(CHANGE.current_password, CHANGE.new_password);
    await choosePassword(null, form(RESET)).catch(() => undefined);
    expect(api.resetPassword).toHaveBeenCalledWith("ABCD-EFGH", CHANGE.new_password);
    await turnOffTwoStep(null, form({ password: " p ", code: " 123456 " })).catch(() => undefined);
    expect(api.disableMfa).toHaveBeenCalledWith(" p ", "123456");
  });
});

describe("a refusal", () => {
  it("does not reach the API when the two new passwords differ", async () => {
    const typo = { ...RESET, repeated: "a different long passwort" };
    expect(await replacePassword(null, form(typo))).toContain("not the same");
    expect(await choosePassword(null, form(typo))).toContain("not the same");
    expect(await choosePassword(null, form({ ...RESET, code: " " }))).toContain("reset code");
    expect(api.changePassword).not.toHaveBeenCalled();
    expect(api.resetPassword).not.toHaveBeenCalled();
  });

  it("leaves somebody signed in when they mistype", async () => {
    api.changePassword.mockRejectedValue(wrong);
    api.disableMfa.mockRejectedValue(wrong);
    expect(await replacePassword(null, form(CHANGE))).toContain("current password");
    expect(await turnOffTwoStep(null, form({ password: "p", code: "1" }))).toContain("the code");
    api.resetPassword.mockRejectedValue(new ApiError(401, "invalid_credentials", "x"));
    expect(await choosePassword(null, form(RESET))).toContain("Ask for a new one");
    expect(deleted).not.toHaveBeenCalled();
  });

  it("goes to the sign-in form when the session itself is over", async () => {
    api.changePassword.mockRejectedValue(ended);
    api.disableMfa.mockRejectedValue(ended);
    const to = "redirect /login?expired=1&next=%2Faccount";
    await expect(replacePassword(null, form(CHANGE))).rejects.toThrow(to);
    await expect(turnOffTwoStep(null, form({ password: "p", code: "1" }))).rejects.toThrow(to);
  });
});
