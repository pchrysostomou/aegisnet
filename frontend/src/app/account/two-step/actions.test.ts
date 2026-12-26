import { beforeEach, describe, expect, it, vi } from "vitest";

import type * as account from "@/lib/api/account";
import { ApiError } from "@/lib/api/client";

const cookies = vi.hoisted(() => vi.fn());
const revalidatePath = vi.hoisted(() => vi.fn());
vi.mock("next/headers", () => ({ cookies }));
vi.mock("next/cache", () => ({ revalidatePath }));
vi.mock("next/navigation", () => ({
  redirect: (to: string) => {
    throw new Error(`redirect ${to}`);
  },
}));
const api = vi.hoisted(() => ({ beginMfa: vi.fn(), enableMfa: vi.fn() }));
vi.mock("@/lib/api/account", async (original) => ({
  ...(await original<typeof account>()),
  ...api,
}));

import { start, type SetUp } from "./state";

const { setUpTwoStep } = await import("./actions");

const SECRET = "GEZDGNBV".repeat(4);
const CODES = ["AAAA-BBBB-CCCC-DDDD", "EEEE-FFFF-GGGG-HHHH"];

function form(name: string, value: string): FormData {
  const data = new FormData();
  data.set(name, value);
  return data;
}

async function scanned(): Promise<SetUp> {
  api.beginMfa.mockResolvedValue({ secret: SECRET, uri: `otpauth://totp/x?secret=${SECRET}` });
  return setUpTwoStep(start, form("password", "correct horse"));
}

beforeEach(() => {
  for (const mock of [cookies, revalidatePath, api.beginMfa, api.enableMfa]) mock.mockReset();
});

describe("setting two-step sign-in up", () => {
  it("shows the secret for a camera and for a keyboard once the password is right", async () => {
    const state = await scanned();
    expect(api.beginMfa).toHaveBeenCalledWith("correct horse");
    expect(state).toMatchObject({ step: "code", error: null, secret: SECRET });
    api.beginMfa.mockRejectedValue(new ApiError(422, "reauthentication_failed", "x"));
    expect(await setUpTwoStep(start, form("password", "no"))).toEqual({
      step: "password",
      error: "That password was not accepted.",
    });
  });

  it("hands the recovery codes over without touching a cookie or a cache", async () => {
    api.enableMfa.mockResolvedValue(CODES);
    expect(await setUpTwoStep(await scanned(), form("code", " 123 456 "))).toEqual({
      step: "done",
      codes: CODES,
    });
    expect(api.enableMfa).toHaveBeenCalledWith("123 456");
    // Either would make Next draw the page again, in a session that has just ended.
    expect(cookies).not.toHaveBeenCalled();
    expect(revalidatePath).not.toHaveBeenCalled();
  });

  it("keeps the same secret on the screen after a wrong code", async () => {
    const before = await scanned();
    api.enableMfa.mockRejectedValue(new ApiError(422, "reauthentication_failed", "x"));
    const after = await setUpTwoStep(before, form("code", "000000"));
    expect(after).toMatchObject({ step: "code", secret: SECRET });
    expect(after).toHaveProperty("error", expect.stringContaining("not accepted"));
  });

  it("begins again when another window has begun too", async () => {
    const before = await scanned();
    api.enableMfa.mockRejectedValue(new ApiError(409, "conflict", "x"));
    expect((await setUpTwoStep(before, form("code", "123456"))).step).toBe("password");
  });

  it("goes to the sign-in form when the session is over", async () => {
    const before = await scanned();
    const over = new ApiError(401, "not_authenticated", "x");
    api.beginMfa.mockRejectedValue(over);
    api.enableMfa.mockRejectedValue(over);
    for (const state of [start, before]) {
      await expect(setUpTwoStep(state, form("code", "123456"))).rejects.toThrow(
        "redirect /login?expired=1&next=%2Faccount",
      );
    }
  });
});
