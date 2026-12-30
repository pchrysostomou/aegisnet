import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("next/headers", () => ({
  cookies: () => Promise.resolve({ get: () => ({ value: "access" }) }),
}));

import {
  beginMfa,
  changePassword,
  disableMfa,
  enableMfa,
  explainAttempt,
  resetPassword,
} from "./account";
import { ApiError } from "./client";

const said = (error: unknown) => explainAttempt(error, "Not accepted.");

describe("explainAttempt", () => {
  it("uses the form's own words for a wrong password or code", () => {
    expect(said(new ApiError(422, "reauthentication_failed", "x"))).toBe("Not accepted.");
    expect(said(new ApiError(401, "invalid_credentials", "x"))).toBe("Not accepted.");
  });

  it("repeats the rule a new password broke, as a sentence", () => {
    const issue = "password must be at least 12 characters";
    const error = new ApiError(422, "validation_failed", "x", null, [
      { field: "new_password", issue },
    ]);
    expect(said(error)).toBe("Password must be at least 12 characters.");
  });

  it("tells waiting from trying again, and never quotes the server", () => {
    expect(said(new ApiError(429, "rate_limited", "x"))).toContain("Wait a few minutes");
    expect(said(new ApiError(409, "conflict", "x"))).toContain("Reload the page");
    for (const error of [
      new ApiError(422, "validation_failed", "psycopg: relation x"),
      new TypeError("fetch failed"),
    ]) {
      expect(said(error)).toBe("The API could not be reached. Try again.");
    }
  });

  it("does not call an API that answered unreachable", () => {
    for (const status of [500, 503]) {
      const error = new ApiError(status, "internal_error", "psycopg: relation x");
      expect(said(error)).toBe("AegisNet cannot do this right now. Try again in a moment.");
    }
  });

  it("names the step that is missing after an update", () => {
    const error = new ApiError(503, "database_not_migrated", "x");
    expect(said(error)).toContain("Run make migrate");
  });
});

/* Before the scripts of a page are there, a second press on the button sends the form again, and what
 * the reader is shown is the answer to that one. The API takes each of these once. */
describe("a change that is sent twice is made once, and the second is told so too", () => {
  afterEach(() => vi.unstubAllGlobals());

  it.each([
    ["the key for the phone", () => beginMfa("p"), { secret: "GEZDGNBV", uri: "otpauth://totp/x" }],
    ["the recovery codes", () => enableMfa("123456"), { recovery_codes: ["AAAA-BBBB"] }],
    ["two-step sign-in off", () => disableMfa("p", "123456"), null],
    ["another password", () => changePassword("old", "new"), null],
    ["a reset code", () => resetPassword("ABCD-EFGH", "new"), null],
  ])("%s", async (_what, change, body) => {
    const answered = body ? Response.json(body) : new Response(null, { status: 204 });
    vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(answered));
    const first = await change();
    expect(await change()).toEqual(first);
    expect(fetch).toHaveBeenCalledOnce();
  });
});
