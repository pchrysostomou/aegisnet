import { describe, expect, it, vi } from "vitest";

vi.mock("next/navigation", () => ({
  redirect: (to: string) => {
    throw new Error(`redirect ${to}`);
  },
}));

import { ApiContractError, ApiError } from "./api/client";
import { NotAuthenticated } from "./session";
import { signInAgainIfEnded } from "./session-ended";

const CASE = "/incidents/5a4419f6-af88-4b2b-bdab-672f20331af7";

describe("signInAgainIfEnded", () => {
  it("sends somebody whose session is over to sign in, and back to where they were", () => {
    const refused = new ApiError(401, "not_authenticated", "Authentication is required.");
    expect(() => signInAgainIfEnded(refused, CASE)).toThrow(
      `redirect /login?expired=1&next=${encodeURIComponent(CASE)}`,
    );
    expect(() => signInAgainIfEnded(new NotAuthenticated())).toThrow("redirect /login?expired=1");
  });

  it("does not carry a destination it does not know", () => {
    const refused = new ApiError(401, "not_authenticated", "");
    for (const from of ["//evil.test", "/reset", `${CASE}/../../evil`]) {
      expect(() => signInAgainIfEnded(refused, from)).toThrow(/^redirect \/login\?expired=1$/);
    }
  });

  it("leaves every other failure to the page", () => {
    for (const error of [
      new ApiError(403, "forbidden", ""),
      new ApiError(422, "reauthentication_failed", ""),
      new ApiError(500, "internal_error", ""),
      new ApiContractError("/x", "shape"),
      new TypeError("fetch failed"),
    ]) {
      expect(() => signInAgainIfEnded(error, CASE)).not.toThrow();
    }
  });
});
