import { describe, expect, it } from "vitest";

import { explainAttempt } from "./account";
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
