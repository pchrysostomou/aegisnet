import { describe, expect, it } from "vitest";

import { isClosed } from "./case-status";

describe("isClosed", () => {
  it("agrees with the domain's three closed statuses", () => {
    expect(isClosed("closed_true_positive")).toBe(true);
    expect(isClosed("closed_false_positive")).toBe(true);
    expect(isClosed("closed_benign")).toBe(true);
    expect(isClosed("new")).toBe(false);
    expect(isClosed("contained_recommended")).toBe(false);
  });
});
