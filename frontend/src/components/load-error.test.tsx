import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { ApiError } from "@/lib/api/client";

import { LoadError } from "./load-error";

const said = (error: unknown, forbidden?: string) =>
  renderToStaticMarkup(<LoadError error={error} what="The case" forbidden={forbidden} />);

describe("why a page has nothing to show", () => {
  it("tells somebody who was too quick to wait, and not that the API is away", () => {
    const html = said(new ApiError(429, "rate_limited", "Too many requests."), "No.");
    expect(html).toContain("The case could not be loaded: this account asked for more");
    expect(html).toContain("Wait a minute");
    expect(html).not.toContain("unavailable");
  });

  it("says who may read it, where the page knows", () => {
    const refused = new ApiError(403, "forbidden", "x");
    expect(said(refused, "Only an administrator may.")).toContain(">Only an administrator may.<");
    expect(said(refused)).toContain("The case could not be loaded.");
  });

  it.each([new TypeError("fetch failed"), new ApiError(503, "unavailable", "x"), "a string"])(
    "suggests another try for everything else: %s",
    (error) => {
      const html = said(error, "Only an administrator may.");
      expect(html).toContain("The API may be unavailable: load the page again in a moment.");
      expect(html).not.toContain("fetch failed");
    },
  );
});
