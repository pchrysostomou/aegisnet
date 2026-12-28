import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { Pager } from "./pager";

const shown = (cursor: string | null, filters: Record<string, string | undefined> = {}) =>
  renderToStaticMarkup(<Pager path="/audit" filters={filters} cursor={cursor}>Older entries</Pager>);

describe("the way to the next page", () => {
  it("keeps the filters that were set, and only those", () => {
    const html = shown("MTIz", { action: "auth.login", result: undefined });
    expect(html).toContain('href="/audit?action=auth.login&amp;cursor=MTIz"');
    expect(html).toContain("Older entries");
  });

  it("is not there on the last page", () => {
    expect(shown(null, { action: "auth.login" })).toBe("");
  });
});
