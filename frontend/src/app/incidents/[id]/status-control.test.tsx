import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

import { StatusControl } from "./status-control";

vi.mock("./actions", () => ({ moveStatus: vi.fn() }));

const shown = (...allowed: Parameters<typeof StatusControl>[0]["allowed"]) =>
  renderToStaticMarkup(
    <StatusControl id="case-1" status="triaging" revision={7} allowed={allowed} services={[]} />,
  );

describe("moving a case", () => {
  it("offers the moves that the server names, and no other", () => {
    const html = shown("investigating", "closed_benign");
    expect(html).toContain('<option value="investigating">investigating</option>');
    expect(html).toContain('<option value="closed_benign">closed (benign)</option>');
    expect(html).not.toContain('<option value="triaging">');
  });

  it("hands back what the page showed, so that nobody judges what they have not seen", () => {
    const html = shown("closed_benign");
    expect(html).toContain('<input type="hidden" name="revision" value="7"/>');
    expect(html).toContain('<input type="hidden" name="from_status" value="triaging"/>');
  });

  it("says when there is nowhere to go", () => {
    const html = shown();
    expect(html).toContain("no move available");
    expect(html).not.toContain("<form");
  });
});
