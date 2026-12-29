import { UnrecognizedActionError } from "next/dist/client/components/unrecognized-action-error";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

import Failed from "./error";

const said = (error: Error) => renderToStaticMarkup(<Failed error={error} reset={vi.fn()} />);

describe("a page that could not be shown", () => {
  it("can be drawn once more, and says where the reason stands", () => {
    const html = said(new Error("a reason nobody has to read here"));
    expect(html).toContain("The log of the dashboard says what it was.");
    expect(html).toContain(">Try again<");
    expect(html).not.toContain("a reason nobody has to read here");
  });

  it("has to be loaded again if AegisNet was updated under it", () => {
    const html = said(new UnrecognizedActionError("Server Action was not found"));
    expect(html).toContain("AegisNet was updated while it was open");
    expect(html).toContain(">Load it again<");
    expect(html).not.toContain("Try again");
  });
});
