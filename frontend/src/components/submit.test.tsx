import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { Submit } from "./submit";

describe("the button of a form", () => {
  it("says that it waits, and is not switched off", () => {
    const html = renderToStaticMarkup(<Submit pending>Saving…</Submit>);
    expect(html).toBe('<button type="submit" aria-disabled="true">Saving…</button>');
  });

  it("carries the name and the look that a form gives it", () => {
    const html = renderToStaticMarkup(
      <Submit pending={false} className="secondary" label="Report again: ntp.example">
        Report again
      </Submit>,
    );
    expect(html).toContain('class="secondary"');
    expect(html).toContain('aria-label="Report again: ntp.example"');
    expect(html).toContain('aria-disabled="false"');
  });
});
