import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

import type { BriefSource } from "@/lib/api/schemas";

import { BriefForm } from "./brief-form";

vi.mock("next/navigation", () => ({ useRouter: () => ({ refresh: vi.fn() }) }));

const shown = (offer: BriefSource | null, existing = 0) =>
  renderToStaticMarkup(<BriefForm id="case-1" existing={existing} offer={offer} />);

describe("asking for a brief", () => {
  it("says before the button is pressed that something leaves the machine", () => {
    const html = shown("perplexity");
    expect(html).toContain("Generate brief");
    expect(html).toContain("to the configured model");
    expect(shown("perplexity", 2)).toContain("Generate a new version");
  });

  it("calls the sample a sample", () => {
    const html = shown("offline_fixture");
    expect(html).toContain("Store the sample");
    expect(html).toContain("A person wrote it about the demonstration");
    expect(html).not.toContain("Generate");
  });

  it("offers no button when there is nobody to ask", () => {
    const html = shown(null);
    expect(html).toContain("Briefs are switched off");
    expect(html).not.toContain("<button");
  });
});
