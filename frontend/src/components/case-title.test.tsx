import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { CaseTitle } from "./case-title";

const render = (title: string) => renderToStaticMarkup(<CaseTitle title={title} />);

describe("a case's title", () => {
  it("keeps the name of a machine on one line", () => {
    expect(render("Port scan from ws-42.lab.example.test (10.10.0.42)")).toBe(
      'Port scan from <span class="one-piece">ws-42.lab.example.test</span> (10.10.0.42)',
    );
  });

  it("changes nothing about what it says", () => {
    const title = "Port scan, failed logins and beaconing from ws-42.lab.example.test (10.10.0.42)";
    expect(render(title).replace(/<\/?span[^<>]*>/g, "")).toBe(title);
    expect(render("Port scan from 10.10.0.42")).toBe("Port scan from 10.10.0.42");
  });

  it("writes out what nobody would see, as every other text on the page does", () => {
    expect(render("Port scan from host\u202Etset.live")).toContain("host&lt;U+202E&gt;tset.live");
  });
});
