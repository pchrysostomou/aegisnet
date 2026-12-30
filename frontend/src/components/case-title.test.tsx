import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { CaseTitle } from "./case-title";

const render = (title: string) => renderToStaticMarkup(<CaseTitle title={title} />);
const says = (title: string) => render(title).replace(/<\/?(?:span|wbr)[^<>]*>/g, "");

describe("a case's title", () => {
  it("keeps the name of a machine on one line", () => {
    expect(render("Port scan from ws-42 (10.10.0.42)")).toBe(
      'Port scan from <span class="one-piece">ws-42</span> (10.10.0.42)',
    );
  });

  it("ends the line behind a dot of a name that is longer than the line", () => {
    for (const machine of ["generator", "ws-42"]) {
      const lines = render(`Beaconing from ${machine}.lab.example.test (203.0.113.20)`)
        .split('<wbr aria-hidden="true"/>');
      expect(lines).toEqual([
        `Beaconing from <span class="one-piece">${machine}.`, "lab.", "example.", "test</span> (203.0.113.20)",
      ]);
    }
  });

  it("changes nothing about what it says", () => {
    const title = "Port scan, failed logins and beaconing from ws-42.lab.example.test (10.10.0.42)";
    expect(says(title)).toBe(title);
    expect(render("Port scan from 10.10.0.42")).toBe("Port scan from 10.10.0.42");
  });

  it("writes out what nobody would see, as every other text on the page does", () => {
    expect(says("Port scan from host\u202Etset.live")).toContain("host&lt;U+202E&gt;tset.live");
  });
});
