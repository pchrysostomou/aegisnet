import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { CaseTitle } from "./case-title";

const render = (title: string) => renderToStaticMarkup(<CaseTitle title={title} />);

describe("a case's title", () => {
  it("keeps the number of every rule on one line, with the comma behind it", () => {
    expect(render("3 rules on 10.10.0.42: D-001, D-002, D-004")).toBe(
      '3 rules on 10.10.0.42: <span class="whole">D-001,</span> ' +
        '<span class="whole">D-002,</span> <span class="whole">D-004</span>',
    );
  });

  it("changes nothing about what it says", () => {
    const title = "D-001 and D-005 on ws-42.lab.example.test";
    expect(render(title).replace(/<\/?span[^<>]*>/g, "")).toBe(title);
  });

  it("writes out what nobody would see, as every other text on the page does", () => {
    expect(render("D-001 on host\u202Etset.live")).toContain("host&lt;U+202E&gt;tset.live");
  });
});
