import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { NetworkText } from "./network-text";

const render = (text: string) => renderToStaticMarkup(<NetworkText text={text} />);
const lines = (text: string) => render(text).split('<wbr aria-hidden="true"/>');

describe("a name or an address in a narrow column", () => {
  it("may end a line behind a dot of a name", () => {
    expect(lines("ws-42.lab.example.test")).toEqual(["ws-42.", "lab.", "example.", "test"]);
  });

  it("never ends one in the middle of an address", () => {
    expect(lines("src_ip=10.10.0.42")).toEqual(["src_ip=", "10.10.0.42"]);
    expect(lines("10.10.0.42/32, 192.0.2.0/24")).toEqual(["10.10.0.42", "/32, 192.0.2.0", "/24"]);
    expect(lines("203.0.113.55:8443 (cdn.example)")).toEqual(["203.0.113.55", ":8443 (cdn.", "example)"]);
    expect(lines("2026-09-05 09:00:00Z to 2026-09-05 10:00:00Z")).toHaveLength(1);
  });

  it("changes nothing about what it says", () => {
    const text = "198.51.100.44 (drop.files.example.test), 2001:db8::1\n(a.example.example.)";
    expect(lines(text).join("")).toBe(text);
    expect(render("")).toBe("");
    expect(render("host\u202Etset.live")).toContain("host&lt;U+202E&gt;tset.");
  });
});
