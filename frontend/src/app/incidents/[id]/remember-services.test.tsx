import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { RememberServices } from "./remember-services";

const plug = {
  device: "10.10.0.42", network: "203.0.113.0/24", port: 443, known_since: null,
  first_contact: null, names: [],
};
const shown = (...services: Parameters<typeof RememberServices>[0]["services"][number][]) =>
  renderToStaticMarkup(<RememberServices services={services} />);

describe("the box that keeps a service from opening another case", () => {
  it("writes out what will be hidden, and is never ticked for anybody", () => {
    const html = shown(plug, { ...plug, port: 8883 });
    expect(html).toContain("10.10.0.42 → 203.0.113.0/24, port 443");
    expect(html).toContain("10.10.0.42 → 203.0.113.0/24, port 8883");
    expect(html).toContain('name="remember_services"');
    expect(html).not.toContain("checked");
  });

  it("says what the service is called and since when the device has used it", () => {
    const contact = { at: "2026-09-05T12:00:00Z", device_since: "2026-09-01T08:00:00Z" };
    const names = ["cloud.example", "evil\u202Emoc.elppa"];
    const html = shown({ ...plug, first_contact: contact, names });
    expect(html).toContain("port 443 (cloud.example, evil&lt;U+202E&gt;moc.elppa)");
    expect(html).toContain("First call on record: 2026-09-05 12:00:00Z.");
    expect(shown(plug)).not.toContain("on record");
  });

  it("does not offer what is known already", () => {
    const known = { ...plug, port: 8883, known_since: "2026-09-05T12:00:00Z" };
    expect(shown(plug, known)).not.toContain("8883");
    expect(shown(known)).toBe("");
  });

  it("is not there for a case about no regular connection", () => {
    expect(shown()).toBe("");
  });
});
