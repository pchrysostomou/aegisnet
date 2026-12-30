import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import type { AddressName, Alert } from "@/lib/api/schemas";

import { AddressNames, AlertEvidence, SignatureNames } from "./alert-evidence";

const alert: Alert = {
  id: "one", rule_id: "D-004", entity_type: "src_ip", entity_value: "192.0.2.10",
  severity: 3, confidence: 0.8, status: "correlated", event_count: 14,
  first_seen: "2026-09-05T12:00:00Z", last_seen: "2026-09-05T12:55:00Z",
  evidence: { destination: "203.0.113.24:443", connections: 14, threshold_connections: 10 },
};
const contact = { at: "2026-09-05T12:00:00Z", device_since: "2026-09-01T08:00:00Z" };
const name = (source: AddressName["source"], text: string): AddressName => ({
  address: "203.0.113.24", name: text, source,
});

/** Where a narrow column may end a line. */
const MAY_END = '<wbr aria-hidden="true"/>';

describe("the numbers behind an alert", () => {
  it("stand next to what the rule asks for, with the first call that is on record", () => {
    const html = renderToStaticMarkup(
      <AlertEvidence alert={alert} names={[name("tls", "cloud.example")]} firstContact={contact} />,
    );
    expect(html).toContain('<th scope="row">Connections to it</th>');
    expect(html).toContain("at least 10");
    expect(html).toContain(["203.0.113.24", ":443 (cloud.", "example)"].join(MAY_END));
    expect(html).toContain("First call on record: 2026-09-05 12:00:00Z.");
    expect(html).toContain("The device itself is on record since 2026-09-01 08:00:00Z.");
  });

  it("take no room when there are none", () => {
    const bare = { ...alert, evidence: {} };
    expect(
      renderToStaticMarkup(<AlertEvidence alert={bare} names={[]} firstContact={null} />),
    ).toBe("");
  });
});

describe("the signatures behind an alert", () => {
  it("are listed with what each of them recognises, as text", () => {
    const html = renderToStaticMarkup(
      <SignatureNames
        signatures={[
          { id: 2022952, text: "ET MALWARE Ransomware Locky CnC Beacon" },
          { id: 2024218, text: "<b>Echo</b>\u202E" },
        ]}
      />,
    );
    expect(html).toMatch(/>2022952<\/td><td[^>]*>ET MALWARE Ransomware Locky CnC Beacon<\/td>/);
    expect(html).toContain("&lt;b&gt;Echo&lt;/b&gt;&lt;U+202E&gt;");
  });

  it("take no room when there are none", () => {
    expect(renderToStaticMarkup(<SignatureNames signatures={[]} />)).toBe("");
  });
});

describe("the names of addresses", () => {
  it("say where each of them comes from, and that they prove nothing", () => {
    const html = renderToStaticMarkup(
      <AddressNames names={[name("inventory", "nas"), name("tls", "a.example"), name("http", "b.example"), name("dns", "c.example")]} />,
    );
    expect(html).toContain("The inventory of assets");
    for (const how of ["TLS", "HTTP", "DNS"]) expect(html).toContain(`by the device (${how})`);
    expect(html).toContain("does not prove");
  });

  it("are shown as text, whatever a device has asked for", () => {
    const html = renderToStaticMarkup(
      <AddressNames names={[name("dns", "<img src=x>\u202Egpj.example")]} />,
    );
    expect(html).toContain(["&lt;img src=", "x&gt;&lt;U+202E&gt;gpj.", "example"].join(MAY_END));
    expect(html).not.toContain("<img");
  });

  it("take no room when there are none", () => {
    expect(renderToStaticMarkup(<AddressNames names={[]} />)).toBe("");
  });
});
