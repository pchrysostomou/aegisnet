import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import type { SensorObservation } from "@/lib/api/schemas";

import { SensorObservations } from "./sensor-observations";

function seen(id: string, changes: Partial<SensorObservation> = {}): SensorObservation {
  return {
    sample_id: id, event_id: id, batch_id: "batch", source_type: "suricata_eve",
    source_label: "living-room", sensor_uid: null, event_time: "2026-09-05T12:00:00Z",
    event_type: "flow", src_ip: "10.10.0.42", dest_ip: "203.0.113.24", src_port: 50123,
    dest_port: 443, proto: "TCP", bytes_toserver: 60, dns_query: null, sig_signature: null,
    sig_signature_id: null, ...changes,
  };
}
/** Where a narrow column may end a line. */
const MAY_END = '<wbr aria-hidden="true"/>';
const order = (html: string) => [...html.matchAll(/Event (\w+)</g)].map((match) => match[1]);

describe("what the sensor saw", () => {
  it("names the signature that matched, as text", () => {
    const html = renderToStaticMarkup(
      <SensorObservations
        rows={[
          seen("a", {
            event_type: "alert", sig_signature_id: 2008124, bytes_toserver: null,
            sig_signature: "ET MALWARE <b>Bot</b>\u202E", dns_query: "c2.example",
          }),
        ]}
      />,
    );
    expect(html).toContain("ET MALWARE &lt;b&gt;Bot&lt;/b&gt;&lt;U+202E&gt;");
    expect(html).toContain("Signature 2008124");
    expect(html).not.toContain("bytes to server");
  });

  it("says the name that was looked up, and how much was sent", () => {
    const rows = [seen("a", { event_type: "dns", dns_query: "cloud.example" }), seen("b")];
    const html = renderToStaticMarkup(<SensorObservations rows={rows} />).replaceAll(MAY_END, "");
    expect(html).toContain("cloud.example");
    expect(html).toContain("60 bytes to server");
    expect(html).toContain("10.10.0.42:50123 → 203.0.113.24:443 TCP");
  });

  it("keeps an IPv6 address apart from its port", () => {
    const rows = [seen("a", { src_ip: "2001:db8::42", dest_ip: "2001:db8::24", dest_port: null })];
    const html = renderToStaticMarkup(<SensorObservations rows={rows} />).replaceAll(MAY_END, "");
    expect(html).toContain("[2001:db8::42]:50123 → 2001:db8::24 TCP");
  });

  it("lets a narrow column end a line in front of a port or behind a dot of a name, never in one", () => {
    const query = "a1b2c3.files.example";
    const html = renderToStaticMarkup(
      <SensorObservations rows={[seen("a", { event_type: "dns", dns_query: query, proto: null })]} />,
    );
    expect(html).toContain(["10.10.0.42", ":50123 → 203.0.113.24", ":443 </td>"].join(MAY_END));
    expect(html).toContain(["a1b2c3.", "files.", "example<"].join(MAY_END));
  });

  it("ends the line between the day and the hour, and keeps the parts of the second", () => {
    const rows = [seen("a", { event_time: "2026-09-05T15:03:00.123456Z" })];
    const html = renderToStaticMarkup(<SensorObservations rows={rows} />);
    expect(html).toContain(
      '<time dateTime="2026-09-05T15:03:00.123456Z" class="mono"><span class="whole">2026-09-05' +
        '</span> <span class="whole">15:03:00.123456Z</span></time>',
    );
  });

  it("puts the largest transfer first for a rule about size, with what Zeek saw of it", () => {
    const zeek = { sample_id: "big", source_type: "zeek_conn", sensor_uid: "C1" } as const;
    const rows = [
      seen("small"),
      seen("big", { bytes_toserver: 400_000_000 }),
      seen("twin", { ...zeek, bytes_toserver: 390_000_000 }),
      seen("later", { bytes_toserver: null }),
    ];
    expect(order(renderToStaticMarkup(<SensorObservations rows={rows} bySize />))).toEqual(
      ["big", "twin", "small", "later"],
    );
    expect(order(renderToStaticMarkup(<SensorObservations rows={rows} />))).toEqual(
      ["small", "big", "twin", "later"],
    );
  });

  it("says so when the records are gone", () => {
    const html = renderToStaticMarkup(<SensorObservations rows={[]} bySize />);
    expect(html).toContain("No sensor samples are available");
  });
});
