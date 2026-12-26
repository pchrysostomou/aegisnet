import decodeQR from "qr/decode.js";
import { describe, expect, it } from "vitest";

import { qrCode, type QrCode } from "./qr";

/** Paint the path the way a browser would, a few pixels to the module, and read it back. */
function scan({ size, path }: QrCode): string {
  const scale = 4;
  const width = size * scale;
  const data = new Uint8Array(width * width * 4).fill(255);
  for (const [, x, y, length] of path.matchAll(/M(\d+) (\d+)h(\d+)v1h-\d+z/g)) {
    for (let row = Number(y) * scale; row < (Number(y) + 1) * scale; row += 1) {
      const from = (row * width + Number(x) * scale) * 4;
      data.fill(0, from, from + Number(length) * scale * 4);
    }
  }
  return decodeQR({ width, height: width, data });
}

describe("qrCode", () => {
  it("draws what a phone reads back", () => {
    for (const text of [
      "otpauth://totp/AegisNet:ana%40example.test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=AegisNet",
      `otpauth://totp/AegisNet:${"a".repeat(240)}%40example.test?secret=GEZDGNBVGY3TQOJQ&issuer=AegisNet`,
    ]) {
      expect(scan(qrCode(text))).toBe(text);
    }
  });

  it("is numbers and drawing commands, whatever the text says", () => {
    const { size, path } = qrCode('"/><script>alert(1)</script>');
    expect(path).toMatch(/^(M\d+ \d+h\d+v1h-\d+z)+$/);
    expect(size).toBeGreaterThan(20);
  });
});
