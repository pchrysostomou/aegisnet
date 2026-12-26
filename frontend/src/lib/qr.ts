import encodeQR from "qr";

/** Light modules round the code. Four is what the standard asks for, and scanners rely on it. */
const QUIET_ZONE = 4;

export interface QrCode {
  /** Modules along one side, quiet zone included: the `viewBox` of the drawing. */
  size: number;
  /** The dark modules, one rectangle for each run of them in a row. */
  path: string;
}

/**
 * A QR code as the `d` of one SVG path.
 *
 * The package can produce a whole SVG document, but showing that would take the raw-HTML escape
 * hatch this app bans (T-1.3). A path is only a string of numbers, and React draws it.
 */
export function qrCode(text: string): QrCode {
  const modules = encodeQR(text, "raw", { border: QUIET_ZONE, ecc: "medium" });
  const runs: string[] = [];
  modules.forEach((row, y) => {
    for (let x = 0; x < row.length; x += 1) {
      if (!row[x]) continue;
      const start = x;
      while (row[x + 1]) x += 1;
      const length = x - start + 1;
      runs.push(`M${start} ${y}h${length}v1h-${length}z`);
    }
  });
  return { size: modules.length, path: runs.join("") };
}
