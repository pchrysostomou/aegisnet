import type { QrCode } from "@/lib/qr";

/** How far setting it up has got. */
export type SetUp =
  | { step: "password"; error: string | null }
  | { step: "code"; error: string | null; secret: string; qr: QrCode }
  | { step: "done"; codes: string[] };

export const start: SetUp = { step: "password", error: null };
