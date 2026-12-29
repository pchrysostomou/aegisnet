import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

import { expect, it } from "vitest";

const installed = createRequire(import.meta.url).resolve("next/package.json");

/** Eight security notes of 15 December 2026 end with this release. Two weeks later `pnpm audit`
 * still knew none of them, so the pipeline alone would not notice an older one. */
it("the dashboard runs on a Next.js that has the security fixes of December 2026", () => {
  const { version } = JSON.parse(readFileSync(installed, "utf8")) as { version: string };
  const newestFirst = [version, "16.5.2"].sort((a, b) =>
    b.localeCompare(a, "en", { numeric: true }),
  );
  expect(newestFirst[0], `Next.js ${version}`).toBe(version);
});
