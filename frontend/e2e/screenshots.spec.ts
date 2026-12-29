import path from "node:path";

import { expect, test } from "./fixtures";

/**
 * The screenshots `docs/delivery-plan.md` M4 asks be committed.
 *
 * Run deliberately (`pnpm e2e:shots`) rather than as part of the smoke suite, because it
 * writes into the repository. Everything in them is the synthetic multi-stage scenario
 * (ADR-025) and accounts on `.test` domains — there is nothing here that is not already
 * committed as data.
 */
const SHOTS = path.join(process.cwd(), "..", "docs", "screenshots");
const NOTE =
  "Nobody was signed in on `ws-42` that morning, its owner says. Next: what ran on it from 09:02 on.";

// Two pixels to one, so that text stays sharp on the screens most people read this on.
test.use({ viewport: { width: 1280, height: 900 }, deviceScaleFactor: 2 });

test("queue", async ({ page }) => {
  await page.goto("/incidents");
  await expect(page.getByRole("heading", { level: 2, name: "Incidents" })).toBeVisible();
  await page.screenshot({ path: path.join(SHOTS, "incident-queue.png"), fullPage: true });
});

test("assets", async ({ page }) => {
  await page.goto("/assets");
  await expect(page.getByRole("heading", { level: 2, name: "Assets" })).toBeVisible();
  await page.screenshot({ path: path.join(SHOTS, "assets.png"), fullPage: true });
});

test("phone queue", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/incidents");
  await expect(page.getByRole("heading", { name: "Incidents", exact: true })).toBeVisible();
  await page.screenshot({ path: path.join(SHOTS, "incident-queue-mobile.png"), fullPage: true });
});

// After the pictures of the queue, because it is a case that somebody has begun to work on.
test("case", async ({ page }) => {
  await page.goto("/incidents");
  await page.getByRole("link", { name: /AEG-2026-0001/ }).first().click();
  const status = page.locator(".case-head .badge.status").first();
  if ((await status.innerText()) === "new") {
    await page.getByLabel("New status").selectOption("triaging");
    await page.getByRole("button", { name: "Move" }).click();
    await expect(status).toHaveText("triaging");
    await page.getByLabel(/What you found/).fill(NOTE);
    await page.getByRole("button", { name: "Add note" }).click();
    await expect(page.getByText("Nobody has written on this case yet.")).toHaveCount(0);
    await page.reload();
  }
  await expect(page.getByRole("heading", { level: 3, name: "Timeline" })).toBeVisible();
  await page.screenshot({ path: path.join(SHOTS, "incident-case.png"), fullPage: true });
});

test.describe("public sign-in", () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test("login", async ({ page }) => {
    await page.goto("/login");
    await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
    await page.screenshot({ path: path.join(SHOTS, "login.png") });
  });
});
