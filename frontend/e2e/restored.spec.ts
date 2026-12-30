import type { Page } from "@playwright/test";

import { expect, test } from "./fixtures";

/** Over `http` Safari keeps whole pages for its Back button, whatever the server says about storing
 * them. The browser of these tests keeps none, so the word that a page gets when it comes back is
 * said by hand. */
async function comeBack(page: Page) {
  const asked = page.waitForRequest((request) => request.headers()["rsc"] === "1", {
    timeout: 5_000,
  });
  await page.evaluate(() =>
    window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true })),
  );
  await (await asked).response();
}

/** Somebody signed out and left. Whoever sat there next went back and read the list of cases. */
test("a page that the browser kept whole is asked for anew", async ({ page, context }) => {
  await page.goto("/incidents");
  await page.getByRole("link", { name: /AEG-/ }).first().click();
  const note = page.getByRole("form", { name: "Write a note" }).getByLabel(/What you found/);
  await note.fill("Half of a sentence");
  await comeBack(page);
  await expect(note).toHaveValue("Half of a sentence");

  await context.clearCookies();
  await comeBack(page);
  await expect(page).toHaveURL(/\/login/);
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
  await expect(page.getByText(/AEG-/)).toHaveCount(0);
});
