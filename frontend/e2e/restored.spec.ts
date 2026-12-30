import type { Page, Request } from "@playwright/test";

import { VIEWER, comeBack, expect, signIn, test } from "./fixtures";

const HALF = "Half of a sentence";
const note = (page: Page) =>
  page.getByRole("form", { name: "Write a note" }).getByLabel(/What you found/);

/** The page itself, and not one that it fetches ahead for a link. */
const isThePage = (request: Request) =>
  request.headers()["rsc"] === "1" && !request.headers()["next-router-prefetch"];

test.describe("a page that the browser kept whole", () => {
  test.beforeEach(async ({ page }) => {
    await page.goto("/incidents");
    await page.getByRole("link", { name: /AEG-/ }).first().click();
    await note(page).fill(HALF);
  });

  test("is asked for anew, and what was typed on it stays", async ({ page }) => {
    const anew = page.waitForResponse((answer) => isThePage(answer.request()));
    await comeBack(page);
    await anew;
    await expect(note(page)).toHaveValue(HALF);
  });

  /** Asked for anew it said that the case could not be loaded, and the note was gone. */
  test("stays as it is while the API is away", async ({ page }) => {
    const asked: string[] = [];
    page.on("request", (request) => {
      if (isThePage(request)) asked.push(request.url());
    });
    await page.route("**/api/whoami", (route) => route.fulfill({ status: 503 }));
    await comeBack(page);
    await page.waitForTimeout(500);
    expect(asked).toEqual([]);
    await expect(note(page)).toHaveValue(HALF);
  });

  /** Somebody signed out and left. Whoever sat there next went back and read the case, and once
   * they had signed in, the note of the one before stood there under their own name. */
  test("shows nothing of what was on it to anybody else", async ({ page, context }) => {
    await page.evaluate(() => Object.assign(window, { kept: true }));
    await signIn(await context.newPage(), VIEWER);
    await comeBack(page);
    await expect(page.getByRole("link", { name: /viewer, your account/ })).toBeVisible();
    expect(await page.evaluate(() => "kept" in window)).toBe(false);

    await context.clearCookies();
    await comeBack(page);
    await expect(page).toHaveURL(/\/login/);
    await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
    await expect(page.getByText(/AEG-/)).toHaveCount(0);
  });
});
