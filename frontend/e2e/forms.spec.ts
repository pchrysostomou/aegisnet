import type { Page } from "@playwright/test";

import { expect, test } from "./fixtures";

/**
 * What somebody typed outlives everything that can go wrong with sending it.
 *
 * Only a browser can show this. React empties a form when its action is over, and a request that
 * nobody answers used to replace the page, so every unit test passed while the note was gone.
 */
const NOTE = "Called the owner. The device is a camera, and it has been taken off the network.";

test.describe("on a case", () => {
  test.beforeEach(async ({ page }) => {
    await page.goto("/incidents");
    await page.getByRole("link", { name: /AEG-/ }).first().click();
  });

  test("a note stays in its box until it is stored", async ({ page, context }) => {
    const form = page.getByRole("form", { name: "Write a note" });
    const box = form.getByLabel(/What you found/);
    const add = form.getByRole("button", { name: "Add note" });
    const said = form.getByRole("alert");

    await test.step("when the API refuses it", async () => {
      const tooLong = "x".repeat(8001);
      await box.evaluate((field) => field.removeAttribute("maxlength"));
      await box.fill(tooLong);
      await add.click();
      await expect(said).toBeVisible();
      await expect(box).toHaveValue(tooLong);
    });

    await box.fill(NOTE);
    await test.step("when nobody answers", async () => {
      await context.setOffline(true);
      await add.click();
      await expect(said).toContainText("did not answer");
      await expect(box).toHaveValue(NOTE);
      await context.setOffline(false);
    });

    await test.step("when the session is over", async () => {
      const { cookies } = await context.storageState();
      await context.clearCookies();
      await add.click();
      await expect(said).toContainText("Your session has ended");
      await expect(box).toHaveValue(NOTE);
      // What signing in again in another tab does for this one.
      await context.addCookies(cookies);
    });

    const notes = page.locator("ol.notes > li").filter({ hasText: NOTE });
    const before = await notes.count();
    await test.step("and nothing is added to it on its way", async () => {
      let arrive = () => {};
      const onItsWay = new Promise<void>((resolve) => (arrive = resolve));
      await page.route("**/incidents/*", async (route) => {
        await onItsWay;
        await route.continue();
      });
      await add.click();
      await expect(form.getByRole("button", { name: "Saving…" })).toBeDisabled();
      await expect(box).not.toBeEditable();
      arrive();
    });
    await expect(notes).toHaveCount(before + 1);
    // The newest comes first, and whoever reads it later sees whose it is.
    const name = await page.locator(".identity strong").innerText();
    await expect(notes.first().locator(".note-meta")).toContainText(name);
    await expect(box).toHaveValue("");
    await expect(said).toHaveCount(0);
  });

  test("a move that failed can be tried again as it was, and one that worked is over", async ({
    page,
    context,
  }) => {
    const form = page.getByRole("form", { name: "Move this case" });
    const status = form.getByLabel("New status");
    const why = form.getByLabel(/Why/);
    const move = form.getByRole("button", { name: "Move" });

    await expect(form.locator("#status-means")).toHaveCount(0);
    await status.selectOption("closed_benign");
    await expect(status).toHaveAccessibleDescription(/It happened, and it is allowed\./);
    await why.fill("the owner's own backup");
    // Somebody who looks at another status and comes back finds the reason as it was.
    await status.selectOption("triaging");
    await expect(status).toHaveAccessibleDescription(/Somebody is finding out/);
    await expect(why).toHaveCount(0);
    await status.selectOption("closed_benign");
    await expect(why).toHaveValue("the owner's own backup");
    await context.setOffline(true);
    await move.click();
    await expect(form.getByRole("alert")).toContainText("did not answer");
    await expect(status).toHaveValue("closed_benign");
    await expect(why).toHaveValue("the owner's own backup");

    await context.setOffline(false);
    await move.click();
    await expect(page.getByText("Closed because: the owner's own backup")).toBeVisible();
    // The case says who closed it, by the name that stands beside "Sign out".
    const name = await page.locator(".identity strong").innerText();
    const closed = page.locator(".entry-status_change").last();
    await expect(closed).toContainText(`by ${name}`);
    await expect(status).toHaveValue("");
    await expect(why).toHaveCount(0);
    await expect(move).toBeDisabled();

    // Open again, so that the case is there for the other tests and for the next run.
    await status.selectOption("investigating");
    await move.click();
    await expect(page.locator(".case-head .badge.status").first()).toHaveText("investigating");
  });

  test("a page that is out of date does not open again what somebody has closed", async ({
    page,
    context,
  }) => {
    const parts = (where: Page) => {
      const form = where.getByRole("form", { name: "Move this case" });
      return {
        form,
        status: form.getByLabel("New status"),
        move: form.getByRole("button", { name: "Move" }),
        now: where.locator(".case-head .badge.status").first(),
      };
    };
    const old = parts(page);
    if ((await old.now.innerText()) === "investigating") {
      await old.status.selectOption("contained_recommended");
      await old.move.click();
      await expect(old.now).toHaveText("containment recommended");
    }

    const second = await context.newPage();
    await second.goto(page.url());
    const other = parts(second);
    await other.status.selectOption("closed_benign");
    await other.form.getByLabel(/Why/).fill("somebody else knew better");
    await other.move.click();
    await expect(other.now).toHaveText("closed (benign)");

    await old.status.selectOption("investigating");
    await old.move.click();
    await expect(old.form.getByRole("alert")).toContainText("moved since you opened it");
    await expect(old.now).toHaveText("closed (benign)");
    await expect(page.getByText("Closed because: somebody else knew better")).toBeVisible();

    // Whoever has read that may still open it again, and the choice is where it was.
    await expect(old.status).toHaveValue("investigating");
    await old.move.click();
    await expect(old.now).toHaveText("investigating");
    await expect(old.form.getByRole("alert")).toHaveCount(0);
  });
});

test.describe("signing in", () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test("a wrong password is asked for again, and the address is not", async ({ page }) => {
    await page.goto("/login");
    await page.getByLabel("Email").fill("nobody@example.test");
    await page.getByLabel("Password").fill("not a password of anybody");
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.locator("form [role=alert]")).toContainText("not accepted");
    await expect(page.getByLabel("Email")).toHaveValue("nobody@example.test");
    await expect(page.getByLabel("Password")).toHaveValue("");
  });
});
