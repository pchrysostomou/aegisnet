import type { Page } from "@playwright/test";

import { ANALYST, expect, givePassword, signIn, test } from "./fixtures";

/**
 * What somebody typed outlives everything that can go wrong with sending it.
 *
 * Only a browser can show this. React empties a form when its action is over, and a request that
 * nobody answers used to replace the page, so every unit test passed while the note was gone.
 */
const NOTE = "Called the owner. The device is a camera, and it has been taken off the network.";

/** The page is there and none of its scripts, as on a slow line, until the returned function is
 * called. */
async function reloadWithoutScripts(page: Page) {
  let arrive = () => {};
  const onTheirWay = new Promise<void>((resolve) => (arrive = resolve));
  await page.route("**/_next/static/chunks/*.js", async (route) => {
    await onTheirWay;
    await route.continue();
  });
  await page.reload({ waitUntil: "commit" });
  return arrive;
}

/** Every build names its forms anew. This page sends a name that the server does not know, as one
 * does that was open while AegisNet was updated. */
async function beOlderThanTheServer(page: Page) {
  await page.route("**/*", async (route) => {
    const headers = route.request().headers();
    if (!headers["next-action"]) return route.fallback();
    await route.continue({ headers: { ...headers, "next-action": `40${"0".repeat(40)}` } });
  });
}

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

    await test.step("when AegisNet was updated in the meantime", async () => {
      await beOlderThanTheServer(page);
      await add.click();
      await expect(said).toContainText("was updated while this page was open");
      await expect(box).toHaveValue(NOTE);
      await page.unrouteAll();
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

  test("a note sent before the scripts are there is kept as well, and stored once", async ({
    page,
  }) => {
    const form = page.getByRole("form", { name: "Write a note" });
    const box = form.getByLabel(/What you found/);
    const add = form.getByRole("button", { name: "Add note" });
    const early = `Written at ${new Date().toISOString()}, before the page had come to life.`;
    await expect(form).toBeVisible();

    await test.step("when nobody answers", async () => {
      const arrive = await reloadWithoutScripts(page);
      await box.fill(early);
      await add.click();
      await page.route("**/incidents/*", (route) =>
        route.request().method() === "POST" ? route.abort() : route.fallback(),
      );
      arrive();
      await expect(form.getByRole("alert")).toContainText("did not answer");
      await expect(box).toHaveValue(early);
      await page.unrouteAll();
    });

    await test.step("when somebody presses twice, because nothing happens", async () => {
      const arrive = await reloadWithoutScripts(page);
      await box.fill(early);
      await add.click();
      await box.fill(`${early} Twice.`);
      await add.click();
      arrive();
      await expect(form.getByText("The note is saved.")).toBeVisible();
      await expect(box).toHaveValue("");
      const stored = page.locator("ol.notes > li").filter({ hasText: early });
      await expect(stored).toHaveCount(1);
      await expect(stored).toContainText("Twice.");
    });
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

  test("a status chosen before the scripts are there counts, and one from an earlier visit does not", async ({
    page,
  }) => {
    const form = page.getByRole("form", { name: "Move this case" });
    const status = form.getByLabel("New status");
    const move = form.getByRole("button", { name: "Move" });
    await expect(status).toBeVisible();

    const arrive = await reloadWithoutScripts(page);
    await status.selectOption({ index: 1 });
    arrive();
    await expect(move).toBeEnabled();
    await expect(form.locator("#status-means")).toBeVisible();

    // Whoever leaves the page and comes back sees the case as it is now, and chooses again.
    await page.goto("/account");
    await page.goBack();
    await expect(status).toHaveValue("");
    await expect(move).toBeDisabled();
  });

  test("a status chosen in the very moment in which the page comes to life counts", async ({ page }) => {
    const form = page.getByRole("form", { name: "Move this case" });
    await expect(form).toBeVisible();
    await page.addInitScript(() => {
      // React works in steps, and a message calls for the next one. Late messages make the moment
      // between two steps as long as it is on a slow phone, or longer.
      const send = Reflect.get(MessagePort.prototype, "postMessage") as (message: unknown) => void;
      MessagePort.prototype.postMessage = function (this: MessagePort, message: unknown) {
        setTimeout(() => {
          send.call(this, message);
        }, 100);
      };
      // Next writes into the history in the step in which the page comes to life.
      const write = history.replaceState.bind(history);
      history.replaceState = (...entry) => {
        write(...entry);
        history.replaceState = write;
        setTimeout(() => {
          const list = document.querySelector<HTMLSelectElement>("#status");
          if (!list) return;
          list.selectedIndex = 1;
          for (const told of ["input", "change"]) {
            list.dispatchEvent(new Event(told, { bubbles: true }));
          }
        });
      };
    });
    await page.reload();

    await expect(form.locator("#status-means")).toBeVisible();
    await expect(form.getByLabel("New status")).not.toHaveValue("");
    await expect(form.getByRole("button", { name: "Move" })).toBeEnabled();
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
        why: form.getByLabel(/Why/),
        move: form.getByRole("button", { name: "Move" }),
        now: where.locator(".case-head .badge.status").first(),
      };
    };
    const old = parts(page);
    const moveIt = async (to: string, words = to) => {
      await old.status.selectOption(to);
      await old.move.click();
      await expect(old.now).toHaveText(words);
    };
    // From wherever an earlier run has left the case.
    if ((await old.now.innerText()).startsWith("closed")) await moveIt("investigating");
    if ((await old.now.innerText()) === "investigating") {
      await moveIt("contained_recommended", "containment recommended");
    }

    const second = await context.newPage();
    const other = parts(second);
    const closeItThere = async () => {
      await second.bringToFront();
      await second.goto(page.url());
      await other.status.selectOption("closed_benign");
      await other.why.fill("somebody else knew better");
      await other.move.click();
      await expect(other.now).toHaveText("closed (benign)");
      await page.bringToFront();
    };
    // Whoever has read that may still open it again, but has to say so once more.
    const openItAgain = async () => {
      await expect(old.now).toHaveText("closed (benign)");
      await expect(page.getByText("Closed because: somebody else knew better")).toBeVisible();
      await expect(old.status).toHaveValue("");
      await expect(old.move).toBeDisabled();
      await moveIt("investigating");
      await expect(old.form.getByRole("alert")).toHaveCount(0);
    };

    await test.step("when it is moved from there", async () => {
      await closeItThere();
      await old.status.selectOption("investigating");
      await old.move.click();
      await expect(old.form.getByRole("alert")).toContainText("moved since you opened it");
      await openItAgain();
    });

    await test.step("when a note brings the page up to date in between", async () => {
      await moveIt("triaging");
      await old.status.selectOption("investigating");
      await closeItThere();
      await page.getByLabel(/What you found/).fill(NOTE);
      await page.getByRole("button", { name: "Add note" }).click();
      await openItAgain();
    });

    await test.step("when both of them close it, and the reason stays until it is sent", async () => {
      await old.status.selectOption("closed_false_positive");
      await old.why.fill("a rule that was wrong");
      await closeItThere();
      await old.move.click();
      await expect(old.form.getByRole("alert")).toContainText("moved since you opened it");
      await openItAgain();
      await expect(old.why).toHaveValue("a rule that was wrong");
      await moveIt("closed_false_positive", "closed (false positive)");
      await expect(page.getByText("Closed because: a rule that was wrong")).toBeVisible();
      await expect(old.why).toHaveCount(0);
      await moveIt("investigating");
    });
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

  test("a page from before an update says so, and loading it again is enough", async ({ page }) => {
    await page.goto("/login");
    await beOlderThanTheServer(page);
    const outdated = page.getByRole("heading", { name: "This page is out of date" });
    const loadAgain = page.getByRole("button", { name: "Load it again" });
    await givePassword(page, ANALYST);
    await expect(outdated).toBeVisible();
    await page.unrouteAll();
    await loadAgain.click();
    await givePassword(page, ANALYST);
    await page.waitForURL(/\/incidents/);

    // "Sign out" stands outside the page. Nobody may believe that it worked.
    const signOut = page.getByRole("button", { name: "Sign out" });
    await beOlderThanTheServer(page);
    await signOut.click();
    await expect(outdated).toBeVisible();
    await page.unrouteAll();
    await loadAgain.click();
    await signOut.click();
    await page.waitForURL(/\/login/);
  });

  /** On a slow line somebody is done with the form before the scripts of the page are there. */
  test.describe("before any script has arrived", () => {
    test.use({ javaScriptEnabled: false });

    test("the form works all the same, and so does signing out", async ({ page }) => {
      await signIn(page, ANALYST);
      await expect(page.getByRole("heading", { name: "Incidents" })).toBeVisible();
      await page.getByRole("button", { name: "Sign out" }).click();
      await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
    });
  });
});
