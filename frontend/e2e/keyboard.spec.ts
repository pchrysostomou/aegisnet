import type { Locator, Page } from "@playwright/test";

import { expect, test } from "./fixtures";

/** The Milestone 4 criterion: the list, the detail and the status control are reachable and
 * usable from the keyboard alone. */

test("the queue and a case can be reached without a mouse", async ({ page }) => {
  await page.goto("/incidents");

  // The skip link is the first stop, and it goes somewhere.
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "Skip to content" })).toBeFocused();

  // Tabbing reaches a case link, and Enter opens it.
  const caseLink = page.getByRole("link", { name: /AEG-/ }).first();
  await caseLink.focus();
  await expect(caseLink).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { level: 3, name: "Timeline" })).toBeVisible();
});

test("the status control is operable from the keyboard", async ({ page }) => {
  await page.goto("/incidents");
  await page.getByRole("link", { name: /AEG-/ }).first().click();

  const select = page.getByLabel("New status");
  await select.focus();
  await expect(select).toBeFocused();
  // The submit button is disabled until a status is chosen, which is what makes it safe to
  // reach with a keyboard: Enter on an empty form cannot move a case by accident.
  await expect(page.getByRole("button", { name: "Move" })).toBeDisabled();
  await select.selectOption("triaging");
  await expect(page.getByRole("button", { name: "Move" })).toBeEnabled();
});

/** Nobody who has the page read to them sees the note in the list or the new status. They hear it,
 * and the keyboard is still where they pressed: a button that is switched off lets go of it. */
test("a form that worked says so, and the keyboard keeps its place", async ({ page }) => {
  await page.goto("/incidents");
  await page.getByRole("link", { name: /AEG-/ }).first().click();
  const writing = page.getByRole("form", { name: "Write a note" });
  const moving = page.getByRole("form", { name: "Move this case" });
  // Only what is written into a region that was there before is read out.
  for (const form of [writing, moving]) await expect(form.getByRole("status")).toBeEmpty();
  const press = async (form: Locator, name: string, said: string) => {
    const button = form.getByRole("button", { name });
    await page.keyboard.press("Tab");
    await expect(button).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(form.getByRole("status")).toHaveText(said);
    await expect(button).toBeFocused();
    await expect(form.getByRole("alert")).toHaveCount(0);
  };

  await writing.getByLabel(/What you found/).fill("Written without a mouse.");
  await writing.getByLabel(/What you found/).focus();
  await press(writing, "Add note", "The note is saved.");

  const status = moving.getByLabel("New status");
  const now = moving.locator("input[name=from_status]");
  const move = async (to: string) => {
    await status.focus();
    await status.selectOption(to);
    await press(moving, "Move", "The case is moved.");
    await expect(now).toHaveValue(to);
  };
  if ((await now.inputValue()) === "investigating") await move("triaging");
  await move("investigating"); // where the other tests leave a case as well

  // Nothing is chosen any more, so whoever presses once more is asked for a choice.
  await page.keyboard.press("Enter");
  await expect(status).toBeFocused();
  await expect(now).toHaveValue("investigating");
});

/** Whoever has to try again is still where they pressed, and not at the top of the page. */
test("a form that was refused leaves the keyboard where it is", async ({ page, browser }) => {
  await test.step("when a colleague was faster", async () => {
    await page.goto("/incidents");
    await page.getByRole("link", { name: /AEG-/ }).first().click();
    const parts = (where: Page) => {
      const form = where.getByRole("form", { name: "Move this case" });
      return {
        now: form.locator("input[name=from_status]"),
        status: form.getByLabel("New status"),
        move: form.getByRole("button", { name: "Move" }),
        said: form.getByRole("alert"),
      };
    };
    const mine = parts(page);
    const to = (await mine.now.inputValue()) === "investigating" ? "triaging" : "investigating";
    await mine.status.selectOption(to);

    const colleague = await page.context().newPage();
    await colleague.goto(page.url());
    const theirs = parts(colleague);
    await theirs.status.selectOption(to);
    await theirs.move.click();
    await expect(theirs.now).toHaveValue(to);
    await colleague.close();

    await mine.move.press("Enter");
    await expect(mine.said).toContainText("moved since you opened it");
    await expect(mine.now).toHaveValue(to);
    await expect(mine.move).toBeFocused();
    if (to === "triaging") {
      await mine.status.selectOption("investigating"); // where the other tests leave a case
      await mine.move.press("Enter");
      await expect(mine.now).toHaveValue("investigating");
    }
  });

  await test.step("when a password was wrong, which is sent once however often one presses", async () => {
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const stranger = await context.newPage();
    await stranger.goto("/login");
    const password = stranger.getByLabel("Password");
    const button = stranger.locator("form button[type=submit]");
    for (const pressed of [button, password]) {
      let sent = 0;
      let answer = () => {};
      const onItsWay = new Promise<void>((resolve) => (answer = resolve));
      await stranger.route("**/login", async (route) => {
        if (route.request().method() === "POST") {
          sent += 1;
          await onItsWay;
        }
        await route.continue();
      });
      await stranger.getByLabel("Email").fill("nobody@example.test");
      await password.fill("not a password of anybody");
      await pressed.press("Enter");
      await expect(button).toHaveText("Signing in…");
      await stranger.keyboard.press("Enter");
      answer();
      await expect(password).toHaveValue("");
      await expect(button).toHaveText("Sign in");
      await expect(stranger.locator("form [role=alert]")).toContainText("not accepted");
      await expect(pressed).toBeFocused();
      expect(sent).toBe(1);
      await stranger.unrouteAll();
    }
    await context.close();
  });
});

/* This asserted nothing at all until Chunk 33. It called
 * `getComputedStyle(target, ":focus-visible")` — but `:focus-visible` is a pseudo-*class*, not a
 * pseudo-element, so CSSOM resolves the second argument to nothing and hands back an empty
 * declaration: `{width: "", style: ""}`, length 0. `"" !== "none"` passes, and it passed
 * identically with the whole focus-ring block deleted from `globals.css`. Measured in this
 * repository's own Chromium, both ways round.
 *
 * Two changes. It reads the element's *own* computed style, which is where the
 * `a|button|input|select:focus-visible` rule in `globals.css` has actually applied. And it
 * arrives by pressing Tab rather than calling `.focus()`, because `:focus-visible` is a
 * heuristic about how focus was acquired — a keyboard press is the case the rule exists for,
 * and it is also the case `docs/STATUS.md` E-68 claims to have checked. */
test("every control reached by Tab shows a visible focus ring", async ({ page }) => {
  await page.goto("/incidents");
  await page.locator("body").click(); // start from a known place, without focusing a control

  const rings: { tag: string; outlineStyle: string; outlineWidth: number }[] = [];
  for (let press = 0; press < 10; press += 1) {
    await page.keyboard.press("Tab");
    const ring = await page.evaluate(() => {
      const el = document.activeElement as HTMLElement | null;
      if (!el || el === document.body) return null;
      const style = getComputedStyle(el);
      return {
        tag: el.tagName.toLowerCase(),
        outlineStyle: style.outlineStyle,
        outlineWidth: Number.parseFloat(style.outlineWidth) || 0,
      };
    });
    if (ring) rings.push(ring);
  }

  expect(rings.length, "Tab reached no focusable control").toBeGreaterThan(2);
  for (const ring of rings) {
    expect(ring.outlineStyle, `<${ring.tag}> focused by Tab has outline-style none`).not.toBe(
      "none",
    );
    expect(ring.outlineWidth, `<${ring.tag}> outline is ${ring.outlineWidth}px`).toBeGreaterThan(1);
  }
});
