import { expect, test } from "./fixtures";

/**
 * The Milestone 4 acceptance criterion: a stored-XSS fixture renders as inert text.
 *
 * The payloads below are what a real capture carries — a DNS query name and an HTTP host an
 * attacker chose — plus what an analyst might paste into a note while investigating them. The
 * assertion is not "the string is absent": it must be *present*, as text, and must not have
 * become an element or executed anything.
 */
const MARKER = "AEGISNET_XSS_PROBE";

const dialogs: string[] = [];

test.beforeEach(({ page }) => {
  // Any dialog is a failure: nothing rendered here may execute. Recorded rather than thrown
  // from the handler, so the assertion belongs to the test that caused it.
  dialogs.length = 0;
  page.on("dialog", (dialog) => {
    dialogs.push(dialog.type());
    void dialog.dismiss();
  });
});

test.afterEach(() => {
  expect(dialogs, "a payload executed and opened a dialog").toEqual([]);
});

test("hostile note content renders as text and executes nothing", async ({ page }) => {
  await page.goto("/incidents");

  await page.getByRole("link", { name: /AEG-/ }).first().click();
  await expect(page.getByRole("heading", { level: 3, name: "Notes" })).toBeVisible();

  const payload = [
    `${MARKER} <script>window.__pwned = 1; alert('xss')</script>`,
    `<img src=x onerror="window.__pwned = 1">`,
    `[click](javascript:window.__pwned=1)`,
    `![p](https://evil.test/track.gif)`,
    "<svg/onload=alert(1)>",
  ].join("\n\n");

  await page.getByLabel(/What you found/).fill(payload);
  await page.getByRole("button", { name: "Add note" }).click();
  // `.first()`: a note is never edited or deleted, so running this suite twice against one
  // stack leaves two identical probes and a bare `getByText` becomes a strict-mode violation.
  // The claim is that the marker is on the page, not that it is there exactly once.
  await expect(page.getByText(MARKER).first()).toBeVisible();

  // Nothing executed.
  expect(await page.evaluate(() => "__pwned" in window)).toBe(false);

  // Nothing became an element. Scoped to the notes list so the page's own markup is not counted.
  const notes = page.locator("ol.notes");
  await expect(notes.locator("script")).toHaveCount(0);
  await expect(notes.locator("img")).toHaveCount(0);
  await expect(notes.locator("svg")).toHaveCount(0);
  await expect(notes.locator("a")).toHaveCount(0);
  await expect(notes.locator("iframe")).toHaveCount(0);

  // And the payload is on the page, as characters somebody can read.
  await expect(notes).toContainText("<script>");
  await expect(notes).toContainText("onerror=");
});

test("markup that gets into a page by mistake runs nothing, loads nothing and sends no form", async ({
  page,
  refused,
}) => {
  // No text becomes markup here, as the test above shows. This one puts it there itself, into the
  // page on its way to the browser: the day somebody gets that wrong, the policy is what is left.
  const hostile = [
    "<script>window.__pwned = 1</script>",
    '<script src="https://evil.test/x.js"></script>',
    '<img src="/no-such-picture" onerror="window.__pwned = 2">',
    '<img src="https://evil.test/track.gif">',
    '<iframe src="https://evil.test/"></iframe>',
    '<base href="https://evil.test/">',
    '<a id="bait" href="javascript:void(window.__pwned = 3)">click</a>',
    '<form action="https://evil.test/"><button id="lure">Sign in again</button></form>',
  ].join("");
  await page.route(/\/incidents$/, async (route) => {
    const response = await route.fetch();
    const body = (await response.text()).replace("</body>", `${hostile}</body>`);
    await route.fulfill({ response, body });
  });
  const reached: string[] = [];
  page.on("requestfinished", (request) => reached.push(new URL(request.url()).host));

  await page.goto("/incidents");
  await page.locator("#bait").click();
  expect(await page.evaluate(() => "__pwned" in window)).toBe(false);
  // Last, and not with `click()`, which waits for the page that the form would have led to.
  await page.locator("#lure").dispatchEvent("click");
  await expect.poll(() => refused.join("\n")).toContain("form-action");

  expect(new Set(reached)).toEqual(new Set([new URL(page.url()).host]));
  for (const directive of ["script-src", "img-src", "base-uri", "default-src"]) {
    expect(refused.join("\n"), directive).toContain(directive);
  }
  refused.length = 0;
});

/* Renamed to what it checks. It was called "hostile log content in a case title and entity
 * renders as text" and never opened a case, never read a title or an entity, and never asserted
 * that anything rendered *as text* — it only checked that the queue had not executed something.
 * That is a real property and worth keeping; it is simply a smaller one than the name claimed,
 * and the note test above is where "renders as text" is actually proven. */
test("the incident queue executes nothing, whatever the corpus contains", async ({ page }) => {
  await page.goto("/incidents");
  const body = page.locator("body");
  await expect(body.locator("script[src*='evil']")).toHaveCount(0);
  expect(await page.evaluate(() => "__pwned" in window)).toBe(false);
});
