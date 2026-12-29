import { expect, openTheAttack, test } from "./fixtures";

test("a narrow queue keeps every case reachable and counts the filtered severities", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await page.goto("/incidents");
  await page.getByLabel("Severity at least").selectOption("4");
  await page.getByRole("button", { name: "Apply" }).click();
  await expect(page).toHaveURL(/severity_min=4/);

  const rows = page.locator(".queue-table tbody tr");
  await expect(rows.first()).toBeVisible();
  const profile = page.getByRole("figure", { name: "Severity on this page" });
  for (const severity of [1, 2, 3, 4, 5]) {
    const count = await rows.locator(`.sev-${severity}`).count();
    await expect(profile.locator(`.sev-${severity} .profile-count`)).toHaveText(String(count));
  }
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360);
  await rows.first().getByRole("link", { name: /AEG-/ }).click();
  await expect(page.getByRole("navigation", { name: "Sections" }).getByRole("link", { name: "Incidents" }))
    .toHaveAttribute("aria-current", "location");
  await page.getByRole("navigation", { name: "In this case" }).getByRole("link", { name: "Timeline" }).click();
  await expect(page).toHaveURL(/#timeline-heading$/);
  await expect(page.getByRole("heading", { name: "Timeline", exact: true })).toBeInViewport();
});

test("a case's title is underlined to its end when somebody points at it", async ({ page }) => {
  await page.goto("/incidents");
  const machine = page.locator(".case-title .one-piece").first();
  await expect(machine).toHaveCSS("text-decoration-line", "none");
  await machine.hover();
  await expect(machine).toHaveCSS("text-decoration-line", "underline");
});

test("no name, address or hour in a table is cut in two, on a phone or on a tablet", async ({ page }) => {
  await openTheAttack(page);
  const inCase = new URL(page.url()).pathname;
  await page.getByRole("link", { name: "Periodic beaconing" }).click();
  await page.waitForURL(/\/alerts\//);
  const alert = new URL(page.url()).pathname;

  for (const width of [360, 768]) {
    await page.setViewportSize({ width, height: 900 });
    for (const path of ["/incidents", "/assets", inCase, alert]) {
      await page.goto(path);
      // The sensors stand in a table of their own, which is folded as long as all is well.
      await page.locator("main details").evaluateAll((all) => all.forEach((one) => one.toggleAttribute("open", true)));
      await expect(page.locator("main table").first()).toBeVisible();
      const cut = await page.locator("main td").evaluateAll((cells) => {
        const found: string[] = [];
        for (const cell of cells) {
          const texts = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT);
          while (texts.nextNode()) {
            const text = texts.currentNode as Text;
            // An address, an hour, or one part of a name.
            for (const match of text.data.matchAll(/\d+(\.\d+){3}|\d\d:\d\d:\d\dZ|[a-z0-9]+/gi)) {
              const range = document.createRange();
              range.setStart(text, match.index);
              range.setEnd(text, match.index + match[0].length);
              const lines = new Set(Array.from(range.getClientRects(), (box) => Math.round(box.top)));
              if (lines.size > 1) found.push(match[0]);
            }
          }
        }
        return found;
      });
      expect(cut, `${path} at ${width} pixels`).toEqual([]);
    }
  }
});
