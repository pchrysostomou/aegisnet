import { expect, test } from "./fixtures";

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
