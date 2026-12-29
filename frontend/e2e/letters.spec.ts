import { expect, test } from "./fixtures";

/**
 * The size of letters is a setting of the browser, and somebody who needs it twice as large has
 * the same dashboard. A file of its own, because the size belongs to the browser and not to a page.
 */
test.use({
  launchOptions: { args: ["--blink-settings=defaultFontSize=32"] },
  viewport: { width: 390, height: 844 },
});

test("with letters twice as large on a phone, everything grows and nothing is lost", async ({ page }) => {
  await page.goto("/incidents");
  await page.getByRole("link", { name: /AEG-/ }).first().click();
  await expect(page.getByRole("form", { name: "Write a note" })).toBeVisible();
  for (const path of ["/login", "/incidents", "/assets", "/account", new URL(page.url()).pathname]) {
    await page.goto(path);
    const seen = await page.evaluate(() => {
      const box = (selector: string) => document.querySelector(selector)!.getBoundingClientRect();
      const root = document.documentElement;
      // The longest word that a status has, whatever other tests have done to the cases.
      for (const badge of document.querySelectorAll(".status")) badge.textContent = "investigating";
      return {
        text: getComputedStyle(document.body).fontSize,
        sideways: root.scrollWidth - root.clientWidth,
        nameIsClearOfTheButton: box(".identity").right <= box(".sign-out").left,
        roleIsClearOfTheButton: box(".identity span").right <= box(".sign-out").left,
      };
    });
    expect(seen, path).toEqual({
      text: "30px",
      sideways: 0,
      nameIsClearOfTheButton: true,
      roleIsClearOfTheButton: true,
    });
  }
});
