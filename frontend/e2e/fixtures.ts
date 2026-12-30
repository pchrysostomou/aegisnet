import path from "node:path";

import { expect, test as base, type Page } from "@playwright/test";

/**
 * Signing in for real, through the form, against the running API.
 *
 * The credentials come from the environment because they belong to the operator's own stack;
 * there is no default, so a misconfigured run fails with a sentence rather than by silently
 * testing an anonymous session.
 */
export const ANALYST = {
  email: process.env.AEGISNET_E2E_ANALYST ?? "",
  password: process.env.AEGISNET_E2E_ANALYST_PASSWORD ?? "",
};
export const VIEWER = {
  email: process.env.AEGISNET_E2E_VIEWER ?? "",
  password: process.env.AEGISNET_E2E_VIEWER_PASSWORD ?? "",
};

/** The password step, on the sign-in page the browser is already on. */
export async function givePassword(page: Page, who: { email: string; password: string }) {
  await page.getByLabel("Email").fill(who.email);
  await page.getByLabel("Password").fill(who.password);
  await page.getByRole("button", { name: "Sign in" }).click();
}

export async function signIn(page: Page, who: { email: string; password: string }) {
  if (!who.email || !who.password) {
    throw new Error(
      "set AEGISNET_E2E_ANALYST/_PASSWORD and AEGISNET_E2E_VIEWER/_PASSWORD before running the e2e suite",
    );
  }
  await page.goto("/login");
  await givePassword(page, who);
  await page.waitForURL(/\/incidents/);
}

/** A case of the demonstration, named by its machine and the number of its rules, because the stack may
 * hold other data as well, the lab's for example, which has a case with four rules too. */
async function openDemoCase(page: Page, machine: string, rules: number) {
  await page.goto("/incidents");
  const count = page.locator("td.numeric", { hasText: new RegExp(`^${rules}$`) });
  const row = page.getByRole("row").filter({ hasText: machine }).filter({ has: count });
  await row.getByRole("link", { name: /AEG-/ }).click();
}

/** The demonstration's attack in four steps. */
export async function openTheAttack(page: Page) {
  await openDemoCase(page, "ws-42.lab.example.test", 4);
}

/** The demonstration's scan from another machine, which the sample of a brief does not tell of. */
export async function openTheOtherScan(page: Page) {
  await openDemoCase(page, "ws-77.lab.example.test", 1);
}

/** Over `http` Safari keeps whole pages for its Back button, whatever the server says about storing
 * them. The browser of these tests keeps none, so the word that a page gets when it comes back is
 * said by hand. */
export async function comeBack(page: Page) {
  await page.evaluate(() =>
    window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true })),
  );
}

/** Where a signed-in session is kept between tests. Gitignored: these files hold a live
 * session cookie for the operator's own stack. */
export function statePath(role: "analyst" | "viewer"): string {
  return path.join(process.cwd(), "playwright", ".auth", `${role}.json`);
}

/**
 * What the browser refused because of the content policy, while one test ran.
 *
 * Every test of the suite has it, and a test that leaves something in it fails: whatever a page
 * needs is allowed by name, and nothing else is there (T-4.4, ADR-054).
 */
export const test = base.extend<{ refused: string[] }>({
  refused: [
    async ({ context }, use) => {
      const refused: string[] = [];
      // A script that tries `eval` and catches the refusal leaves nothing in the console, so the
      // page itself says there what the browser refused.
      await context.addInitScript(() => {
        addEventListener("securitypolicyviolation", (event) => {
          console.error(`Content Security Policy: ${event.effectiveDirective} ${event.blockedURI}`);
        });
      });
      context.on("console", (message) => {
        if (message.text().includes("Content Security Policy")) refused.push(message.text());
      });
      await use(refused);
      expect(refused, "the content policy refused something that a page asked for").toEqual([]);
    },
    { auto: true },
  ],
});
export { expect };
