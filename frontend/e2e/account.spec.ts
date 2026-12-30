import { createHmac } from "node:crypto";

import type { Page } from "@playwright/test";

import { comeBack, expect, givePassword, signIn, test } from "./fixtures";

/**
 * Two-step sign-in and a password reset, from the first reset code to turning it off again.
 *
 * One test, because each part needs what the one before it left behind, and no second attempt:
 * the reset code and every sign-in code work once, so a retry could only fail somewhere else
 * than the first run did.
 */
test.describe.configure({ retries: 0 });

const EMAIL = process.env.AEGISNET_E2E_MFA ?? "";
const RESET_CODE = process.env.AEGISNET_E2E_MFA_RESET_CODE ?? "";
const PASSWORD = "a password only this test knows";

/** What an authenticator app shows (RFC 6238), from the key a person would type into it. */
function phone(secret: string, stepsAhead = 0): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = [...secret].map((c) => alphabet.indexOf(c).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from((bits.match(/.{8}/g) ?? []).map((byte) => Number.parseInt(byte, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000) + stepsAhead));
  const digest = createHmac("sha1", key).update(counter).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  return String((digest.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

/** Presses a button again while the answer to the first press is on its way. The browser drops that
 * answer, and shows the one to the second press. With the keyboard, because `click` would wait. */
async function pressTwice(page: Page, name: string) {
  const answered = new Promise<void>((resolve, reject) => {
    void page.route("**", (route) => route.fetch().then(() => resolve(), reject), { times: 1 });
  });
  await page.getByRole("button", { name }).focus();
  await page.keyboard.press("Enter");
  await answered;
  await page.keyboard.press("Enter");
}

test("a reset code, two-step sign-in, a recovery code", async ({ page, browser }) => {
  if (!EMAIL || !RESET_CODE) {
    throw new Error("set AEGISNET_E2E_MFA and AEGISNET_E2E_MFA_RESET_CODE; see frontend/README.md");
  }
  const who = { email: EMAIL, password: PASSWORD };
  const otherBrowser = await browser.newContext();
  const elsewhere = await otherBrowser.newPage();
  let secret = "";
  let recoveryCodes: string[] = [];

  await test.step("a reset code chooses a new password", async () => {
    await page.goto("/login");
    await page.getByRole("link", { name: "Forgotten your password?" }).click();
    await page.getByLabel("Reset code").fill(RESET_CODE.toLowerCase());
    await page.getByLabel("New password", { exact: true }).fill(PASSWORD);
    await page.getByLabel("Repeat the new password").fill(`${PASSWORD}!`);
    await page.getByRole("button", { name: "Change password" }).click();
    await expect(page.locator("form [role=alert]")).toHaveText("The two passwords are not the same.");

    await page.getByLabel("Reset code").fill(RESET_CODE.toLowerCase());
    await page.getByLabel("New password", { exact: true }).fill(PASSWORD);
    await page.getByLabel("Repeat the new password").fill(PASSWORD);
    await page.getByRole("button", { name: "Change password" }).click();
    await expect(page.getByRole("status")).toContainText("Your password is changed");
  });

  await test.step("two-step sign-in is set up with a phone", async () => {
    await givePassword(page, who);
    await page.waitForURL(/\/incidents/);
    await signIn(elsewhere, who);

    await page.getByRole("link", { name: /your account/ }).click();
    await page.getByRole("link", { name: "Set up two-step sign-in" }).click();
    await page.getByLabel("Your password, to begin").fill(PASSWORD);
    await page.getByRole("button", { name: "Continue" }).click();
    await expect(page.getByRole("img", { name: "QR code" })).toBeVisible();
    secret = (await page.locator("code.secret").innerText()).replace(/\s/g, "");
    expect(secret).toMatch(/^[A-Z2-7]{32}$/);

    // The access cookie can run out while somebody looks for their phone. The proxy then
    // renews the session on the way in, and Next draws the page again in the same answer:
    // the recovery codes must survive that, because nobody can ask for them twice.
    await page.context().clearCookies({ name: "aegisnet_access" });
    await page.getByLabel("The six digits the app shows now").fill(phone(secret));
    await page.getByRole("button", { name: "Turn it on" }).click();
    await expect(page.getByRole("heading", { name: /Save your recovery codes/ })).toBeFocused();
    recoveryCodes = await page.locator(".recovery-codes li").allInnerTexts();
    expect(new Set(recoveryCodes).size).toBe(10);
  });

  await test.step("every other session is over", async () => {
    await elsewhere.goto("/assets");
    await expect(elsewhere).toHaveURL(/\/login\?expired=1&next=%2Fassets$/);
    await expect(elsewhere.getByRole("status")).toContainText("That session had ended");
    await otherBrowser.close();
  });

  await test.step("whoever comes back to the page with the codes does not see them again", async () => {
    await comeBack(page);
    await expect(page.getByLabel("Your password, to begin")).toBeVisible();
    await expect(page.locator(".recovery-codes")).toHaveCount(0);
  });

  await test.step("the password alone no longer signs in", async () => {
    await page.goto("/login?changed=mfa-on");
    await expect(page.getByRole("status")).toContainText("Two-step sign-in is on");
    await givePassword(page, who);
    const code = page.getByLabel("Code");
    await expect(code).toBeFocused();
    await expect(page).toHaveURL(/\/login/);

    await code.fill("000000");
    await page.getByRole("button", { name: "Continue" }).click();
    await expect(page.locator("form [role=alert]")).toContainText("That code was not accepted");
    // The code of this half minute turned it on and is spent, so this is the next one.
    await code.fill(phone(secret, 1));
    await page.getByRole("button", { name: "Continue" }).click();
    await page.waitForURL(/\/incidents/);
  });

  await test.step("a recovery code turns it off", async () => {
    await page.goto("/account");
    await expect(page.getByText("with 10 recovery codes left")).toBeVisible();
    const off = page.getByRole("form", { name: "Two-step sign-in" });
    await off.getByLabel("Password").fill(PASSWORD);
    await off.getByLabel(/Code from your phone/).fill(recoveryCodes[0]);
    await off.getByRole("button", { name: "Turn off two-step sign-in" }).click();
    await expect(page.getByRole("status")).toContainText("Two-step sign-in is off");
    await givePassword(page, who);
    await page.waitForURL(/\/incidents/);
  });

  await test.step("a second press before the scripts are there finds the same answer", async () => {
    const early = await browser.newContext({ javaScriptEnabled: false });
    const plain = await early.newPage();
    await signIn(plain, who);
    await plain.goto("/account/two-step");
    await plain.getByLabel("Your password, to begin").fill(PASSWORD);
    await plain.getByRole("button", { name: "Continue" }).click();
    secret = (await plain.locator("code.secret").innerText()).replace(/\s/g, "");
    await plain.getByLabel("The six digits the app shows now").fill(phone(secret));
    await pressTwice(plain, "Turn it on");
    const codes = plain.locator(".recovery-codes li");
    await expect(codes).toHaveCount(10);
    recoveryCodes = await codes.allInnerTexts();

    await plain.getByRole("link", { name: "I have saved them" }).click();
    await givePassword(plain, who);
    await plain.getByLabel("Code").fill(recoveryCodes[0]);
    await pressTwice(plain, "Continue");
    await expect(plain).toHaveURL(/\/incidents/);

    await plain.goto("/account");
    const off = plain.getByRole("form", { name: "Two-step sign-in" });
    await off.getByLabel("Password").fill(PASSWORD);
    await off.getByLabel(/Code from your phone/).fill(recoveryCodes[1]);
    await off.getByRole("button", { name: "Turn off two-step sign-in" }).click();
    await expect(plain.getByRole("status")).toContainText("Two-step sign-in is off");
    await early.close();
  });
});
