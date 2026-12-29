import { expect, openTheAttack, test } from "./fixtures";

/**
 * "This is my doorbell. Do not open a case for it again", and taking it back (ADR-048).
 *
 * The case ends as it began, because the other tests and the next run read it too.
 */
test("a case closed as expected is remembered until somebody undoes it", async ({ page }) => {
  await openTheAttack(page);
  const number = (await page.locator(".case-ref").innerText()).trim();

  const form = page.getByRole("form", { name: "Move this case" });
  const box = form.getByRole("checkbox", { name: /open no case for this again/ });
  await form.getByLabel("New status").selectOption("closed_false_positive");
  await expect(box).toHaveCount(0);
  await form.getByLabel("New status").selectOption("closed_benign");
  await expect(box).not.toBeChecked();
  const service = "10.10.0.42 → 203.0.113.0/24, port 8443";
  const offered = form.locator("#remember-what li");
  await expect(offered).toContainText(`${service} (status.cdn-edge.example.test)`);
  await expect(offered).toContainText("First call on record: 2026-09-05");
  await box.check();
  await form.getByLabel(/Why/).fill("the lab's own beacon");
  await form.getByRole("button", { name: "Move" }).click();
  await expect(page.locator(".notice").filter({ hasText: service })).toBeVisible();

  await page.getByRole("link", { name: "Known services" }).first().click();
  await expect(page.getByRole("heading", { level: 2, name: "Known services" })).toBeVisible();
  const known = page.getByRole("row").filter({ has: page.getByRole("link", { name: number }) });
  await expect(known).toContainText("the lab's own beacon");
  // The row goes without a word, so the page says how many are left to whoever hears it.
  const left = page.getByRole("status");
  const before = Number((await left.innerText()).split(": ")[1]);
  await known.getByRole("button", { name: `Report again: ${service}` }).click();
  await expect(known).toHaveCount(0);
  await expect(left).toHaveText(`Known services on this page: ${before - 1}`);

  await page.goBack();
  await page.reload();
  await expect(page.getByText(service)).toHaveCount(0);
  await form.getByLabel("New status").selectOption("investigating");
  await form.getByRole("button", { name: "Move" }).click();
  await expect(page.locator(".case-head .badge.status").first()).toHaveText("investigating");
});
