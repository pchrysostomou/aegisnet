import type { Page } from "@playwright/test";

import { expect, openTheAttack, test } from "./fixtures";

/**
 * The brief panel and the Markdown export, against a running stack with the analyst's stored
 * session (see playwright.config.ts). Nothing here is mocked and nothing leaves the machine:
 * the stack has no Perplexity key and its cases come from the data set of the demonstration, so
 * asking for a brief stores the committed offline sample — which is exactly the path a reviewer's
 * checkout takes, and therefore the one worth proving.
 */

/** The case that the sample tells of. */
async function openTheCase(page: Page) {
  await openTheAttack(page);
  await expect(page.getByRole("heading", { level: 3, name: "Investigation brief" })).toBeVisible();
  return new URL(page.url()).pathname.split("/").pop() ?? "";
}

test("asking for a brief stores one and shows it as the sample it is", async ({ page }) => {
  await openTheCase(page);
  await expect(page.getByText(/A person wrote it about the demonstration/)).toBeVisible();

  await page.getByRole("button", { name: /^Store/ }).click();
  await expect(page.getByText(/offline sample/).first()).toBeVisible();

  // ADR-031: nothing may present the committed fixture as something a model said.
  await expect(
    page.getByText(/committed to this repository, not something a model wrote/),
  ).toBeVisible();
  // ADR-041: what retells the evidence and what is made of it never share a paragraph.
  await expect(page.getByRole("heading", { level: 4, name: "The evidence, retold" })).toBeVisible();
  await expect(
    page.getByRole("heading", { level: 4, name: "How it reads the case" }),
  ).toBeVisible();
  await expect(page.getByText(/This part is interpretation/)).toBeVisible();
  await expect(page.getByRole("heading", { level: 4, name: "What it says" })).toBeVisible();
  await expect(
    page.getByRole("heading", { level: 4, name: "What a person could do next" }),
  ).toBeVisible();
  await expect(page.getByText(/not things to do to a system/)).toBeVisible();
  await expect(page.locator(".brief .unverified")).toHaveCount(0);
});

test("on another case the sample is marked, as an answer that is not about it would be", async ({
  page,
}) => {
  await page.goto("/incidents");
  const row = page.getByRole("row").filter({ has: page.locator("td.numeric", { hasText: /^1$/ }) });
  await row.first().getByRole("link", { name: /AEG-/ }).click();
  await page.getByRole("button", { name: /^Store/ }).click();
  const brief = page.locator("div.brief");
  await expect(brief.locator(".badge.unverified").first()).toBeVisible();
  await expect(brief).toContainText("about 69 times its own seven-day p95 [UNVERIFIED]");
  await expect(brief.getByRole("heading", { name: "The evidence, retold" })).toHaveCount(0);
  await expect(brief.locator(".claim-observed")).toHaveCount(0);
});

test("a brief's sources are https links this app set the terms for", async ({ page }) => {
  await openTheCase(page);
  if ((await page.getByRole("heading", { level: 4, name: "Sources" }).count()) === 0) {
    await page.getByRole("button", { name: /^Store/ }).click();
  }
  await expect(page.getByRole("heading", { level: 4, name: "Sources" })).toBeVisible();

  const links = page.locator("ol.citations a");
  expect(await links.count()).toBeGreaterThan(0);
  for (const link of await links.all()) {
    expect(await link.getAttribute("href")).toMatch(/^https:\/\//);
    expect(await link.getAttribute("rel")).toBe("noopener noreferrer nofollow");
    expect(await link.getAttribute("target")).toBe("_blank");
  }
});

test("the brief appended to the case and changed nothing about it", async ({ page }) => {
  const id = await openTheCase(page);
  const severity = await page.locator(".case-head .badges").first().innerText();

  await page.getByRole("button", { name: /^Store/ }).click();
  await expect(page.getByText(/offline sample/).first()).toBeVisible();

  await page.reload();
  expect(await page.locator(".case-head .badges").first().innerText()).toBe(severity);
  await expect(page.locator("li.entry-brief_generated").first()).toBeVisible();
  expect(new URL(page.url()).pathname).toContain(id);
});

/** A model can think for minutes. The sample is there at once, so its answer is held back here. */
test("nothing on the page waits for a brief, and it appears by itself", async ({ page }) => {
  const id = await openTheCase(page);
  const stored = page.locator("li.entry-brief_generated");
  const before = await stored.count();
  let theModelIsDone = () => {};
  const thinking = new Promise<void>((resolve) => {
    theModelIsDone = resolve;
  });
  let sent = 0;
  await page.route(`**/incidents/${id}**`, async (route) => {
    if (route.request().method() === "POST" && ++sent === 1) await thinking;
    await route.continue();
  });
  const ask = page.getByRole("form", { name: /^Stor/ }).getByRole("button");
  await ask.click();
  await expect(ask).toHaveText("Storing…");

  const words = `Written while a model was thinking ${Date.now()}`;
  const note = page.getByRole("form", { name: "Write a note" });
  await note.getByLabel(/What you found/).fill(words);
  await note.getByRole("button", { name: "Add note" }).click();
  await expect(page.getByRole("listitem").filter({ hasText: words })).toBeVisible();

  await page.getByRole("link", { name: "Assets" }).click();
  await expect(page.getByRole("heading", { name: "Assets" })).toBeVisible();
  await page.goBack();
  await expect(ask).toHaveText("Storing…");

  theModelIsDone();
  await expect(ask).toHaveText("Store it once more");
  expect(await stored.count()).toBeGreaterThan(before);
});

test("the case downloads as Markdown, and twice gives the same bytes", async ({ page }) => {
  const id = await openTheCase(page);
  const link = page.getByRole("link", { name: "Download the case as Markdown" });
  await expect(link).toBeVisible();

  // Same-origin on purpose: the browser must never learn the API's address (ADR-026).
  expect(await link.getAttribute("href")).toBe(`/incidents/${id}/report.md`);

  const first = await page.request.get(`/incidents/${id}/report.md`);
  const second = await page.request.get(`/incidents/${id}/report.md`);
  expect(first.status()).toBe(200);
  expect(first.headers()["content-type"]).toContain("text/markdown");
  expect(first.headers()["content-disposition"]).toContain(`incident-${id}.md`);

  const body = await first.text();
  expect(await second.text()).toBe(body);
  expect(body).toContain("**It is not redacted.**");
  expect(body).toMatch(/^# AEG/);
});

test("nothing in a brief or a report can run in the browser", async ({ page }) => {
  const dialogs: string[] = [];
  page.on("dialog", async (dialog) => {
    dialogs.push(dialog.message());
    await dialog.dismiss();
  });

  await openTheCase(page);
  if ((await page.getByRole("heading", { level: 4, name: "Sources" }).count()) === 0) {
    await page.getByRole("button", { name: /^Store/ }).click();
    await expect(page.getByText(/offline sample/).first()).toBeVisible();
  }

  // Nothing in the panel may become an element that acts: no script, no image, no iframe.
  const brief = page.locator("div.brief");
  expect(await brief.locator("script, iframe, object, embed, img, svg").count()).toBe(0);
  expect(dialogs).toEqual([]);
});
