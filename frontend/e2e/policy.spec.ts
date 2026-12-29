import { expect, openTheAttack, test } from "./fixtures";

/**
 * Every page as a browser draws it. That none of them is refused anything by the content policy
 * is what the `refused` fixture asserts, for these and for every other test of the suite (ADR-054).
 */
test("every page is drawn whole, with a policy of its own", async ({ page }) => {
  await openTheAttack(page);
  const alert = await page.getByRole("link", { name: /D-00\d/ }).first().getAttribute("href");
  const nonces = new Set<string>();
  const pages = ["/incidents", page.url(), alert ?? "", "/assets", "/known-services", "/account"];
  for (const address of pages) {
    const response = await page.goto(address);
    expect(response?.status(), address).toBe(200);
    const policy = response?.headers()["content-security-policy"] ?? "";
    nonces.add(/'nonce-([^']+)'/.exec(policy)?.[1] ?? "none");
    await expect(page.getByRole("heading", { level: 2 }).first()).toBeVisible();
  }
  expect(nonces.size).toBe(pages.length);
});

test("no page comes without a policy, whatever address was asked for", async ({ request }) => {
  const like = ["/icon.svgz", "/favicon.ico", "/_next/static", "/_next/statics", "/_next/static/no.js"];
  for (const address of [...like, "/_next/image?url=%2Ficon.svg&w=64&q=75"]) {
    const response = await request.get(address);
    expect(response.status(), address).toBe(404);
    const { "content-type": type = "", "content-security-policy": policy = "" } = response.headers();
    if (type.startsWith("text/html")) expect(policy, address).toContain("default-src 'none'");
  }
});

test("an address that leads nowhere says so, in a page like the others", async ({ page }) => {
  for (const address of ["/no-such-page", "/incidents/00000000-0000-4000-8000-000000000000"]) {
    const response = await page.goto(address);
    expect(response?.status(), address).toBe(404);
    await expect(page.getByRole("heading", { name: "Nothing to see here" })).toBeVisible();
  }
  await page.getByRole("link", { name: "Go to the incidents" }).click();
  await expect(page).toHaveURL(/\/incidents$/);
});
