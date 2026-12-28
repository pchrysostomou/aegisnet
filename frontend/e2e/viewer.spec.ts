import { VIEWER, expect, signIn, test } from "./fixtures";

/** Run with the viewer's stored session (see playwright.config.ts). The Milestone 4 criterion:
 * a viewer sees no mutation control, and a forged request is refused by the API regardless of
 * what the page drew. */

test("a viewer reads a case and is offered nothing to change", async ({ page }) => {
  await page.goto("/incidents");
  await page.getByRole("link", { name: /AEG-/ }).first().click();
  await expect(page.getByRole("heading", { level: 3, name: "Alerts in this case" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Move this case" })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Write a note" })).toHaveCount(0);
  await expect(page.getByText(/read-only for this role/)).toBeVisible();
});

test("a viewer forging the request is refused by the API", async ({ page, request }) => {
  await page.goto("/incidents");
  await page.getByRole("link", { name: /AEG-/ }).first().click();
  await expect(page).toHaveURL(/\/incidents\/[0-9a-f-]{36}$/);
  const id = new URL(page.url()).pathname.split("/").pop() ?? "";

  // Straight at the API, with the viewer's own credentials, bypassing the page entirely.
  const api = process.env.AEGISNET_API_PUBLIC_URL ?? "http://localhost:8000";
  const login = await request.post(`${api}/api/v1/auth/login`, {
    data: { email: VIEWER.email, password: VIEWER.password },
  });
  const body: unknown = await login.json();
  const token =
    typeof body === "object" && body !== null && "access_token" in body
      ? String((body).access_token)
      : "";
  expect(token).not.toBe("");

  for (const [path, payload] of [
    [`/api/v1/incidents/${id}/status`, { status: "triaging" }],
    [`/api/v1/incidents/${id}/notes`, { body: "forged" }],
  ] as const) {
    const response = await request.post(`${api}${path}`, {
      data: payload,
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(response.status(), path).toBe(403);
  }
});

test("a viewer reads a brief and cannot ask for one", async ({ page }) => {
  // `briefs.read` is a viewer permission and `briefs.generate` is not: a brief is a narrative
  // about alerts a viewer may already read, and asking for one spends a budget and sends an
  // evidence packet outward (ADR-031).
  await page.goto("/incidents");
  await page.getByRole("link", { name: /AEG-/ }).first().click();
  await expect(page.getByRole("heading", { level: 3, name: "Investigation brief" })).toBeVisible();
  await expect(page.getByRole("heading", { name: /^(Ask|Store)/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^(Generate|Store)/ })).toHaveCount(0);
});

test("a viewer may export the case, because the document holds nothing new to them", async ({
  page,
}) => {
  await page.goto("/incidents");
  await page.getByRole("link", { name: /AEG-/ }).first().click();
  // Wait for the case to be on screen before reading its id: reading the URL straight after a
  // click can catch the list page and ask for /incidents/incidents/report.md.
  await expect(page.getByRole("heading", { level: 3, name: "Investigation brief" })).toBeVisible();
  const id = new URL(page.url()).pathname.split("/").pop() ?? "";

  await expect(page.getByRole("link", { name: "Download the case as Markdown" })).toBeVisible();
  const exported = await page.request.get(`/incidents/${id}/report.md`);
  expect(exported.status()).toBe(200);
  expect(await exported.text()).toMatch(/^# AEG/);
});

test("a viewer is not offered the audit section", async ({ page }) => {
  await page.goto("/incidents");
  await expect(page.getByRole("link", { name: "Audit" })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Assets" })).toBeVisible();
});

test("a viewer traces the volume alert back to both sensor records", async ({ page }) => {
  await page.goto("/incidents");
  const row = page.getByRole("row").filter({ has: page.locator("td.numeric", { hasText: /^4$/ }) });
  await row.getByRole("link", { name: /AEG-/ }).click();
  await page.getByRole("table", { name: "Case alerts" }).getByRole("link", { name: "D-005" }).click();
  await expect(page.getByRole("heading", { name: /D-005/ })).toBeVisible();
  await expect(page.getByText("Sampled baseline hours")).toBeVisible();
  const observation = page.getByRole("row").filter({ hasText: "CdemoVolume1" });
  await expect(observation).toContainText("Zeek conn.log");
  await expect(observation).toContainText("415,236,096 origin IP bytes");
  await expect(page.getByText("Suricata EVE").first()).toBeVisible();
  await observation.getByText("Record IDs").click();
  await expect(observation.getByText(/^Batch /)).toBeVisible();
});

test("a viewer reads what the machine did, whom it called by name, and what the rule asks for", async ({
  page,
}) => {
  await page.goto("/incidents");
  const row = page.getByRole("row").filter({ has: page.locator("td.numeric", { hasText: /^4$/ }) });
  await row.getByRole("link", { name: /AEG-/ }).click();
  const named = "203.0.113.55:8443 (status.cdn-edge.example.test)";
  const alert = page.getByRole("table", { name: "Case alerts" }).getByRole("row", { name: /D-004/ });
  await expect(alert).toContainText("Periodic beaconing");
  await expect(alert).toContainText(`called ${named} 14 times, about every 60 s`);

  await alert.getByRole("link", { name: "D-004" }).click();
  await expect(page.getByRole("heading", { name: "D-004 Periodic beaconing" })).toBeVisible();
  const measured = page.getByRole("table", { name: "What the rule measured" });
  await expect(measured.getByRole("row", { name: /^Primary destination/ })).toContainText(named);
  await expect(measured.getByRole("row", { name: /^Connections to it/ })).toContainText("at least 10");
  await expect(page.getByText(/^First call on record: 2026-09-05/)).toBeVisible();
  const names = page.getByRole("table", { name: "What the addresses are called" });
  await expect(names.getByRole("row", { name: /203\.0\.113\.55/ })).toContainText("(TLS)");

  await page.getByRole("link", { name: /^← AEG-/ }).click();
  await expect(page.getByRole("heading", { name: "Alerts in this case" })).toBeVisible();
});

test.describe("a tab that was left open", () => {
  // A session of its own: a renewal spends the token that the other tests share.
  test.use({ storageState: { cookies: [], origins: [] } });

  test("stays signed in when several requests find the access token gone (T-2.4)", async ({
    page,
    context,
  }) => {
    await signIn(page, VIEWER);
    for (const round of [1, 2]) {
      await context.clearCookies({ name: "aegisnet_access" });
      const answers = await Promise.all(
        ["/incidents", "/assets", "/incidents?open=1", "/account", "/incidents"].map((path) =>
          page.request.get(path, { maxRedirects: 0 }),
        ),
      );
      expect(answers.map((answer) => answer.status()), `round ${round}`).toEqual(
        [200, 200, 200, 200, 200],
      );
    }
    await page.goto("/incidents");
    await expect(page).toHaveURL(/\/incidents$/);
    await expect(page.getByRole("link", { name: /AEG-/ }).first()).toBeVisible();
  });
});
