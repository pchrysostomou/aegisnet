import { expect, test } from "./fixtures";

/**
 * A sensor that reports about itself, and the line above the queue that says so (ADR-050). The
 * report goes to the API as the sensor would send it, and not through this app.
 */
const token = process.env.AEGISNET_E2E_INGEST_TOKEN;
const api = process.env.AEGISNET_API_URL ?? "http://localhost:8000";

test("the queue says how the sensor is doing", async ({ page, playwright }) => {
  test.skip(!token, "set AEGISNET_E2E_INGEST_TOKEN to the token of a sensor");
  const sensor = await playwright.request.newContext({
    extraHTTPHeaders: { "X-Ingest-Token": token ?? "" },
  });
  const report = async (packets: number) => {
    const answer = await sensor.post(`${api}/api/v1/sensors/report`, {
      data: { seconds: 600, packets, lost: 0, signatures: 53_754, signatures_failed: 0 },
    });
    expect(answer.status()).toBe(204);
  };
  const sensors = page.getByRole("region", { name: "Sensors" });

  await report(0);
  await page.goto("/incidents");
  await expect(sensors.getByRole("listitem")).toContainText(["hears no traffic at all"]);

  await report(182_334);
  await page.reload();
  await expect(sensors.getByText(/heard 1 minute ago|all heard in the last/)).toBeVisible();
  await expect(sensors.getByText("hears no traffic at all")).toHaveCount(0);
  await sensors.locator("summary").click();
  // `.first()`: a second run with another token leaves two sensors that said the same.
  await expect(sensors.getByRole("cell", { name: "182,334 in 10 minutes" }).first()).toBeVisible();
  await sensor.dispose();
});
