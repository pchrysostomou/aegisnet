import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";

import type { Locator } from "@playwright/test";

import { expect, test } from "./fixtures";

/**
 * The screenshots `docs/delivery-plan.md` M4 asks be committed.
 *
 * Run deliberately (`pnpm e2e:shots`) rather than as part of the smoke suite, because it
 * writes into the repository. Everything in them is the synthetic multi-stage scenario
 * (ADR-025) and accounts on `.test` domains — there is nothing here that is not already
 * committed as data.
 */
const SHOTS = path.join(process.cwd(), "..", "docs", "screenshots");
const NOTE =
  "Nobody was signed in on `ws-42` that morning, its owner says. Next: what ran on it from 09:02 on.";

// Two pixels to one, so that text stays sharp on the screens most people read this on.
test.use({ viewport: { width: 1280, height: 900 }, deviceScaleFactor: 2 });

test("queue", async ({ page }) => {
  await page.goto("/incidents");
  await expect(page.getByRole("heading", { level: 2, name: "Incidents" })).toBeVisible();
  await page.screenshot({ path: path.join(SHOTS, "incident-queue.png"), fullPage: true });
});

test("assets", async ({ page }) => {
  await page.goto("/assets");
  await expect(page.getByRole("heading", { level: 2, name: "Assets" })).toBeVisible();
  await page.screenshot({ path: path.join(SHOTS, "assets.png"), fullPage: true });
});

test("phone queue", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/incidents");
  await expect(page.getByRole("heading", { name: "Incidents", exact: true })).toBeVisible();
  await page.screenshot({ path: path.join(SHOTS, "incident-queue-mobile.png"), fullPage: true });
});

/**
 * The moving picture at the top of the README: one case, from the queue to the decision.
 *
 * It has one frame a second, so a scene of four seconds is four copies of one picture. The line
 * below says what to look at, and the ring shows what is clicked next. Neither is in the product.
 */
test.describe("tour", () => {
  test.use({ viewport: { width: 1120, height: 780 }, deviceScaleFactor: 1.5 });

  test("tour", async ({ page }, info) => {
    test.skip(spawnSync("ffmpeg", ["-version"]).status !== 0, "ffmpeg puts the frames together");
    const frames = info.outputPath("tour");
    mkdirSync(frames, { recursive: true });
    let second = 0;

    async function hold(seconds: number) {
      const picture = await page.screenshot({ animations: "disabled" });
      for (const end = second + seconds; second < end; second += 1) {
        writeFileSync(path.join(frames, `${String(second).padStart(3, "0")}.png`), picture);
      }
    }

    async function scene(line: string, { from, next }: { from?: Locator; next?: Locator } = {}) {
      await page.mouse.move(0, 0);
      await page.evaluate((text) => {
        document.querySelectorAll(".tour").forEach((added) => added.remove());
        const bar = document.body.appendChild(document.createElement("div"));
        bar.className = "tour";
        bar.textContent = text;
        Object.assign(bar.style, {
          position: "fixed",
          inset: "auto 0 0 0",
          zIndex: "10",
          padding: "18px 40px",
          background: "#0e1f1a",
          color: "#ffffff",
          font: "500 22px/28px Inter, sans-serif",
        });
        // So that the last part of a page can stand at the top of the picture as well.
        document.body.style.paddingBottom = "100vh";
        window.scrollTo({ top: 0, behavior: "instant" });
      }, line);
      await from?.evaluate((element) => {
        window.scrollTo({ top: element.getBoundingClientRect().top - 28, behavior: "instant" });
      });
      await hold(4);
      if (!next) return;
      await next.evaluate((element) => {
        const box = element.getBoundingClientRect();
        const ring = document.body.appendChild(document.createElement("div"));
        ring.className = "tour";
        Object.assign(ring.style, {
          position: "fixed",
          inset: `${box.top - 8}px auto auto ${box.left - 8}px`,
          zIndex: "10",
          width: `${box.width + 16}px`,
          height: `${box.height + 16}px`,
          border: "3px solid #d9632b",
          borderRadius: "8px",
          pointerEvents: "none",
        });
      });
      await hold(1);
    }

    const heading = (name: string) => page.getByRole("heading", { name, exact: true });

    await page.goto("/incidents");
    const found = page.getByRole("link", { name: /AEG-\d{4}-0001/ }).first();
    await scene("A sensor's log went in, and three cases came out.", {
      from: heading("Incidents"),
      next: found,
    });
    await found.click();

    await expect(heading("Timeline")).toBeVisible();
    const status = page.locator(".case-head .badge.status").first();
    test.skip((await status.innerText()) !== "new", "it begins on a case that nobody has touched");
    await scene("One machine did four things that belong together: one case, and a critical one.");
    const beaconing = page.getByRole("link", { name: "Periodic beaconing" });
    await scene("Each alert says in one sentence what the machine did.", {
      from: heading("Alerts in this case"),
      next: beaconing,
    });
    await beaconing.click();

    await expect(heading("What the rule measured")).toBeVisible();
    await scene("Behind it is what the rule measured, beside what it asks for…", {
      from: heading("What the rule measured"),
    });
    await scene("…and the connections that it was judged on.", {
      from: heading("Sensor observations"),
    });
    await page.goBack();

    await expect(heading("Timeline")).toBeVisible();
    await scene("A brief can retell the case. This one is a sample: asking an AI is off by default.", {
      from: heading("Investigation brief"),
    });
    await page.getByLabel("New status").selectOption("triaging");
    const move = page.getByRole("button", { name: "Move" });
    await scene("An analyst decides what becomes of the case…", {
      from: page.getByText("Move this case"),
      next: move,
    });
    await move.click();
    await expect(status).toHaveText("triaging");
    await page.getByLabel(/What you found/).fill(NOTE);
    const add = page.getByRole("button", { name: "Add note" });
    await scene("…and writes down what they found.", { from: heading("Notes"), next: add });
    await add.click();
    await expect(page.getByText("Nobody has written on this case yet.")).toHaveCount(0);
    await scene("The case remembers who did what.", { from: heading("Timeline") });

    execFileSync("ffmpeg", [
      ...["-y", "-loglevel", "error", "-framerate", "1", "-i", path.join(frames, "%03d.png")],
      ...["-filter_complex", "split[a][b];[a]palettegen[p];[b][p]paletteuse=dither=none"],
      path.join(SHOTS, "tour.gif"),
    ]);
  });
});

// After the pictures of the queue, because it is a case that somebody has begun to work on.
test("case", async ({ page }) => {
  await page.goto("/incidents");
  await page.getByRole("link", { name: /AEG-\d{4}-0001/ }).first().click();
  const status = page.locator(".case-head .badge.status").first();
  if ((await status.innerText()) === "new") {
    await page.getByLabel("New status").selectOption("triaging");
    await page.getByRole("button", { name: "Move" }).click();
    await expect(status).toHaveText("triaging");
    await page.getByLabel(/What you found/).fill(NOTE);
    await page.getByRole("button", { name: "Add note" }).click();
    await expect(page.getByText("Nobody has written on this case yet.")).toHaveCount(0);
    await page.reload();
  }
  await expect(page.getByRole("heading", { level: 3, name: "Timeline" })).toBeVisible();
  await page.screenshot({ path: path.join(SHOTS, "incident-case.png"), fullPage: true });
});

test.describe("public sign-in", () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test("login", async ({ page }) => {
    await page.goto("/login");
    await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
    await page.screenshot({ path: path.join(SHOTS, "login.png") });
  });
});
