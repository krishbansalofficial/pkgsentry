import { expect, test } from "@playwright/test";

test("landing shows pitch, counters and benchmarks", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1 })).toContainText("malicious packages");
  await expect(page.getByLabel("Live counters")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Benchmarks" })).toBeVisible();
});

test("live feed lists scored releases and filters", async ({ page }) => {
  await page.goto("/feed");
  await expect(page.getByRole("heading", { name: "Live feed" })).toBeVisible();
  const rows = page.locator("ul[aria-live] li");
  await expect(rows.first()).toBeVisible();
  await page.getByLabel("Ecosystem").selectOption("pypi");
  await expect(page.locator("ul[aria-live] li").first()).toBeVisible();
});

test("package page shows score, reasons and history", async ({ page }) => {
  await page.goto("/feed");
  await page.locator("ul[aria-live] li a").first().click();
  await expect(page.getByRole("heading", { name: "Top reasons" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Suspicious code" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "History" })).toBeVisible();
});

test("dashboard and detections render; review is gated", async ({ page }) => {
  await page.goto("/dashboard");
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
  await page.goto("/detections");
  await expect(page.getByRole("heading", { name: "Confirmed detections" })).toBeVisible();
  await page.goto("/watchlist");
  await expect(page.getByRole("button", { name: /Sign in with GitHub/ }).first()).toBeVisible();
});

test("mobile layout has no horizontal overflow on landing", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  await page.goto("/");
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  expect(overflow).toBeLessThanOrEqual(1);
});
