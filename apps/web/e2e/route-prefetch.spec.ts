import { expect, test } from "@playwright/test";
import { installCatalogFixture, installFixtureRoutes } from "./fixtures/scenarios";

test("History to Fleet requests one complete route without a partial prefetch", async ({ page }) => {
  await installFixtureRoutes(page);
  const routeReads: string[] = [];
  page.on("request", request => {
    const headers = request.headers();
    if (headers.rsc === "1" && new URL(request.url()).pathname === "/fleet") {
      routeReads.push(headers["next-router-prefetch"] ? "partial" : "full");
    }
  });
  await page.goto("/analytics/history");
  await expect(page.getByTestId("history-ready-state")).toBeVisible();
  const link = page.locator('.workbench-desktop-nav a[href="/fleet"]');
  await link.hover();
  await link.click();
  await expect(page.getByTestId("fleet-virtual-list")).toContainText("Pendle");
  expect(routeReads).toEqual(["full"]);
});

test("Score prepares a live catalog on keyboard intent and reuses it on entry", async ({ page }) => {
  await installFixtureRoutes(page);
  await installCatalogFixture(page);
  await page.addInitScript(() => {
    class LiveStream extends EventTarget {
      onopen?: () => void;
      constructor() {
        super();
        queueMicrotask(() => this.onopen?.());
      }
      close() {}
    }
    Object.defineProperty(window, "EventSource", { value: LiveStream });
  });
  let reads = 0;
  page.on("request", (request) => {
    if (new URL(request.url()).pathname === "/api/hpm/v1/protocols") reads++;
  });
  await page.goto("/analytics/history");
  await expect(page.getByTestId("history-ready-state")).toBeVisible();
  await expect(page.getByTestId("sse-mode-label")).toHaveText(/live/i);
  const link = page.locator('.workbench-desktop-nav a[href="/score"]');
  expect(reads).toBe(0);
  await link.focus();
  await expect.poll(() => reads).toBe(1);
  await expect(page).toHaveURL(/\/analytics\/history$/);
  await link.press("Enter");
  await expect(page.locator(".cm-content")).toContainText("glacier_base_strategy");
  expect(reads).toBe(1);
});

test("Score retries a failed speculative catalog read on entry", async ({ page }) => {
  await installFixtureRoutes(page);
  await installCatalogFixture(page);
  await page.addInitScript(() => {
    Object.defineProperty(window, "EventSource", { value: class extends EventTarget { close() {} } });
  });
  await page.route("**/api/hpm/v1/protocols", (route) =>
    route.fulfill({ status: 503, json: { title: "Unavailable" } }), { times: 1 });
  await page.goto("/analytics/history");
  await expect(page.getByTestId("history-ready-state")).toBeVisible();
  const link = page.locator('.workbench-desktop-nav a[href="/score"]');
  const failure = page.waitForResponse("**/api/hpm/v1/protocols");
  await link.hover();
  expect((await failure).status()).toBe(503);
  await link.click();
  await expect(page.locator(".cm-content")).toContainText("glacier_base_strategy");
});
