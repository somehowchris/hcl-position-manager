import { expect, test } from "@playwright/test";
import { buildReviewLatestFixture } from "./fixtures/scenarios";

test("warm Review and Rail navigation reuses the routes but still honors certificate expiry", async ({ page }) => {
  await page.addInitScript(() => {
    class ReviewFeed extends EventTarget {
      onopen: (() => void) | null = null;
      constructor() {
        super();
        queueMicrotask(() => this.onopen?.());
        window.addEventListener("update-review", () => {
          this.dispatchEvent(new MessageEvent("review.updated", { data: "{}" }));
        });
      }
      close() {}
    }
    Object.defineProperty(window, "EventSource", { value: ReviewFeed });
  });
  const review = buildReviewLatestFixture("clean");
  let reads = 0;
  await page.route("**/api/hpm/v1/review/latest", (route) => {
    reads += 1;
    return route.fulfill({ json: review });
  });

  const nav = page.locator(".workbench-desktop-nav");
  const desk = nav.locator('a[href="/"]');
  const rail = nav.locator('a[href="/rails"]');
  const sign = page.getByTestId("sign-execute-btn");
  await page.goto("/analytics/history");
  await expect(page.getByTestId("sse-mode-label")).toContainText(/live/i);
  await desk.click();
  await expect(sign).toBeEnabled();
  await rail.click();
  await expect(page.getByTestId("rail-map-canvas")).toBeVisible();
  await desk.click();
  await expect(sign).toBeEnabled();
  expect(reads).toBe(1);

  const routeRequests: string[] = [];
  page.on("request", (req) => {
    const { pathname } = new URL(req.url());
    if (pathname === "/" || pathname === "/rails") routeRequests.push(pathname);
  });
  await rail.click();
  await expect(page.getByTestId("rail-map-canvas")).toBeVisible();
  review.server_unix_secs = Number(review.server_unix_secs) + 120;
  const updated = page.waitForEvent("requestfinished", (req) => req.url().endsWith("/v1/review/latest"));
  await page.evaluate(() => window.dispatchEvent(new Event("update-review")));
  await updated;
  await desk.click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText(/expired/i);
  await expect(sign).toBeDisabled();
  expect(reads).toBe(2);
  expect(routeRequests).toEqual([]);
});
