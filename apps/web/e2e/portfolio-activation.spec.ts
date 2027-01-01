import { expect, test } from "@playwright/test";
import { installFixtureRoutes } from "./fixtures/scenarios";

for (const path of ["/fleet", "/positions"] as const) {
  test(`first ${path} activation starts the portfolio before route completion`, async ({ page }) => {
    await installFixtureRoutes(page);
    await page.addInitScript(() => {
      class LiveStream extends EventTarget {
        onopen?: () => void;
        constructor() {
          super();
          queueMicrotask(() => this.onopen?.());
          window.addEventListener("update-portfolio", () => {
            this.dispatchEvent(new MessageEvent("portfolio.updated", { data: "{}" }));
          });
        }
        close() {}
      }
      Object.defineProperty(window, "EventSource", { value: LiveStream });
    });
    await page.goto("/analytics/history");
    await expect(page.getByTestId("sse-mode-label")).toHaveText(/live/i);

    let release!: () => void;
    const gate = new Promise<void>(resolve => { release = resolve; });
    await page.route(`**${path}?*`, async route => {
      await gate;
      await route.continue();
    });
    let reads = 0;
    page.on("request", request => {
      if (new URL(request.url()).pathname === "/api/hpm/v1/positions") reads++;
    });

    const link = page.locator(`.workbench-desktop-nav a[href="${path}"]`);
    try {
      await link.hover();
      await link.focus();
      expect(reads).toBe(0);
      const response = page.waitForResponse("**/api/hpm/v1/positions", { timeout: 5000 });
      if (path === "/fleet") await link.click();
      else await link.press("Enter");
      expect((await response).ok()).toBe(true);
      await expect(page.getByTestId("history-ready-state")).toBeVisible();

      // Drop the first result while the route is still blocked.
      if (path === "/positions") {
        await page.evaluate(() => {
          window.dispatchEvent(new Event("update-portfolio"));
          return new Promise<void>(resolve => requestAnimationFrame(() => resolve()));
        });
      }
    } finally {
      release();
    }

    if (path === "/fleet") {
      await expect(page.getByTestId("fleet-virtual-list")).toContainText("Pendle");
      expect(reads).toBe(1);
    } else {
      await expect(page.getByTestId("strata-treegrid")).toBeVisible();
      expect(reads).toBe(2);
    }
  });
}
