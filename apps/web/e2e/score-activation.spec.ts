import { expect, test } from "@playwright/test";
import { installCatalogFixture, installFixtureRoutes } from "./fixtures/scenarios";

for (const entry of ["onboarding", "menu"] as const) {
  test(`Score starts the catalog with a same-tab ${entry} navigation`, async ({ page }) => {
    await installFixtureRoutes(page, { reviewKind: "empty" });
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
    page.on("request", request => {
      if (new URL(request.url()).pathname === "/api/hpm/v1/protocols") reads++;
    });
    await page.goto("/");
    await expect(page.getByTestId("review-empty-state")).toBeVisible();
    await expect(page.getByTestId("sse-mode-label")).toHaveText(/live/i);
    const link = entry === "onboarding"
      ? page.getByTestId("review-empty-state").getByRole("link")
      : page.locator('.workbench-desktop-nav a[href="/score"]');
    expect(reads).toBe(0);

    // Hold the page payload to prove the request precedes the editor mount.
    let release!: () => void;
    const gate = new Promise<void>(resolve => { release = resolve; });
    await page.route("**/score?*", async route => {
      await gate;
      await route.continue();
    });
    try {
      const catalog = page.waitForResponse("**/api/hpm/v1/protocols", { timeout: 5000 });
      await link.click();
      expect((await catalog).ok()).toBe(true);
      await expect(page.getByTestId("review-empty-state")).toBeVisible();
    } finally {
      release();
    }
    await expect(page.locator(".cm-content")).toContainText("glacier_base_strategy");
    expect(reads).toBe(1);
  });
}
