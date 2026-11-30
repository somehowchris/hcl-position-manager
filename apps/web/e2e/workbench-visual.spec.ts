import { expect, test } from "@playwright/test";
import {
  fillHistoryFixtureDates,
  FROZEN_ISO,
  HISTORY_FIXTURE_ADDRESS,
  installCatalogFixture,
  installFixtureRoutes,
} from "./fixtures/scenarios";

const routes = [
  { name: "review", path: "/", heading: "Ready to export." },
  { name: "rail", path: "/rails", heading: "Execution Rail Map" },
  { name: "strata", path: "/positions", heading: "Position Strata" },
  { name: "fleet", path: "/fleet", heading: "Portfolio Fleet" },
  { name: "history", path: "/analytics/history", heading: "Historical Wallet Analytics" },
  { name: "score", path: "/score", heading: "Strategy Editor" },
] as const;

for (const width of [390, 768, 1024, 1440]) {
  test(`populated routes render at ${width}px`, async ({ page }, testInfo) => {
    await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.clock.install({ time: new Date(FROZEN_ISO) });
    await installFixtureRoutes(page, { positionsKind: "strata" });

    for (const { name, path, heading } of routes) {
      if (name === "fleet") {
        await page.unroute("**/api/hpm/**");
        await installFixtureRoutes(page, { positionsKind: "fleet" });
      }
      if (name === "score") await installCatalogFixture(page);
      await page.goto(path, { waitUntil: "domcontentloaded" });
      await page.locator('[data-app-ready="true"]').waitFor();
      await expect(page.getByRole("heading", { level: 1, name: heading })).toBeVisible();
      if (name === "history") {
        await page.getByTestId("history-address-input").fill(HISTORY_FIXTURE_ADDRESS);
        await fillHistoryFixtureDates(page);
        await page.getByTestId("history-cost-basis-select").selectOption("fifo");
        await page.getByTestId("history-run-btn").click();
        await expect(page.getByTestId("history-nav-svg")).toBeVisible();
        await page.getByTestId("history-nav-svg").scrollIntoViewIfNeeded();
      }
      if (name === "score") await expect(page.getByRole("textbox", { name: "HCL strategy source editor" })).toBeVisible();
      await page.evaluate(() => document.fonts.ready);
      await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width + 1);
      const screenshot = testInfo.outputPath(`${name}-${width}.png`);
      await page.screenshot({ path: screenshot, animations: "disabled", scale: "css" });
      await testInfo.attach(`${name} at ${width}px`, { path: screenshot, contentType: "image/png" });
      if (name === "review") {
        await page.getByRole("tab", { name: "Flow", exact: true }).click();
        const flow = page.getByTestId("dual-band-sankey");
        await flow.scrollIntoViewIfNeeded();
        const evidence = testInfo.outputPath(`review-flow-${width}.png`);
        await page.screenshot({ path: evidence, animations: "disabled", scale: "css" });
        await testInfo.attach(`review flow at ${width}px`, { path: evidence, contentType: "image/png" });
      }
    }
  });
}
