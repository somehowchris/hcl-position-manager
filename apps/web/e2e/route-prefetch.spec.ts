import { expect, test } from "@playwright/test";
import { installFixtureRoutes } from "./fixtures/scenarios";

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
