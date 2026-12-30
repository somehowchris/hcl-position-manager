import { expect, test } from "@playwright/test";
import { buildStrataPositionsFixture } from "./fixtures/scenarios";

test("warm Fleet and Positions switches reuse route shells and refresh invalidated rows", async ({ page }) => {
  await page.addInitScript(() => {
    class LocalFeed extends EventTarget {
      onopen: (() => void) | null = null;
      constructor() {
        super();
        queueMicrotask(() => this.onopen?.());
        window.addEventListener("update-portfolio", () => {
          this.dispatchEvent(new MessageEvent("portfolio.updated", { data: "{}" }));
        });
      }
      close() {}
    }
    Object.defineProperty(window, "EventSource", { value: LocalFeed });
  });
  const payload = buildStrataPositionsFixture();
  const rows = (payload.portfolio as { positions: { label: string }[] }).positions;
  rows[1]!.label = "First portfolio";
  let reads = 0;
  await page.route("**/api/hpm/v1/positions", route => {
    reads += 1;
    return route.fulfill({ json: payload });
  });

  const nav = page.locator(".workbench-desktop-nav");
  const switchView = async (route: "fleet" | "positions", label: string) => {
    await nav.locator(`a[href="/${route}"]`).click();
    await expect(page.getByTestId(route === "fleet" ? "fleet-virtual-list" : "strata-treegrid")).toContainText(label);
  };

  await page.goto("/analytics/history");
  await expect(page.getByTestId("sse-mode-label")).toContainText(/live/i);
  await switchView("fleet", "First portfolio");
  await switchView("positions", "First portfolio");
  await switchView("fleet", "First portfolio");
  expect(reads).toBe(1);

  // In production, navigation to a known view should work without a route request.
  const requests: string[] = [];
  page.on("request", request => {
    const { pathname } = new URL(request.url());
    if (pathname === "/fleet" || pathname === "/positions") requests.push(pathname);
  });
  rows[1]!.label = "Updated portfolio";
  await page.evaluate(() => window.dispatchEvent(new Event("update-portfolio")));
  await expect(page.getByTestId("fleet-virtual-list")).toContainText("Updated portfolio");
  await switchView("positions", "Updated portfolio");
  await switchView("fleet", "Updated portfolio");
  expect(reads).toBe(2);
  expect(requests).toEqual([]);
});
