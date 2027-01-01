import { expect, test, type Page } from "@playwright/test";
import {
  buildHistoricalAnalyzeFixture,
  HISTORY_FIXTURE_ADDRESS,
  fillHistoryFixtureDates,
  installFixtureRoutes,
} from "./fixtures/scenarios";
import { waitForStableRender } from "./helpers/audit";

const ANALYZE = "**/api/hpm/v1/analyze";

async function openHistory(page: Page) {
  await page.goto("/analytics/history", { waitUntil: "domcontentloaded" });
  await page.locator('[data-app-ready="true"]').waitFor();
  await waitForStableRender(page);
  const address = page.getByTestId("history-address-input");
  await expect(address).toHaveAttribute("data-hydrated", "true");
  await address.fill(HISTORY_FIXTURE_ADDRESS);
  await fillHistoryFixtureDates(page);
}

async function runAnalysis(page: Page) {
  await page.getByTestId("history-run-btn").click();
  await expect(page.getByTestId("history-query-summary")).toBeVisible();
}

test("History retains completed provenance and locks exports while another request is pending", async ({ page }) => {
  await installFixtureRoutes(page);
  await openHistory(page);
  await runAnalysis(page);

  const csv = page.getByTestId("history-export-csv");
  const json = page.getByTestId("history-export-json");
  await expect(csv).toBeEnabled();
  await expect(json).toBeEnabled();

  await page.getByTestId("history-edit-query-btn").click();
  await page.locator("#history-to").fill("2026-11-29");
  await expect(page.getByTestId("history-stale-notice")).toBeVisible();
  await expect(csv).toBeDisabled();

  let completeResponse: () => void = () => {};
  const pendingResponse = new Promise<void>((resolve) => { completeResponse = resolve; });
  await page.route(ANALYZE, async (route) => {
    await pendingResponse;
    const body = buildHistoricalAnalyzeFixture(route.request().postDataJSON());
    const historyExport = body.export as { to_unix_secs: number };
    historyExport.to_unix_secs -= 1;
    await route.fulfill({ json: body });
  });
  await page.getByTestId("history-run-btn").click();

  try {
    await expect(page.getByTestId("history-retained-result")).toContainText("previous result");
    await expect(page.getByTestId("history-provenance")).toContainText("2026-11-28");
    await expect(page.getByTestId("history-nav-svg")).toBeVisible();
    await expect(csv).toBeDisabled();
    await expect(json).toBeDisabled();
  } finally {
    completeResponse();
  }

  const mismatch = page.getByTestId("history-response-mismatch");
  await expect(mismatch).toContainText("2026-11-29T23:59:58Z");
  await expect(mismatch).toContainText("2026-11-29T23:59:59Z");
  await expect(page.getByTestId("history-retained-result")).toHaveCount(0);
  await expect(csv).toBeDisabled();
  await expect(json).toBeDisabled();
});

test("History checks both wallet identities, chain, and raw cost-basis method", async ({ page }) => {
  await installFixtureRoutes(page);
  await page.route(ANALYZE, async (route) => {
    const body = buildHistoricalAnalyzeFixture(route.request().postDataJSON());
    body.address = `0x${"1".repeat(40)}`;
    body.chain = "mainnet";
    const historyExport = body.export as Record<string, unknown>;
    historyExport.cost_basis_method = "unknown";
    await route.fulfill({ json: body });
  });
  await openHistory(page);
  await runAnalysis(page);

  const mismatch = page.getByTestId("history-response-mismatch");
  await expect(mismatch).toContainText("wallet differs");
  await expect(mismatch).toContainText("Ethereum Mainnet ≠ Base");
  await expect(mismatch).toContainText("— ≠ FIFO");
  await expect(page.getByTestId("history-export-csv")).toBeDisabled();
  await expect(page.getByTestId("history-export-json")).toBeDisabled();
});

test("History keeps the last result during a failure and reconnects with the same query", async ({ page }) => {
  await installFixtureRoutes(page);
  await openHistory(page);
  await runAnalysis(page);
  const csv = page.getByTestId("history-export-csv");
  await expect(csv).toBeEnabled();

  const attempts: unknown[] = [];
  await page.route(ANALYZE, async (route) => {
    attempts.push(route.request().postDataJSON());
    if (attempts.length === 1) {
      await route.fulfill({ status: 503, json: { code: "HPM-API-OFFLINE" } });
    } else {
      await route.fallback();
    }
  });
  await page.getByTestId("history-edit-query-btn").click();
  await expect(page.getByTestId("history-address-input")).toBeFocused();
  await page.getByTestId("history-run-btn").click();
  await expect(page.getByTestId("history-retained-result")).toContainText("latest query failed");
  await expect(page.getByTestId("history-nav-svg")).toBeVisible();
  await expect(csv).toBeDisabled();

  await page.getByRole("button", { name: "Retry query" }).click();
  await expect(page.getByTestId("history-query-summary")).toBeVisible();
  await expect(csv).toBeEnabled();
  expect(attempts).toHaveLength(2);
  expect(attempts[1]).toEqual(attempts[0]);
});

test("History validates real calendar dates and sends inclusive UTC endpoints", async ({ page }) => {
  await installFixtureRoutes(page);
  const requests: unknown[] = [];
  await page.route(ANALYZE, async (route) => {
    requests.push(route.request().postDataJSON());
    await route.fallback();
  });
  await openHistory(page);
  await expect(page.locator('option[value="specific_id"]')).toBeDisabled();

  const from = page.locator("#history-from");
  const to = page.locator("#history-to");
  const run = page.getByTestId("history-run-btn");
  await expect(from).toHaveAttribute("type", "date");
  await expect(to).toHaveAttribute("type", "date");
  await from.fill("");
  await run.click();
  await expect(from).toBeFocused();
  await expect(from).toHaveAttribute("aria-invalid", "true");

  await from.fill("2026-11-29");
  await run.click();
  await expect(to).toBeFocused();
  await expect(to).toHaveAttribute("aria-invalid", "true");
  expect(requests).toHaveLength(0);

  await to.fill("2026-11-29");
  await runAnalysis(page);
  expect(requests).toEqual([
    expect.objectContaining({
      from_unix_secs: Date.parse("2026-11-29T00:00:00Z") / 1000,
      to_unix_secs: Date.parse("2026-11-29T23:59:59Z") / 1000,
    }),
  ]);
});

test("History keeps skipped CSV rows aligned while scrolling a large import", async ({ page }) => {
  await installFixtureRoutes(page);
  await openHistory(page);
  await runAnalysis(page);
  await page.getByTestId("history-tab-reconcile").click();

  const csv = page.locator("#reconcile-csv");
  const count = 4096;
  const longLabel = "external statement ".repeat(10).trim();
  await csv.evaluate((el, { count, longLabel }) => {
    // Populate the editor in one browser input event, as with a bulk paste.
    const lines = "2026-09-02,50000\n".repeat(count - 1);
    const setValue = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!;
    setValue.call(el, `date,nav_usdc\n${lines}${longLabel},invalid`);
    el.dispatchEvent(new Event("input", { bubbles: true }));
  }, { count, longLabel });
  const list = page.getByTestId("history-reconcile-skipped-virtual");
  const first = list.locator('[data-index="0"]');
  await expect(first).toContainText("has no priced checkpoint");
  await expect(first).toHaveAttribute("aria-setsize", String(count));
  const height = () => list.evaluate((el) => el.scrollHeight);
  const checkExtent = async () => {
    const rowHeight = await first.evaluate((el) => el.getBoundingClientRect().height);
    await expect.poll(height).toBe(rowHeight * count);
    await list.evaluate((el, offset) => { el.scrollTop = offset; }, 40 * rowHeight);
    await expect(list.locator('[data-index="42"]')).toBeVisible();
    expect(await height()).toBe(rowHeight * count);
    await list.evaluate((el) => { el.scrollTop = 0; });
    await expect(first).toBeVisible();
  };
  await checkExtent();
  await page.addStyleTag({ content: "html { font-size: 20px }" });
  await page.setViewportSize({ width: 1024, height: 900 });
  await checkExtent();

  await list.evaluate((el) => { el.scrollTop = el.scrollHeight; });
  const last = list.locator(`[aria-posinset="${count}"]`);
  await expect(last).toContainText(`${longLabel} has no numeric value`);
  await expect.poll(() => last.evaluate((el) => el.getBoundingClientRect().height)).toBeGreaterThan(20);
  await expect.poll(height).toBeGreaterThan(20 * count);
});

test("History applies tolerance edits to static and virtual rows and refreshes on new inputs", async ({ page }) => {
  await installFixtureRoutes(page);
  await openHistory(page);
  await runAnalysis(page);
  await page.getByTestId("history-tab-reconcile").click();

  const csv = page.locator("#reconcile-csv");
  const tolerance = page.getByRole("spinbutton", { name: /Tolerance/ });
  const summary = page.getByTestId("history-reconcile-summary");
  const table = page.getByRole("region", { name: "Reconciliation comparison" });
  const firstBand = table.locator("tbody tr").first().getByRole("cell").last();
  // The first fixture checkpoint exits at 49,860, exactly -28 bps from 50,000.
  const line = "2026-09-01,50000\n";
  await csv.fill(`date,nav_usdc\n${line}2026-10-19,1\n2026-09-01,invalid`);
  await expect(summary).toHaveText("0 within tolerance · 1 outside · 2 skipped (±25 bps)");
  await expect(firstBand).toHaveText("outside band");
  await tolerance.fill("28");
  await expect(summary).toHaveText("1 within tolerance · 0 outside · 2 skipped (±28 bps)");
  await expect(firstBand).toHaveText("within band");
  await expect(firstBand.locator("svg")).toHaveAttribute("data-state", "succeeded");

  await csv.fill(`date,nav_usdc\n${line.repeat(100)}`);
  const scroll = page.getByTestId("history-reconcile-virtual-scroll");
  await expect(scroll).toBeVisible();
  await expect(summary).toHaveText("100 within tolerance · 0 outside · 0 skipped (±28 bps)");
  await tolerance.fill("27.5");
  await expect(summary).toHaveText("0 within tolerance · 100 outside · 0 skipped (±27.5 bps)");
  await expect(firstBand).toHaveText("outside band");
  await expect(firstBand.locator("svg")).toHaveAttribute("data-state", "caution");
  await scroll.evaluate((el) => { el.scrollTop = el.scrollHeight; });
  await expect(scroll.locator('[data-index="99"]')).toContainText("outside band");

  await page.route(ANALYZE, async (route) => {
    const body = buildHistoricalAnalyzeFixture(route.request().postDataJSON());
    const historyExport = body.export as { series: { swap_realizable_base_raw: string }[] };
    historyExport.series[0]!.swap_realizable_base_raw = "50000000000";
    await route.fulfill({ json: body });
  });
  await page.getByTestId("history-edit-query-btn").click();
  await runAnalysis(page);
  await expect(summary).toHaveText("100 within tolerance · 0 outside · 0 skipped (±27.5 bps)");
  await expect(scroll.locator('[data-index="99"]')).toContainText("within band");
});

test("History releases obsolete tax lots while the virtual table stays mounted", async ({ page }) => {
  await installFixtureRoutes(page);
  let version = 0;
  await page.route(ANALYZE, async (route) => {
    const body = buildHistoricalAnalyzeFixture(route.request().postDataJSON());
    version++;
    body.lots = Array.from({ length: 200 }, (_, i) => ({
      lot_id: version * 1000 + i, asset: "base:native", acquired_unix_secs: 1795000000,
      original_quantity_raw: "500000000", remaining_quantity_raw: "500000000", cost_basis_base_raw: "1000000",
    }));
    await route.fulfill({ json: body });
  });

  await page.addInitScript(() => {
    let oldLot: WeakRef<object> | undefined;
    Object.defineProperty(window, "oldLotAlive", { value: () => Boolean(oldLot?.deref()) });
    const original = window.fetch;
    window.fetch = async (...args) => {
      const response = await original(...args);
      if (args[0] !== "/api/hpm/v1/analyze" || oldLot) return response;
      const json = response.json.bind(response);
      response.json = async () => {
        const body = await json();
        // Track an offscreen row produced by the adapter. Only this response's
        // lot array is instrumented, and the probe keeps no strong reference.
        const lots: unknown[] = body.lots;
        const map = lots.map.bind(lots);
        Object.defineProperty(lots, "map", {
          value: (project: (input: unknown) => object) => {
            const normalized = map(project);
            oldLot = new WeakRef(normalized[100]!);
            return normalized;
          },
        });
        return body;
      };
      return response;
    };
  });

  await openHistory(page);
  await runAnalysis(page);
  const table = page.getByTestId("history-lots-virtual-scroll");
  await expect(table).toContainText("LOT-1000");
  const oldLotAlive = async () => {
    await page.requestGC();
    return page.evaluate(() => (window as unknown as { oldLotAlive: () => boolean }).oldLotAlive());
  };
  expect(await oldLotAlive()).toBe(true);
  for (const next of [2, 3]) {
    await page.getByTestId("history-edit-query-btn").click();
    await runAnalysis(page);
    await expect(table).toContainText(`LOT-${next}000`);
  }
  await expect.poll(oldLotAlive).toBe(false);
  await table.evaluate((el) => { el.scrollTop = el.scrollHeight; });
  await expect(table).toContainText("LOT-3199");
  await expect(page.getByTestId("history-export-json")).toBeEnabled();
});

test("Populated History keeps responsive plot axes and working checkpoint details", async ({ page, baseURL }) => {
  if (!baseURL) throw new Error("Playwright base URL is required");
  const url = new URL(baseURL);
  await page.context().addCookies([
    { name: "hpm_scheme", value: "dark", domain: url.hostname, path: "/" },
    { name: "hpm_cvd", value: "plus", domain: url.hostname, path: "/" },
  ]);
  await installFixtureRoutes(page);
  await openHistory(page);
  await runAnalysis(page);
  await expect(page.locator("html")).toHaveAttribute("data-scheme", "dark");
  await expect(page.locator("html")).toHaveAttribute("data-cvd", "plus");

  const nav = page.getByTestId("history-nav-svg");
  const pin = page.getByTestId("history-pin-summary");
  const initialPin = await pin.innerText();
  const selector = page.getByTestId("history-checkpoint-selector");
  await expect(selector).toHaveAttribute("aria-valuetext", /USDC/);
  await page.getByTestId("history-mode-twr").click();
  await expect(selector).toHaveAttribute("aria-valuetext", /TWR index/);
  await selector.focus();
  await selector.press("Home");
  await expect(selector).toHaveAttribute("aria-valuenow", "1");
  await expect(pin).toHaveText(initialPin);
  await nav.locator(".viz-timeline-hit > rect").nth(4).hover();
  await expect(selector).toHaveAttribute("aria-valuenow", "1");
  await selector.press("Enter");
  await expect(pin).toContainText("2026-09-01");
  await expect(page.getByTestId("history-pinned-card")).toContainText("2026-09-01");

  await page.getByRole("button", { name: "Per period" }).click();
  const period = page.getByTestId("history-period-svg");
  const plotWidth = (viewBox: string | null) => viewBox?.split(" ")[2];
  for (const width of [1440, 1024, 768, 390, 320]) {
    await page.setViewportSize({ width, height: 900 });
    const navSize = await nav.boundingBox();
    expect(navSize?.width).toBeDefined();
    await expect.poll(async () => plotWidth(await period.getAttribute("viewBox")))
      .toBe(String(Math.round(navSize!.width)));
    await expect.poll(async () => await page.evaluate(() => document.documentElement.scrollWidth))
      .toBe(width);
  }

  await page.emulateMedia({ forcedColors: "active" });
  await nav.locator(".viz-timeline-hit > rect").nth(4).click();
  await expect(pin).not.toContainText("2026-09-01");
  await page.getByRole("button", { name: "View pinned details" }).click();
  await expect(page.getByTestId("history-pinned-card")).toBeFocused();
  await expect.poll(async () => await page.evaluate(() => document.documentElement.scrollWidth))
    .toBe(320);

  await page.getByTestId("history-tab-reconcile").click();
  await page.locator("#reconcile-csv").fill("date,nav_usdc\n2026-11-28,90419.31");
  const compare = page.getByRole("region", { name: "Reconciliation comparison" });
  await expect(compare.getByRole("cell", { name: "2026-11-28" })).toBeVisible();
  await expect.poll(async () => await page.evaluate(() => document.documentElement.scrollWidth))
    .toBe(320);
});

test("Leaving History cancels only the pending analysis and allows a new one on return", async ({ page }) => {
  await installFixtureRoutes(page);
  await page.addInitScript(() => {
    const original = window.fetch;
    window.fetch = (...args) => {
      if (args[0] === "/api/hpm/v1/analyze") {
        args[1]?.signal?.addEventListener("abort", () => performance.mark("history-abort"), { once: true });
      }
      return original(...args);
    };
  });
  await openHistory(page);
  await runAnalysis(page);

  let release = () => {};
  const held = new Promise<void>((resolve) => { release = resolve; });
  await page.route(ANALYZE, async (route) => {
    await held;
    await route.fulfill({ json: buildHistoricalAnalyzeFixture(route.request().postDataJSON()) });
  }, { times: 1 });

  try {
    await page.getByTestId("history-edit-query-btn").click();
    const started = page.waitForRequest(ANALYZE);
    await page.getByTestId("history-run-btn").click();
    await started;
    await expect(page.getByTestId("history-export-json")).toBeDisabled();
    const aborts = () => page.evaluate(() => performance.getEntriesByName("history-abort").length);
    expect(await aborts()).toBe(0);
    const nav = page.locator('nav[aria-label="Primary workstation views"]');
    await nav.locator('a[href="/positions"]').first().click();
    await expect(page.getByTestId("strata-treegrid")).toBeVisible();
    await expect.poll(aborts).toBe(1);
    await nav.locator('a[href="/analytics/history"]').first().click();
    await page.getByTestId("history-address-input").fill(HISTORY_FIXTURE_ADDRESS);
    await fillHistoryFixtureDates(page);
    await runAnalysis(page);
    await expect(page.getByTestId("history-export-json")).toBeEnabled();
    expect(await aborts()).toBe(1);
  } finally {
    release();
  }
});
