import { expect, test, type Page } from "@playwright/test";
import { buildStrataPositionsFixture, installFixtureRoutes } from "./fixtures/scenarios";

async function openPortfolio(page: Page, route: "/fleet" | "/positions") {
  await page.goto(route, { waitUntil: "domcontentloaded" });
  await page.locator('[data-app-ready="true"]').waitFor();
}

test("Fleet preserves a separate dense nominal band only while alert marks stay clear", async ({ page }) => {
  await installFixtureRoutes(page);
  await page.addInitScript(() => {
    class PortfolioStream extends EventTarget {
      constructor() {
        super();
        window.addEventListener("move-alert", () => {
          this.dispatchEvent(new MessageEvent("portfolio.updated", { data: "{}" }));
        });
      }
      close() {}
    }
    Object.defineProperty(window, "EventSource", { value: PortfolioStream });
  });
  let alertGap = 170;
  await page.route("**/api/hpm/v1/positions", (route) => route.fulfill({
    json: {
      base_currency: "USDC",
      positions: Array.from({ length: 1200 }, (_, i) => {
        const gap = i === 600 ? alertGap : 90;
        return {
          position_id: `deposit-${i}`,
          label: `Deposit ${i}`,
          dual_valuation: {
            mark_outcome: "valued",
            unwind_outcome: "valued",
            onchain_mark_base: String((1000 + i) * 10000),
            swap_realizable_base: String((1000 + i) * (10000 - gap)),
            inefficiency_gap_bps: gap,
          },
        };
      }),
    },
  }));
  await openPortfolio(page, "/fleet");
  const chart = page.locator("canvas.fleet-gap-canvas");
  const read = await chart.evaluateHandle(async (canvas: HTMLCanvasElement) => {
    await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    const ctx = canvas.getContext("2d")!;
    const arc = ctx.arc.bind(ctx);
    let circles = 0;
    ctx.arc = (...args) => {
      circles++;
      arc(...args);
    };
    return () => ({ circles, image: canvas.toDataURL() });
  });
  const get = () => read.evaluate((snapshot) => snapshot());
  const initial = await get();
  async function move(gap: number) {
    const previous = await get();
    alertGap = gap;
    await page.evaluate(() => window.dispatchEvent(new Event("move-alert")));
    await expect.poll(async () => (await get()).image !== previous.image).toBe(true);
    return get();
  }
  expect((await move(220)).circles).toBe(0);
  expect(await move(170)).toEqual(initial);
  // The old or new alert can overlap the nominal marks. Repaint both bands.
  expect((await move(100)).circles).toBe(1199);
  expect(await move(170)).toEqual({ ...initial, circles: 2398 });
});

test("Fleet selection skips IDs outside the virtual window", async ({ page }) => {
  await installFixtureRoutes(page);
  await page.addInitScript(() => {
    // Reuse one snapshot across SSE refreshes. Pre-normalized rows retain the ID getter.
    const fleetRows = Array.from({ length: 500 }, (_, index) => ({
      get positionId() {
        if (index === 250) performance.mark("middle-id-read");
        return `id-${index}`;
      },
      label: `Position ${index}`, chain: "Base", protocol: "aave_v3", archetype: "lending", strategy: "yield",
      markBase: 1000, exitBase: 1000, markOutcome: "valued", unwindOutcome: "valued",
      principalBase: 1000, yieldBase: 0, incentivesBase: 0, feesBase: 0, debtBase: 0,
      gapBps: 0, accruedYieldBps: 0, healthFactorBps: null, riskBand: "nominal",
      status: "succeeded", reasonCodes: [], exceptionNote: null,
    }));
    const fetch = window.fetch;
    window.fetch = async (...args) => {
      if (args[0] !== "/api/hpm/v1/positions") return fetch(...args);
      const response = new Response();
      response.json = async () => ({ base_currency: "USDC", fleetRows });
      return response;
    };
  });
  await openPortfolio(page, "/fleet");
  const grid = page.getByTestId("fleet-virtual-list");
  const selected = grid.getByRole("row", { selected: true });
  // Warm up keyboard focus before measuring a selection-only update.
  await expect(selected).toHaveAttribute("aria-rowindex", "2");
  await grid.press("ArrowDown");
  await expect(selected).toHaveAttribute("aria-rowindex", "3");
  const reads = () => page.evaluate(() => performance.getEntriesByName("middle-id-read").length);
  expect(await reads()).toBeGreaterThan(0);
  await page.evaluate(() => performance.clearMarks("middle-id-read"));
  await grid.press("ArrowDown");
  await expect(selected).toHaveAttribute("aria-rowindex", "4");
  expect(await reads()).toBe(0);
});

test("Fleet omits covered diamonds while preserving the outline and every position", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 800 });
  await installFixtureRoutes(page);
  await page.addInitScript(() => {
    // Count the last draw only. The provisional width may also have rendered.
    const beginPath = CanvasRenderingContext2D.prototype.beginPath;
    CanvasRenderingContext2D.prototype.beginPath = function () {
      if (this.canvas.classList.contains("fleet-gap-canvas")) performance.clearMarks("fleet-diamond");
      beginPath.call(this);
    };
    const closePath = CanvasRenderingContext2D.prototype.closePath;
    CanvasRenderingContext2D.prototype.closePath = function () {
      if (this.canvas.classList.contains("fleet-gap-canvas")) performance.mark("fleet-diamond");
      closePath.call(this);
    };
  });
  let count = 1200;
  await page.route("**/api/hpm/v1/positions", (route) => route.fulfill({
    json: {
      base_currency: "USDC",
      positions: Array.from({ length: count + 2 }, (_, i) => {
        // Two fixed endpoints, then 12 horizontal rows of closely spaced diamonds.
        const mark = i === 0 ? 1000 : i === 1 ? 90000 : 10000 + (i - 2) % 1200;
        const gap = i === 0 ? 280 : 260 + i % 12;
        return {
          position_id: `deposit-${i}`,
          label: `Deposit ${i}`,
          dual_valuation: {
            mark_outcome: "valued",
            unwind_outcome: "valued",
            onchain_mark_base: String(mark * 10000),
            swap_realizable_base: String(mark * (10000 - gap)),
            inefficiency_gap_bps: gap,
          },
        };
      }),
    },
  }));
  const plot = async () => {
    await openPortfolio(page, "/fleet");
    return page.locator("canvas.fleet-gap-canvas").evaluate(async (canvas: HTMLCanvasElement) => {
      await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      return {
        pixels: canvas.toDataURL(),
        diamonds: performance.getEntriesByName("fleet-diamond").length,
      };
    });
  };
  const reference = await plot();
  expect(reference.diamonds).toBeGreaterThanOrEqual(count);
  // Repeat the same cluster above the threshold. Each interior mark can now
  // be omitted even if its centre is distinct from all retained neighbours.
  count *= 2;
  const dense = await plot();
  expect(dense.pixels).toBe(reference.pixels);
  expect(dense.diamonds).toBeLessThan(count);
  await expect(page.getByTestId("fleet-gapmap-legend")).toContainText("2,402");
  const grid = page.getByTestId("fleet-virtual-list");
  await grid.press("End");
  await expect(grid.getByRole("row", { selected: true })).toHaveAttribute("aria-rowindex", "2403");
});

test("Fleet shares coincident circles without losing pixels or individual positions", async ({ page }) => {
  await installFixtureRoutes(page);
  await page.addInitScript(() => {
    const arc = CanvasRenderingContext2D.prototype.arc;
    CanvasRenderingContext2D.prototype.arc = function (...args) {
      if (this.canvas.classList.contains("fleet-gap-canvas")) performance.mark("fleet-circle");
      arc.apply(this, args);
    };
  });
  let count = 256;
  await page.route("**/api/hpm/v1/positions", (route) => route.fulfill({
    json: {
      base_currency: "USDC",
      positions: Array.from({ length: count }, (_, i) => ({
        position_id: `deposit-${i}`,
        label: `Deposit ${i}`,
        dual_valuation: {
          mark_outcome: "valued",
          unwind_outcome: "valued",
          onchain_mark_base: String((1000 + i % 64) * 10000),
          swap_realizable_base: String((1000 + i % 64) * 9997),
          inefficiency_gap_bps: 3,
        },
      })),
    },
  }));
  const plot = async () => {
    await openPortfolio(page, "/fleet");
    return page.locator("canvas.fleet-gap-canvas").evaluate(async (canvas: HTMLCanvasElement) => {
      await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      return {
        pixels: canvas.toDataURL(),
        arcs: performance.getEntriesByName("fleet-circle").length,
      };
    });
  };
  // Repeat the same 64 distinct circles above and below the dense-band threshold.
  const reference = await plot();
  expect(reference.arcs).toBeGreaterThanOrEqual(count);
  count = 4096;
  const dense = await plot();
  expect(dense.pixels).toBe(reference.pixels);
  expect(dense.arcs).toBeGreaterThanOrEqual(64);
  expect(dense.arcs).toBeLessThan(count);
  await expect(page.getByTestId("fleet-gapmap-legend")).toContainText("4,096");
  const grid = page.getByTestId("fleet-virtual-list");
  await grid.press("End");
  await expect(grid.getByRole("row", { selected: true })).toHaveAttribute("aria-rowindex", "4097");
});

test("Fleet preserves the position ID through sorting, filtering and keyboard jumps", async ({ page }) => {
  await installFixtureRoutes(page, { positionsKind: "fleet" });
  await openPortfolio(page, "/fleet");

  const grid = page.getByTestId("fleet-virtual-list");
  const filter = page.getByTestId("fleet-search-input");
  const selected = grid.getByRole("row", { selected: true });
  const locate = page.getByRole("button", { name: /locate position in the ledger/i }).first();
  await filter.fill("no matching position");
  await expect(grid).not.toHaveAttribute("aria-activedescendant", /.+/);

  await locate.press("Enter");
  await expect(grid).toBeFocused();
  await expect(filter).toHaveValue("");
  await expect(selected).toBeInViewport();
  const chosen = await selected.getAttribute("id");
  expect(chosen).toBeTruthy();
  if (!chosen) throw new Error("The focused grid must identify its selected row");

  await grid.getByRole("button", { name: "Position" }).click();
  await expect(grid).toHaveAttribute("aria-activedescendant", chosen);
  await filter.fill("no matching position");
  await expect(grid).not.toHaveAttribute("aria-activedescendant", /.+/);
  await filter.clear();
  await expect(selected).toHaveAttribute("id", chosen);

  await grid.press("End");
  await expect(selected).toHaveAttribute("aria-rowindex", "521");
  const last = await selected.getAttribute("id");
  expect(last).not.toBe(chosen);
  if (!last) throw new Error("The end key must mount its target row");
  await expect(grid).toHaveAttribute("aria-activedescendant", last);
  await expect(selected).toBeInViewport();

  // Keep the virtual focus target mounted even when scrolling away and remeasuring.
  await grid.evaluate(element => { element.scrollTop = 0; });
  await expect(grid.locator('[data-index="0"]')).toBeInViewport();
  const scrollHeight = () => grid.evaluate(element => element.scrollHeight);
  const desktopHeight = await scrollHeight();
  await page.setViewportSize({ width: 390, height: 844 });
  await expect.poll(scrollHeight).toBeGreaterThan(desktopHeight * 2);
  await expect(selected).toHaveAttribute("id", last);
  await expect(grid).toHaveAttribute("aria-activedescendant", last);
  await expect(grid).toBeFocused();
  await page.setViewportSize({ width: 1440, height: 900 });
  await expect.poll(scrollHeight).toBe(desktopHeight);
  await expect(selected).toHaveAttribute("id", last);
});

test.describe("Touch portfolio controls", () => {
  test.use({ hasTouch: true, viewport: { width: 390, height: 844 } });

  test("Fleet picks a plotted position and opens the exact ledger row on touch screens", async ({ page }) => {
    await installFixtureRoutes(page);
    await openPortfolio(page, "/fleet");

    const plottedAave = page.locator('[data-position-id="lending.aave_v3_wsteth"]');
    await plottedAave.tap();
    const selection = page.getByTestId("fleet-selected-point");
    await expect(selection).toContainText("Aave v3 Base");
    await selection.getByRole("button", { name: "Show selected row" }).tap();
    const grid = page.getByTestId("fleet-virtual-list");
    await expect(grid).toBeFocused();
    await expect(grid.getByRole("row", { selected: true })).toContainText("Aave v3 Base");
  });
});

test("Fleet and Strata keep an unavailable exit unknown and exclude explanatory leaves from owned counts", async ({ page }) => {
  await installFixtureRoutes(page);
  const fixture = buildStrataPositionsFixture();
  const portfolio = fixture.portfolio as { positions: Record<string, unknown>[] };
  const position = portfolio.positions.find((node) => node.position_id === "lending.aave_v3_wsteth");
  if (!position) throw new Error("The fixture must include the Aave position");
  position.children = [{
    ...structuredClone(position),
    position_id: "strata.explanatory_leaf",
    label: "Explanation only",
    is_look_through_only: true,
    children: [],
  }];
  Object.assign(position.dual_valuation as Record<string, unknown>, {
    swap_realizable_base: null,
    unwind_outcome: "no_executable_route",
    inefficiency_gap_bps: 900,
  });
  position.risk_flags = [];
  position.health_factor_bps = null;
  await page.route("**/api/hpm/v1/positions", (route) => route.fulfill({ json: fixture }));

  await openPortfolio(page, "/fleet");
  await expect(page.getByTestId("fleet-unvalued")).toContainText("Owned positions with missing valuations · 1");
  await expect(page.getByTestId("fleet-fig-realizable")).toContainText("unpriced");
  await expect(page.getByTestId("fleet-row-count")).toHaveText(/^2\b/);
  const grid = page.getByTestId("fleet-virtual-list");
  const missing = grid.getByRole("row").filter({ hasText: "Aave v3 Base" });
  await expect(missing).toContainText(/exit unavailable/i);
  await expect(missing).toContainText("Unassessed");
  await expect(missing).not.toContainText("900");
  await expect(grid.getByText("Explanation only")).toHaveCount(0);
  await expect(page.getByText("Positions plotted · 1", { exact: true })).toBeVisible();
  await page.getByTestId("fleet-search-input").fill("gap>0");
  await expect(missing).toHaveCount(0);

  await openPortfolio(page, "/positions");
  await expect(page.getByTestId("strata-total-exit")).toContainText("unpriced");
  await expect(page.getByTestId("strata-total-mark")).not.toContainText("unpriced");
  await expect(page.getByRole("treegrid").getByText("Explanation only")).toBeVisible();
});

test("Strata releases the virtualized tree after switching to direct rows", async ({ page }) => {
  await installFixtureRoutes(page);
  await page.addInitScript(() => {
    class Stream extends EventTarget {
      constructor() {
        super();
        window.addEventListener("positions-replaced", () => {
          this.dispatchEvent(new MessageEvent("portfolio.updated", { data: "{}" }));
        });
      }
      close() {}
    }
    Object.defineProperty(window, "EventSource", { value: Stream });

    let version = 0;
    let probe: WeakRef<object> | undefined;
    Object.defineProperty(window, "hasOldPosition", { value: () => !!probe?.deref() });
    const original = window.fetch;
    window.fetch = async (...args) => {
      if (args[0] !== "/api/hpm/v1/positions") return original(...args);
      const response = new Response();
      response.json = async () => {
        version += 1;
        const count = version === 1 || version === 4 ? 200 : 2;
        // The adapter passes pre-normalized nodes through by identity.
        const positions = Array.from({ length: count }, (_, index) => ({
          positionId: `claim-${index}`, label: `Snapshot ${version} claim ${index}`,
          chain: "Base", protocol: "aave_v3", layerDepth: 0, layerKind: "lending",
          isLookThroughOnly: false, receiptAsset: "USDC", receiptQty: "100", baseCurrency: "USDC",
          markBase: "100", exitBase: "100", markOutcome: "valued", unwindOutcome: "valued",
          principalBase: "100", yieldBase: "0", incentivesBase: "0", feesBase: "0", debtBase: "0",
          gapBps: 0, healthFactorBps: null, riskFlags: [], provenance: { block: "1" }, children: [],
        }));
        if (version === 1) probe = new WeakRef(positions[100]!);
        return { base_currency: "USDC", positions };
      };
      return response;
    };
  });

  await openPortfolio(page, "/positions");
  const grid = page.getByTestId("strata-treegrid");
  const oldPosition = async () => {
    await page.requestGC();
    return page.evaluate(() => (window as unknown as { hasOldPosition: () => boolean }).hasOldPosition());
  };
  await expect(grid).toHaveAttribute("aria-rowcount", "201");
  expect(await oldPosition()).toBe(true);
  // Allow React to retire its previous render, too.
  for (const version of [2, 3]) {
    await page.evaluate(() => window.dispatchEvent(new Event("positions-replaced")));
    await expect(grid).toContainText(`Snapshot ${version} claim 1`);
    await expect(grid).toHaveAttribute("aria-rowcount", "3");
  }
  await expect.poll(oldPosition).toBe(false);

  await page.evaluate(() => window.dispatchEvent(new Event("positions-replaced")));
  await expect(grid).toHaveAttribute("aria-rowcount", "201");
  await page.getByTestId("strata-select-claim-0").press("End");
  await expect(page.getByTestId("strata-select-claim-199")).toBeFocused();
});

test("Strata reveals the selected layer detail on a phone and falls back to the nearest visible ancestor", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await installFixtureRoutes(page);
  await openPortfolio(page, "/positions");

  for (const control of [
    "strata-expand-all",
    "strata-collapse-all",
    "strata-toggle-strata.weth_base",
    "strata-select-strata.weth_base",
  ]) {
    const button = page.getByTestId(control);
    await expect(button).toBeVisible();
    expect(await button.evaluate((element) => element.getBoundingClientRect().height)).toBeGreaterThanOrEqual(36);
  }

  const selectedLeaf = page.getByTestId("strata-select-strata.pendle_v4_pt");
  await selectedLeaf.click();
  const claimPath = page.getByRole("navigation", { name: "Selected claim path" });
  await expect(claimPath).toContainText("Owned claim");
  await claimPath.getByTestId("strata-branch-strata.weth_base").click();
  const weth = page.getByTestId("strata-select-strata.weth_base");
  await expect(weth).toBeFocused();
  await expect(weth).toHaveAttribute("aria-pressed", "true");
  await expect(claimPath).toContainText("Look-through exposure");
  await selectedLeaf.click();
  const inspector = page.locator("#strata-layer-inspector");
  await page.getByRole("button", { name: "Inspect selected layer" }).click();
  await expect(inspector).toBeFocused();
  await expect(inspector.getByText(/Pendle v4 PT-mooAeroCLM/).first()).toBeVisible();

  const ancestor = page.getByTestId("strata-select-strata.beefy_clm");
  await page.getByTestId("strata-toggle-strata.beefy_clm").click();
  await expect(selectedLeaf).toHaveCount(0);
  await expect(ancestor).toHaveAttribute("aria-pressed", "true");
  await expect(inspector.getByText(/Beefy CLM ERC-20 Wrapper/).first()).toBeVisible();

  // WAI-ARIA treegrid roving tabIndex: strictly ONE row tab stop in tbody; toggles stay tabindex="-1"
  const treeBody = page.getByTestId("strata-treegrid").locator("tbody");
  await expect(treeBody.locator('[data-testid^="strata-select-"][tabindex="0"]')).toHaveCount(1);
  await expect(treeBody.locator('[data-testid^="strata-toggle-"][tabindex="0"]')).toHaveCount(0);
  await ancestor.focus();
  await ancestor.press("ArrowRight");
  await expect(selectedLeaf).toBeVisible();
  await ancestor.press("ArrowDown");
  await expect(selectedLeaf).toBeFocused();
  await expect(selectedLeaf).toHaveAttribute("tabindex", "0");
  await expect(ancestor).toHaveAttribute("tabindex", "-1");

  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390);
});

test("Positions releases a cached portfolio after switching views and refreshing", async ({ page }) => {
  await installFixtureRoutes(page);
  await page.addInitScript(() => {
    class Stream extends EventTarget {
      constructor() {
        super();
        window.addEventListener("replace-snapshot", () =>
          this.dispatchEvent(new MessageEvent("portfolio.updated", { data: "{}" })));
      }
      close() {}
    }
    Object.defineProperty(window, "EventSource", { value: Stream });

    let version = 0;
    let old: WeakRef<object> | undefined;
    Object.defineProperty(window, "oldSnapshotAlive", { value: () => Boolean(old?.deref()) });
    const fetch = window.fetch;
    window.fetch = async (...args) => {
      if (args[0] !== "/api/hpm/v1/positions") return fetch(...args);
      const response = new Response();
      response.json = async () => {
        version += 1;
        // Keep the ledger and tree virtualized on each version. The adapter
        // passes these normalized nodes through by identity.
        const positions = Array.from({ length: 200 }, (_, index) => ({
          positionId: `claim-${index}`, label: `Version ${version} position ${index}`,
          chain: "Base", protocol: "aave_v3", layerDepth: 0, layerKind: "lending",
          isLookThroughOnly: false, receiptAsset: "USDC", receiptQty: "100", baseCurrency: "USDC",
          markBase: "100", exitBase: "100", markOutcome: "valued", unwindOutcome: "valued",
          principalBase: "100", yieldBase: "0", incentivesBase: "0", feesBase: "0", debtBase: "0",
          gapBps: 0, healthFactorBps: null, riskFlags: [], provenance: { block: "1" }, children: [],
        }));
        if (version === 1) old = new WeakRef(positions[100]!);
        return { base_currency: "USDC", positions };
      };
      return response;
    };
  });

  await openPortfolio(page, "/fleet");
  await expect(page.getByTestId("fleet-virtual-list")).toContainText("Version 1 position 0");
  await page.locator('nav[aria-label="Primary workstation views"] a[href="/positions"]').first().click();
  const grid = page.getByTestId("strata-treegrid");
  await expect(grid).toContainText("Version 1 position 0");
  const oldSnapshotAlive = async () => {
    await page.requestGC();
    return page.evaluate(() => (window as unknown as { oldSnapshotAlive: () => boolean }).oldSnapshotAlive());
  };
  expect(await oldSnapshotAlive()).toBe(true);
  // A second commit lets React retire its alternate tree.
  for (const version of [2, 3]) {
    await page.evaluate(() => window.dispatchEvent(new Event("replace-snapshot")));
    await expect(grid).toContainText(`Version ${version} position 0`);
  }
  await expect.poll(oldSnapshotAlive).toBe(false);
  await page.getByTestId("strata-select-claim-0").press("End");
  await expect(page.getByTestId("strata-select-claim-199")).toBeFocused();
});

test("Fleet exposes readable values and sorting in the compact ledger", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 756 });
  await installFixtureRoutes(page, { positionsKind: "fleet" });
  await openPortfolio(page, "/fleet");

  const grid = page.getByTestId("fleet-virtual-list");
  const order = page.getByTestId("fleet-mobile-sort-dir");
  await expect(grid.getByRole("row", { selected: true })).toContainText("Realizable exit (USDC)");
  await page.getByRole("combobox", { name: "Sort by" }).selectOption("markBase");
  await expect(order).toHaveAttribute("aria-pressed", "false");
  await expect(order).toContainText(/Descending/i);
  await order.click();
  await expect(order).toHaveAttribute("aria-pressed", "true");
  await expect(order).toContainText(/Ascending/i);
  expect(await grid.evaluate((element) => element.scrollWidth)).toBe(await grid.evaluate((element) => element.clientWidth));
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
});

test("touch Strata rows grow around multiline descriptions and valuations", async ({ browser, baseURL }) => {
  const page = await browser.newPage({ baseURL, hasTouch: true, viewport: { width: 375, height: 812 } });
  try {
    await installFixtureRoutes(page, { positionsKind: "strata" });
    await page.goto("/strata");
    await expect(page.getByTestId("strata-treegrid")).toBeVisible();
    const overflow = await page.locator(".viz-strata-row").evaluateAll(rows =>
      rows.filter(row => row.scrollHeight > row.clientHeight + 1).map(row => row.getAttribute("data-testid")));
    expect(overflow).toEqual([]);
  } finally {
    await page.close();
  }
});

test("Fleet updates values in place during inspection and releases rank after 800ms", async ({ page }) => {
  await page.clock.install();
  await page.addInitScript(() => {
    class TestStream extends EventTarget {
      constructor() {
        super();
        window.addEventListener("price-update", () => {
          this.dispatchEvent(new MessageEvent("portfolio.updated", { data: "{}" }));
        });
      }
      close() {}
    }
    Object.defineProperty(window, "EventSource", { value: TestStream });
  });
  await installFixtureRoutes(page, { positionsKind: "strata" });
  const updated = buildStrataPositionsFixture();
  const positions = (updated.portfolio as { positions: { dual_valuation: Record<string, unknown> }[] }).positions;
  Object.assign(positions[1]!.dual_valuation, { swap_realizable_base: "70000000000", onchain_mark_base: "70100000000" });
  await openPortfolio(page, "/fleet");
  const ledger = page.getByTestId("fleet-virtual-list");
  const first = ledger.getByRole("row").nth(1);
  await expect(first).toContainText("Pendle");
  await ledger.focus();
  await ledger.press("End");
  await page.route("**/api/hpm/v1/positions", route => route.fulfill({ json: updated }));
  await page.evaluate(() => window.dispatchEvent(new Event("price-update")));
  await expect(page.getByTestId("fleet-pending-moves")).toContainText("2 moves pending");
  await expect(first).toContainText("Pendle");
  await expect(ledger.locator('[aria-selected="true"]')).toContainText("70,000.00");
  await page.mouse.move(1, 1);
  await page.getByTestId("fleet-search-input").focus();
  await page.clock.fastForward(850);
  await expect(first).toContainText("Aave");
  await expect(first).toHaveAttribute("aria-selected", "true");
});

test("SSE disconnect evicts warm nav cache and reconnects automatically with backoff", async ({ page }) => {
  await page.clock.install();
  await page.addInitScript(() => {
    const instances: Array<{
      onopen: (() => void) | null;
      onerror: (() => void) | null;
      closed: boolean;
    }> = [];
    class ControllableStream extends EventTarget {
      onopen: (() => void) | null = null;
      onerror: (() => void) | null = null;
      closed = false;
      constructor() {
        super();
        instances.push(this);
        queueMicrotask(() => {
          if (!this.closed) this.onopen?.();
        });
      }
      close() {
        this.closed = true;
      }
    }
    Object.defineProperty(window, "EventSource", { value: ControllableStream });
    Object.defineProperty(window, "__sseInstances", { value: instances });
    Object.defineProperty(window, "__dropSse", {
      value: () => {
        const latest = instances[instances.length - 1];
        latest?.onerror?.();
      },
    });
  });

  await installFixtureRoutes(page, { positionsKind: "strata" });
  let positionsRequests = 0;
  let currentPositions = buildStrataPositionsFixture();
  await page.route("**/api/hpm/v1/positions", (route) => {
    positionsRequests += 1;
    return route.fulfill({ json: currentPositions });
  });

  await openPortfolio(page, "/fleet");
  await expect(page.getByTestId("fleet-virtual-list")).toBeVisible();
  const afterColdLoad = positionsRequests;
  expect(afterColdLoad).toBe(1);

  // Healthy SSE: client nav /fleet -> /positions reuses warm cache (0 extra hits).
  await page.locator('nav[aria-label="Primary workstation views"] a[href="/positions"]').first().click();
  await expect(page).toHaveURL(/\/positions$/);
  await expect(page.getByTestId("strata-treegrid")).toBeVisible();
  expect(positionsRequests).toBe(afterColdLoad);

  // Drop SSE while updating backend portfolio -> navigating back to /fleet MUST bypass cache & fetch fresh.
  const fresh = buildStrataPositionsFixture();
  const positions = (fresh.portfolio as { positions: { dual_valuation: Record<string, unknown> }[] }).positions;
  Object.assign(positions[1]!.dual_valuation, {
    swap_realizable_base: "88000000000",
    onchain_mark_base: "88100000000",
  });
  currentPositions = fresh;
  await page.evaluate(() => (window as unknown as { __dropSse: () => void }).__dropSse());

  await page.locator('nav[aria-label="Primary workstation views"] a[href="/fleet"]').first().click();
  await expect(page).toHaveURL(/\/fleet$/);
  await expect(page.getByTestId("fleet-virtual-list")).toContainText("88,000.00");
  expect(positionsRequests).toBeGreaterThan(afterColdLoad);

  // After 1s backoff, EventSource reconnects automatically.
  await page.clock.fastForward(1050);
  await expect.poll(() =>
    page.evaluate(() => (window as unknown as { __sseInstances: unknown[] }).__sseInstances.length),
  ).toBeGreaterThanOrEqual(2);
});

test("Browser Back to /fleet preserves newer SSE-updated portfolio over restored SSR props", async ({ page }) => {
  await page.addInitScript(() => {
    class LiveTestStream extends EventTarget {
      onopen: (() => void) | null = null;
      constructor() {
        super();
        queueMicrotask(() => this.onopen?.());
        window.addEventListener("push-portfolio-v2", () => {
          this.dispatchEvent(new MessageEvent("portfolio.updated", { data: "{}" }));
        });
      }
      close() {}
    }
    Object.defineProperty(window, "EventSource", { value: LiveTestStream });
  });

  await installFixtureRoutes(page, { positionsKind: "strata" });
  const v2 = buildStrataPositionsFixture();
  const v2Positions = (v2.portfolio as { positions: { dual_valuation: Record<string, unknown> }[] }).positions;
  Object.assign(v2Positions[1]!.dual_valuation, {
    swap_realizable_base: "91000000000",
    onchain_mark_base: "91100000000",
  });
  let currentPositions = buildStrataPositionsFixture();
  await page.route("**/api/hpm/v1/positions", (route) => route.fulfill({ json: currentPositions }));

  // 1. Load /fleet with v1
  await openPortfolio(page, "/fleet");
  await expect(page.getByTestId("fleet-virtual-list")).toContainText("Pendle");

  // 2. Navigate to /positions and receive v2 via SSE
  await page.locator('nav[aria-label="Primary workstation views"] a[href="/positions"]').first().click();
  await expect(page).toHaveURL(/\/positions$/);
  await expect(page.getByTestId("strata-treegrid")).toBeVisible();

  currentPositions = v2;
  await page.evaluate(() => window.dispatchEvent(new Event("push-portfolio-v2")));
  await expect(page.getByTestId("strata-treegrid")).toContainText("91,000.00");

  // 3. Browser Back to /fleet must keep v2 and NEVER regress to v1
  await page.goBack();
  await expect(page).toHaveURL(/\/fleet$/);
  await expect(page.getByTestId("fleet-virtual-list")).toContainText("91,000.00");
});
