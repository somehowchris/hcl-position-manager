import { expect, test, type Route } from "@playwright/test";
import {
  buildFleetPositionsFixture,
  buildHistoricalAnalyzeFixture,
  buildReviewLatestFixture,
  buildStrataPositionsFixture,
  FROZEN_ISO,
  HISTORY_FIXTURE_ADDRESS,
  installFixtureRoutes,
} from "./fixtures/scenarios";

type JsonRecord = Record<string, unknown>;

function buildLargeStrataFixture(targetNodes: number): JsonRecord {
  const base = buildStrataPositionsFixture();
  const portfolio = base.portfolio as { positions: JsonRecord[] };
  const template = structuredClone(portfolio.positions[0]!);
  template.children = [];
  let created = 0;

  const makeNode = (depth: number): JsonRecord => {
    const id = `strata_scale_d${depth}_n${created++}`;
    const node = structuredClone(template);
    node.position_id = id;
    node.label = `L${depth} Vault #${created}`;
    node.layer_depth = depth;
    node.is_look_through_only = depth > 0;
    node.layer_kind = depth === 0 ? "funding_root" : "vault_deposit";
    node.risk_flags = [];
    node.children = [];
    return node;
  };

  const roots: JsonRecord[] = [];
  const rootCount = Math.max(4, Math.ceil(targetNodes / 25));
  for (let r = 0; r < rootCount && created < targetNodes; r += 1) {
    const root = makeNode(0);
    const queue = [root];
    let qi = 0;
    const targetForRoot = Math.min(targetNodes, Math.floor(((r + 1) * targetNodes) / rootCount));
    while (qi < queue.length && created < targetForRoot) {
      const cur = queue[qi++]!;
      const curDepth = Number(cur.layer_depth);
      if (curDepth >= 3) continue;
      for (let c = 0; c < 3 && created < targetForRoot; c += 1) {
        const child = makeNode(curDepth + 1);
        (cur.children as JsonRecord[]).push(child);
        queue.push(child);
      }
    }
    roots.push(root);
  }
  portfolio.positions = roots;
  return base;
}

function buildLargeHistoryFixture(checkpointCount: number, lotCount: number): JsonRecord {
  const base = buildHistoricalAnalyzeFixture();
  const exp = base.export as JsonRecord;
  const srcSeries = exp.series as JsonRecord[];
  const startTs = Number(srcSeries[0]!.timestamp_unix_secs);
  const stepSecs = 3600 * 6;
  const series: JsonRecord[] = [];
  for (let i = 0; i < checkpointCount; i += 1) {
    const cp = structuredClone(srcSeries[i % srcSeries.length]!);
    cp.timestamp_unix_secs = startTs + i * stepSecs;
    cp.block_number = 54_000_000 + i * 500;
    cp.completeness = i === Math.floor(checkpointCount / 2) ? "unpriced" : "complete";
    if (cp.completeness === "unpriced") {
      cp.onchain_mark_base_raw = null;
      cp.swap_realizable_base_raw = null;
      cp.inefficiency_gap_bps = null;
      cp.cumulative_twr_bps = null;
    } else {
      const mark = 50_000 + i * 10;
      const bps = 25 + (i % 120);
      cp.onchain_mark_base_raw = String(mark * 1_000_000);
      cp.swap_realizable_base_raw = String(Math.round(mark * (1 - bps / 10_000)) * 1_000_000);
      cp.inefficiency_gap_bps = bps;
      cp.cumulative_twr_bps = i * 2;
      cp.external_cashflow_base_raw = i === 100 ? "5000000000" : "0";
    }
    series.push(cp);
  }
  exp.series = series;
  exp.from_unix_secs = series[0]!.timestamp_unix_secs;
  exp.to_unix_secs = series[series.length - 1]!.timestamp_unix_secs;

  const srcLots = (base.lots as JsonRecord[]) ?? [];
  const lotTemplate = srcLots[0] ?? {
    lot_id: "lot_0",
    acquired_unix_secs: startTs,
    asset: "USDC",
    protocol: "aave_v3",
    qty: "1000.00",
    cost_basis_base_raw: "1000000000",
    realized_pnl_base_raw: "10000000",
    unrealized_pnl_base_raw: "25000000",
  };
  const lots: JsonRecord[] = [];
  for (let i = 0; i < lotCount; i += 1) {
    const lot = structuredClone(lotTemplate);
    lot.lot_id = i + 1;
    lots.push(lot);
  }
  base.lots = lots;
  return base;
}

test("Strata virtualizes large trees with one shared pattern defs block and preserves keyboard End", async ({ page }) => {
  await installFixtureRoutes(page);
  const large = buildLargeStrataFixture(220);
  await page.route("**/api/hpm/v1/positions", (route) => route.fulfill({ json: large }));

  await page.goto("/positions", { waitUntil: "domcontentloaded" });
  await page.locator('[data-app-ready="true"]').waitFor();
  const grid = page.getByTestId("strata-treegrid");
  await expect(grid).toBeVisible();

  const counts = await page.evaluate(() => ({
    mountedRows: document.querySelectorAll('[data-testid="strata-treegrid"] tbody tr[role="row"]').length,
    patternCount: document.querySelectorAll("svg pattern").length,
  }));
  expect(counts.mountedRows).toBeLessThan(60);
  expect(counts.patternCount).toBe(10);

  const firstSelect = grid.locator('[data-testid^="strata-select-"][tabindex="0"]');
  await firstSelect.focus();
  await firstSelect.press("End");
  await expect(grid.locator('[data-testid^="strata-select-"][tabindex="0"]')).toHaveCount(1);
  await expect(grid.locator('tbody tr[role="row"][aria-selected="true"]')).toHaveAttribute("aria-rowindex", "221");

  await page.getByTestId("strata-collapse-all").click();
  await expect(grid.locator('tbody tr[role="row"]')).toHaveCount(9);
  await page.getByTestId("strata-expand-all").click();
  const remountedRows = await grid.locator('tbody tr[role="row"]').count();
  expect(remountedRows).toBeLessThan(60);
});

test("Strata keeps offscreen rows virtualized when one branch collapses", async ({ page }) => {
  await installFixtureRoutes(page);
  const tree = buildLargeStrataFixture(100); // Four branches of 25 rows each.
  await page.route("**/api/hpm/v1/positions", (route) => route.fulfill({ json: tree }));
  await page.goto("/positions");

  const grid = page.getByTestId("strata-treegrid");
  const root = grid.getByTestId("strata-select-strata_scale_d0_n0");
  const selected = grid.locator('tbody tr[aria-selected="true"]');
  await expect(grid).toHaveAttribute("aria-rowcount", "101");
  await root.press("ArrowLeft");

  // The grid still exposes all 76 logical rows and the header to assistive technology.
  await expect(grid).toHaveAttribute("aria-rowcount", "77");
  expect(await grid.locator('tbody tr[role="row"]').count()).toBeLessThan(60);
  await expect(root).toBeFocused();
  await root.press("End");
  await expect(selected).toHaveAttribute("aria-rowindex", "77");
  await expect(selected.locator('[aria-pressed="true"]')).toBeFocused();
  await page.keyboard.press("Home");
  await expect(root).toBeFocused();
  await root.press("ArrowRight");
  await expect(grid).toHaveAttribute("aria-rowcount", "101");
  await expect(root).toBeFocused();
});

test("Strata can load bounded offscreen rows for printing and browser search", async ({ page }) => {
  await installFixtureRoutes(page);
  const tree = buildLargeStrataFixture(100);
  await page.route("**/api/hpm/v1/positions", (route) => route.fulfill({ json: tree }));
  await page.goto("/positions");

  const grid = page.getByTestId("strata-treegrid");
  const rows = grid.locator('tbody tr[role="row"]');
  const findAll = page.getByTestId("strata-find-all");
  const root = grid.getByTestId("strata-select-strata_scale_d0_n0");
  await root.press("ArrowLeft");
  await expect(grid).toHaveAttribute("aria-rowcount", "77");

  // Print must include all the logical rows synchronously, then restore windowing.
  const printCount = () => grid.evaluate((el) => {
    window.dispatchEvent(new Event("beforeprint"));
    const count = el.querySelectorAll('tbody tr[role="row"]').length;
    window.dispatchEvent(new Event("afterprint"));
    return count;
  });
  expect(await printCount()).toBe(76);
  await expect.poll(() => rows.count()).toBeLessThan(60);
  await findAll.check();
  await expect(rows).toHaveCount(76);
  await expect(grid.getByText("L3 Vault #100", { exact: true })).toHaveCount(1);

  // The search preference never turns off virtualization above the original bound.
  await root.press("ArrowRight");
  await expect(grid).toHaveAttribute("aria-rowcount", "101");
  await expect(findAll).toHaveCount(0);
  expect(await printCount()).toBeLessThan(60);
  await root.press("ArrowLeft");
  await expect(findAll).toBeChecked();
  await expect(rows).toHaveCount(76);
  await findAll.uncheck();
  await expect.poll(() => rows.count()).toBeLessThan(60);
});

test("Strata drops a removed row's measured height on a same-size portfolio refresh", async ({ page }) => {
  await page.addInitScript(() => {
    class PortfolioStream extends EventTarget {
      constructor() {
        super();
        window.addEventListener("refresh-positions", () => {
          this.dispatchEvent(new MessageEvent("portfolio.updated", { data: "{}" }));
        });
      }
      close() {}
    }
    Object.defineProperty(window, "EventSource", { value: PortfolioStream });
  });
  await installFixtureRoutes(page);
  const large = buildLargeStrataFixture(220);
  const { positions } = large.portfolio as { positions: JsonRecord[] };
  const extra = { ...positions[0], position_id: "tall", children: [] };
  positions.unshift(extra);
  await page.route("**/api/hpm/v1/positions", (route) => route.fulfill({ json: large }));
  await page.goto("/positions");
  const grid = page.getByTestId("strata-treegrid");
  const height = () => grid.evaluate((el) => el.getBoundingClientRect().height);
  const first = grid.getByTestId("strata-select-tall");
  await expect(first).toBeVisible();
  const initialHeight = await height();
  await page.addStyleTag({ content: '[data-testid="strata-row-tall"] { height: 600px }' });
  await expect.poll(height).toBeGreaterThan(initialHeight + 400);

  // Move the tall row outside the mounted window so DOM measurement cannot correct a stale key.
  await first.press("End");
  const selected = grid.locator('tbody tr[aria-selected="true"]');
  await expect(selected).toHaveAttribute("aria-rowindex", "222");
  await expect(first).toHaveCount(0);
  const tallHeight = await height();
  positions.shift();
  positions.push({ ...extra, position_id: "replacement" });
  await page.evaluate(() => window.dispatchEvent(new Event("refresh-positions")));
  await expect(selected).toHaveAttribute("aria-rowindex", "221");
  await expect.poll(height).toBeLessThan(tallHeight - 400);
  await expect(selected.locator('[aria-pressed="true"]')).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expect(grid.getByTestId("strata-select-replacement")).toBeFocused();
});

test("Review horizon renders pre-rasterized WebP without inline SVG ellipses", async ({ page }) => {
  await page.clock.setFixedTime(new Date(FROZEN_ISO));
  await installFixtureRoutes(page);
  await page.goto("/", { waitUntil: "domcontentloaded" });
  await page.locator('[data-app-ready="true"]').waitFor();

  const horizon = page.getByTestId("review-horizon");
  await expect(horizon).toBeVisible();
  expect(await horizon.locator("svg, ellipse").count()).toBe(0);
  const bg = await horizon.evaluate((el) => getComputedStyle(el, "::before").backgroundImage);
  expect(bg).toContain("/art/review-contour-field.webp");
});

test("History uses a single hit rect, batched gap strip, and virtualized lots for dense series", async ({ page }) => {
  await installFixtureRoutes(page);
  const dense = buildLargeHistoryFixture(250, 160);
  const exp = dense.export as JsonRecord;
  const fromDate = new Date(Number(exp.from_unix_secs) * 1000).toISOString().slice(0, 10);
  const toDate = new Date(Number(exp.to_unix_secs) * 1000).toISOString().slice(0, 10);
  await page.route("**/api/hpm/v1/analyze", (route) => route.fulfill({ json: dense }));

  await page.goto("/analytics/history", { waitUntil: "domcontentloaded" });
  await page.locator('[data-app-ready="true"]').waitFor();
  await page.getByTestId("history-address-input").fill(HISTORY_FIXTURE_ADDRESS);
  await page.locator("#history-from").fill(fromDate);
  await page.locator("#history-to").fill(toDate);
  await page.getByTestId("history-run-btn").click();

  const nav = page.getByTestId("history-nav-svg");
  await expect(nav).toBeVisible();

  const counts = await page.evaluate(() => ({
    hitTargets: document.querySelectorAll(".viz-timeline-hit").length,
    navSvgElements: document.querySelectorAll('[data-testid="history-nav-svg"] *').length,
    gapStripElements: document.querySelectorAll('[data-testid="history-gap-strip-svg"] *').length,
    lotRows: document.querySelectorAll(".history-lots-table tbody tr").length,
  }));
  expect(counts.hitTargets).toBe(1);
  expect(counts.navSvgElements).toBeLessThan(80);
  expect(counts.gapStripElements).toBeLessThan(60);
  expect(counts.lotRows).toBeLessThan(60);

  const box = await nav.boundingBox();
  if (!box) throw new Error("History chart requires a bounding box");
  const pinSummary = page.getByTestId("history-pin-summary");
  const beforePin = await pinSummary.innerText();
  await page.mouse.move(box.x + 80, box.y + box.height * 0.45);
  await page.mouse.click(box.x + 80, box.y + box.height * 0.45);
  await expect(pinSummary).not.toHaveText(beforePin);
});

for (const route of ["/rails", "/positions"] as const) {
  test(`${route} catches up after a burst and keeps updating under sustained SSE traffic`, async ({ page }) => {
    const rails = route === "/rails";
    const topics = rails ? ["plan.created", "simulation.completed"] : ["portfolio.updated"];
    function snapshot(label: string, planId?: string) {
      const json = rails ? buildReviewLatestFixture("clean") : buildStrataPositionsFixture();
      if (rails) {
        const plan = json.plan as { plan_id: string; dag: { nodes: JsonRecord[] } };
        if (planId) plan.plan_id = planId;
        plan.dag.nodes[2]!.label = label;
      } else {
        const portfolio = json.portfolio as { positions: JsonRecord[] };
        portfolio.positions[1]!.label = label;
      }
      return json;
    }

    await page.clock.install({ time: new Date(FROZEN_ISO) });
    await page.addInitScript((topics) => {
      class BurstStream extends EventTarget {
        constructor() {
          super();
          window.addEventListener("burst", () => {
            for (const topic of topics) this.dispatchEvent(new MessageEvent(topic, { data: "{}" }));
          });
        }
        close() {}
      }
      Object.defineProperty(window, "EventSource", { value: BurstStream });
    }, topics);
    await installFixtureRoutes(page);
    await page.goto(route, { waitUntil: "domcontentloaded" });
    const content = rails ? page.locator("#rail-selected-step") : page.getByTestId("strata-treegrid");
    await expect(content).toContainText(rails ? "Across v3" : "Aave v3");
    const zoom = page.getByTestId("rail-zoom-readout");
    if (rails) {
      await page.getByTestId("rail-reset-view").click();
      await expect(zoom).toHaveText("100%");
    }
    await page.clock.pauseAt(new Date(Date.parse(FROZEN_ISO) + 60_000));

    const reads: Route[] = [];
    const path = rails ? "review/latest" : "positions";
    await page.route(`**/api/hpm/v1/${path}`, (read) => { reads.push(read); });
    async function sendFrames(count: number, interval: number) {
      for (let i = 0; i < count; i++) {
        await page.evaluate(() => window.dispatchEvent(new Event("burst")));
        await page.clock.runFor(interval);
      }
    }
    async function finish(count: number, label: string, planId?: string) {
      await expect.poll(() => reads.length).toBe(count);
      await reads[count - 1]!.fulfill({ json: snapshot(label, planId) });
      await expect(content).toContainText(label);
    }

    const aborted = page.waitForEvent("requestfailed", (request) =>
      request.url().endsWith(`/api/hpm/v1/${path}`),
    );
    await sendFrames(24, 20);
    await aborted;
    await expect(content).toContainText(rails ? "Across v3" : "Aave v3");
    await page.clock.runFor(100);
    await finish(2, "After burst");

    // At 10 Hz the stream outpaces the API. Let a live read finish while
    // newer events are queued, then require a read started after the last one.
    await sendFrames(13, 100);
    await finish(4, "During stream");
    await page.clock.runFor(20);
    await finish(5, "Caught up");
    await page.clock.runFor(1000);
    expect(reads).toHaveLength(5);
    if (rails) {
      // A snapshot of the same plan must not reset a user's camera. A
      // different plan should still get its initial fit, even at equal size.
      await expect(zoom).toHaveText("100%");
      await sendFrames(1, 100);
      await finish(6, "Different plan", "0x" + "a".repeat(64));
      await page.clock.runFor(100);
      await expect(zoom).not.toHaveText("100%");
    }

    // Navigate with a GET still in flight. Only the portfolio request
    // belongs to the cache and can serve the next view.
    const next = reads.length;
    await sendFrames(1, 100);
    await expect.poll(() => reads.length).toBe(next + 1);
    const pending = reads[next]!;
    const cancelled = rails
      ? page.waitForEvent("requestfailed", (request) => request === pending.request())
      : null;
    await page.clock.resume();
    await page.locator('nav[aria-label="Primary workstation views"] a[href="/fleet"]').first().click();
    await expect(page).toHaveURL(/\/fleet$/);
    if (cancelled) {
      await cancelled;
    } else {
      await pending.fulfill({ json: snapshot("Shared portfolio") });
      await expect(page.getByTestId("fleet-virtual-list")).toContainText("Shared portfolio");
    }
    expect(reads).toHaveLength(next + 1);
  });
}

test("Fleet replaces a stalled read on stream resync and shares the replacement with Positions", async ({ page }) => {
  await page.addInitScript(() => {
    class FleetStream extends EventTarget {
      constructor() {
        super();
        for (const topic of ["portfolio.updated", "stream.resync_required"]) {
          window.addEventListener(topic, () => {
            this.dispatchEvent(new MessageEvent(topic, { data: "{}" }));
          });
        }
      }
      close() {}
    }
    Object.defineProperty(window, "EventSource", { value: FleetStream });
  });
  await installFixtureRoutes(page, { positionsKind: "strata" });
  await page.goto("/fleet", { waitUntil: "domcontentloaded" });
  const grid = page.getByTestId("fleet-virtual-list");
  await expect(grid).toContainText("Aave v3");

  const reads: Route[] = [];
  await page.route("**/api/hpm/v1/positions", (route) => { reads.push(route); });
  await page.evaluate(() => window.dispatchEvent(new Event("portfolio.updated")));
  await expect.poll(() => reads.length).toBe(1);
  const cancelled = page.waitForEvent("requestfailed", (request) => request === reads[0]!.request());
  await page.evaluate(() => window.dispatchEvent(new Event("stream.resync_required")));
  await cancelled;
  await expect.poll(() => reads.length).toBe(2);
  await expect(grid).toContainText("Aave v3");

  // The resync invalidated only the first generation. Navigation can still
  // reuse this second live read while it is in flight.
  await page.locator('nav[aria-label="Primary workstation views"] a[href="/positions"]').first().click();
  await expect(page).toHaveURL(/\/positions$/);
  const json = buildStrataPositionsFixture();
  (json.portfolio as { positions: JsonRecord[] }).positions[1]!.label = "After resync";
  await reads[1]!.fulfill({ json });
  await expect(page.getByTestId("strata-treegrid")).toContainText("After resync");
  expect(reads).toHaveLength(2);
});

test("Fleet uses canvas scatter for dense portfolios and coalesces rapid SSE bursts", async ({ page }) => {
  await page.addInitScript(() => {
    class BurstStream extends EventTarget {
      constructor() {
        super();
        (window as unknown as { __burstStream?: EventTarget }).__burstStream = this;
      }
      close() {}
    }
    Object.defineProperty(window, "EventSource", { value: BurstStream });
  });

  const fleet = buildFleetPositionsFixture();
  let fetchCount = 0;
  await installFixtureRoutes(page, { positionsKind: "fleet" });
  await page.route("**/api/hpm/v1/positions", async (route) => {
    fetchCount += 1;
    await new Promise((r) => setTimeout(r, 50));
    await route.fulfill({ json: fleet });
  });

  await page.goto("/fleet", { waitUntil: "domcontentloaded" });
  await page.locator('[data-app-ready="true"]').waitFor();
  await expect(page.getByTestId("fleet-virtual-list")).toBeVisible();

  const plotStats = await page.evaluate(() => {
    const canvas = document.querySelector<HTMLCanvasElement>("canvas.fleet-gap-canvas");
    let hasColoredPixel = false;
    if (canvas && canvas.width > 0 && canvas.height > 0) {
      const ctx = canvas.getContext("2d");
      const data = ctx?.getImageData(0, 0, canvas.width, canvas.height).data;
      if (data) {
        for (let i = 0; i < data.length; i += 4) {
          const r = data[i]!;
          const g = data[i + 1]!;
          const b = data[i + 2]!;
          const a = data[i + 3]!;
          if (a > 0 && (r > 10 || g > 10 || b > 10)) {
            hasColoredPixel = true;
            break;
          }
        }
      }
    }
    return {
      hasCanvas: document.querySelectorAll("canvas.fleet-gap-canvas").length === 1,
      hasColoredPixel,
      svgElements: document.querySelectorAll(".fleet-gap-plot *").length,
    };
  });
  expect(plotStats.hasCanvas).toBe(true);
  expect(plotStats.hasColoredPixel).toBe(true);
  expect(plotStats.svgElements).toBeLessThan(100);

  const fetchesBeforeBurst = fetchCount;
  await page.evaluate(async () => {
    const stream = (window as unknown as { __burstStream?: EventTarget }).__burstStream;
    for (let i = 0; i < 10; i += 1) {
      stream?.dispatchEvent(new MessageEvent("portfolio.updated", { data: JSON.stringify({ seq: i + 1 }) }));
      await new Promise((r) => setTimeout(r, 45));
    }
    await new Promise((r) => setTimeout(r, 500));
  });

  const burstFetches = fetchCount - fetchesBeforeBurst;
  expect(burstFetches).toBeGreaterThanOrEqual(1);
  expect(burstFetches).toBeLessThanOrEqual(2);
});

test("Fleet query edits release pinned SSE ranks even when the same rows still match", async ({ page }) => {
  await page.addInitScript(() => {
    class PortfolioStream extends EventTarget {
      constructor() {
        super();
        window.addEventListener("update-fleet", () => {
          this.dispatchEvent(new MessageEvent("portfolio.updated", { data: "{}" }));
        });
      }
      close() {}
    }
    Object.defineProperty(window, "EventSource", { value: PortfolioStream });
  });
  await installFixtureRoutes(page, { positionsKind: "strata" });
  await page.goto("/fleet", { waitUntil: "domcontentloaded" });
  await page.locator('[data-app-ready="true"]').waitFor();

  const search = page.getByTestId("fleet-search-input");
  const grid = page.getByTestId("fleet-virtual-list");
  const first = grid.getByRole("row").nth(1);
  await search.fill("chain:bas");
  await expect(first).toContainText("Pendle");
  await grid.press("End");
  await expect(grid.getByRole("row", { selected: true })).toContainText("Aave");

  const updated = buildStrataPositionsFixture();
  const { positions } = updated.portfolio as { positions: { dual_valuation: JsonRecord }[] };
  Object.assign(positions[1]!.dual_valuation, {
    swap_realizable_base: "70000000000",
    onchain_mark_base: "70100000000",
  });
  await page.route("**/api/hpm/v1/positions", (route) => route.fulfill({ json: updated }));
  await page.evaluate(() => window.dispatchEvent(new Event("update-fleet")));
  await expect(page.getByTestId("fleet-pending-moves")).toContainText("2 moves pending");
  await expect(first).toContainText("Pendle");
  await expect(grid.getByRole("row", { selected: true })).toContainText("70,000.00");

  await search.fill("chain:base");
  await expect(page.getByTestId("fleet-pending-moves")).toHaveCount(0);
  await expect(first).toContainText("Aave");
  await expect(first).toHaveAttribute("aria-selected", "true");
  await search.fill("protocol:pendle");
  await expect(first).toContainText("Pendle");
  await grid.getByRole("button", { name: "Position" }).click();
  await search.clear();
  await expect(first).toContainText("Pendle");
  await expect(grid.getByRole("row", { selected: true })).toContainText("Aave");
});

test("History virtualized lots measure multi-line rows on narrow screens and re-measure on resize", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await installFixtureRoutes(page);
  const dense = buildLargeHistoryFixture(120, 160);
  const exp = dense.export as JsonRecord;
  const fromDate = new Date(Number(exp.from_unix_secs) * 1000).toISOString().slice(0, 10);
  const toDate = new Date(Number(exp.to_unix_secs) * 1000).toISOString().slice(0, 10);
  await page.route("**/api/hpm/v1/analyze", (route) => route.fulfill({ json: dense }));

  await page.goto("/analytics/history", { waitUntil: "domcontentloaded" });
  await page.locator('[data-app-ready="true"]').waitFor();
  await page.getByTestId("history-address-input").fill(HISTORY_FIXTURE_ADDRESS);
  await page.locator("#history-from").fill(fromDate);
  await page.locator("#history-to").fill(toDate);
  await page.getByTestId("history-run-btn").click();

  const panel = page.locator("#history-panel-lots");
  await expect(panel).toBeVisible();
  await expect(panel.locator("tbody tr[data-index]").first()).toBeVisible();

  const compactMetrics = await page.evaluate(() => {
    const scroller = document.getElementById("history-panel-lots")!;
    const firstRow = scroller.querySelector<HTMLElement>("tbody tr[data-index]")!;
    return {
      rowHeight: firstRow.getBoundingClientRect().height,
      scrollHeight: scroller.scrollHeight,
      mountedDataRows: scroller.querySelectorAll("tbody tr[data-index]").length,
    };
  });
  // Narrow `@container history (max-width: 42rem)` stacks each lot into a multi-line grid (>100px),
  // so total measured virtual scrollHeight must far exceed the fixed desktop 44px * 160 = 7,040px.
  expect(compactMetrics.rowHeight).toBeGreaterThan(100);
  expect(compactMetrics.scrollHeight).toBeGreaterThan(160 * 100);
  expect(compactMetrics.mountedDataRows).toBeLessThan(60);

  await panel.evaluate((el) => {
    el.scrollTop = el.scrollHeight;
  });
  await expect(panel).toContainText("LOT-160");

  await page.setViewportSize({ width: 1280, height: 900 });
  await expect
    .poll(async () => {
      return panel.evaluate((el) => el.scrollHeight);
    })
    .toBeLessThan(160 * 80);
});

test("Strata virtualizer matches 48px coarse-pointer row height at >=48rem", async ({ browser }) => {
  const context = await browser.newContext({
    hasTouch: true,
    viewport: { width: 1024, height: 900 },
  });
  const page = await context.newPage();
  try {
    await installFixtureRoutes(page);
    const large = buildLargeStrataFixture(220);
    await page.route("**/api/hpm/v1/positions", (route) => route.fulfill({ json: large }));

    await page.goto("/positions", { waitUntil: "domcontentloaded" });
    await page.locator('[data-app-ready="true"]').waitFor();
    const grid = page.getByTestId("strata-treegrid");
    await expect(grid).toBeVisible();

    const metrics = await page.evaluate(() => {
      const scroller = document.querySelector<HTMLElement>(".strata-claim-scroll")!;
      const firstRow = scroller.querySelector<HTMLElement>('tbody tr[role="row"][data-index]')!;
      return {
        isCoarse: window.matchMedia("(pointer: coarse)").matches,
        rowHeight: firstRow.getBoundingClientRect().height,
        scrollHeight: scroller.scrollHeight,
      };
    });
    expect(metrics.isCoarse).toBe(true);
    expect(metrics.rowHeight).toBeGreaterThanOrEqual(48);
    // 220 rows * 48px = 10,560px (plus thead/tfoot), well above the fine-pointer 40px * 220 = 8,800px.
    expect(metrics.scrollHeight).toBeGreaterThanOrEqual(220 * 48);

    const scrollHeight = () => page.locator(".strata-claim-scroll").evaluate((el) => el.scrollHeight);
    await page.setViewportSize({ width: 390, height: 844 });
    await expect.poll(scrollHeight).toBeGreaterThan(220 * 100);
    await page.setViewportSize({ width: 1024, height: 900 });
    await expect.poll(scrollHeight).toBeLessThan(220 * 80);

    const firstSelect = grid.locator('[data-testid^="strata-select-"][tabindex="0"]');
    await firstSelect.focus();
    await firstSelect.press("End");
    await expect(grid.locator('tbody tr[role="row"][aria-selected="true"]')).toHaveAttribute(
      "aria-rowindex",
      "221",
    );
  } finally {
    await context.close();
  }
});

test("Review clock stays fail-closed until timed sync and expires certificates that elapsed during load", async ({
  page,
}) => {
  await page.clock.install({ time: new Date(FROZEN_ISO) });
  await installFixtureRoutes(page);
  await page.route("**/api/hpm/v1/review/latest", async (route) => {
    await page.clock.fastForward(4_500);
    await route.fulfill({ json: buildReviewLatestFixture("expiring", { ttlRemainingSecs: 4 }) });
  });

  await page.goto("/", { waitUntil: "domcontentloaded" });
  await page.locator('[data-app-ready="true"]').waitFor();
  await expect(page.getByRole("heading", { level: 1 })).toContainText(/expired/i);
  await expect(page.getByTestId("sign-execute-btn")).toBeDisabled();
  await expect(page.getByTestId("download-unsigned-btn")).toBeDisabled();
});
