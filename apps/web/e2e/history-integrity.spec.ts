import { spawn } from "node:child_process";
import fs from "node:fs";
import http, { type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import path from "node:path";
import { expect, test, type Browser, type BrowserContext, type Page } from "@playwright/test";
import { ANALYZE_MAX_WAIT_MS, ANALYZE_PROXY_DEADLINE_MS } from "../src/lib/api/analyzeWait";
import {
  buildHistoricalAnalyzeFixture,
  buildStrataPositionsFixture,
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

/** What `hpm-api` answers after 30 s while the analysis goes on without the request. */
const STILL_RUNNING = {
  status: 504,
  headers: { "X-HPM-Analyze-Job": "running" },
  json: { code: "HPM-E6002", title: "Request Timed Out", detail: "request exceeded configured timeout of 30s" },
};

test("The waiting limits fit the API's request timeout, its job limits and the ingress", () => {
  const source = (file: string) => fs.readFileSync(path.resolve(__dirname, "../../..", file), "utf8");
  const number = (text: string, pattern: RegExp) => Number(pattern.exec(text)?.[1] ?? Number.NaN);
  const request = number(
    source("crates/hpm-api/src/config.rs"),
    /DEFAULT_REQUEST_TIMEOUT_SECS: u64 = (\d+);/,
  ) * 1_000;
  const ingress = number(source("infra/k8s/base/08-ingress.yaml"), /proxy-read-timeout: "(\d+)"/) * 1_000;
  // Room for the answer itself, so that a slow reply is not cut off either.
  expect(ANALYZE_PROXY_DEADLINE_MS).toBeGreaterThanOrEqual(request + 5_000);
  expect(ANALYZE_PROXY_DEADLINE_MS).toBeLessThan(ingress);

  const jobs = source("crates/hpm-api/src/analyze_jobs.rs");
  const hardLimit = number(jobs, /hard_limit: Duration::from_hours\((\d+)\)/) * 3_600_000;
  expect(ANALYZE_MAX_WAIT_MS + request).toBeLessThan(hardLimit);
  // The texts about ending the wait promise these two minutes.
  expect(jobs).toContain("idle_limit: Duration::from_mins(2)");
  expect(jobs).toContain("result_ttl: Duration::from_mins(2)");
});

test("History waits for an analysis that outlives its request", async ({ page }) => {
  await installFixtureRoutes(page);
  await openHistory(page);
  const asked: unknown[] = [];
  let finish = () => {};
  const finished = new Promise<void>((resolve) => { finish = resolve; });
  await page.route(ANALYZE, async (route) => {
    asked.push(route.request().postDataJSON());
    if (asked.length < 3) return route.fulfill(STILL_RUNNING);
    await finished;
    await route.fallback();
  });
  await page.getByTestId("history-run-btn").click();

  const wait = page.getByTestId("history-wait");
  await expect(wait).toBeVisible();
  await expect(page.getByTestId("backend-offline-state")).toHaveCount(0);
  await expect(wait.getByRole("status")).toContainText("still running");
  // The clock must not be read out every second.
  const clock = wait.getByRole("timer");
  await expect(clock).toHaveText("0:03");
  await expect(wait.getByRole("status").getByRole("timer")).toHaveCount(0);
  await expect.poll(() => asked.length).toBe(3);
  finish();
  await expect(page.getByTestId("history-query-summary")).toBeVisible();
  await expect(wait).toHaveCount(0);
  await expect(page.getByTestId("history-export-json")).toBeEnabled();
  expect(asked).toEqual([asked[0], asked[0], asked[0]]);
});

test("History never repeats an answer that does not name a running analysis", async ({ page }) => {
  await installFixtureRoutes(page);
  await openHistory(page);
  const problem = (status: number, code: string, headers = {}) =>
    ({ status, headers, json: { code, title: `Problem ${code}`, detail: "From the API." } });
  const cases = [
    { ...STILL_RUNNING, headers: {} },
    problem(504, "HPM-E6002", { "X-HPM-Analyze-Job": "ended" }),
    problem(400, "HPM-E3013", { "X-HPM-Analyze-Job": "running" }),
    problem(401, "HPM-SESSION-REQUIRED"),
    problem(403, "HPM-E5010"),
    problem(422, "HPM-E6002"),
    problem(500, "HPM-E8001"),
    problem(502, "HPM-E8001"),
    problem(503, "HPM-E6002"),
  ];
  for (const answer of cases) {
    let asked = 0;
    await page.route(ANALYZE, async (route) => {
      asked += 1;
      // Long enough for the page to have waited for an analysis.
      await new Promise((resolve) => setTimeout(resolve, 1_100));
      await route.fulfill(answer);
    });
    await page.getByTestId("history-run-btn").click();
    await expect(page.getByTestId("backend-offline-state")).toBeVisible();
    await expect(page.getByTestId("history-run-btn")).toBeEnabled();
    expect(asked, `${answer.status} ${answer.json.code}`).toBe(1);
    await page.unroute(ANALYZE);
  }
});

test("History survives a lost connection and reports an API that stays away", async ({ page }) => {
  await installFixtureRoutes(page);
  await openHistory(page);
  let asked = 0;
  let back = true;
  await page.route(ANALYZE, async (route) => {
    asked += 1;
    if (asked === 1) await new Promise((resolve) => setTimeout(resolve, 1_100));
    return asked > 1 && back ? route.fallback() : route.abort("connectionreset");
  });
  await runAnalysis(page);
  expect(asked).toBe(2);

  asked = 0;
  back = false;
  await page.getByTestId("history-edit-query-btn").click();
  await page.getByTestId("history-run-btn").click();
  await expect(page.getByTestId("backend-offline-state")).toContainText("History service unavailable");
  expect(asked).toBe(3);
});

test("Cancel and query changes end the wait, and a late answer never replaces a newer one", async ({ page }) => {
  await installFixtureRoutes(page);
  await openHistory(page);
  const held: (() => void)[] = [];
  const asked: unknown[] = [];
  await page.route(ANALYZE, async (route) => {
    const body = route.request().postDataJSON();
    asked.push(body);
    if (asked.length < 3) await new Promise<void>((resolve) => { held.push(resolve); });
    const json = buildHistoricalAnalyzeFixture(body);
    (json.export as Record<string, unknown>).cost_basis_method = body.cost_basis_method;
    await route.fulfill({ json }).catch(() => undefined);
  });
  const run = page.getByTestId("history-run-btn");
  const stopped = page.getByTestId("history-wait-stopped");

  await run.focus();
  await page.keyboard.press("Enter");
  const cancel = page.getByTestId("history-cancel-btn");
  await expect(cancel).toBeVisible();
  await page.keyboard.press("Tab");
  await expect(cancel).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(stopped).toContainText("two minutes");
  await expect(page.getByTestId("history-wait")).toHaveCount(0);
  await expect(run).toBeFocused();

  await run.click();
  await expect(stopped).toHaveCount(0);
  await expect.poll(() => asked.length).toBe(2);
  await page.locator("#history-cost-basis").selectOption("weighted_average");
  await expect(stopped).toBeVisible();
  await runAnalysis(page);
  const loaded = page.locator(".history-loaded-scope").first();
  await expect(loaded).toContainText("Weighted average");
  for (const release of held) release();
  await page.waitForTimeout(300);
  await expect(loaded).toContainText("Weighted average");
  expect(asked).toHaveLength(3);
});

test("History stops waiting just before the API would end the analysis", async ({ page }) => {
  await page.clock.install();
  await installFixtureRoutes(page);
  await openHistory(page);
  let asked = 0;
  await page.route(ANALYZE, async (route) => {
    asked += 1;
    await page.clock.fastForward(30 * 60_000);
    await route.fulfill(STILL_RUNNING);
  });
  await page.getByTestId("history-run-btn").click();
  await expect(page.getByTestId("backend-offline-state")).toContainText("No result after an hour");
  expect(asked).toBe(2);
});

/** Playwright's routes use no connections, so only a real `next start` shows what the tabs hold. */
class LiveApi {
  /** Event streams open at the API, over all tabs. */
  readonly streams = new Set<ServerResponse>();
  readonly analyses: { finish: () => void }[] = [];
  positions = buildStrataPositionsFixture();

  setPositionValue(units: number) {
    this.positions = buildStrataPositionsFixture();
    const { positions } = this.positions.portfolio as { positions: { dual_valuation: Record<string, unknown> }[] };
    Object.assign(positions[1]!.dual_valuation, {
      swap_realizable_base: `${units}000000`,
      onchain_mark_base: `${units + 100}000000`,
    });
  }

  handle: http.RequestListener = (req, res) => {
    const route = `${req.method} ${req.url?.split("?")[0]}`;
    if (route === "GET /v1/events") {
      this.streams.add(res);
      res.on("close", () => this.streams.delete(res));
      res.writeHead(200, { "Content-Type": "text/event-stream" }).write(": open\n\n");
    } else if (route === "GET /v1/positions") {
      res.end(JSON.stringify(this.positions));
    } else if (route === "POST /v1/analyze") {
      let body = "";
      req.on("data", (chunk) => { body += chunk; }).on("end", () => {
        this.analyses.push({ finish: () => res.end(JSON.stringify(buildHistoricalAnalyzeFixture(JSON.parse(body)))) });
      });
    } else {
      req.resume();
      res.writeHead(404).end();
    }
  };
}

async function withLiveApi(browser: Browser, run: (context: BrowserContext, api: LiveApi) => Promise<void>) {
  const api = new LiveApi();
  const upstream = http.createServer(api.handle);
  const listen = (server: http.Server) => new Promise<number>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port));
  });
  const probe = http.createServer();
  const port = await listen(probe);
  await new Promise((resolve) => probe.close(resolve));
  const origin = `http://127.0.0.1:${port}`;
  const web = spawn(process.execPath, ["node_modules/next/dist/bin/next", "start", "-H", "127.0.0.1", "-p", String(port)], {
    cwd: path.resolve(__dirname, ".."),
    stdio: "ignore",
    env: {
      ...process.env,
      HPM_API_INTERNAL_URL: `http://127.0.0.1:${await listen(upstream)}`,
      HPM_ALLOWED_ORIGINS: origin,
      HPM_SESSION_TOKEN: "e2e-root-token-0123456789abcdef0123456789abcdef",
      HPM_SESSION_COOKIE_SECRET: "e2e-cookie-secret-0123456789abcdef0123456789abcdef",
    },
  });
  // One context: its tabs share the browser's six connections.
  const context = await browser.newContext({ baseURL: origin });
  try {
    await expect.poll(() => fetch(`${origin}/fleet`).then((res) => res.ok, () => false), { timeout: 20_000 }).toBe(true);
    await run(context, api);
  } finally {
    await context.close();
    web.kill();
    upstream.closeAllConnections();
    upstream.close();
  }
}

const setHidden = (page: Page, hidden: boolean) => page.evaluate((value) => {
  Object.defineProperty(document, "hidden", { configurable: true, get: () => value });
  document.dispatchEvent(new Event("visibilitychange"));
}, hidden);

async function startWaiting(page: Page) {
  await page.getByTestId("history-run-btn").click();
  await expect(page.getByTestId("history-wait")).toBeVisible();
}

test("Hidden tabs that wait for an analysis hold no event stream, so other tabs still load", async ({ browser }) => {
  await withLiveApi(browser, async (context, api) => {
    const waiting: Page[] = [];
    for (let i = 0; i < 3; i += 1) {
      const tab = await context.newPage();
      await openHistory(tab);
      await startWaiting(tab);
      await setHidden(tab, true);
      waiting.push(tab);
    }
    // Three analyses and three streams would be all six connections.
    const other = await context.newPage();
    await other.goto("/fleet", { waitUntil: "domcontentloaded", timeout: 12_000 });
    await expect(other.getByTestId("fleet-virtual-list")).toContainText("Pendle");
    await expect.poll(() => api.streams.size).toBe(1);

    // Shown again, a tab has its stream back while it still waits.
    await setHidden(waiting[0]!, false);
    await expect.poll(() => api.streams.size).toBe(2);
    await expect(waiting[0]!.getByTestId("sse-mode-label")).toHaveText("Live stream");
    await expect(waiting[0]!.getByTestId("history-wait")).toBeVisible();

    // With a result to export, even a hidden tab has its stream back.
    api.analyses[1]!.finish();
    await expect(waiting[1]!.getByTestId("history-query-summary")).toBeVisible();
    await expect.poll(() => api.streams.size).toBe(3);
    await expect(waiting[1]!.getByTestId("sse-mode-label")).toHaveText("Live stream");
    expect(api.analyses).toHaveLength(3);
  });
});

for (const end of ["shown again", "finished while hidden"] as const) {
  test(`A portfolio update missed by a hidden waiting tab is not lost (${end})`, async ({ browser }) => {
    await withLiveApi(browser, async (context, api) => {
      const page = await context.newPage();
      const visit = (href: string) =>
        page.locator(`nav[aria-label="Primary workstation views"] a[href="${href}"]`).first().click();
      const ledger = page.getByTestId("fleet-virtual-list");
      api.setPositionValue(91_000);
      await page.goto("/fleet");
      await expect(ledger).toContainText("91,000.00"); // Fills the navigation cache.
      await visit("/analytics/history");
      await expect(page.getByTestId("history-address-input")).toHaveAttribute("data-hydrated", "true");
      await page.getByTestId("history-address-input").fill(HISTORY_FIXTURE_ADDRESS);
      await fillHistoryFixtureDates(page);
      await startWaiting(page);

      await setHidden(page, true);
      await expect.poll(() => api.streams.size).toBe(0);
      api.setPositionValue(92_000); // No stream is there to tell this tab.
      if (end === "finished while hidden") {
        api.analyses[0]!.finish();
        await expect(page.getByTestId("history-query-summary")).toBeVisible();
        await expect.poll(() => api.streams.size).toBe(1);
      }
      await setHidden(page, false);
      await visit("/fleet");
      await expect(ledger).toContainText("92,000.00");

      // The stream that came back delivers the next update.
      await expect.poll(() => api.streams.size).toBe(1);
      api.setPositionValue(93_000);
      for (const stream of api.streams) stream.write('id: 2\nevent: portfolio.updated\ndata: {"seq":2}\n\n');
      await expect(ledger).toContainText("93,000.00");
      expect(api.analyses).toHaveLength(1);
    });
  });
}
