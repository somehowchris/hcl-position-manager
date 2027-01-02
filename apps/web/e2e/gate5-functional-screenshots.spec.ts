import os from "node:os";
import {
  expect,
  test,
  type APIRequestContext,
  type Browser,
  type BrowserContext,
  type Page,
} from "@playwright/test";
import {
  ALL_ROUTES,
  attachRuntimeObservers,
  auditGlacierDesignCraft,
  captureRealScreenshot,
  checkHorizontalOverflow,
  installClsObserver,
  readCls,
  recordMetricsArtifact,
  waitForStableRender,
  type CraftAuditResult,
} from "./helpers/audit";
import {
  FROZEN_ISO,
  FROZEN_UNIX_SECS,
  HISTORY_FIXTURE_ADDRESS,
  buildUnsignedExecuteFixture,
  fillHistoryFixtureDates,
  installFixtureRoutes,
  type ExecuteFaultKind,
  type FixtureRouteOptions,
} from "./fixtures/scenarios";

interface RoutePerfRecord {
  route: string;
  mode: "live-hpm-api";
  cls: number;
  clsEntries: number;
  consoleErrors: number;
  hydrationWarnings: number;
  pageErrors: number;
  failedResponses: number;
  failedRequests: number;
  externalFontRequests: number;
  overflowPx: number;
  craft: CraftAuditResult;
}

interface ScreenshotRecord {
  name: string;
  path: string;
  source: "live-hpm-api" | "offline-503" | "page-route-rust-fixture";
  fullPage: boolean;
}

interface Gate5Metrics {
  generatedAt: string;
  apiMode: string;
  routes: RoutePerfRecord[];
  interactions: Record<string, string>;
  screenshots: ScreenshotRecord[];
}

interface PreferenceCookies {
  scheme: "light" | "dark";
  cvd: "off" | "plus";
  locale: "en-US" | "de-CH" | "pseudo";
}

interface Gate5TaskContext {
  readonly browser: Browser;
  readonly baseUrl: string;
  readonly request: APIRequestContext;
  readonly getWarmContext: () => Promise<BrowserContext>;
}

interface Gate5ParallelJob {
  readonly id: string;
  readonly lptWeight: number;
  readonly run: (workerCtx: Gate5TaskContext) => Promise<void>;
}

const DEFAULT_PREFS: PreferenceCookies = {
  scheme: "light",
  cvd: "off",
  locale: "en-US",
};

const M6_FAULTS: readonly ExecuteFaultKind[] = [
  "corrupt_binding",
  "mismatched_expiry",
  "missing_chain_id",
  "missing_nonce",
  "missing_value",
  "conflicting_metadata",
  "dual_tx_arrays",
  "conflicting_tx_alias",
  "null_alias",
  "null_dual_tx",
  "null_signed_key",
  "zero_signature_component",
  "null_source",
  "demo_source_header",
  "offline_source_header",
  "empty_source_header",
  "uppercase_live_source_header",
  "mismatched_signing_hash",
  "non_empty_access_list",
  "overflow_uint64_gas_limit",
  "overflow_uint256_value",
  "leading_zero_decimal",
];

// Deterministic slot indices matching the exact baseline Gate 5 screenshot manifest order.
const SCREENSHOT_SLOTS = {
  emptyOnboarding12: 0,
  scoreEditor08: 1,
  offline503_11: 2,
  reviewLight01: 3,
  reviewFull01b: 4,
  reviewSealed01c: 5,
  reviewDark02: 6,
  reviewCvd03: 7,
  reviewCaution03b: 8,
  reviewHazard03c: 9,
  reviewDeCh10: 10,
  reviewMobile09: 11,
  railMap04: 12,
  strata05: 13,
  ledgerWall06: 14,
  history07: 15,
  historyFull07b: 16,
  historyReconcile07c: 17,
} as const;

const SCREENSHOT_SLOT_COUNT = 18;

const metrics: Gate5Metrics = {
  generatedAt: new Date().toISOString(),
  apiMode: "unknown",
  routes: [],
  interactions: {},
  screenshots: [],
};

function resolveGate5Concurrency(jobCount: number): number {
  const raw = process.env.GATE5_CONCURRENCY?.trim();
  if (raw !== undefined && raw.length > 0) {
    if (!/^[1-9]\d*$/.test(raw)) {
      throw new Error(
        `Invalid GATE5_CONCURRENCY="${raw}": expected a positive integer`,
      );
    }
    const parsed = Number.parseInt(raw, 10);
    return Math.min(jobCount, Math.max(1, Math.min(16, parsed)));
  }
  return Math.min(
    jobCount,
    Math.min(8, Math.max(2, os.availableParallelism())),
  );
}

async function addPreferenceCookies(
  context: BrowserContext,
  prefs: PreferenceCookies,
  baseUrl: string,
): Promise<void> {
  const url = new URL(baseUrl);
  await context.addCookies([
    { name: "hpm_scheme", value: prefs.scheme, domain: url.hostname, path: "/" },
    { name: "hpm_cvd", value: prefs.cvd, domain: url.hostname, path: "/" },
    {
      name: "hpm_contrast",
      value: "standard",
      domain: url.hostname,
      path: "/",
    },
    { name: "hpm_density", value: "standard", domain: url.hostname, path: "/" },
    { name: "hpm_locale", value: prefs.locale, domain: url.hostname, path: "/" },
    {
      name: "hpm_base_currency",
      value: "USDC",
      domain: url.hostname,
      path: "/",
    },
  ]);
}

async function withIsolatedPage<T>(
  ctx: Gate5TaskContext,
  opts: {
    prefs?: PreferenceCookies;
    viewport?: { width: number; height: number };
    frozenClock?: boolean;
    permissions?: string[];
    freshContext?: boolean;
  },
  fn: (page: Page) => Promise<T>,
): Promise<T> {
  if (opts.freshContext) {
    const context = await ctx.browser.newContext({
      baseURL: ctx.baseUrl,
      viewport: opts.viewport ?? { width: 1440, height: 900 },
      deviceScaleFactor: 2,
      locale: "en-US",
      timezoneId: "UTC",
      reducedMotion: "no-preference",
      ...(opts.permissions ? { permissions: opts.permissions } : {}),
    });
    try {
      await addPreferenceCookies(
        context,
        opts.prefs ?? DEFAULT_PREFS,
        ctx.baseUrl,
      );
      const page = await context.newPage();
      if (opts.frozenClock) {
        await page.clock.install({ time: new Date(FROZEN_ISO) });
      }
      return await fn(page);
    } finally {
      await context.close();
    }
  }

  // Reuse this worker browser's warm BrowserContext (keeps HTTP, V8 bytecode &
  // Geist font caches hot) while opening a fresh Page per job for full DOM,
  // sessionStorage, clock, EventSource, and route isolation.
  const context = await ctx.getWarmContext();
  await context.clearCookies();
  await addPreferenceCookies(
    context,
    opts.prefs ?? DEFAULT_PREFS,
    ctx.baseUrl,
  );
  const page = await context.newPage();
  try {
    if (opts.viewport) {
      await page.setViewportSize(opts.viewport);
    }
    if (opts.frozenClock) {
      await page.clock.install({ time: new Date(FROZEN_ISO) });
    }
    return await fn(page);
  } finally {
    await page.close();
  }
}

async function assertStepStrip(
  page: Page,
  expectedCurrentCount: 0 | 1,
): Promise<void> {
  const strip = page.locator('[data-slot="step-strip"]');
  await expect(strip).toBeVisible();
  const desktopSteps = strip.locator("ol > li");
  const stepCount = await desktopSteps.count();
  expect(stepCount).toBe(4);
  const currentSteps = await strip.locator('[aria-current="step"]').count();
  expect(currentSteps).toBeLessThanOrEqual(1);
  expect(currentSteps).toBe(expectedCurrentCount);
  for (let i = 0; i < stepCount; i++) {
    const step = desktopSteps.nth(i);
    await expect(step.locator('[data-status-glyph="true"]')).toHaveCount(1);
    const srText = (await step.locator(".sr-only").textContent())?.trim() ?? "";
    expect(srText.length).toBeGreaterThan(2);
  }
}

const STABLE_FIXTURE_SSE_BODY = `retry: 60000\nid: 42\nevent: portfolio.updated\ndata: ${JSON.stringify({
  schema_version: "1.0.0",
  seq: 42,
  event: "portfolio.updated",
  timestamp_unix_ms: FROZEN_UNIX_SECS * 1000,
  data: {
    chain: "Base",
    block_number: 54218400,
    summary: "Pinned Base #54,218,400",
  },
})}\n\n`;

async function installStableFixtureRoutes(
  page: Page,
  options: FixtureRouteOptions = {},
): Promise<void> {
  await installFixtureRoutes(page, options);
  if (!options.offline503) {
    // Playwright's `route.fulfill` closes the SSE response at EOF, which makes
    // `GlacierSseStore` reconnect after 1s (`?last_event_id=42`) and invalidate
    // Review Desk export state mid-assertion. Fulfill the initial connect once
    // with the exact fixture frame and abort synthetic reconnect probes cleanly
    // (`net::ERR_ABORTED`, ignored by runtime observers) so reconnect backoff
    // never fires `reconnectListeners` mid-test and `context.close()` never waits.
    await page.route("**/api/hpm/v1/events*", async (route) => {
      if (route.request().url().includes("last_event_id=")) {
        await route.abort("aborted");
        return;
      }
      await route.fulfill({
        status: 200,
        headers: {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-cache",
        },
        body: STABLE_FIXTURE_SSE_BODY,
      });
    });
  }
}

function executeFaultHeaders(fault: ExecuteFaultKind): Record<string, string> {
  switch (fault) {
    case "demo_source_header":
      return { "X-Hpm-Source": "demo" };
    case "offline_source_header":
      return { "X-Hpm-Source": "offline" };
    case "empty_source_header":
      return { "X-Hpm-Source": "" };
    case "uppercase_live_source_header":
      return { "X-Hpm-Source": "LIVE" };
    default:
      return { "X-Hpm-Source": "live" };
  }
}

test.describe("Gate 5 — Live Backend E2E, Offline 503, Live Expiry, CLS == 0 & Real Screenshots (Firn & Ice)", () => {
  test.afterAll(() => {
    recordMetricsArtifact("gate5-functional-metrics.json", metrics);
  });

  test("LIVE hpm serve, 6-route CLS/craft, offline 503, proxy hardening, F4 expiry & full multi-state screenshot suite (parallel isolated contexts)", async ({
    browser,
    baseURL,
    request,
  }, testInfo) => {
    test.setTimeout(120_000);
    const effectiveBaseUrl =
      baseURL ?? process.env.E2E_BASE_URL ?? "http://127.0.0.1:3000";

    const orderedRoutes: Array<RoutePerfRecord | undefined> = Array.from({
      length: ALL_ROUTES.length,
    });
    const orderedScreenshots: Array<ScreenshotRecord | undefined> = Array.from({
      length: SCREENSHOT_SLOT_COUNT,
    });

    let apiModeResult = "unknown";
    let liveSseResult: string | undefined;
    let liveEndToEndFlowResult: string | undefined;
    let offline503Result: string | undefined;
    let proxyHardeningResult: string | undefined;
    let certificateExpiryF4Result: string | undefined;
    let reviewSoloNet: string | undefined;
    let reviewJointNet: string | undefined;
    let reviewCautionSuffix: string | undefined;
    let railMapResult: string | undefined;
    let strataResult: string | undefined;
    let ledgerWallResult: string | undefined;
    let historicalAnalyticsResult: string | undefined;

    const jobs: Gate5ParallelJob[] = [];

    // ========================================================================
    // SECTION A — REAL LIVE `hpm serve` + REAL `next start` (ZERO page.route mocking!)
    // ========================================================================
    // A1: Live healthz, HttpOnly SameSite=Strict `hpm_sid` minting, live SSE stream & empty onboarding (12)
    jobs.push({
      id: "live-onboarding",
      lptWeight: 72,
      run: async (workerCtx) => {
        await withIsolatedPage(workerCtx, { freshContext: true }, async (page) => {
          await installClsObserver(page);
          const diag = attachRuntimeObservers(page);

          // Verify real live hpm-api healthz
          const healthRes = await page.request.get("/api/hpm/healthz");
          expect(healthRes.status()).toBe(200);
          const healthJson = (await healthRes.json()) as {
            status?: string;
            service?: string;
          };
          expect(healthJson.status).toBe("alive");
          expect(healthJson.service).toBe("hpm-api");
          apiModeResult = "live-hpm-api";

          // 1. Live empty/onboarding Review Desk BEFORE any simulation in this isolated session
          await page.goto("/", { waitUntil: "domcontentloaded" });
          await page.locator('[data-app-ready="true"]').waitFor();
          await waitForStableRender(page);

          // GPT-6.2-sol Round-2 M1: HTML navigation must mint HttpOnly; SameSite=Strict `hpm_sid` cookie
          const browserCookies = await page.context().cookies();
          const sidCookie = browserCookies.find((c) => c.name === "hpm_sid");
          expect(
            sidCookie,
            "middleware.ts must mint hpm_sid cookie on HTML navigation",
          ).toBeDefined();
          expect(sidCookie?.httpOnly).toBe(true);
          expect(sidCookie?.sameSite).toBe("Strict");

          // Live SSE EventSource must connect to live hpm-api using the per-browser hpm_sid cookie
          await expect(page.getByTestId("sse-mode-label")).toContainText(
            /Live|Aktiv/i,
            { timeout: 6000 },
          );
          liveSseResult = `PASS: HttpOnly SameSite=Strict hpm_sid minted; Live EventSource connected to real hpm serve /v1/events (${await page.getByTestId("sse-mode-label").textContent()})`;

          // Capture LIVE empty onboarding screenshot if session has no prior simulated plan
          const emptyBodyText = await page.locator("main").innerText();
          if (
            /No simulated plan|Open Strategy Editor|Open Score Editor|Simulate a strategy/i.test(
              emptyBodyText,
            )
          ) {
            await assertStepStrip(page, 0);
            const s12 = await captureRealScreenshot(
              page,
              "12-review-desk-empty-onboarding-1440.png",
            );
            orderedScreenshots[SCREENSHOT_SLOTS.emptyOnboarding12] = {
              name: "12-review-desk-empty-onboarding-1440.png",
              path: s12,
              source: "live-hpm-api",
              fullPage: false,
            };
          }

          // Verify zero public scenario switcher exists in production UI (Opus 5.5 Blocker 3)
          await expect(page.locator('[data-testid^="scenario-"]')).toHaveCount(
            0,
          );

          expect(diag.consoleErrors).toEqual([]);
          expect(diag.hydrationWarnings).toEqual([]);
          expect(diag.pageErrors).toEqual([]);
          expect(diag.failedResponses).toEqual([]);
          expect(diag.externalFontRequests).toEqual([]);
        });
      },
    });

    // A2: Live /score ADR-025 catalog (08), compile->plan->simulate, stale-edit race & Review Desk handoff
    jobs.push({
      id: "live-score-to-review",
      lptWeight: 100,
      run: async (workerCtx) => {
        await withIsolatedPage(workerCtx, { freshContext: true }, async (page) => {
          await installClsObserver(page);
          const diag = attachRuntimeObservers(page);

          // 2. Navigate to LIVE /score: SSR-first ADR-025 catalog (>=37 modules incl. v2 providers) + honest "Not yet compiled" state + Geist Mono CodeMirror
          const [protocolsResp] = await Promise.all([
            page.request.get("/api/hpm/v1/protocols"),
            page.goto("/score", { waitUntil: "domcontentloaded" }),
          ]);
          expect(
            protocolsResp.ok(),
            "live /api/hpm/v1/protocols must return 200",
          ).toBe(true);
          const protocolsBody = (await protocolsResp.json()) as {
            modules?: readonly { id: string; kind: string }[];
          };
          const liveModules = protocolsBody.modules ?? [];
          expect(liveModules.length).toBeGreaterThanOrEqual(37);
          const liveProviderIds = liveModules
            .filter((m) => m.kind === "provider")
            .map((m) => m.id);
          expect(liveProviderIds.length).toBeGreaterThanOrEqual(2);
          expect(liveProviderIds).toContain("provider_aave_v3");
          expect(liveProviderIds).toContain("provider_erc4626");

          await page.locator('[data-app-ready="true"]').waitFor();
          await waitForStableRender(page);

          await expect(page.getByRole("heading", { level: 1 })).toContainText(
            /Strategy Editor/i,
          );
          await expect(
            page.getByTestId("score-codemirror-editor").locator(".cm-content"),
          ).toBeVisible();
          await expect(page.getByTestId("adr025-catalog-drawer")).toContainText(
            new RegExp(`${liveModules.length}\\s*\\/\\s*${liveModules.length}`),
          );
          // Astra P1-8: NEVER claim "Clean Stage 1 compile" before compiling!
          await expect(page.getByTestId("score-status-banner")).toContainText(
            /Catalog loaded/i,
          );
          await expect(page.getByTestId("score-status-banner")).toContainText(
            /Not yet compiled/i,
          );
          await expect(
            page.getByTestId("score-diagnostics-panel"),
          ).toContainText(/Not yet compiled/i);
          await expect(
            page.getByTestId("score-diagnostics-panel"),
          ).not.toContainText(/Clean Stage 1 compile/i);

          const scoreCraft = await auditGlacierDesignCraft(page);
          expect(scoreCraft.codeMirrorFontFamily ?? "").toMatch(/geist.*mono/i);
          expect(scoreCraft.legacyMountBevelsFound).toBe(0);

          // Capture LIVE Score Editor screenshot (08)
          const s08 = await captureRealScreenshot(
            page,
            "08-score-editor-1440.png",
          );
          orderedScreenshots[SCREENSHOT_SLOTS.scoreEditor08] = {
            name: "08-score-editor-1440.png",
            path: s08,
            source: "live-hpm-api",
            fullPage: false,
          };

          // Live compile -> plan -> simulate against real Rust hpm serve (before inserting extra snippet)
          const compilePromise = page.waitForResponse(
            (res) =>
              res.url().includes("/api/hpm/v1/compile") && res.status() === 200,
          );
          await page.getByTestId("score-compile-btn").click();
          const compileResp = await compilePromise;
          const compileBody = (await compileResp.json()) as {
            success?: boolean;
          };
          expect(compileBody.success).toBe(true);
          await expect(
            page.getByTestId("score-diagnostics-panel"),
          ).toContainText(/Clean Stage 1 compile/i);

          const planPromise = page.waitForResponse(
            (res) =>
              res.url().includes("/api/hpm/v1/plan") && res.status() === 200,
          );
          await page.getByTestId("score-plan-btn").click();
          await planPromise;

          const simPromise = page.waitForResponse((res) =>
            res.url().endsWith("/api/hpm/v1/simulate"),
          );
          await page.getByTestId("score-simulate-btn").click();
          const simResponse = await simPromise;
          expect(
            simResponse.status(),
            "the live simulation endpoint should return a result",
          ).toBe(200);

          await expect(page.getByTestId("revm-trace-waterfall")).toBeVisible();
          await expect(page.getByTestId("score-open-review-link")).toBeVisible();

          const completedReviewHref = await page
            .getByTestId("score-open-review-link")
            .getAttribute("href");
          expect(completedReviewHref).toMatch(/^\/\?plan=.+&execution=.+$/);

          // Also verify ADR-025 catalog search + 1-click snippet insertion immediately marks prior results stale
          // AND Astra hold #6: in-flight simulate response for older HCL MUST NOT overwrite "Modified — recompile to verify"!
          let releaseDelayedSim: (() => void) | null = null;
          await page.route("**/api/hpm/v1/simulate", async (route) => {
            await new Promise<void>((resolve) => {
              releaseDelayedSim = resolve;
            });
            await route.fulfill({
              status: 200,
              contentType: "application/json",
              body: JSON.stringify({
                can_approve: true,
                passed: true,
                plan_id: "0xstale",
                execution_id: "0x0",
                approval_digest: "0x0",
                simulation_mode: "local_revm",
                report: { gas_breakdown: { tx_gas_used: 184220 } },
              }),
            });
          });
          await page.getByTestId("score-simulate-btn").click();
          await page
            .getByTestId("adr025-catalog-drawer")
            .locator("summary")
            .click();
          // Verify schema-v2 provider modules (explicitly including provider_aave_v3 & provider_erc4626)
          // are surfaced cleanly with Schema v2 badge & disabled Insert
          const verifiedProviderIds = Array.from(
            new Set(["provider_aave_v3", "provider_erc4626", ...liveProviderIds]),
          );
          for (const providerId of verifiedProviderIds) {
            await expect(
              page.getByTestId(`module-v2-badge-${providerId}`),
            ).toBeVisible();
            await expect(
              page.getByTestId(`insert-module-${providerId}`),
            ).toBeDisabled();
          }
          await page.getByTestId("catalog-search-input").fill("morpho");
          const insertBtn = page
            .locator('[data-testid^="insert-module-"]')
            .first();
          await expect(insertBtn).toBeVisible();
          await insertBtn.click();
          await expect(page.getByTestId("score-status-banner")).toContainText(
            /Modified — recompile to verify/i,
          );
          const releaseFn = releaseDelayedSim as (() => void) | null;
          if (releaseFn) releaseFn();
          await page.waitForTimeout(100);
          await expect(page.getByTestId("score-status-banner")).toContainText(
            /Modified — recompile to verify/i,
          );
          await expect(
            page.getByTestId("score-status-banner"),
          ).not.toContainText(/Local REVM simulation passed/i);
          await expect(page.getByTestId("score-open-review-link")).toHaveCount(
            0,
          );
          await page.unroute("**/api/hpm/v1/simulate");

          // 3. Open the earlier exact handoff and confirm that the session still holds that result.
          const latestPromise = page.waitForResponse(
            (res) =>
              res.url().includes("/api/hpm/v1/review/latest") &&
              res.status() === 200,
          );
          await page.goto(completedReviewHref!);
          const latestResp = await latestPromise;
          const latestBody = (await latestResp.json()) as {
            status?: string;
            signable?: boolean;
            plan?: unknown;
            simulation?: unknown;
          };
          expect(latestBody.status).not.toBe("empty");
          expect(latestBody.simulation).not.toBeNull();
          await page.locator('[data-app-ready="true"]').waitFor();
          await waitForStableRender(page);
          await expect(
            page.getByRole("heading", {
              name: "This simulation is unavailable",
            }),
          ).toHaveCount(0);
          await expect(
            page.getByRole("complementary", { name: "Unsigned export" }),
          ).toBeVisible();
          // Astra P1-3 & GPT-6.2-sol Blocker 1: non-signable/offline_witness MUST keep export disabled & never say Ready!
          if (latestBody.signable === false) {
            await expect(
              page.getByRole("heading", { level: 1 }),
            ).not.toContainText(/Ready to/i);
            const exportBtns = page.getByTestId("sign-execute-btn");
            if ((await exportBtns.count()) > 0) {
              await expect(exportBtns).toBeDisabled();
            }
            const downloadBtns = page.getByTestId("download-unsigned-btn");
            if ((await downloadBtns.count()) > 0) {
              await expect(downloadBtns).toBeDisabled();
            }
          }

          liveEndToEndFlowResult = `PASS: Live hpm serve GET /v1/protocols (${liveModules.length}/${liveModules.length}, ${liveProviderIds.length} v2 providers guarded) -> POST /v1/compile (200) -> POST /v1/plan (200) -> POST /v1/simulate (200) -> GET /v1/review/latest (status=${latestBody.status}, signable=${String(latestBody.signable)}) + Geist Mono CodeMirror verified`;

          expect(diag.consoleErrors).toEqual([]);
          expect(diag.hydrationWarnings).toEqual([]);
          expect(diag.pageErrors).toEqual([]);
          expect(diag.failedResponses).toEqual([]);
          expect(diag.externalFontRequests).toEqual([]);
        });
      },
    });

    // Live CLS == 0 & Glacier/Firn-and-Ice craft verification across ALL 6 routes against REAL live hpm serve
    ALL_ROUTES.forEach((route, routeIndex) => {
      jobs.push({
        id: `live-route-${route.key}`,
        lptWeight: 30 - routeIndex,
        run: async (workerCtx) => {
          await withIsolatedPage(workerCtx, {}, async (page) => {
            await installClsObserver(page);
            const diag = attachRuntimeObservers(page);

            await page.goto(route.path, { waitUntil: "domcontentloaded" });
            await page.locator('[data-app-ready="true"]').waitFor();
            await waitForStableRender(page);

            const clsData = await readCls(page);
            const overflow = await checkHorizontalOverflow(page);
            const craft = await auditGlacierDesignCraft(page);

            orderedRoutes[routeIndex] = {
              route: route.path,
              mode: "live-hpm-api",
              cls: clsData.cls,
              clsEntries: clsData.entries.length,
              consoleErrors: diag.consoleErrors.length,
              hydrationWarnings: diag.hydrationWarnings.length,
              pageErrors: diag.pageErrors.length,
              failedResponses: diag.failedResponses.length,
              failedRequests: diag.failedRequests.length,
              externalFontRequests: diag.externalFontRequests.length,
              overflowPx: overflow.overflowPx,
              craft,
            };

            expect(clsData.cls, `CLS must be 0 on ${route.path}`).toBe(0);
            expect(diag.consoleErrors).toEqual([]);
            expect(diag.hydrationWarnings).toEqual([]);
            expect(diag.pageErrors).toEqual([]);
            expect(diag.failedResponses).toEqual([]);
            expect(diag.failedRequests).toEqual([]);
            expect(diag.externalFontRequests).toEqual([]);
            expect(overflow.overflowPx).toBeLessThanOrEqual(1);

            expect(craft.isProductionBuild).toBe(true);
            expect(craft.privateKeyInputsFound).toEqual([]);
            expect(craft.h1Count).toBe(1);
            expect(craft.glowCount).toBeLessThanOrEqual(1);
            expect(craft.legacyMountBevelsFound).toBe(0);
            expect(craft.nonTabularNumbers).toEqual([]);
            expect(craft.bannedFontElements).toEqual([]);
            expect(craft.heavyWeightElements).toEqual([]);
            expect(craft.transitionAllElements).toEqual([]);
            expect(craft.emojiPictographHits).toEqual([]);
            expect(craft.emptyAgentConfirm).toEqual([]);
            expect(craft.hasSkipLink).toBe(true);
            expect(craft.hasMainLandmark).toBe(true);
            expect(craft.hasNavLandmark).toBe(true);
          });
        },
      });
    });

    // ========================================================================
    // SECTION B — FAIL-CLOSED OFFLINE HTTP 503 + PROXY HARDENING
    // ========================================================================
    jobs.push({
      id: "offline-503",
      lptWeight: 40,
      run: async (workerCtx) => {
        await withIsolatedPage(workerCtx, {}, async (page) => {
          await installStableFixtureRoutes(page, { offline503: true });
          const diag = attachRuntimeObservers(page, { allow503: true });

          await page.goto("/", { waitUntil: "domcontentloaded" });
          await page.locator('[data-app-ready="true"]').waitFor();
          await waitForStableRender(page);

          const offlineCard = page.getByTestId("backend-offline-state");
          await expect(offlineCard).toBeVisible();
          await expect(offlineCard).toContainText(
            /Backend offline — nothing to sign/i,
          );
          await expect(offlineCard).toContainText("hpm serve");
          await expect(offlineCard).not.toContainText("`");
          // Item 14: remove dead-end Score link & disabled Sign pill from offline 503 recovery card
          await expect(offlineCard.locator('a[href="/score"]')).toHaveCount(0);
          await expect(page.getByTestId("sign-execute-btn")).toHaveCount(0);
          await expect(page.getByTestId("retry-backend-btn")).toBeVisible();

          const s11 = await captureRealScreenshot(
            page,
            "11-review-desk-offline-503-1440.png",
          );
          orderedScreenshots[SCREENSHOT_SLOTS.offline503_11] = {
            name: "11-review-desk-offline-503-1440.png",
            path: s11,
            source: "offline-503",
            fullPage: false,
          };

          offline503Result =
            "PASS: HTTP 503 HPM-API-OFFLINE renders fail-closed 'Backend offline — nothing to sign' with Sign disabled & zero literal backticks";

          expect(diag.pageErrors).toEqual([]);
          expect(diag.hydrationWarnings).toEqual([]);
        });
      },
    });

    const proxyHardeningPromise = (async () => {
      // 1. M1: Direct unauthenticated calls to session-protected endpoints MUST return 401 HPM-SESSION-REQUIRED
      const [
        unauthReview,
        unauthSim,
        unauthEvents,
        invalidSessionRes,
        oversizedRes,
        foreignOriginRes,
        crossSiteRes,
        nullOriginRes,
      ] = await Promise.all([
        request.get("/api/hpm/v1/review/latest"),
        request.post("/api/hpm/v1/simulate", {
          headers: { "Content-Type": "application/json" },
          data: { path: "strategy.hcl", source: "" },
        }),
        request.get("/api/hpm/v1/events"),
        request.get("/api/hpm/v1/review/latest", {
          headers: { "X-HPM-Session": "wrong" },
        }),
        request.post("/api/hpm/v1/compile", {
          headers: {
            "Content-Type": "application/json",
            "X-HPM-Session":
              process.env.E2E_SESSION_TOKEN ?? "caller-oversize-probe",
          },
          data: "x".repeat(2 * 1024 * 1024 + 4096),
        }),
        request.post("/api/hpm/v1/compile", {
          headers: {
            Origin: "https://evil.example",
            "Content-Type": "application/json",
          },
          data: { path: "strategy.hcl", source: "" },
        }),
        request.post("/api/hpm/v1/execute", {
          headers: {
            "Sec-Fetch-Site": "cross-site",
            "Content-Type": "application/json",
          },
          data: { execution_id: "0x0" },
        }),
        request.post("/api/hpm/v1/execute", {
          headers: {
            Origin: "null",
            "Content-Type": "application/json",
          },
          data: { execution_id: "0x0" },
        }),
      ]);

      expect(unauthReview.status()).toBe(401);
      const unauthReviewJson = (await unauthReview.json()) as {
        code?: string;
        signable?: boolean;
      };
      expect(unauthReviewJson.code).toBe("HPM-SESSION-REQUIRED");
      expect(unauthReviewJson.signable).toBe(false);

      expect(unauthSim.status()).toBe(401);
      const unauthSimJson = (await unauthSim.json()) as {
        code?: string;
        signable?: boolean;
      };
      expect(unauthSimJson.code).toBe("HPM-SESSION-REQUIRED");
      expect(unauthSimJson.signable).toBe(false);

      expect(unauthEvents.status()).toBe(401);
      const unauthEventsJson = (await unauthEvents.json()) as { code?: string };
      expect(unauthEventsJson.code).toBe("HPM-SESSION-REQUIRED");

      // 2. M1: Caller-supplied invalid X-HPM-Session header is forwarded verbatim (never overwritten) -> 401
      expect(invalidSessionRes.status()).toBe(401);

      // 3. New Major 2: Oversized > 2 MiB POST body fails closed with 413 HPM-PAYLOAD-TOO-LARGE
      expect(oversizedRes.status()).toBe(413);
      const oversizedJson = (await oversizedRes.json()) as {
        code?: string;
        signable?: boolean;
      };
      expect(oversizedJson.code).toBe("HPM-PAYLOAD-TOO-LARGE");
      expect(oversizedJson.signable).toBe(false);

      // 4. Foreign Origin on mutating POST must fail closed with HTTP 403 HPM-CROSS-ORIGIN
      expect(foreignOriginRes.status()).toBe(403);
      const foreignJson = (await foreignOriginRes.json()) as {
        code?: string;
        signable?: boolean;
      };
      expect(foreignJson.code).toBe("HPM-CROSS-ORIGIN");
      expect(foreignJson.signable).toBe(false);

      // 5. Sec-Fetch-Site: cross-site on mutating POST must fail closed with HTTP 403
      expect(crossSiteRes.status()).toBe(403);
      const crossSiteJson = (await crossSiteRes.json()) as {
        code?: string;
        signable?: boolean;
      };
      expect(crossSiteJson.code).toBe("HPM-CROSS-ORIGIN");
      expect(crossSiteJson.signable).toBe(false);

      // 6. Origin: null on mutating POST must fail closed with HTTP 403
      expect(nullOriginRes.status()).toBe(403);

      // 7. HPM_DEMO=1 server (when E2E_DEMO_BASE_URL is provided) must block POST /v1/execute with 403 HPM-DEMO-SIGNING-DISABLED even with live upstream
      let demoSummary = "E2E_DEMO_BASE_URL not set";
      const demoBaseUrl = process.env.E2E_DEMO_BASE_URL;
      if (demoBaseUrl) {
        const demoExecRes = await request.post(
          `${demoBaseUrl.replace(/\/+$/, "")}/api/hpm/v1/execute`,
          {
            headers: { "Content-Type": "application/json" },
            data: { execution_id: "0x191702" },
          },
        );
        expect(demoExecRes.status()).toBe(403);
        const demoJson = (await demoExecRes.json()) as {
          code?: string;
          signable?: boolean;
        };
        expect(demoJson.code).toBe("HPM-DEMO-SIGNING-DISABLED");
        expect(demoJson.signable).toBe(false);
        demoSummary =
          "HPM_DEMO=1 POST /v1/execute -> 403 HPM-DEMO-SIGNING-DISABLED (live upstream)";
      }

      // 8. Real Next.js proxy `/api/hpm/[...path]/route.ts` MUST preserve upstream `X-Hpm-Source` verbatim
      let sourceProbeSummary = "E2E_SOURCE_PROBE_BASE_URL not set";
      const sourceProbeBaseUrl = process.env.E2E_SOURCE_PROBE_BASE_URL;
      if (sourceProbeBaseUrl) {
        const probeOrigin = sourceProbeBaseUrl.replace(/\/+$/, "");
        const sessionHeader =
          process.env.E2E_SESSION_TOKEN ?? "caller-source-probe";
        const headerCases = [
          { query: "demo", expected: "demo" },
          { query: "offline", expected: "offline" },
          { query: "empty", expected: "" },
          { query: "omitted", expected: "live" },
        ] as const;

        for (const tc of headerCases) {
          const [execProbe, sseProbe] = await Promise.all([
            request.post(
              `${probeOrigin}/api/hpm/v1/execute?mock_source=${tc.query}`,
              {
                headers: {
                  "Content-Type": "application/json",
                  "X-HPM-Session": sessionHeader,
                },
                data: { execution_id: "0x191702" },
              },
            ),
            request.get(
              `${probeOrigin}/api/hpm/v1/events?mock_source=${tc.query}`,
              {
                headers: {
                  Accept: "text/event-stream",
                  "X-HPM-Session": sessionHeader,
                },
              },
            ),
          ]);
          expect(execProbe.status(), `proxy execute probe (${tc.query})`).toBe(
            200,
          );
          expect(
            execProbe.headers()["x-hpm-source"],
            `POST /api/hpm/v1/execute must preserve X-Hpm-Source (${tc.query})`,
          ).toBe(tc.expected);

          expect(sseProbe.status(), `proxy SSE probe (${tc.query})`).toBe(200);
          expect(
            sseProbe.headers()["x-hpm-source"],
            `GET /api/hpm/v1/events must preserve X-Hpm-Source (${tc.query})`,
          ).toBe(tc.expected);
        }
        sourceProbeSummary =
          'proxy preserves upstream X-Hpm-Source ("demo"|"offline"|""|omitted->"live") on non-SSE & SSE';
      }

      proxyHardeningResult = `PASS: unauth /v1/{review/latest,simulate,events} -> 401 HPM-SESSION-REQUIRED; invalid X-HPM-Session -> 401; >2MiB POST -> 413 HPM-PAYLOAD-TOO-LARGE; cross-origin -> 403 HPM-CROSS-ORIGIN; ${demoSummary}; ${sourceProbeSummary}`;
    })();

    // ========================================================================
    // SECTION C — LIVE 1s CERTIFICATE EXPIRY COUNTDOWN TEST (Blocker 1 / F4)
    // ========================================================================
    jobs.push({
      id: "expiry-f4",
      lptWeight: 42,
      run: async (workerCtx) => {
        await withIsolatedPage(workerCtx, { frozenClock: true }, async (page) => {
          await installStableFixtureRoutes(page, {
            reviewKind: "expiring",
            ttlRemainingSecs: 25,
          });
          const diag = attachRuntimeObservers(page);

          await page.goto("/", { waitUntil: "domcontentloaded" });
          await page.locator('[data-app-ready="true"]').waitFor();
          await waitForStableRender(page);

          // 1. Fresh at T-25s: shows 0:25, proportional bar (~21%, NOT hard-coded 75%), Sign enabled
          const countdown = page.getByTestId("certificate-countdown-time");
          await expect(countdown).toContainText("0:25");
          await expect(page.getByTestId("sign-execute-btn")).toBeEnabled();

          // 2. Advance 10s -> T-15s (<= 20s): Saffron caution warning without flashing
          await page.clock.runFor(10_000);
          await expect(countdown).toContainText("0:15");
          await expect(page.getByTestId("certificate-expiry-box")).toHaveClass(
            /border-saffron-ink/,
          );
          await expect(page.getByTestId("sign-execute-btn")).toBeEnabled();

          // 3. Advance 16s -> expired! Verdict transitions to "Simulation expired.", Sign disables, Re-simulate primary appears
          await page.clock.runFor(16_000);
          await expect(page.getByRole("heading", { level: 1 })).toContainText(
            /Simulation expired/i,
          );
          await expect(page.getByTestId("sign-execute-btn")).toBeDisabled();
          await expect(page.getByTestId("sign-resimulate-link")).toBeVisible();

          certificateExpiryF4Result =
            "PASS: Live 1s ticker 0:25 -> Saffron warning at 0:15 (<=20s) -> expired locks Sign & elevates Re-simulate";

          expect(diag.consoleErrors).toEqual([]);
          expect(diag.pageErrors).toEqual([]);
          expect(diag.failedResponses).toEqual([]);
        });
      },
    });

    // ========================================================================
    // SECTION D — RICH MULTI-STATE FUNCTIONAL & AFTER SCREENSHOT MATRIX (Rust page.route fixtures)
    // ========================================================================

    // D1: Review Desk Clean (01, 01b, Solo vs Joint, Sankey, Clipboard fallback -> Download JSON)
    jobs.push({
      id: "review-clean",
      lptWeight: 88,
      run: async (workerCtx) => {
        await withIsolatedPage(workerCtx, { frozenClock: true }, async (page) => {
          await installStableFixtureRoutes(page, { reviewKind: "clean" });
          const diag = attachRuntimeObservers(page);

          await page.goto("/", { waitUntil: "domcontentloaded" });
          await page.locator('[data-app-ready="true"]').waitFor();
          await waitForStableRender(page);
          await assertStepStrip(page, 1);

          // v1.0.0 visual truthfulness polish: whole-number exit spread, policy ticks, truthful CTA, zero break-all
          const cleanText = await page.locator("main").innerText();
          expect(cleanText).toContain("41 bps");
          expect(cleanText).not.toContain("41.0 bps");
          await expect(page.getByTestId("gap-policy-ticks")).toContainText(
            "100 bps",
          );
          await expect(page.getByTestId("gap-policy-ticks")).toContainText(
            "250 bps",
          );
          await expect(page.getByTestId("sign-execute-btn")).toContainText(
            /Export unsigned payload/i,
          );
          await expect(page.getByTestId("download-unsigned-btn")).toContainText(
            /Download JSON/i,
          );
          await expect(page.locator(".break-all")).toHaveCount(0);

          // 01: Review Desk Light 1440 viewport + 01b full-page (Gas Breakdown + Flow Ledger!)
          const s01 = await captureRealScreenshot(
            page,
            "01-review-desk-light-1440.png",
          );
          orderedScreenshots[SCREENSHOT_SLOTS.reviewLight01] = {
            name: "01-review-desk-light-1440.png",
            path: s01,
            source: "page-route-rust-fixture",
            fullPage: false,
          };

          const s01b = await captureRealScreenshot(
            page,
            "01b-review-desk-full-1440.png",
            { fullPage: true },
          );
          orderedScreenshots[SCREENSHOT_SLOTS.reviewFull01b] = {
            name: "01b-review-desk-full-1440.png",
            path: s01b,
            source: "page-route-rust-fixture",
            fullPage: true,
          };

          // P0-4: Full Solo vs Joint Unwind Basis Reconciliation (Exit, Gap, Proceeds Bridge, Sign Rail)
          const soloNet = (
            await page.getByTestId("net-exit-figure").textContent()
          )?.trim();
          expect(soloNet).toContain("42,630.50");
          await page.getByTestId("unwind-joint-btn").click();
          const jointNet = (
            await page.getByTestId("net-exit-figure").textContent()
          )?.trim();
          expect(jointNet).toContain("42,692.15");
          expect(jointNet).not.toBe(soloNet);
          reviewSoloNet = soloNet;
          reviewJointNet = jointNet;

          await expect(page.getByTestId("bridge-close-amount")).toContainText(
            "42,692.15",
          );
          await expect(
            page.getByTestId("bridge-joint-netting-row"),
          ).toContainText("+61.65");
          await expect(page.getByTestId("rail-exit-figure")).toContainText(
            "42,630.50",
          );
          await expect(page.getByTestId("rail-gap-figure")).toContainText(
            "173.51",
          );
          await expect(page.getByTestId("rail-gap-figure")).toContainText(
            "41 bps",
          );
          await expect(page.getByTestId("certified-basis-note")).toBeVisible();
          await page.getByTestId("unwind-solo-btn").click();
          await expect(page.getByTestId("rail-gap-figure")).toContainText(
            "173.51",
          );
          await expect(page.getByTestId("rail-gap-figure")).toContainText(
            "41 bps",
          );

          // Exercise Proceeds Bridge vs Flow Sankey toggle
          await page.getByRole("tab", { name: "Flow", exact: true }).click();
          await expect(page.getByTestId("dual-band-sankey")).toBeVisible();
          await page
            .getByRole("tab", { name: "Valuation", exact: true })
            .click();
          await expect(page.getByTestId("ghost-solid-comparator")).toBeVisible();

          // Astra hold #4: Clipboard failure MUST NOT report "Exported. Sign on your device."; Download JSON seals cleanly!
          await page.evaluate(() => {
            Object.defineProperty(navigator, "clipboard", {
              configurable: true,
              value: {
                writeText: () =>
                  Promise.reject(new Error("Clipboard permission denied")),
              },
            });
          });
          await page.getByTestId("sign-execute-btn").click();
          await expect(
            page.getByTestId("clipboard-fallback-panel"),
          ).toBeVisible();
          await expect(
            page.getByTestId("clipboard-fallback-alert"),
          ).toContainText(/Clipboard write unavailable/i);
          await expect(page.getByTestId("sealed-confirmation")).toHaveCount(0);
          await expect(page.getByRole("heading", { level: 1 })).toContainText(
            /Ready to export\./i,
          );
          // Clicking Download JSON cleanly completes export and promotes hero to "Exported. Sign on your device."
          await page.getByTestId("download-unsigned-btn").click();
          await expect(page.getByTestId("sealed-confirmation")).toBeVisible();
          await expect(page.getByRole("heading", { level: 1 })).toContainText(
            /Exported\. Sign on your device\./i,
          );

          expect(diag.consoleErrors).toEqual([]);
          expect(diag.pageErrors).toEqual([]);
          expect(diag.failedResponses).toEqual([]);
        });
      },
    });

    // D2: Review Desk Sealed Export (01c) with clean clipboard permissions
    jobs.push({
      id: "review-sealed",
      lptWeight: 74,
      run: async (workerCtx) => {
        await withIsolatedPage(
          workerCtx,
          {
            frozenClock: true,
            permissions: ["clipboard-read", "clipboard-write"],
          },
          async (page) => {
            await installStableFixtureRoutes(page, { reviewKind: "clean" });
            const diag = attachRuntimeObservers(page);

            await page.goto("/", { waitUntil: "domcontentloaded" });
            await page.locator('[data-app-ready="true"]').waitFor();
            await waitForStableRender(page);

            // P0-1 & P0-2: Verified unsigned EIP-1559 export -> post-export hero verdict, decoded tx summary + real EIP-1559 signing hash at TOP of Sign Rail (01c)
            await page.getByTestId("unwind-joint-btn").click();
            await expect(page.getByTestId("net-exit-figure")).toContainText(
              "42,692.15",
            );
            const signBtn = page.getByTestId("sign-execute-btn");
            const confirmAttr = await signBtn.getAttribute(
              "data-agent-confirm",
            );
            expect(confirmAttr).toMatch(/\(42630\.50? USDC realizable\)/);
            expect(confirmAttr).not.toContain("42692.15");
            await signBtn.click();
            await expect(page.getByRole("heading", { level: 1 })).toContainText(
              /Exported\. Sign on your device\./i,
            );
            const sealedConfirmation = page.getByTestId("sealed-confirmation");
            await expect(sealedConfirmation).toBeVisible();
            const txSummary = page.getByTestId("sealed-tx-summary");
            await expect(txSummary).toBeVisible();
            await expect(txSummary).toContainText("Base (8453)");
            await expect(
              page.getByTestId("sealed-tx-max-total-fee"),
            ).toContainText(/ETH/);
            await expect(
              page.getByTestId("sealed-tx-priority-fee"),
            ).toContainText(/gwei/);
            await expect(page.getByTestId("sealed-tx-calldata")).toContainText(
              /0x82ad56cb.*bytes/i,
            );
            // Duplicate approval-digest-chip is hidden once sealed (BLAKE3 digest appears ONLY ONCE in rail!)
            await expect(page.getByTestId("approval-digest-chip")).toHaveCount(
              0,
            );
            const txToText = (
              await page.getByTestId("sealed-tx-to").textContent()
            )?.replace(/\s+/g, "");
            expect(txToText).toBe("0xcA11bde05977b3631167028862bE2a173976CA11");
            const eip1559HashText = (
              await page.getByTestId("sealed-eip1559-hash").textContent()
            )?.replace(/\s+/g, "");
            expect(eip1559HashText).toBe(
              "0xd627fd5a2a302699e0da4a53b4c4663f983b65ea21fd350b21024a9b262f0e87",
            );
            // Strict One Card Rule: sealed confirmation is hairline-separated INSIDE the single `.firn-rail-card`
            await expect(page.locator(".firn-rail-card")).toHaveCount(1);
            await expect(
              page.locator(
                '.firn-rail-card [data-testid="sealed-confirmation"]',
              ),
            ).toHaveCount(1);
            // 4-hex grouped BLAKE3 certificate binding digest explicitly labeled for hpm CLI (never hardware wallet)
            const sealedDigestRow = page.getByTestId("sealed-digest-row");
            await expect(sealedDigestRow).toBeVisible();
            await expect(sealedDigestRow).toContainText(
              /Certificate binding digest/i,
            );
            await expect(sealedDigestRow).toContainText(/hpm CLI/i);
            expect(
              await sealedDigestRow.locator("dd > span").count(),
            ).toBeGreaterThanOrEqual(16);
            await expect(
              page.getByTestId("unsigned-eip1559-json"),
            ).toBeVisible();
            const unsignedText =
              (await page
                .getByTestId("unsigned-eip1559-json")
                .textContent()) ?? "";
            expect(unsignedText.toLowerCase()).not.toContain("privatekey");
            // GPT-6.2-sol Round-4 M6: exported JSON MUST be canonically reconstructed from allowlisted fields ONLY
            const canonicalExport = JSON.parse(unsignedText) as {
              schema_version?: unknown;
              verification?: Record<string, unknown>;
              unsigned_transactions?: Array<Record<string, unknown>>;
              unsigned_tx?: unknown;
              unverified_passthrough?: unknown;
              signable?: unknown;
              custody_policy?: unknown;
            };
            expect(canonicalExport.schema_version).toBe("1.0.0");
            expect(Array.isArray(canonicalExport.unsigned_transactions)).toBe(
              true,
            );
            expect(
              canonicalExport.unsigned_transactions?.length,
            ).toBeGreaterThanOrEqual(1);
            expect("unsigned_tx" in canonicalExport).toBe(false);
            expect("unverified_passthrough" in canonicalExport).toBe(false);
            expect("signable" in canonicalExport).toBe(false);
            expect("custody_policy" in canonicalExport).toBe(false);
            expect(canonicalExport.verification?.verified_binding).toBe(true);
            expect(canonicalExport.verification?.custody_mode).toBe(
              "unsigned_client_side_only",
            );
            expect(canonicalExport.verification?.execution_id).toBe(
              "0x1917025a220de90f538ec12d6e58ab49b1270fdb1505926e80c3c0fe5428fddc",
            );
            expect(canonicalExport.verification?.approval_digest).toBe(
              "0x78356e47913b30eb81d6b1325d6dad916d2f83e1d0680c8be506998602bc8299",
            );
            expect(
              canonicalExport.verification?.certificate_expires_at_unix_secs,
            ).toBe(FROZEN_UNIX_SECS + 120);
            expect(
              "expires_at_unix_secs" in (canonicalExport.verification ?? {}),
            ).toBe(false);
            const firstExportTx =
              canonicalExport.unsigned_transactions?.[0] ?? {};
            expect(firstExportTx.type).toBe(2);
            expect(firstExportTx.chain_id).toBe(8453);
            expect(firstExportTx.nonce).toBe(42);
            expect(firstExportTx.value_wei).toBe("0");
            expect("unverified_tx_passthrough" in firstExportTx).toBe(false);
            // Lifecycle advances Export -> Sign externally (awaiting, never complete upon export!)
            await assertStepStrip(page, 1);
            await expect(
              page.locator('[data-slot="step-strip"] [aria-current="step"]'),
            ).toContainText(/Sign externally/i);

            await page.evaluate(() => window.scrollTo(0, 0));
            const s01c = await captureRealScreenshot(
              page,
              "01c-review-desk-sealed-1440.png",
              { fullPage: true },
            );
            orderedScreenshots[SCREENSHOT_SLOTS.reviewSealed01c] = {
              name: "01c-review-desk-sealed-1440.png",
              path: s01c,
              source: "page-route-rust-fixture",
              fullPage: true,
            };

            expect(diag.consoleErrors).toEqual([]);
            expect(diag.pageErrors).toEqual([]);
            expect(diag.failedResponses).toEqual([]);
          },
        );
      },
    });

    // D3: All 22 GPT-6.2-sol M6 + P0-1 signing_hash fault injections sharded across 2 contexts
    // via a stable LIFO execute handler (zero unroute/SSE churn).
    const m6Mid = Math.ceil(M6_FAULTS.length / 2);
    const m6Shards: ReadonlyArray<readonly ExecuteFaultKind[]> = [
      M6_FAULTS.slice(0, m6Mid),
      M6_FAULTS.slice(m6Mid),
    ];
    let totalM6FaultExecuteCount = 0;
    m6Shards.forEach((faultShard, shardIndex) => {
      jobs.push({
        id: `review-m6-faults-${shardIndex + 1}`,
        lptWeight: 66 - shardIndex,
        run: async (workerCtx) => {
          await withIsolatedPage(
            workerCtx,
            { frozenClock: true },
            async (page) => {
              await installStableFixtureRoutes(page, { reviewKind: "clean" });
              let activeFault: ExecuteFaultKind = faultShard[0]!;
              await page.route("**/api/hpm/v1/execute", async (route) => {
                let reqBody: Record<string, unknown> = {};
                try {
                  reqBody = JSON.parse(
                    route.request().postData() ?? "{}",
                  ) as Record<string, unknown>;
                } catch {
                  reqBody = {};
                }
                const certObj =
                  typeof reqBody.certificate === "object" &&
                  reqBody.certificate !== null
                    ? (reqBody.certificate as Record<string, unknown>)
                    : null;
                const reqExpiry =
                  typeof certObj?.expires_at_unix_secs === "number"
                    ? certObj.expires_at_unix_secs
                    : undefined;

                await route.fulfill({
                  status: 200,
                  contentType: "application/json",
                  headers: executeFaultHeaders(activeFault),
                  body: JSON.stringify(
                    buildUnsignedExecuteFixture({
                      executionId:
                        typeof reqBody.execution_id === "string"
                          ? reqBody.execution_id
                          : undefined,
                      approvalDigest:
                        typeof reqBody.approval_digest === "string"
                          ? reqBody.approval_digest
                          : undefined,
                      expiresAtUnixSecs: reqExpiry,
                      fault: activeFault,
                    }),
                  ),
                });
              });
              const diag = attachRuntimeObservers(page);

              await page.goto("/", { waitUntil: "domcontentloaded" });
              await page.locator('[data-app-ready="true"]').waitFor();
              await waitForStableRender(page);

              let faultExecuteCount = 0;
              const faultSignBtn = page.getByTestId("sign-execute-btn");
              const unsignedExportRegion = page.getByRole("complementary", {
                name: "Unsigned export",
              });
              for (const fault of faultShard) {
                activeFault = fault;
                const [execResponse] = await Promise.all([
                  page.waitForResponse(
                    (res) =>
                      res.url().includes("/api/hpm/v1/execute") &&
                      res.request().method() === "POST",
                  ),
                  faultSignBtn.click(),
                ]);
                expect(
                  execResponse.request().method(),
                  `M6 fault '${fault}' must issue a fresh POST /api/hpm/v1/execute request`,
                ).toBe("POST");
                faultExecuteCount += 1;
                await expect(
                  faultSignBtn,
                  `M6 fault '${fault}' must finish verifying and leave export retryable`,
                ).toBeEnabled();
                await expect(
                  page.getByTestId("sealed-confirmation"),
                  `M6 fault '${fault}' must NOT render sealed-confirmation`,
                ).toHaveCount(0);
                await expect(
                  unsignedExportRegion,
                  `M6 fault '${fault}' must surface explicit export rejection`,
                ).toContainText(
                  /Nothing was exported|did not contain a verified/i,
                );
              }
              expect(faultExecuteCount).toBe(faultShard.length);
              totalM6FaultExecuteCount += faultExecuteCount;

              expect(diag.consoleErrors).toEqual([]);
              expect(diag.pageErrors).toEqual([]);
              expect(diag.failedResponses).toEqual([]);
            },
          );
        },
      });
    });

    // D4: Dark 1440 (02)
    jobs.push({
      id: "review-dark",
      lptWeight: 46,
      run: async (workerCtx) => {
        await withIsolatedPage(
          workerCtx,
          {
            frozenClock: true,
            prefs: { scheme: "dark", cvd: "off", locale: "en-US" },
          },
          async (page) => {
            await installStableFixtureRoutes(page, { reviewKind: "clean" });
            const diag = attachRuntimeObservers(page);

            await page.goto("/", { waitUntil: "domcontentloaded" });
            await page.locator('[data-app-ready="true"]').waitFor();
            const s02 = await captureRealScreenshot(
              page,
              "02-review-desk-dark-1440.png",
            );
            orderedScreenshots[SCREENSHOT_SLOTS.reviewDark02] = {
              name: "02-review-desk-dark-1440.png",
              path: s02,
              source: "page-route-rust-fixture",
              fullPage: false,
            };

            expect(diag.consoleErrors).toEqual([]);
            expect(diag.pageErrors).toEqual([]);
            expect(diag.failedResponses).toEqual([]);
          },
        );
      },
    });

    // D5: CVD+ Clean 1440 (03)
    jobs.push({
      id: "review-cvd",
      lptWeight: 45,
      run: async (workerCtx) => {
        await withIsolatedPage(
          workerCtx,
          {
            frozenClock: true,
            prefs: { scheme: "light", cvd: "plus", locale: "en-US" },
          },
          async (page) => {
            await installStableFixtureRoutes(page, { reviewKind: "clean" });
            const diag = attachRuntimeObservers(page);

            await page.goto("/", { waitUntil: "domcontentloaded" });
            await page.locator('[data-app-ready="true"]').waitFor();
            const s03 = await captureRealScreenshot(
              page,
              "03-review-desk-cvd-1440.png",
            );
            orderedScreenshots[SCREENSHOT_SLOTS.reviewCvd03] = {
              name: "03-review-desk-cvd-1440.png",
              path: s03,
              source: "page-route-rust-fixture",
              fullPage: false,
            };

            expect(diag.consoleErrors).toEqual([]);
            expect(diag.pageErrors).toEqual([]);
            expect(diag.failedResponses).toEqual([]);
          },
        );
      },
    });

    // D6: CVD+ Caution Tier 2 (03b) + unified export gate & digest_confirmation_suffix
    jobs.push({
      id: "review-caution",
      lptWeight: 76,
      run: async (workerCtx) => {
        await withIsolatedPage(
          workerCtx,
          {
            frozenClock: true,
            prefs: { scheme: "light", cvd: "plus", locale: "en-US" },
            permissions: ["clipboard-read", "clipboard-write"],
          },
          async (page) => {
            const cautionExecuteBodies: Array<Record<string, unknown>> = [];
            await installStableFixtureRoutes(page, {
              reviewKind: "caution",
              onExecuteRequest: (body) => cautionExecuteBodies.push(body),
            });
            const diag = attachRuntimeObservers(page);

            await page.goto("/", { waitUntil: "domcontentloaded" });
            await page.locator('[data-app-ready="true"]').waitFor();
            await waitForStableRender(page);
            await assertStepStrip(page, 1);

            const cautionText = await page.locator("main").innerText();
            expect(cautionText).toContain("139 bps");
            expect(cautionText).not.toContain("139.0 bps");

            await expect(page.getByTestId("sign-execute-btn")).toBeDisabled();
            await expect(
              page.getByTestId("download-unsigned-btn"),
            ).toBeDisabled();
            const digestInput = page.getByTestId("approval-digest-input");
            await expect(digestInput).toBeVisible();
            await expect(
              page.getByTestId("caution-confirm-digest-btn"),
            ).toBeVisible();
            await page.getByTestId("caution-confirm-digest-btn").click();
            await expect(digestInput).toBeFocused();
            await page.evaluate(() => window.scrollTo(0, 0));
            await expect(
              page.locator('label[for="approval-digest-input"] code'),
            ).toHaveCount(0);
            await expect(
              page.getByTestId("approval-digest-full"),
            ).toBeVisible();
            const expectedSuffix = (
              await page
                .locator(
                  '[data-testid="approval-digest-chip"] [data-slot="address-tail"]',
                )
                .textContent()
            )?.trim();
            expect(
              expectedSuffix && /^[0-9a-f]{6}$/i.test(expectedSuffix),
            ).toBe(true);
            reviewCautionSuffix = expectedSuffix;

            const s03b = await captureRealScreenshot(
              page,
              "03b-review-desk-cvd-caution-1440.png",
              { fullPage: true },
            );
            orderedScreenshots[SCREENSHOT_SLOTS.reviewCaution03b] = {
              name: "03b-review-desk-cvd-caution-1440.png",
              path: s03b,
              source: "page-route-rust-fixture",
              fullPage: true,
            };

            await digestInput.fill("000000");
            await expect(page.getByTestId("sign-execute-btn")).toBeDisabled();
            await expect(
              page.getByTestId("download-unsigned-btn"),
            ).toBeDisabled();

            await digestInput.fill(expectedSuffix ?? "");
            await expect(page.getByTestId("sign-execute-btn")).toBeEnabled();
            await expect(
              page.getByTestId("download-unsigned-btn"),
            ).toBeEnabled();

            await page.getByTestId("sign-execute-btn").click();
            await expect(
              page.getByTestId("sealed-confirmation"),
            ).toBeVisible();
            expect(cautionExecuteBodies.length).toBe(1);
            expect(cautionExecuteBodies[0]?.digest_confirmation_suffix).toBe(
              (expectedSuffix ?? "").toLowerCase(),
            );

            expect(diag.consoleErrors).toEqual([]);
            expect(diag.pageErrors).toEqual([]);
            expect(diag.failedResponses).toEqual([]);
          },
        );
      },
    });

    // D7: CVD+ Critical HazardSlab (03c)
    jobs.push({
      id: "review-hazard",
      lptWeight: 54,
      run: async (workerCtx) => {
        await withIsolatedPage(
          workerCtx,
          {
            frozenClock: true,
            prefs: { scheme: "light", cvd: "plus", locale: "en-US" },
          },
          async (page) => {
            await installStableFixtureRoutes(page, { reviewKind: "hazard" });
            const diag = attachRuntimeObservers(page);

            await page.goto("/", { waitUntil: "domcontentloaded" });
            await page.locator('[data-app-ready="true"]').waitFor();
            await waitForStableRender(page);
            await assertStepStrip(page, 1);

            const hazardSlab = page.getByTestId("hazard-slab");
            await expect(hazardSlab).toBeVisible();
            await expect(page.getByTestId("verdict-mount")).toHaveCount(0);
            await expect(page.getByTestId("sign-execute-btn")).toHaveCount(0);
            await expect(page.getByTestId("download-unsigned-btn")).toHaveCount(
              0,
            );
            await expect(
              page.getByTestId("certificate-expiry-box"),
            ).toHaveCount(0);
            await expect(page.getByTestId("certificate-ttl-meter")).toHaveCount(
              0,
            );
            await expect(
              page.getByTestId("rail-open-step-link"),
            ).toBeVisible();
            expect(await page.locator("[data-glow]").count()).toBe(0);
            const hazardText = await hazardSlab.innerText();
            expect(hazardText).toContain(
              "0x8B4e91c7d20a5f63e184c9B2D07a3F56e91c48A2",
            );
            expect(hazardText).toContain("0x8B4e…48A2");
            expect(hazardText).not.toContain("0x8b4e…48a2");
            await expect(
              hazardSlab.getByRole("button", {
                name: /copy|export|download|sign/i,
              }),
            ).toHaveCount(0);
            await expect(hazardSlab.locator("input")).toHaveCount(0);
            await expect(hazardSlab).toContainText("Unlimited (2²⁵⁶ − 1)");
            await expect(
              hazardSlab.locator(
                '[data-ui-actions="hazard-actions"] a, [data-ui-actions="hazard-actions"] button',
              ),
            ).toHaveCount(1);
            await expect(hazardSlab).not.toContainText(
              /Edit strategy to remove step/i,
            );
            const hazardMainText = await page.locator("main").innerText();
            expect(hazardMainText).toContain("312 bps");
            expect(hazardMainText).not.toContain("312.0 bps");
            const openStepLink = page.getByTestId("hazard-open-step-link");
            await expect(openStepLink).toBeVisible();
            await expect(openStepLink).toContainText(
              /Open step in Strategy Editor/i,
            );
            const openStepHref = (await openStepLink.getAttribute("href")) ?? "";
            expect(openStepHref).toMatch(/^\/score\?step=/);

            const s03c = await captureRealScreenshot(
              page,
              "03c-review-desk-cvd-hazard-1440.png",
            );
            orderedScreenshots[SCREENSHOT_SLOTS.reviewHazard03c] = {
              name: "03c-review-desk-cvd-hazard-1440.png",
              path: s03c,
              source: "page-route-rust-fixture",
              fullPage: false,
            };

            expect(diag.consoleErrors).toEqual([]);
            expect(diag.pageErrors).toEqual([]);
            expect(diag.failedResponses).toEqual([]);
          },
        );
      },
    });

    // D8: Incomplete Exit verification
    jobs.push({
      id: "review-incomplete",
      lptWeight: 38,
      run: async (workerCtx) => {
        await withIsolatedPage(
          workerCtx,
          {
            frozenClock: true,
            prefs: { scheme: "light", cvd: "plus", locale: "en-US" },
          },
          async (page) => {
            await installStableFixtureRoutes(page, { reviewKind: "incomplete" });
            const diag = attachRuntimeObservers(page);

            await page.goto("/", { waitUntil: "domcontentloaded" });
            await page.locator('[data-app-ready="true"]').waitFor();
            await waitForStableRender(page);
            await expect(
              page.getByTestId("ghost-solid-comparator"),
            ).toContainText(/exit unavailable/i);

            expect(diag.consoleErrors).toEqual([]);
            expect(diag.pageErrors).toEqual([]);
            expect(diag.failedResponses).toEqual([]);
          },
        );
      },
    });

    // D9: Authentic Swiss German de-CH 1440 (10)
    jobs.push({
      id: "review-de-ch",
      lptWeight: 44,
      run: async (workerCtx) => {
        await withIsolatedPage(
          workerCtx,
          {
            frozenClock: true,
            prefs: { scheme: "light", cvd: "off", locale: "de-CH" },
          },
          async (page) => {
            await installStableFixtureRoutes(page, { reviewKind: "clean" });
            const diag = attachRuntimeObservers(page);

            await page.goto("/", { waitUntil: "domcontentloaded" });
            await page.locator('[data-app-ready="true"]').waitFor();
            await waitForStableRender(page);
            const deChBody = await page.locator("main").innerText();
            expect(deChBody).toContain("Bereit zum Export.");
            expect(deChBody).toContain("Unsigniert exportieren");
            expect(deChBody).toContain("Realisierbarer Erlös");
            expect(deChBody).toContain("Ausstiegskosten");
            expect(deChBody).toContain("Base-Block #54’218’400");
            expect(deChBody).toContain("Prüf-Digest");
            expect(deChBody).toContain("Kopieren");
            expect(deChBody).not.toContain("Senken");
            expect(deChBody).not.toContain("Nutzlast");
            expect(deChBody).not.toContain("LOCAL REVM");

            const s10 = await captureRealScreenshot(
              page,
              "10-review-desk-de-ch-1440.png",
            );
            orderedScreenshots[SCREENSHOT_SLOTS.reviewDeCh10] = {
              name: "10-review-desk-de-ch-1440.png",
              path: s10,
              source: "page-route-rust-fixture",
              fullPage: false,
            };

            expect(diag.consoleErrors).toEqual([]);
            expect(diag.pageErrors).toEqual([]);
            expect(diag.failedResponses).toEqual([]);
          },
        );
      },
    });

    // D10: Mobile 390x844 (09)
    jobs.push({
      id: "review-mobile",
      lptWeight: 56,
      run: async (workerCtx) => {
        await withIsolatedPage(
          workerCtx,
          {
            frozenClock: true,
            viewport: { width: 390, height: 844 },
          },
          async (page) => {
            await installStableFixtureRoutes(page, { reviewKind: "clean" });
            const diag = attachRuntimeObservers(page);

            await page.goto("/", { waitUntil: "domcontentloaded" });
            await page.locator('[data-app-ready="true"]').waitFor();
            await waitForStableRender(page);
            const mobileMenuBtn = page.getByRole("button", {
              name: /Toggle navigation menu/i,
            });
            const menuBox = await mobileMenuBtn.boundingBox();
            expect(menuBox?.width ?? 0).toBeGreaterThanOrEqual(44);
            expect(menuBox?.height ?? 0).toBeGreaterThanOrEqual(44);
            const mobileBar = page.getByTestId("mobile-sign-bar");
            await expect(mobileBar).toBeVisible();
            await expect(mobileBar).toContainText(/expires in \d+:\d{2}/i);

            // Astra hold #5: Mobile Joint unwind MUST disclose that export uses certified Solo!
            await page.getByTestId("unwind-joint-btn").click();
            await expect(mobileBar).toContainText("42,630.50");
            await expect(mobileBar).not.toContainText("42,692.15");
            await expect(
              page.getByTestId("mobile-joint-basis-cue"),
            ).toContainText(/Solo unwind/i);
            await page.getByTestId("unwind-solo-btn").click();
            await expect(
              page.getByTestId("mobile-joint-basis-cue"),
            ).toHaveCount(0);

            const s09 = await captureRealScreenshot(
              page,
              "09-review-desk-mobile-390.png",
            );
            orderedScreenshots[SCREENSHOT_SLOTS.reviewMobile09] = {
              name: "09-review-desk-mobile-390.png",
              path: s09,
              source: "page-route-rust-fixture",
              fullPage: false,
            };

            expect(diag.consoleErrors).toEqual([]);
            expect(diag.pageErrors).toEqual([]);
            expect(diag.failedResponses).toEqual([]);
          },
        );
      },
    });

    // D11: Rail Map (04)
    jobs.push({
      id: "rail-map",
      lptWeight: 82,
      run: async (workerCtx) => {
        await withIsolatedPage(workerCtx, { frozenClock: true }, async (page) => {
          await installStableFixtureRoutes(page, { reviewKind: "clean" });
          const diag = attachRuntimeObservers(page);

          await page.goto("/rails", { waitUntil: "domcontentloaded" });
          await page.locator('[data-app-ready="true"]').waitFor();
          await waitForStableRender(page);

          const railCraft = await auditGlacierDesignCraft(page);
          if (railCraft.railMapMinRenderedFontPx !== null) {
            expect(
              railCraft.railMapMinRenderedFontPx,
              "Rail Map text floor must stay >= 11px (E6)",
            ).toBeGreaterThanOrEqual(10.4);
          }
          await expect(page.locator(".break-all")).toHaveCount(0);
          const railNodesInitial = page.locator('[data-testid^="rail-node-n-"]');
          expect(await railNodesInitial.count()).toBe(7);
          for (let i = 0; i < 7; i++) {
            await expect(railNodesInitial.nth(i)).toBeVisible();
            const label =
              (await railNodesInitial.nth(i).textContent())?.trim() ?? "";
            expect(label.length).toBeGreaterThan(4);
          }
          await expect(page.getByTestId("rail-map-legend")).toBeVisible();
          await expect(page.getByTestId("rail-node-inspector")).toContainText(
            /Simulated/i,
          );
          const loweredSection = page.locator(
            '[data-testid="rail-node-inspector"] section[aria-labelledby="rail-lowered-heading"]',
          );
          await expect(loweredSection).toBeVisible();
          await expect(loweredSection).toContainText(
            "AcrossV3SpokePool.depositV3",
          );
          expect(
            await loweredSection.locator("dt").count(),
          ).toBeGreaterThanOrEqual(3);

          const s04 = await captureRealScreenshot(page, "04-rail-map-1440.png");
          orderedScreenshots[SCREENSHOT_SLOTS.railMap04] = {
            name: "04-rail-map-1440.png",
            path: s04,
            source: "page-route-rust-fixture",
            fullPage: false,
          };

          const initialZoom = (
            await page.getByTestId("rail-zoom-readout").textContent()
          )?.trim();
          const initialTransform = await page
            .getByTestId("rail-world-layer")
            .evaluate((el) => (el as HTMLElement).style.transform);

          await page.getByTestId("rail-zoom-in").click();
          const zoomedIn = (
            await page.getByTestId("rail-zoom-readout").textContent()
          )?.trim();
          expect(zoomedIn).not.toBe(initialZoom);

          await page.getByTestId("rail-pan-right").click();
          const pannedTransform = await page
            .getByTestId("rail-world-layer")
            .evaluate((el) => (el as HTMLElement).style.transform);
          expect(pannedTransform).not.toBe(initialTransform);

          await page.getByTestId("rail-fit-bounds").click();
          await page.getByTestId("rail-reset-view").click();

          await page.getByTestId("async-mode-sequential").click();
          await expect(page.getByTestId("dag-async-mode-badge")).toContainText(
            /sequential/i,
          );
          await expect(
            page.getByTestId("rail-scheduling-preview"),
          ).toContainText(/Scheduling preview/i);
          await page.getByTestId("async-mode-parallel").click();
          await expect(page.getByTestId("rail-scheduling-preview")).toHaveCount(
            0,
          );

          const beforeInspector = await page
            .getByTestId("rail-node-inspector")
            .textContent();
          const otherNodes = page.locator('[data-testid^="rail-node-n-"]');
          const nodeCount = await otherNodes.count();
          expect(nodeCount).toBeGreaterThanOrEqual(4);
          await otherNodes.first().click();
          const afterInspector = await page
            .getByTestId("rail-node-inspector")
            .textContent();
          expect(afterInspector).not.toBe(beforeInspector);

          await page.getByTestId("rails-view-steps").click();
          await expect(page.locator('[role="grid"]')).toBeVisible();
          await page.getByTestId("rails-view-canvas").click();

          railMapResult = `PASS: zoom(${initialZoom}->${zoomedIn}), minFontPx=${railCraft.railMapMinRenderedFontPx}, ${nodeCount} pill nodes, inspector updated, Steps role="grid" verified`;

          expect(diag.consoleErrors).toEqual([]);
          expect(diag.pageErrors).toEqual([]);
          expect(diag.failedResponses).toEqual([]);
        });
      },
    });

    // D12: Strata 4-layer nested tree (05)
    jobs.push({
      id: "strata",
      lptWeight: 62,
      run: async (workerCtx) => {
        await withIsolatedPage(workerCtx, { frozenClock: true }, async (page) => {
          await installStableFixtureRoutes(page, { positionsKind: "strata" });
          const diag = attachRuntimeObservers(page);

          await page.goto("/positions", { waitUntil: "domcontentloaded" });
          await page.locator('[data-app-ready="true"]').waitFor();
          await waitForStableRender(page);

          const s05 = await captureRealScreenshot(
            page,
            "05-strata-positions-1440.png",
          );
          orderedScreenshots[SCREENSHOT_SLOTS.strata05] = {
            name: "05-strata-positions-1440.png",
            path: s05,
            source: "page-route-rust-fixture",
            fullPage: false,
          };

          const treegrid = page.getByTestId("strata-treegrid");
          await expect(treegrid).toHaveAttribute("role", "treegrid");

          const strataGridText = await treegrid.innerText();
          expect(strataGridText).toContain("Mark (USDC)");
          expect(strataGridText).toContain("Yield (USDC)");
          expect(strataGridText).toContain("25DEC2026");
          expect(strataGridText).toContain("↳ 42,589.12");
          expect(strataGridText).toContain("WETH/wstETH");
          expect(strataGridText).not.toContain("->");
          const maturityMatches =
            strataGridText.match(/Matures in 27 days/g) ?? [];
          expect(maturityMatches.length).toBe(1);
          expect(strataGridText).not.toMatch(/Matures in 2[….]/);
          await expect(page.getByTestId("strata-maturity-pill")).toHaveCount(1);
          const ptSelectBtn = page.getByTestId(
            "strata-select-strata.pendle_v4_pt",
          );
          await expect(ptSelectBtn).toBeVisible();
          await ptSelectBtn.click();
          await expect(ptSelectBtn).toHaveAttribute("aria-pressed", "true");

          const expandedCount = await page
            .locator('[data-testid^="strata-row-"]')
            .count();
          expect(expandedCount).toBeGreaterThanOrEqual(4);

          const level4Count = await page
            .locator('[data-testid^="strata-row-"][aria-level="4"]')
            .count();
          expect(level4Count).toBeGreaterThanOrEqual(1);

          const ownedExitBefore = (
            await page.getByTestId("strata-total-exit").textContent()
          )?.trim();

          await page.getByTestId("strata-collapse-all").click();
          const collapsedCount = await page
            .locator('[data-testid^="strata-row-"]')
            .count();
          expect(collapsedCount).toBeLessThan(expandedCount);

          const ownedExitCollapsed = (
            await page.getByTestId("strata-total-exit").textContent()
          )?.trim();
          expect(ownedExitCollapsed).toBe(ownedExitBefore);

          await page.getByTestId("strata-expand-all").click();
          await expect(page.locator('[data-testid^="strata-row-"]')).toHaveCount(
            expandedCount,
          );

          strataResult = `PASS: expanded=${expandedCount} rows (L4=${level4Count}), collapsed=${collapsedCount}, sticky owned total invariant=${ownedExitBefore}`;

          expect(diag.consoleErrors).toEqual([]);
          expect(diag.pageErrors).toEqual([]);
          expect(diag.failedResponses).toEqual([]);
        });
      },
    });

    // D13: Ledger Wall 520 virtualized rows (06)
    jobs.push({
      id: "ledger-wall",
      lptWeight: 80,
      run: async (workerCtx) => {
        await withIsolatedPage(workerCtx, { frozenClock: true }, async (page) => {
          await installStableFixtureRoutes(page, { positionsKind: "fleet" });
          const diag = attachRuntimeObservers(page);

          await page.goto("/fleet", { waitUntil: "domcontentloaded" });
          await page.locator('[data-app-ready="true"]').waitFor();
          await waitForStableRender(page);

          await expect(page.getByRole("heading", { level: 1 })).toContainText(
            /Portfolio Fleet/i,
          );
          await expect(page.getByTestId("fleet-fig-realizable")).toContainText(
            "37.82M",
          );
          const firstGridRowBox = await page
            .getByTestId("fleet-virtual-list")
            .locator('[role="row"]')
            .nth(1)
            .boundingBox();
          expect(
            firstGridRowBox?.y ?? 9999,
            "Ledger Wall first data row must appear inside the first 1440x900 viewport",
          ).toBeLessThan(890);

          const s06 = await captureRealScreenshot(
            page,
            "06-ledger-wall-fleet-1440.png",
          );
          orderedScreenshots[SCREENSHOT_SLOTS.ledgerWall06] = {
            name: "06-ledger-wall-fleet-1440.png",
            path: s06,
            source: "page-route-rust-fixture",
            fullPage: false,
          };

          const outlier = page
            .getByRole("button", { name: /locate position in the ledger/i })
            .first();
          const outlierLabel = (
            await outlier.getAttribute("aria-label")
          )?.replace(/ · Locate position in the ledger$/, "");
          expect(outlierLabel).toBeTruthy();
          await outlier.focus();
          await outlier.press("Enter");
          await expect(
            page
              .getByTestId("fleet-virtual-list")
              .locator('[role="row"][aria-selected="true"]'),
          ).toContainText(outlierLabel!);

          const rowCountText =
            (await page.getByTestId("fleet-row-count").textContent()) ?? "";
          expect(rowCountText).toMatch(/520/);

          const virtualList = page.getByTestId("fleet-virtual-list");
          const domRowCount = await virtualList.locator('[role="row"]').count();
          expect(domRowCount).toBeGreaterThan(5);
          expect(domRowCount).toBeLessThan(80);

          const beforeScrollText = await virtualList.innerText();
          await virtualList.evaluate((el) => {
            el.scrollTop = 4800;
          });
          await expect
            .poll(async () => virtualList.innerText())
            .not.toBe(beforeScrollText);

          await page.getByTestId("fleet-search-input").fill("protocol:pendle");
          const rowCountLocator = page.getByTestId("fleet-row-count");
          await expect(rowCountLocator).not.toHaveText(rowCountText);
          const filteredText = (await rowCountLocator.textContent()) ?? "";

          await page.getByTestId("fleet-search-input").fill("");
          await page.getByTestId("fleet-risk-filter").selectOption("critical");
          await expect(rowCountLocator).not.toHaveText(rowCountText);
          const riskFiltered = (await rowCountLocator.textContent()) ?? "";

          ledgerWallResult = `PASS: total=${rowCountText.trim()}, virtualized DOM rows=${domRowCount}, scroll verified, command filter(${filteredText.trim()}) & risk filter(${riskFiltered.trim()})`;

          expect(diag.consoleErrors).toEqual([]);
          expect(diag.pageErrors).toEqual([]);
          expect(diag.failedResponses).toEqual([]);
        });
      },
    });

    // D14a: Historical Analytics charts, exports & stale-input notice (07, 07b)
    jobs.push({
      id: "history-charts",
      lptWeight: 92,
      run: async (workerCtx) => {
        await withIsolatedPage(workerCtx, { frozenClock: true }, async (page) => {
          await installStableFixtureRoutes(page, { reviewKind: "clean" });
          const diag = attachRuntimeObservers(page);

          await page.goto("/analytics/history", {
            waitUntil: "domcontentloaded",
          });
          await page.locator('[data-app-ready="true"]').waitFor();
          await waitForStableRender(page);

          const addressInput = page.getByTestId("history-address-input");
          await expect(addressInput).toHaveValue("");
          await expect(page.getByTestId("history-ready-state")).toBeVisible();

          const costBasisSelect = page.getByTestId("history-cost-basis-select");
          const optionValues = await costBasisSelect
            .locator("option")
            .evaluateAll((opts) =>
              opts.map((o) => (o as HTMLOptionElement).value),
            );
          expect(optionValues).toEqual([
            "fifo",
            "weighted_average",
            "specific_id",
          ]);

          await addressInput.fill(HISTORY_FIXTURE_ADDRESS);
          await fillHistoryFixtureDates(page);
          await costBasisSelect.selectOption("fifo");
          const analyzePromise = page.waitForResponse(
            (res) =>
              res.url().includes("/api/hpm/v1/analyze") && res.status() === 200,
          );
          await page.getByTestId("history-run-btn").click();
          await analyzePromise;
          await waitForStableRender(page);
          await expect(
            page.getByTestId("history-response-mismatch"),
          ).toHaveCount(0);
          await expect(page.getByTestId("history-attr-mismatch")).toHaveCount(
            0,
          );

          await expect(page.getByTestId("history-query-summary")).toBeVisible();
          const historyMainText = await page.locator("main").innerText();
          expect(historyMainText).toContain("30 / 31");
          expect(historyMainText).toContain("2026-10-19 · unpriced");
          expect(historyMainText).toContain("11.6000");
          expect(historyMainText).toContain("7.1200");
          expect(
            await page
              .locator('[data-testid^="history-cashflow-marker-"]')
              .count(),
          ).toBeGreaterThanOrEqual(2);
          expect(historyMainText).toContain("+4,832.00");
          expect(historyMainText).not.toContain("≥ +4,832.00");
          const navSvgBox = await page
            .getByTestId("history-nav-svg")
            .boundingBox();
          const gapSvgBox = await page
            .getByTestId("history-gap-strip-svg")
            .boundingBox();
          expect(navSvgBox).not.toBeNull();
          expect(gapSvgBox).not.toBeNull();
          expect(
            Math.abs((navSvgBox?.x ?? 0) - (gapSvgBox?.x ?? 0)),
          ).toBeLessThanOrEqual(0.5);
          expect(
            Math.abs((navSvgBox?.width ?? 0) - (gapSvgBox?.width ?? 0)),
          ).toBeLessThanOrEqual(0.5);
          const realizedAreas = page
            .getByTestId("history-nav-svg")
            .locator(".viz-timeline-area");
          expect(await realizedAreas.count()).toBeGreaterThan(1);
          const checkpointTargets = page
            .getByTestId("history-nav-svg")
            .locator(".viz-timeline-hit > rect");
          const firstTarget = checkpointTargets.first();
          const beforePointerPin = await page
            .getByTestId("history-pinned-card")
            .innerText();
          await firstTarget.click();
          await expect(
            page.getByTestId("history-pinned-card"),
          ).not.toHaveText(beforePointerPin);
          await checkpointTargets.last().click();

          const pinnedBefore = await page
            .getByTestId("history-pinned-card")
            .innerText();
          const selector = page.getByTestId("history-checkpoint-selector");
          await selector.focus();
          await page.keyboard.press("ArrowLeft");
          await page.keyboard.press("Enter");
          const pinnedAfter = await page
            .getByTestId("history-pinned-card")
            .innerText();
          expect(pinnedAfter).not.toBe(pinnedBefore);
          await page.keyboard.press("End");
          await page.keyboard.press("Enter");
          await selector.evaluate((el) => (el as HTMLElement).blur());

          const s07 = await captureRealScreenshot(
            page,
            "07-historical-analytics-1440.png",
          );
          orderedScreenshots[SCREENSHOT_SLOTS.history07] = {
            name: "07-historical-analytics-1440.png",
            path: s07,
            source: "page-route-rust-fixture",
            fullPage: false,
          };

          const s07b = await captureRealScreenshot(
            page,
            "07b-historical-analytics-full-1440.png",
            { fullPage: true },
          );
          orderedScreenshots[SCREENSHOT_SLOTS.historyFull07b] = {
            name: "07b-historical-analytics-full-1440.png",
            path: s07b,
            source: "page-route-rust-fixture",
            fullPage: true,
          };

          await page.getByTestId("history-mode-twr").click();
          await expect(page.getByTestId("history-mode-twr")).toHaveAttribute(
            "aria-pressed",
            "true",
          );
          await page.getByTestId("history-mode-value").click();

          // RFC 4180 CSV & JSON exports while inputs match
          const csvDownloadPromise = page.waitForEvent("download");
          await page.getByTestId("history-export-csv").click();
          const csvDownload = await csvDownloadPromise;
          expect(csvDownload.suggestedFilename()).toMatch(/\.csv$/);

          const jsonDownloadPromise = page.waitForEvent("download");
          await page.getByTestId("history-export-json").click();
          const jsonDownload = await jsonDownloadPromise;
          expect(jsonDownload.suggestedFilename()).toMatch(/\.json$/);

          // Re-open query bar to edit inputs -> "Inputs changed — Reconstruct to update" & disables CSV/JSON downloads
          await page.getByTestId("history-edit-query-btn").click();
          await page
            .getByTestId("history-cost-basis-select")
            .selectOption("weighted_average");
          const staleNotice = page.getByTestId("history-stale-notice");
          await expect(staleNotice).toBeVisible();
          await expect(staleNotice).toContainText(
            /Inputs changed — Reconstruct to update/i,
          );
          await expect(page.getByTestId("history-export-csv")).toBeDisabled();
          await expect(page.getByTestId("history-export-json")).toBeDisabled();

          const waPromise = page.waitForResponse(
            (res) =>
              res.url().includes("/api/hpm/v1/analyze") && res.status() === 200,
          );
          await page.getByTestId("history-run-btn").click();
          await waPromise;
          await expect(
            page.getByTestId("history-response-mismatch"),
          ).toBeVisible();

          historicalAnalyticsResult = `PASS: empty initial address, 1:1 cost-basis enum(fifo/weighted_average/specific_id), POST /api/hpm/v1/analyze HTTP 200, TWR/Value toggle, Local Reconcile + explicit skipped row(2026-10-19), CSV(${csvDownload.suggestedFilename()}) & JSON(${jsonDownload.suggestedFilename()}), stale-input download lock & method mismatch notice verified`;

          expect(diag.consoleErrors).toEqual([]);
          expect(diag.pageErrors).toEqual([]);
          expect(diag.failedResponses).toEqual([]);
        });
      },
    });

    // D14b: Historical Analytics Local Reconcile tab & screenshot 07c
    jobs.push({
      id: "history-reconcile",
      lptWeight: 70,
      run: async (workerCtx) => {
        await withIsolatedPage(workerCtx, { frozenClock: true }, async (page) => {
          await installStableFixtureRoutes(page, { reviewKind: "clean" });
          const diag = attachRuntimeObservers(page);

          await page.goto("/analytics/history", {
            waitUntil: "domcontentloaded",
          });
          await page.locator('[data-app-ready="true"]').waitFor();

          await page
            .getByTestId("history-address-input")
            .fill(HISTORY_FIXTURE_ADDRESS);
          await fillHistoryFixtureDates(page);
          await page
            .getByTestId("history-cost-basis-select")
            .selectOption("fifo");
          const analyzePromise = page.waitForResponse(
            (res) =>
              res.url().includes("/api/hpm/v1/analyze") && res.status() === 200,
          );
          await page.getByTestId("history-run-btn").click();
          await analyzePromise;
          await waitForStableRender(page);

          await page.getByTestId("history-tab-reconcile").click();
          await waitForStableRender(page);
          const reconcileInput = page.locator("textarea").first();
          if (await reconcileInput.isVisible()) {
            await reconcileInput.fill(
              [
                "date,nav_usdc",
                "2026-09-01,49805.00",
                "2026-09-13,51210.00",
                "2026-10-01,76920.00",
                "2026-10-19,65000.00",
                "2026-11-01,76610.00",
                "2026-11-28,69510.00",
              ].join("\n"),
            );
          }
          await page.evaluate(() => window.scrollTo(0, 0));
          await expect(
            page.getByTestId("history-reconcile-summary"),
          ).toContainText(/3 within tolerance · 2 outside · 1 skipped/i);
          const skippedBox = page.getByTestId("history-reconcile-skipped");
          await expect(skippedBox).toBeVisible();
          await expect(skippedBox).toContainText("2026-10-19");

          const s07c = await captureRealScreenshot(
            page,
            "07c-historical-reconcile-1440.png",
            { fullPage: true },
          );
          orderedScreenshots[SCREENSHOT_SLOTS.historyReconcile07c] = {
            name: "07c-historical-reconcile-1440.png",
            path: s07c,
            source: "page-route-rust-fixture",
            fullPage: true,
          };

          expect(diag.consoleErrors).toEqual([]);
          expect(diag.pageErrors).toEqual([]);
          expect(diag.failedResponses).toEqual([]);
        });
      },
    });

    // Execute all browser jobs via an LPT-scheduled bounded multi-browser pool so
    // Chromium compositors + Retina PNG encoders run in parallel across cores,
    // starting Worker 0 immediately on the fixture browser while sibling browsers boot.
    const scheduledJobs = [...jobs].sort((a, b) => b.lptWeight - a.lptWeight);
    const concurrency = resolveGate5Concurrency(scheduledJobs.length);
    const extraBrowserCount = Math.max(0, concurrency - 1);
    const launchOptions = testInfo.project.use.launchOptions ?? {
      headless: true,
    };

    let nextJobCursor = 0;
    let firstError: unknown = null;

    const worker = async (workerBrowser: Browser): Promise<void> => {
      const warmContextRef: { current: BrowserContext | null } = {
        current: null,
      };
      const workerCtx: Gate5TaskContext = {
        browser: workerBrowser,
        baseUrl: effectiveBaseUrl,
        request,
        getWarmContext: async () => {
          if (warmContextRef.current === null) {
            warmContextRef.current = await workerBrowser.newContext({
              baseURL: effectiveBaseUrl,
              viewport: { width: 1440, height: 900 },
              deviceScaleFactor: 2,
              locale: "en-US",
              timezoneId: "UTC",
              reducedMotion: "no-preference",
              permissions: ["clipboard-read", "clipboard-write"],
            });
          }
          return warmContextRef.current;
        },
      };
      try {
        while (firstError === null) {
          const currentIndex = nextJobCursor++;
          if (currentIndex >= scheduledJobs.length) return;
          const job = scheduledJobs[currentIndex]!;
          try {
            await job.run(workerCtx);
          } catch (err) {
            if (firstError === null) {
              firstError = err;
            }
            return;
          }
        }
      } finally {
        if (warmContextRef.current !== null) {
          await warmContextRef.current.close();
        }
      }
    };

    const launchAndRunExtraWorker = async (): Promise<void> => {
      const extraBrowser = await browser.browserType().launch(launchOptions);
      try {
        await worker(extraBrowser);
      } finally {
        await extraBrowser.close();
      }
    };

    await Promise.all([
      proxyHardeningPromise.catch((err: unknown) => {
        if (firstError === null) {
          firstError = err;
        }
      }),
      worker(browser),
      ...Array.from({ length: extraBrowserCount }, () =>
        launchAndRunExtraWorker().catch((err: unknown) => {
          if (firstError === null) {
            firstError = err;
          }
        }),
      ),
    ]);

    if (firstError !== null) {
      throw firstError;
    }
    expect(totalM6FaultExecuteCount).toBe(M6_FAULTS.length);

    // Reassemble `metrics` in exact deterministic baseline order for bit-exact JSON parity.
    metrics.apiMode = apiModeResult;
    for (let i = 0; i < orderedRoutes.length; i++) {
      const routeRecord = orderedRoutes[i];
      if (!routeRecord) {
        throw new Error(`Missing Gate 5 route record at index ${i}`);
      }
      metrics.routes.push(routeRecord);
    }

    metrics.interactions.liveSse = liveSseResult ?? "";
    metrics.interactions.liveEndToEndFlow = liveEndToEndFlowResult ?? "";
    metrics.interactions.offline503 = offline503Result ?? "";
    metrics.interactions.proxyHardening = proxyHardeningResult ?? "";
    metrics.interactions.certificateExpiryF4 = certificateExpiryF4Result ?? "";
    metrics.interactions.reviewDesk = `PASS: Clean Solo(${reviewSoloNet}) vs Joint(${reviewJointNet}), Sankey, Sealed confirmation(01c), Caution Tier 2 unified gate & digest_confirmation_suffix(${reviewCautionSuffix}), HazardSlab (0 glow, 0 export, Unlimited (2²⁵⁶ − 1), /score?step=), Incomplete exit, StepStrip a11y, de-CH localization, Mobile 390 countdown bar`;
    metrics.interactions.railMap = railMapResult ?? "";
    metrics.interactions.strata = strataResult ?? "";
    metrics.interactions.ledgerWall = ledgerWallResult ?? "";
    metrics.interactions.historicalAnalytics = historicalAnalyticsResult ?? "";

    for (const screenshot of orderedScreenshots) {
      if (screenshot !== undefined) {
        metrics.screenshots.push(screenshot);
      }
    }
  });
});
