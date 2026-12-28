import os from "node:os";
import { expect, test, type BrowserContext, type Page } from "@playwright/test";
import {
  ALL_ROUTES,
  attachScopedRuntimeObservers,
  auditKeyboardNavigation,
  checkHorizontalOverflow,
  preinstallAxeScript,
  recordMetricsArtifact,
  runAxeAudit,
  waitForStableRender,
  type AxeAuditResult,
} from "./helpers/audit";
import { FROZEN_ISO, installCatalogFixture, installFixtureRoutes } from "./fixtures/scenarios";

interface Gate4Record {
  route: string;
  state: string;
  scheme: "light" | "dark";
  cvd: "off" | "plus";
  locale: "en-US" | "de-CH" | "pseudo";
  viewport: string;
  axe: AxeAuditResult;
  overflowPx: number;
  tabStepsMoved: number;
  visibleFocusSteps: number;
  occludedFocusElements: string[];
  consoleErrors: number;
  hydrationWarnings: number;
  pageErrors: number;
  failedResponses: number;
  externalFontRequests: number;
}

const gate4Records: Gate4Record[] = [];

async function applyPreferences(
  page: Page,
  prefs: {
    scheme: "light" | "dark";
    cvd: "off" | "plus";
    locale: "en-US" | "de-CH" | "pseudo";
  },
  baseUrlOverride?: string,
): Promise<void> {
  const baseUrl = baseUrlOverride ?? process.env.E2E_BASE_URL ?? "http://127.0.0.1:3000";
  const url = new URL(baseUrl);
  await page.context().clearCookies();
  await page.context().addCookies([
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

type MatrixRoute = (typeof ALL_ROUTES)[number];

interface Gate4MatrixJob {
  readonly orderIndex: number;
  readonly kind: "theme" | "locale" | "mobile";
  readonly route: MatrixRoute;
  readonly label: string;
  readonly scheme: "light" | "dark";
  readonly cvd: "off" | "plus";
  readonly locale: "en-US" | "de-CH" | "pseudo";
  readonly expectedLang: string;
  readonly viewport: { readonly width: number; readonly height: number };
  readonly viewportLabel: string;
  readonly axeLabel: string;
  readonly keyboardSteps: number;
  readonly assertDesktopKeyboard: boolean;
  readonly assertSchemeAndCvd: boolean;
  readonly assertLang: boolean;
  readonly assertStepStrip: boolean;
  readonly assertExternalFonts: boolean;
  readonly lptWeight: number;
}

const ROUTE_LPT_WEIGHT: Record<string, number> = {
  "ledger-wall": 6,
  strata: 5,
  "score-editor": 4,
  "review-desk": 3,
  "rail-map": 2,
  "historical-analytics": 1,
};

function resolveGate4Concurrency(jobCount: number): number {
  const raw = process.env.GATE4_CONCURRENCY?.trim();
  if (raw !== undefined && raw.length > 0) {
    if (!/^[1-9]\d*$/.test(raw)) {
      throw new Error(
        `Invalid GATE4_CONCURRENCY="${raw}": expected a positive integer`,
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

function fixtureKindForRoute(routePath: string): {
  positionsKind: "strata" | "fleet";
} {
  return {
    positionsKind: routePath === "/fleet" ? "fleet" : "strata",
  };
}

async function assertStepStripA11y(
  page: Page,
  expectedCurrentCount: 0 | 1 = 1,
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

test.describe("Gate 4 — WCAG 2.2 AA/AAA (axe-core), CVD+, Keyboard, Overflow & i18n (Firn & Ice)", () => {
  test.afterAll(() => {
    recordMetricsArtifact("gate4-a11y-i18n.json", {
      generatedAt: new Date().toISOString(),
      totalMatrixRuns: gate4Records.length,
      totalCriticalViolations: gate4Records.reduce(
        (acc, r) => acc + r.axe.criticalCount,
        0,
      ),
      totalSeriousViolations: gate4Records.reduce(
        (acc, r) => acc + r.axe.seriousCount,
        0,
      ),
      totalModerateViolations: gate4Records.reduce(
        (acc, r) => acc + r.axe.moderateCount,
        0,
      ),
      totalMinorViolations: gate4Records.reduce(
        (acc, r) => acc + r.axe.minorCount,
        0,
      ),
      maxOverflowPx: Math.max(0, ...gate4Records.map((r) => r.overflowPx)),
      totalExternalFontRequests: gate4Records.reduce(
        (acc, r) => acc + r.externalFontRequests,
        0,
      ),
      records: gate4Records,
    });
  });

  // 1-3. All 36 independent matrix cells (6 routes x [light, dark, cvd-plus, de-CH, pseudo, mobile 390x844])
  // executed in an LPT-scheduled bounded parallel pool of fresh isolated BrowserContexts,
  // writing into pre-allocated `orderedResults[job.orderIndex]` for bit-exact deterministic JSON parity.
  const THEME_MATRIX: ReadonlyArray<{
    label: string;
    scheme: "light" | "dark";
    cvd: "off" | "plus";
  }> = [
    { label: "light", scheme: "light", cvd: "off" },
    { label: "dark", scheme: "dark", cvd: "off" },
    { label: "cvd-plus", scheme: "light", cvd: "plus" },
  ];

  const LOCALE_MATRIX: ReadonlyArray<{
    locale: "de-CH" | "pseudo";
    expectedLang: string;
  }> = [
    { locale: "de-CH", expectedLang: "de-CH" },
    { locale: "pseudo", expectedLang: "en-XA" },
  ];

  test("axe + keyboard + overflow + i18n + mobile 36-cell matrix (parallel isolated contexts)", async ({
    browser,
    baseURL,
  }) => {
    test.setTimeout(120_000);
    const effectiveBaseUrl =
      baseURL ?? process.env.E2E_BASE_URL ?? "http://127.0.0.1:3000";

    const jobs: Gate4MatrixJob[] = [];
    let orderIndex = 0;

    // Preserve exact original record ordering:
    //   0..17  = 6 routes x (light, dark, cvd-plus) @ 1440x900
    //   18..29 = 6 routes x (de-CH, pseudo)         @ 1440x900
    //   30..35 = 6 routes @ mobile 390x844
    for (const route of ALL_ROUTES) {
      const routeWeight = ROUTE_LPT_WEIGHT[route.key] ?? 1;
      for (const theme of THEME_MATRIX) {
        jobs.push({
          orderIndex: orderIndex++,
          kind: "theme",
          route,
          label: `${route.key} [${theme.label}, en-US, 1440x900]`,
          scheme: theme.scheme,
          cvd: theme.cvd,
          locale: "en-US",
          expectedLang: "en-US",
          viewport: { width: 1440, height: 900 },
          viewportLabel: "1440x900",
          axeLabel: `${route.path}:${theme.label}:en-US:1440x900`,
          keyboardSteps: 10,
          assertDesktopKeyboard: true,
          assertSchemeAndCvd: true,
          assertLang: true,
          assertStepStrip: route.path === "/",
          assertExternalFonts: true,
          lptWeight: routeWeight * 10 + 3,
        });
      }
    }

    for (const route of ALL_ROUTES) {
      const routeWeight = ROUTE_LPT_WEIGHT[route.key] ?? 1;
      for (const loc of LOCALE_MATRIX) {
        jobs.push({
          orderIndex: orderIndex++,
          kind: "locale",
          route,
          label: `${route.key} [light, ${loc.locale}, 1440x900]`,
          scheme: "light",
          cvd: "off",
          locale: loc.locale,
          expectedLang: loc.expectedLang,
          viewport: { width: 1440, height: 900 },
          viewportLabel: "1440x900",
          axeLabel: `${route.path}:light:${loc.locale}:1440x900`,
          keyboardSteps: 0,
          assertDesktopKeyboard: false,
          assertSchemeAndCvd: false,
          assertLang: true,
          assertStepStrip: false,
          assertExternalFonts: true,
          lptWeight: routeWeight * 10 + 2,
        });
      }
    }

    for (const route of ALL_ROUTES) {
      const routeWeight = ROUTE_LPT_WEIGHT[route.key] ?? 1;
      jobs.push({
        orderIndex: orderIndex++,
        kind: "mobile",
        route,
        label: `${route.key} [light, en-US, 390x844]`,
        scheme: "light",
        cvd: "off",
        locale: "en-US",
        expectedLang: "en-US",
        viewport: { width: 390, height: 844 },
        viewportLabel: "390x844",
        axeLabel: `${route.path}:light:en-US:390x844`,
        keyboardSteps: 8,
        assertDesktopKeyboard: false,
        assertSchemeAndCvd: false,
        assertLang: false,
        assertStepStrip: false,
        assertExternalFonts: false,
        lptWeight: routeWeight * 10 + 1,
      });
    }

    const orderedResults: Array<Gate4Record | undefined> = Array.from({
      length: jobs.length,
    });
    const scheduledJobs = [...jobs].sort(
      (a, b) => b.lptWeight - a.lptWeight || a.orderIndex - b.orderIndex,
    );
    const concurrency = resolveGate4Concurrency(scheduledJobs.length);
    let nextJobCursor = 0;
    let firstError: unknown = null;

    const runMatrixCell = async (
      page: Page,
      job: Gate4MatrixJob,
      workerState: {
        viewportWidth: number;
        viewportHeight: number;
        positionsKind: "strata" | "fleet" | null;
        hasNavigated: boolean;
      },
    ): Promise<Gate4Record> => {
      if (
        workerState.viewportWidth !== job.viewport.width ||
        workerState.viewportHeight !== job.viewport.height
      ) {
        await page.setViewportSize({
          width: job.viewport.width,
          height: job.viewport.height,
        });
        workerState.viewportWidth = job.viewport.width;
        workerState.viewportHeight = job.viewport.height;
      }

      const desiredPositionsKind = fixtureKindForRoute(job.route.path).positionsKind;
      if (workerState.positionsKind !== desiredPositionsKind) {
        if (workerState.positionsKind !== null) {
          await page.unroute("**/api/hpm/**");
        }
        await installFixtureRoutes(page, {
          reviewKind: "clean",
          positionsKind: desiredPositionsKind,
        });
        await installCatalogFixture(page);
        workerState.positionsKind = desiredPositionsKind;
      }

      if (workerState.hasNavigated) {
        await page.evaluate(() => {
          window.localStorage.clear();
          window.sessionStorage.clear();
        });
        await page.goto("about:blank");
      }

      await applyPreferences(
        page,
        {
          scheme: job.scheme,
          cvd: job.cvd,
          locale: job.locale,
        },
        effectiveBaseUrl,
      );

      const { diag, detach } = attachScopedRuntimeObservers(page);
      try {
        await page.goto(job.route.path, { waitUntil: "domcontentloaded" });
        workerState.hasNavigated = true;
        await page.locator('[data-app-ready="true"]').waitFor();
        await waitForStableRender(page);

        if (job.assertSchemeAndCvd) {
          await expect(page.locator("html")).toHaveAttribute(
            "data-scheme",
            job.scheme,
          );
          await expect(page.locator("html")).toHaveAttribute(
            "data-cvd",
            job.cvd,
          );
        }
        if (job.assertLang) {
          await expect(page.locator("html")).toHaveAttribute(
            "lang",
            job.expectedLang,
          );
        }
        if (job.assertStepStrip) {
          await assertStepStripA11y(page, 1);
        }

        const axe = await runAxeAudit(page, job.axeLabel);
        const overflow = await checkHorizontalOverflow(page);
        const keyboard =
          job.keyboardSteps > 0
            ? await auditKeyboardNavigation(page, job.keyboardSteps)
            : null;

        const record: Gate4Record = {
          route: job.route.path,
          state: "clean",
          scheme: job.scheme,
          cvd: job.cvd,
          locale: job.locale,
          viewport: job.viewportLabel,
          axe,
          overflowPx: overflow.overflowPx,
          tabStepsMoved: keyboard?.tabStepsMoved ?? 0,
          visibleFocusSteps: keyboard?.visibleFocusSteps ?? 0,
          occludedFocusElements: keyboard?.occludedFocusElements ?? [],
          consoleErrors: diag.consoleErrors.length,
          hydrationWarnings: diag.hydrationWarnings.length,
          pageErrors: diag.pageErrors.length,
          failedResponses: diag.failedResponses.length,
          externalFontRequests: diag.externalFontRequests.length,
        };

        expect(
          axe.violations.filter(
            (v) => v.impact === "critical" || v.impact === "serious",
          ),
          `WCAG critical/serious violations on ${job.label}: ${JSON.stringify(axe.violations)}`,
        ).toEqual([]);
        expect(
          overflow.overflowPx,
          `Horizontal overflow on ${job.label}`,
        ).toBeLessThanOrEqual(1);
        if (keyboard !== null) {
          if (job.assertDesktopKeyboard) {
            expect(
              keyboard.skipLinkPresent,
              `Skip link missing on ${job.label}`,
            ).toBe(true);
            expect(
              keyboard.tabStepsMoved,
              `Insufficient keyboard tab steps on ${job.label}`,
            ).toBeGreaterThanOrEqual(5);
          }
          expect(
            keyboard.occludedFocusElements,
            `Occluded focus elements on ${job.label}`,
          ).toEqual([]);
        }
        expect(diag.consoleErrors, `Console errors on ${job.label}`).toEqual(
          [],
        );
        expect(
          diag.hydrationWarnings,
          `Hydration warnings on ${job.label}`,
        ).toEqual([]);
        expect(diag.pageErrors, `Page errors on ${job.label}`).toEqual([]);
        expect(
          diag.failedResponses,
          `Failed HTTP responses on ${job.label}`,
        ).toEqual([]);
        if (job.assertExternalFonts) {
          expect(
            diag.externalFontRequests,
            `External font requests on ${job.label}`,
          ).toEqual([]);
        }

        return record;
      } finally {
        detach();
      }
    };

    const worker = async (): Promise<void> => {
      const context: BrowserContext = await browser.newContext({
        baseURL: effectiveBaseUrl,
        viewport: { width: 1440, height: 900 },
        deviceScaleFactor: 2,
        locale: "en-US",
        timezoneId: "UTC",
        reducedMotion: "no-preference",
      });
      try {
        await preinstallAxeScript(context);
        const page = await context.newPage();
        await page.clock.install({ time: new Date(FROZEN_ISO) });
        const workerState = {
          viewportWidth: 1440,
          viewportHeight: 900,
          positionsKind: null as "strata" | "fleet" | null,
          hasNavigated: false,
        };
        while (firstError === null) {
          const currentIndex = nextJobCursor++;
          if (currentIndex >= scheduledJobs.length) return;
          const job = scheduledJobs[currentIndex]!;
          try {
            orderedResults[job.orderIndex] = await runMatrixCell(
              page,
              job,
              workerState,
            );
          } catch (err) {
            if (firstError === null) {
              firstError = err;
            }
            return;
          }
        }
      } finally {
        await context.close();
      }
    };

    await Promise.all(
      Array.from({ length: concurrency }, () => worker()),
    );

    if (firstError !== null) {
      throw firstError;
    }

    for (let i = 0; i < orderedResults.length; i++) {
      const record = orderedResults[i];
      if (!record) {
        throw new Error(`Missing Gate 4 matrix record at orderIndex=${i}`);
      }
      gate4Records.push(record);
    }
  });

  // 4. CVD+ Caution & Critical HazardSlab axe verification + interactive controls + forced-colors + 320px reflow
  test("CVD+ Caution & HazardSlab axe + interactive theme/CVD+/locale + reduced-motion + forced-colors + 320px reflow", async ({
    page,
  }) => {
    await preinstallAxeScript(page.context());
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.clock.install({ time: new Date(FROZEN_ISO) });
    await applyPreferences(page, {
      scheme: "light",
      cvd: "plus",
      locale: "en-US",
    });

    // Caution Tier 2 under CVD+
    await installFixtureRoutes(page, { reviewKind: "caution" });
    await page.goto("/", { waitUntil: "domcontentloaded" });
    await page.locator('[data-app-ready="true"]').waitFor();
    await waitForStableRender(page);
    await assertStepStripA11y(page, 1);
    const cautionAxe = await runAxeAudit(page, "/:cvd-plus:caution:1440x900");
    gate4Records.push({
      route: "/",
      state: "caution",
      scheme: "light",
      cvd: "plus",
      locale: "en-US",
      viewport: "1440x900",
      axe: cautionAxe,
      overflowPx: (await checkHorizontalOverflow(page)).overflowPx,
      tabStepsMoved: 0,
      visibleFocusSteps: 0,
      occludedFocusElements: [],
      consoleErrors: 0,
      hydrationWarnings: 0,
      pageErrors: 0,
      failedResponses: 0,
      externalFontRequests: 0,
    });
    expect(
      cautionAxe.violations.filter(
        (v) => v.impact === "critical" || v.impact === "serious",
      ),
      `Caution CVD+ axe violations: ${JSON.stringify(cautionAxe.violations)}`,
    ).toEqual([]);

    // Critical HazardSlab under CVD+
    await page.unroute("**/api/hpm/**");
    await installFixtureRoutes(page, { reviewKind: "hazard" });
    await page.goto("/", { waitUntil: "domcontentloaded" });
    await page.locator('[data-app-ready="true"]').waitFor();
    await waitForStableRender(page);
    await expect(page.getByTestId("hazard-slab")).toBeVisible();
    await assertStepStripA11y(page, 1);
    const hazardAxe = await runAxeAudit(page, "/:cvd-plus:hazard:1440x900");
    gate4Records.push({
      route: "/",
      state: "hazard",
      scheme: "light",
      cvd: "plus",
      locale: "en-US",
      viewport: "1440x900",
      axe: hazardAxe,
      overflowPx: (await checkHorizontalOverflow(page)).overflowPx,
      tabStepsMoved: 0,
      visibleFocusSteps: 0,
      occludedFocusElements: [],
      consoleErrors: 0,
      hydrationWarnings: 0,
      pageErrors: 0,
      failedResponses: 0,
      externalFontRequests: 0,
    });
    expect(
      hazardAxe.violations.filter(
        (v) => v.impact === "critical" || v.impact === "serious",
      ),
      `HazardSlab CVD+ axe violations: ${JSON.stringify(hazardAxe.violations)}`,
    ).toEqual([]);

    // Interactive Dark, CVD+, Locale toggles + reduced-motion + forced-colors
    await page.unroute("**/api/hpm/**");
    await installFixtureRoutes(page, { reviewKind: "clean" });
    await applyPreferences(page, {
      scheme: "light",
      cvd: "off",
      locale: "en-US",
    });
    await page.goto("/", { waitUntil: "domcontentloaded" });
    await page.locator('[data-app-ready="true"]').waitFor();
    await waitForStableRender(page);

    await page.getByTestId("scheme-dark-btn").click();
    await expect(page.locator("html")).toHaveAttribute("data-scheme", "dark");

    await page.getByTestId("cvd-toggle-btn").click();
    await expect(page.locator("html")).toHaveAttribute("data-cvd", "plus");

    await page.getByTestId("locale-select").selectOption("de-CH");
    await expect(page.locator("html")).toHaveAttribute("lang", "de-CH");

    await page.getByTestId("locale-select").selectOption("pseudo");
    await expect(page.locator("html")).toHaveAttribute("lang", "en-XA");

    await page.emulateMedia({
      reducedMotion: "reduce",
      forcedColors: "active",
    });
    await waitForStableRender(page);
    const forcedAxe = await runAxeAudit(
      page,
      "/:dark:cvd-plus:forced-colors:reduced-motion",
    );
    expect(
      forcedAxe.violations.filter(
        (v) => v.impact === "critical" || v.impact === "serious",
      ),
      `Forced-colors axe violations: ${JSON.stringify(forcedAxe.violations)}`,
    ).toEqual([]);

    // WCAG 1.4.10 320px reflow check
    await page.emulateMedia({
      reducedMotion: "no-preference",
      forcedColors: "none",
    });
    await page.getByTestId("scheme-light-btn").click();
    await page.getByTestId("cvd-toggle-btn").click();
    await page.getByTestId("locale-select").selectOption("en-US");
    await page.setViewportSize({ width: 320, height: 640 });
    await waitForStableRender(page);
    const reflow320 = await checkHorizontalOverflow(page);
    expect(reflow320.overflowPx).toBeLessThanOrEqual(1);
  });
});
