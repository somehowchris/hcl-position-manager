import { expect, test, type Page } from "@playwright/test";
import {
  ALL_ROUTES,
  attachRuntimeObservers,
  auditKeyboardNavigation,
  checkHorizontalOverflow,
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
): Promise<void> {
  const baseUrl = process.env.E2E_BASE_URL ?? "http://127.0.0.1:3000";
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

  // 1. All 6 routes x (Light, Dark, CVD+) at 1440x900
  const THEME_MATRIX: ReadonlyArray<{
    label: string;
    scheme: "light" | "dark";
    cvd: "off" | "plus";
  }> = [
    { label: "light", scheme: "light", cvd: "off" },
    { label: "dark", scheme: "dark", cvd: "off" },
    { label: "cvd-plus", scheme: "light", cvd: "plus" },
  ];

  for (const route of ALL_ROUTES) {
    for (const theme of THEME_MATRIX) {
      test(`axe + keyboard + overflow: ${route.key} [${theme.label}, en-US, 1440x900]`, async ({
        page,
      }) => {
        await page.setViewportSize({ width: 1440, height: 900 });
        await page.clock.install({ time: new Date(FROZEN_ISO) });
        await applyPreferences(page, {
          scheme: theme.scheme,
          cvd: theme.cvd,
          locale: "en-US",
        });
        await installFixtureRoutes(page, {
          reviewKind: "clean",
          ...fixtureKindForRoute(route.path),
        });
        if (route.path === "/score") {
          await installCatalogFixture(page);
        }
        const diag = attachRuntimeObservers(page);

        await page.goto(route.path, { waitUntil: "domcontentloaded" });
        await page.locator('[data-app-ready="true"]').waitFor();
        await waitForStableRender(page);

        await expect(page.locator("html")).toHaveAttribute(
          "data-scheme",
          theme.scheme,
        );
        await expect(page.locator("html")).toHaveAttribute(
          "data-cvd",
          theme.cvd,
        );
        await expect(page.locator("html")).toHaveAttribute("lang", "en-US");

        if (route.path === "/") {
          await assertStepStripA11y(page, 1);
        }

        const axe = await runAxeAudit(
          page,
          `${route.path}:${theme.label}:en-US:1440x900`,
        );
        const overflow = await checkHorizontalOverflow(page);
        const keyboard = await auditKeyboardNavigation(page, 10);

        gate4Records.push({
          route: route.path,
          state: "clean",
          scheme: theme.scheme,
          cvd: theme.cvd,
          locale: "en-US",
          viewport: "1440x900",
          axe,
          overflowPx: overflow.overflowPx,
          tabStepsMoved: keyboard.tabStepsMoved,
          visibleFocusSteps: keyboard.visibleFocusSteps,
          occludedFocusElements: keyboard.occludedFocusElements,
          consoleErrors: diag.consoleErrors.length,
          hydrationWarnings: diag.hydrationWarnings.length,
          pageErrors: diag.pageErrors.length,
          failedResponses: diag.failedResponses.length,
          externalFontRequests: diag.externalFontRequests.length,
        });

        expect(
          axe.violations.filter(
            (v) => v.impact === "critical" || v.impact === "serious",
          ),
          `WCAG critical/serious violations on ${route.path} (${theme.label}): ${JSON.stringify(axe.violations)}`,
        ).toEqual([]);
        expect(overflow.overflowPx).toBeLessThanOrEqual(1);
        expect(keyboard.skipLinkPresent).toBe(true);
        expect(keyboard.tabStepsMoved).toBeGreaterThanOrEqual(5);
        expect(keyboard.occludedFocusElements).toEqual([]);
        expect(diag.consoleErrors).toEqual([]);
        expect(diag.hydrationWarnings).toEqual([]);
        expect(diag.pageErrors).toEqual([]);
        expect(diag.failedResponses).toEqual([]);
        expect(diag.externalFontRequests).toEqual([]);
      });
    }
  }

  // 2. All 6 routes x (de-CH, pseudo) i18n stress tests at 1440x900
  const LOCALE_MATRIX: ReadonlyArray<{
    locale: "de-CH" | "pseudo";
    expectedLang: string;
  }> = [
    { locale: "de-CH", expectedLang: "de-CH" },
    { locale: "pseudo", expectedLang: "en-XA" },
  ];

  for (const route of ALL_ROUTES) {
    for (const loc of LOCALE_MATRIX) {
      test(`axe + i18n + overflow: ${route.key} [light, ${loc.locale}, 1440x900]`, async ({
        page,
      }) => {
        await page.setViewportSize({ width: 1440, height: 900 });
        await page.clock.install({ time: new Date(FROZEN_ISO) });
        await applyPreferences(page, {
          scheme: "light",
          cvd: "off",
          locale: loc.locale,
        });
        await installFixtureRoutes(page, {
          reviewKind: "clean",
          ...fixtureKindForRoute(route.path),
        });
        if (route.path === "/score") {
          await installCatalogFixture(page);
        }
        const diag = attachRuntimeObservers(page);

        await page.goto(route.path, { waitUntil: "domcontentloaded" });
        await page.locator('[data-app-ready="true"]').waitFor();
        await waitForStableRender(page);

        await expect(page.locator("html")).toHaveAttribute(
          "lang",
          loc.expectedLang,
        );

        const axe = await runAxeAudit(
          page,
          `${route.path}:light:${loc.locale}:1440x900`,
        );
        const overflow = await checkHorizontalOverflow(page);

        gate4Records.push({
          route: route.path,
          state: "clean",
          scheme: "light",
          cvd: "off",
          locale: loc.locale,
          viewport: "1440x900",
          axe,
          overflowPx: overflow.overflowPx,
          tabStepsMoved: 0,
          visibleFocusSteps: 0,
          occludedFocusElements: [],
          consoleErrors: diag.consoleErrors.length,
          hydrationWarnings: diag.hydrationWarnings.length,
          pageErrors: diag.pageErrors.length,
          failedResponses: diag.failedResponses.length,
          externalFontRequests: diag.externalFontRequests.length,
        });

        expect(
          axe.violations.filter(
            (v) => v.impact === "critical" || v.impact === "serious",
          ),
          `WCAG critical/serious violations on ${route.path} (${loc.locale}): ${JSON.stringify(axe.violations)}`,
        ).toEqual([]);
        expect(overflow.overflowPx).toBeLessThanOrEqual(1);
        expect(diag.consoleErrors).toEqual([]);
        expect(diag.hydrationWarnings).toEqual([]);
        expect(diag.pageErrors).toEqual([]);
        expect(diag.failedResponses).toEqual([]);
        expect(diag.externalFontRequests).toEqual([]);
      });
    }
  }

  // 3. All 6 routes at Mobile 390x844 (overflow + axe + keyboard focus non-occlusion)
  for (const route of ALL_ROUTES) {
    test(`mobile reflow + axe + keyboard: ${route.key} [light, en-US, 390x844]`, async ({
      page,
    }) => {
      await page.setViewportSize({ width: 390, height: 844 });
      await page.clock.install({ time: new Date(FROZEN_ISO) });
      await applyPreferences(page, {
        scheme: "light",
        cvd: "off",
        locale: "en-US",
      });
      await installFixtureRoutes(page, {
        reviewKind: "clean",
        ...fixtureKindForRoute(route.path),
      });
      if (route.path === "/score") {
        await installCatalogFixture(page);
      }
      const diag = attachRuntimeObservers(page);

      await page.goto(route.path, { waitUntil: "domcontentloaded" });
      await page.locator('[data-app-ready="true"]').waitFor();
      await waitForStableRender(page);

      const axe = await runAxeAudit(
        page,
        `${route.path}:light:en-US:390x844`,
      );
      const overflow = await checkHorizontalOverflow(page);
      const keyboard = await auditKeyboardNavigation(page, 8);

      gate4Records.push({
        route: route.path,
        state: "clean",
        scheme: "light",
        cvd: "off",
        locale: "en-US",
        viewport: "390x844",
        axe,
        overflowPx: overflow.overflowPx,
        tabStepsMoved: keyboard.tabStepsMoved,
        visibleFocusSteps: keyboard.visibleFocusSteps,
        occludedFocusElements: keyboard.occludedFocusElements,
        consoleErrors: diag.consoleErrors.length,
        hydrationWarnings: diag.hydrationWarnings.length,
        pageErrors: diag.pageErrors.length,
        failedResponses: diag.failedResponses.length,
        externalFontRequests: diag.externalFontRequests.length,
      });

      expect(
        axe.violations.filter(
          (v) => v.impact === "critical" || v.impact === "serious",
        ),
        `WCAG critical/serious violations on ${route.path} (390x844): ${JSON.stringify(axe.violations)}`,
      ).toEqual([]);
      expect(overflow.overflowPx).toBeLessThanOrEqual(1);
      expect(keyboard.occludedFocusElements).toEqual([]);
      expect(diag.consoleErrors).toEqual([]);
      expect(diag.hydrationWarnings).toEqual([]);
      expect(diag.pageErrors).toEqual([]);
      expect(diag.failedResponses).toEqual([]);
    });
  }

  // 4. CVD+ Caution & Critical HazardSlab axe verification + interactive controls + forced-colors + 320px reflow
  test("CVD+ Caution & HazardSlab axe + interactive theme/CVD+/locale + reduced-motion + forced-colors + 320px reflow", async ({
    page,
  }) => {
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
