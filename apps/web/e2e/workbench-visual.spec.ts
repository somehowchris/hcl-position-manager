import { expect, test, type Locator, type Page, type TestInfo } from "@playwright/test";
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
  { name: "history", path: "/analytics/history", heading: "Wallet history" },
  { name: "score", path: "/score", heading: "Strategy Editor" },
] as const;

interface VisualProfile {
  readonly label: string;
  readonly width: number;
  readonly height: number;
  readonly scheme?: "dark";
  readonly cvd?: "plus";
  readonly forcedColors?: "active";
  readonly reducedMotion?: "no-preference";
}

const profiles: readonly VisualProfile[] = [
  { label: "320", width: 320, height: 740 },
  { label: "390", width: 390, height: 844, reducedMotion: "no-preference" },
  { label: "768", width: 768, height: 900 },
  { label: "1024", width: 1024, height: 900 },
  { label: "1440", width: 1440, height: 900, reducedMotion: "no-preference" },
  { label: "390-dark-cvd", width: 390, height: 844, scheme: "dark", cvd: "plus" },
  { label: "1440-dark-cvd", width: 1440, height: 900, scheme: "dark", cvd: "plus" },
  { label: "1440-forced-colors", width: 1440, height: 900, forcedColors: "active" },
];

interface CapturedAttachment {
  readonly name: string;
  readonly path: string;
}

async function capture(
  page: Page,
  info: TestInfo,
  profile: VisualProfile,
  view: string,
  attachments: CapturedAttachment[],
) {
  await page.evaluate(async () => { await document.fonts.ready; });
  const screenshot = info.outputPath(`${view}-${profile.label}.png`);
  await page.screenshot({
    path: screenshot,
    animations: profile.reducedMotion === "no-preference" ? "allow" : "disabled",
    caret: "hide",
    scale: "css",
  });
  attachments.push({ name: `${view} at ${profile.label}`, path: screenshot });
}

async function expectUncovered(target: Locator) {
  await expect.poll(() => target.evaluate((element) => {
    const rect = element.getBoundingClientRect();
    const hit = document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2);
    return hit !== null && element.contains(hit);
  })).toBe(true);
}

async function expectVisibleFocus(target: Locator) {
  await expect(target).toBeFocused();
  await expect(target).toBeInViewport();
  expect(await target.evaluate((element) => {
    const { outlineStyle, outlineWidth, boxShadow } = getComputedStyle(element);
    const hasOutline = outlineStyle !== "none" && Number.parseFloat(outlineWidth) > 0;
    return element.matches(":focus-visible") && (hasOutline || boxShadow !== "none");
  })).toBe(true);
  await expectUncovered(target);
}

async function populateHistory(page: Page) {
  const address = page.getByTestId("history-address-input");
  await expect(address).toHaveAttribute("data-hydrated", "true");
  await address.fill(HISTORY_FIXTURE_ADDRESS);
  await fillHistoryFixtureDates(page);
  await page.getByTestId("history-cost-basis-select").selectOption("fifo");
  await page.getByTestId("history-run-btn").click();
  const chart = page.getByTestId("history-nav-svg");
  await expect(chart).toBeVisible();
  await chart.scrollIntoViewIfNeeded();
}

async function captureRailGraph(
  page: Page,
  info: TestInfo,
  profile: VisualProfile,
  attachments: CapturedAttachment[],
) {
  await expect(page.getByTestId("rails-view-steps")).toHaveAttribute("aria-pressed", "true");
  const canvas = page.getByTestId("rails-view-canvas");
  await canvas.press("Enter");
  await expect(canvas).toHaveAttribute("aria-pressed", "true");
  await expectVisibleFocus(canvas);
  const stage = page.getByTestId("rail-map-canvas");
  await expect(stage).toBeVisible();
  await stage.scrollIntoViewIfNeeded();
  await capture(page, info, profile, "rail-graph", attachments);

  const inspector = page.getByTestId("rail-node-inspector");
  const relation = inspector.getByTestId("rail-relationships").locator('button[data-rail-direction="outbound"]').first();
  const selected = inspector.locator("#rail-detail-heading");
  const previous = await selected.innerText();
  await expect(relation).toBeEnabled();
  await relation.press("Enter");
  await expect(selected).not.toHaveText(previous);
  await expectVisibleFocus(page.locator("#rail-selected-step"));
  await inspector.getByTestId("rail-relationships").scrollIntoViewIfNeeded();
  await capture(page, info, profile, "rail-selected-dependencies", attachments);
}

for (const profile of profiles) {
  const mode = profile.forcedColors ? " in forced colors" : profile.scheme === "dark" ? " in dark mode with CVD+" : "";
  test(`populated routes render at ${profile.width}px${mode}`, async ({ page, baseURL }, info) => {
    test.setTimeout(75_000);
    if (!baseURL) throw new Error("Visual evidence requires a running workbench base URL");
    const { width, height, scheme = "light", cvd = "off", forcedColors = "none", reducedMotion = "reduce" } = profile;
    const contrast = cvd === "plus" ? "more" : "standard";
    const context = page.context();
    await context.addCookies([
      { name: "hpm_scheme", value: scheme, url: baseURL },
      { name: "hpm_cvd", value: cvd, url: baseURL },
      { name: "hpm_contrast", value: contrast, url: baseURL },
    ]);

    const extraPages = await Promise.all(
      Array.from({ length: routes.length - 1 }, () => context.newPage()),
    );
    const routePages: readonly Page[] = [page, ...extraPages];

    try {
      const routeAttachments = await Promise.all(
        routes.map(async ({ name, path, heading }, routeIdx) => {
          const routePage = routePages[routeIdx]!;
          const attachments: CapturedAttachment[] = [];

          await routePage.setViewportSize({ width, height });
          await routePage.emulateMedia({ colorScheme: scheme, forcedColors, reducedMotion });
          await routePage.clock.setFixedTime(new Date(FROZEN_ISO));
          await installFixtureRoutes(routePage, {
            positionsKind: name === "fleet" ? "fleet" : "strata",
          });
          if (name === "score") await installCatalogFixture(routePage);

          await routePage.goto(path, { waitUntil: "domcontentloaded" });
          await expect(routePage.locator('[data-app-ready="true"]')).toBeAttached();
          const title = routePage.getByRole("heading", { level: 1, name: heading });
          await expect(title).toBeVisible();
          await expect(title).toBeInViewport();
          const root = routePage.locator("html");
          await expect(root).toHaveAttribute("data-scheme", scheme);
          await expect(root).toHaveAttribute("data-cvd", cvd);
          await expect(root).toHaveAttribute("data-contrast", contrast);
          await expect.poll(() => root.evaluate((el) => el.scrollWidth)).toBeLessThanOrEqual(width + 1);

          if (name === "review") {
            const decision = routePage.getByTestId("review-decision");
            const horizon = routePage.getByTestId("review-horizon");
            await expect(decision.getByTestId("certificate-expiry-box")).toBeVisible();
            await expect(decision.getByTestId("rail-exit-figure")).toBeVisible();
            await expect(routePage.getByRole("navigation", { name: "Review evidence" }).getByRole("link")).toHaveCount(4);
            const decisionBounds = await decision.boundingBox();
            if (!decisionBounds) throw new Error("Certificate needs a visible layout box");
            expect(Math.abs(decisionBounds.x + decisionBounds.width / 2 - width / 2)).toBeLessThan(3);
            if (forcedColors === "none") {
              await expect(horizon).toBeInViewport({ ratio: 0.4 });
              const titleBounds = await title.boundingBox();
              const horizonBounds = await horizon.boundingBox();
              if (!titleBounds || !horizonBounds) throw new Error("Review verdict and horizon need visible layout boxes");
              expect(Math.abs(titleBounds.x + titleBounds.width / 2 - width / 2)).toBeLessThan(3);
              expect(horizonBounds.width).toBeGreaterThanOrEqual(width - 1);
              expect(horizonBounds.y).toBeGreaterThan(titleBounds.y + titleBounds.height);
              expect(decisionBounds.y).toBeGreaterThanOrEqual(horizonBounds.y + horizonBounds.height);
              const artLoaded = await horizon.evaluate(async (element) => {
                const source = /url\("([^"]+)"\)/.exec(getComputedStyle(element, "::before").backgroundImage)?.[1];
                if (!source) return false;
                const image = new Image();
                image.src = source;
                await image.decode();
                return image.naturalWidth > 0 && image.naturalHeight > 0;
              });
              expect(artLoaded).toBe(true);
            } else {
              await expect(horizon).toBeHidden();
            }

            if (width <= 390) {
              const action = routePage.getByTestId("mobile-export-btn");
              await expect(action).toBeEnabled();
              await expect.poll(() => action.evaluate((element) => {
                const { top, bottom } = element.getBoundingClientRect();
                return top >= 0 && bottom <= window.innerHeight;
              }), { message: "certified action is fully visible in the phone's first fold" }).toBe(true);
              await expectUncovered(action);
            }
          }

          if (name === "score") {
            const editor = routePage.getByRole("textbox", { name: "HCL strategy source editor" });
            await expect(editor).toBeVisible();
            if (width === 390) await expect(editor).toBeInViewport();
          }

          if (name === "history") {
            await expect(routePage.getByTestId("history-address-input")).toBeInViewport();
            await capture(routePage, info, profile, "history-first-fold", attachments);
            await populateHistory(routePage);
            await expect.poll(() => root.evaluate((el) => el.scrollWidth)).toBeLessThanOrEqual(width + 1);
          }

          await capture(routePage, info, profile, name, attachments);

          if (name === "review") {
            if (width === 1440 && scheme === "light" && forcedColors === "none") {
              await routePage.setViewportSize({ width, height: 1460 });
              await capture(routePage, info, profile, "review-composition", attachments);
              await routePage.setViewportSize({ width, height });
            }
            await routePage.getByRole("link", { name: "View certificate", exact: true }).click();
            await expect(routePage.getByRole("heading", { name: "Unsigned export" })).toBeFocused();
            await capture(routePage, info, profile, "review-certificate", attachments);
            const valuation = routePage.getByRole("tab", { name: "Valuation", exact: true });
            const flowTab = routePage.getByRole("tab", { name: "Flow", exact: true });
            await valuation.press("ArrowRight");
            await expect(flowTab).toHaveAttribute("aria-selected", "true");
            await expectVisibleFocus(flowTab);
            await routePage.getByTestId("dual-band-sankey").scrollIntoViewIfNeeded();
            await capture(routePage, info, profile, "review-flow", attachments);
          }
          if (name === "rail" && width === 390) await captureRailGraph(routePage, info, profile, attachments);
          if (name === "history" && forcedColors === "active") {
            const checkpoint = routePage.getByTestId("history-checkpoint-selector");
            await checkpoint.press("Home");
            await expectVisibleFocus(checkpoint);
            await checkpoint.press("Enter");
            await expect(routePage.getByTestId("history-pin-summary")).toContainText("2026-09-01");
            await capture(routePage, info, profile, "history-checkpoint-focus", attachments);
          }

          return attachments;
        }),
      );

      for (const attachments of routeAttachments) {
        for (const attachment of attachments) {
          await info.attach(attachment.name, {
            path: attachment.path,
            contentType: "image/png",
          });
        }
      }
    } finally {
      await Promise.allSettled(extraPages.map((extraPage) => extraPage.close()));
    }
  });
}
