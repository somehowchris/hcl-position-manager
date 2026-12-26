import { AxeBuilder } from "@axe-core/playwright";
import { expect, test, type Page, type TestInfo } from "@playwright/test";

const axeTags = ["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"];

async function captureCanvas(page: Page, info: TestInfo, name = "canvas.png") {
  await page.evaluate(async () => { await document.fonts.ready; });
  await page.screenshot({ path: info.outputPath(name), fullPage: true, animations: "disabled", scale: "css" });
}

async function analyzeStoryA11y(page: Page) {
  for (let attempt = 0; attempt < 30; attempt += 1) {
    try {
      return await new AxeBuilder({ page }).include("#storybook-root").withTags(axeTags).analyze();
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (!message.includes("Axe is already running") || attempt === 29) {
        throw error;
      }
      await page.waitForTimeout(150);
    }
  }
  throw new Error("unreachable");
}

test.afterEach(async ({ page, baseURL }, info) => {
  if (info.status !== "passed") return;
  const unexpectedRequests = (await page.requests()).map((request) => new URL(request.url()))
    .filter((url) => url.origin !== baseURL || url.pathname.startsWith("/api/"));
  expect(unexpectedRequests.map(String)).toEqual([]);
  await expect(page.locator(".viz-workbench")).toHaveCSS("font-family", /^Geist/);
  const a11y = await analyzeStoryA11y(page);
  expect(a11y.violations).toEqual([]);
  await captureCanvas(page, info);
});

test("review verdicts and safety states", async ({ page }) => {
  await page.goto("/iframe.html?id=workbench-review--verdicts&viewMode=story");
  await expect(page.getByRole("heading", { name: "Ready to export." })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Review required." })).toBeVisible();
  await expect(page.getByRole("alert")).toContainText("Export blocked.");
});

test("review the preview-locked certificate and reach Flow with the keyboard", async ({ page }) => {
  await page.goto("/iframe.html?id=workbench-review--review-workspace&viewMode=story");
  await expect(page.getByRole("heading", { level: 1, name: "Preview only. Not certified." })).toBeVisible();
  const decision = page.getByTestId("review-decision");
  await expect(decision.getByTestId("certificate-expiry-box")).toBeVisible();
  await expect(decision.getByTestId("rail-exit-figure")).toBeVisible();
  await expect(decision.getByTestId("sign-execute-btn")).toBeDisabled();
  await expect(decision.getByTestId("download-unsigned-btn")).toBeDisabled();

  await page.getByRole("tab", { name: "Valuation", exact: true }).press("ArrowRight");
  const flow = page.getByRole("tab", { name: "Flow", exact: true });
  await expect(flow).toBeFocused();
  await expect(flow).toHaveAttribute("aria-selected", "true");
  await expect(page.getByTestId("dual-band-sankey")).toBeVisible();
});

test("compare exit costs and open and dismiss provenance", async ({ page }, info) => {
  await page.goto("/iframe.html?id=workbench-review--valuation-and-provenance&viewMode=story");
  const exit = page.getByTestId("story-valuation-exit");
  await expect(exit).toContainText("11,972.00");
  await expect(exit).toHaveAttribute("aria-expanded", "false");
  await page.getByRole("button", { name: "Solo", exact: true }).click();
  await expect(exit).toContainText("11,920.00");
  await exit.focus();
  await page.keyboard.press("i");
  await expect(page.getByRole("dialog")).toContainText("Base #23,800,000");
  await captureCanvas(page, info, "provenance-open.png");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
});

test("phone layout with dark, high contrast, and CVD+ settings", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/iframe.html?id=workbench-review--verdicts&viewMode=story&globals=scheme:dark;cvd:plus;contrast:more;locale:de-CH");
  const root = page.locator("html");
  await expect(root).toHaveAttribute("data-scheme", "dark");
  await expect(root).toHaveAttribute("data-cvd", "plus");
  await expect(root).toHaveAttribute("data-contrast", "more");
  await expect(root).toHaveAttribute("lang", "de-CH");
  await expect(page.getByRole("alert")).toBeVisible();
  expect(await root.evaluate((el) => el.scrollWidth)).toBe(390);
});

test("inspect, zoom and reset the execution rail", async ({ page }) => {
  await page.goto("/iframe.html?id=workbench-rail--inspect-and-zoom&viewMode=story");
  const zoom = page.getByRole("status", { name: "Rail zoom", exact: true });
  await expect(page.getByRole("heading", { name: "Swap to USDC" })).toBeVisible();
  await expect(zoom).toHaveText("100%");
  await page.getByRole("button", { name: "Zoom in", exact: true }).click();
  await expect(zoom).not.toHaveText("100%");
  await page.getByRole("button", { name: "Reset map", exact: true }).click();
  await expect(zoom).toHaveText("100%");
});

test("edit strategy and clear previous diagnostic", async ({ page }, info) => {
  await page.goto("/iframe.html?id=workbench-score--edit-diagnostic&viewMode=story");
  const editor = page.getByLabel("HCL strategy source editor", { exact: true });
  await expect(editor).toBeVisible();
  await expect(page.getByRole("status")).toHaveText("One diagnostic at line 2");
  await captureCanvas(page, info, "diagnostic-visible.png");
  await editor.press("End");
  await page.keyboard.type(" ");
  await expect(page.getByRole("status")).toHaveText("Source changed. Recheck the strategy.");
});

test("complete the Score authoring sequence and expose its exact review handoff", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/iframe.html?id=workbench-score--workspace&viewMode=story");
  await expect(page.getByRole("textbox", { name: "HCL strategy source editor" })).toBeVisible();
  const review = page.getByRole("link", { name: "Open in Review Desk" });
  await expect(review).toHaveAttribute("href", /^\/\?plan=0x[\da-f]{64}&execution=0x[\da-f]{64}$/i);
  await expect(review).toHaveAttribute("data-variant", "primary");
  await expect(page.getByRole("tabpanel", { name: "REVM Trace" })).toContainText("Live fork");
});

test("retry an offline workbench", async ({ page }) => {
  await page.goto("/iframe.html?id=workbench-recovery-and-valuation-states--offline&viewMode=story");
  await expect(page.getByRole("status")).toContainText("HTTP 503");
  const retry = page.getByTestId("retry-backend-btn");
  await expect(retry).toBeEnabled();
  await retry.click();
  await expect(retry).toBeEnabled();
});

test("empty state links to strategy authoring", async ({ page }) => {
  await page.goto("/iframe.html?id=workbench-recovery-and-valuation-states--empty&viewMode=story");
  await expect(page.getByRole("link", { name: "Open Score" })).toHaveAttribute("href", "/score");
});

test("narrow recovery keeps the next action visible to a keyboard in forced colors", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 740 });
  await page.emulateMedia({ forcedColors: "active", reducedMotion: "reduce" });
  await page.goto("/iframe.html?id=workbench-recovery-and-valuation-states--empty&viewMode=story");
  const action = page.getByRole("link", { name: "Open Score" });
  await expect(action).toBeInViewport();
  await page.keyboard.press("Tab");
  await expect(action).toBeFocused();
  await expect(action).toHaveCSS("outline-style", "solid");
  await expect(action).toHaveCSS("transition-duration", "0s");
  expect(await page.locator("html").evaluate((element) => element.scrollWidth)).toBe(320);
});

test("distinguish incomplete, unpriced and unavailable valuation", async ({ page }) => {
  await page.goto("/iframe.html?id=workbench-recovery-and-valuation-states--portfolio-values&viewMode=story");
  await expect(page.getByRole("heading", { name: "Portfolio values" })).toBeVisible();
  for (const label of ["Partial coverage", "Missing reference price", "No executable route"]) {
    await expect(page.getByText(label, { exact: true })).toBeVisible();
  }
});

test("filter positions in the Fleet ledger", async ({ page }) => {
  await page.goto("/iframe.html?id=workbench-portfolio--fleet&viewMode=story");
  const ledger = page.getByTestId("fleet-virtual-list");
  await expect(ledger.getByText(/Aave v3 Base/)).toBeVisible();
  const search = page.getByTestId("fleet-search-input");
  await search.fill("Pendle");
  await expect(ledger.getByText(/Aave v3 Base/)).toHaveCount(0);
  await expect(ledger.getByText(/Pendle v4 PT-mooAeroCLM/)).toBeVisible();
  await search.clear();
  await expect(ledger.getByText(/Aave v3 Base/)).toBeVisible();
});

test("inspect an owned position layer on a phone", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/iframe.html?id=workbench-portfolio--strata&viewMode=story");
  const layer = page.getByTestId("strata-select-strata.pendle_v4_pt");
  await layer.click();
  await expect(layer).toHaveAttribute("aria-pressed", "true");
  await page.getByRole("button", { name: "Inspect selected layer" }).click();
  const inspector = page.locator("#strata-layer-inspector");
  await expect(inspector).toBeFocused();
  await expect(inspector.getByText(/Pendle v4 PT-mooAeroCLM/).first()).toBeVisible();
  expect(await page.locator("html").evaluate((element) => element.scrollWidth)).toBe(390);
});

test("choose a checkpoint and compare per-period history", async ({ page }) => {
  await page.goto("/iframe.html?id=workbench-history--checkpoints-and-attribution&viewMode=story");
  await expect(page.getByTestId("history-nav-svg")).toBeVisible();
  const selector = page.getByTestId("history-checkpoint-selector");
  await selector.press("Home");
  await selector.press("Enter");
  await expect(page.getByTestId("history-pin-summary")).toContainText("2026-09-01");
  await page.getByRole("button", { name: "Per period" }).click();
  await expect(page.getByTestId("history-period-svg")).toBeVisible();
});

test("switch a multi-wave execution plan between map and steps", async ({ page }) => {
  await page.goto("/iframe.html?id=workbench-rail--execution-plan&viewMode=story");
  await expect(page.getByTestId("rail-map-canvas")).toBeVisible();
  await page.getByTestId("rails-view-steps").click();
  await expect(page.getByRole("grid", { name: /execution steps/i })).toBeVisible();
  const selected = page.locator("#rail-selected-step");
  const label = await selected.textContent();
  await page.getByRole("button", { name: "Next step", exact: true }).click();
  await expect(selected).not.toHaveText(label ?? "");
  await page.getByTestId("rails-view-canvas").click();
  await expect(page.getByTestId("rail-map-canvas")).toBeVisible();
});
