import { expect, test, type Page } from "@playwright/test";
import { installCatalogFixture, installFixtureRoutes } from "./fixtures/scenarios";

const PLAN_ID = `0x${"a".repeat(64)}`;
const EXECUTION_ID = `0x${"b".repeat(64)}`;
const DRAFT = 'action "restored_step" {\n  template = "weth.wrap_base"\n}';

function sourceEditor(page: Page) {
  return page.getByTestId("score-codemirror-editor").locator(".cm-content");
}

async function openScore(page: Page, path = "/score") {
  await page.goto(path);
  await page.locator('[data-app-ready="true"]').waitFor();
  await expect(sourceEditor(page)).toBeVisible();
}

async function replaceSource(page: Page, value: string) {
  const editor = sourceEditor(page);
  await editor.click();
  await editor.press("ControlOrMeta+A");
  await page.keyboard.insertText(value);
}

test("the source comes first at phone width and restores before resolving an exact step", async ({ page, context }, testInfo) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await installFixtureRoutes(page, { reviewKind: "empty" });
  await installCatalogFixture(page);
  await openScore(page);

  await expect(page.getByTestId("score-codemirror-editor")).toBeInViewport();
  await expect(page.getByRole("heading", { name: "Results" })).toBeInViewport();
  const library = page.getByTestId("adr025-catalog-drawer");
  const search = library.getByTestId("catalog-search-input");
  await expect(search).toBeHidden();
  const screenshot = testInfo.outputPath("score-phone.png");
  await page.screenshot({ path: screenshot, animations: "disabled", scale: "css" });
  await testInfo.attach("score-phone-workspace", { path: screenshot, contentType: "image/png" });
  await library.locator("summary").click();
  await expect(search).toBeVisible();

  await replaceSource(page, DRAFT);
  await page.goto("/");
  await openScore(page, "/score?step=restored_step");
  const focus = page.getByTestId("score-focus-notice");
  await expect(focus).toHaveAttribute("data-focus-state", "found");
  await expect(sourceEditor(page).locator(".cm-focus-target")).toHaveText('action "restored_step" {');

  await replaceSource(page, `# operator note\n${DRAFT}`);
  await expect(sourceEditor(page)).toBeFocused();
  await expect(focus).toContainText(/line 2/i);
  await openScore(page, "/score?step=approve_allowance");
  await expect(focus).toHaveAttribute("data-focus-state", "reviewing");
  await expect(sourceEditor(page).locator(".cm-focus-target")).toHaveCount(0);
  await expect(sourceEditor(page)).toContainText("# operator note");
  await expect(page.getByTestId("score-status-banner")).toContainText(/modified/i);

  const otherTab = await context.newPage();
  await installCatalogFixture(otherTab);
  await openScore(otherTab);
  await expect(sourceEditor(otherTab)).not.toContainText("# operator note");
  await otherTab.close();
});

test("a blocked simulation identifies its exact review and a superseded request cannot restore the link", async ({ page }) => {
  await installFixtureRoutes(page, { reviewKind: "hazard" });
  await installCatalogFixture(page);
  let sentSource = "";
  const blocked = {
    passed: false,
    can_approve: false,
    plan_id: PLAN_ID,
    execution_id: EXECUTION_ID,
    simulation_mode: "local_revm",
    report: { gas_breakdown: { tx_gas_used: 100 } },
  };
  await page.route("**/api/hpm/v1/simulate", (route) => {
    sentSource = (route.request().postDataJSON() as { source: string }).source;
    return route.fulfill({ json: blocked });
  });
  await openScore(page);
  await replaceSource(page, DRAFT);
  const simulate = page.getByTestId("score-simulate-btn");
  const review = page.getByTestId("score-open-review-link");
  await simulate.click();
  await expect(review).toHaveAttribute("href", `/?plan=${PLAN_ID}&execution=${EXECUTION_ID}`);
  await expect(page.getByTestId("score-status-banner")).toContainText(/blocked or reverted/i);
  expect(sentSource).toBe(DRAFT);

  await review.click();
  await expect(page).toHaveURL(`/?plan=${PLAN_ID}&execution=${EXECUTION_ID}`);
  await page.getByRole("link", { name: "Score", exact: true }).click();
  await expect(sourceEditor(page)).toContainText('action "restored_step"');
  await expect(review).toHaveCount(0);

  await simulate.click();
  await expect(review).toBeVisible();

  let releaseResponse!: () => void;
  const pending = new Promise<void>((resolve) => { releaseResponse = resolve; });
  let markRequest!: () => void;
  const seen = new Promise<void>((resolve) => { markRequest = resolve; });
  let markReply!: () => void;
  const replied = new Promise<void>((resolve) => { markReply = resolve; });
  await page.route("**/api/hpm/v1/simulate", async (route) => {
    markRequest();
    await pending;
    try {
      await route.fulfill({ json: { ...blocked, passed: true, can_approve: true } });
    } finally {
      markReply();
    }
  });
  await simulate.click();
  await seen;
  await expect(review).toHaveCount(0);
  await replaceSource(page, `# revise before retrying\n${DRAFT}`);
  releaseResponse();
  await replied;
  await expect(page.getByTestId("score-status-banner")).toContainText(/modified/i);
  await expect(review).toHaveCount(0);

  await openScore(page);
  await expect(sourceEditor(page)).toContainText("# revise before retrying");
  await expect(review).toHaveCount(0);
  await expect(page.getByTestId("revm-trace-waterfall")).toHaveCount(0);
});

test("result tabs support arrow navigation with one tab stop", async ({ page }) => {
  await installCatalogFixture(page);
  await openScore(page);
  const tabs = page.getByRole("tablist");
  const diagnostics = tabs.getByRole("tab", { name: "Diagnostics" });
  const stages = tabs.getByRole("tab", { name: "Stages" });
  await diagnostics.focus();
  await diagnostics.press("ArrowRight");
  await expect(stages).toBeFocused();
  await expect(stages).toHaveAttribute("aria-selected", "true");
  await expect(diagnostics).toHaveAttribute("tabindex", "-1");
  await expect(page.getByRole("tabpanel", { name: "Stages" })).toBeVisible();
  await stages.press("Home");
  await expect(diagnostics).toBeFocused();
  await expect(page.getByRole("tabpanel", { name: "Diagnostics" })).toBeVisible();
});

test("the workspace keeps its results in view and advances the primary check", async ({ page }, testInfo) => {
  await installCatalogFixture(page);
  let finishCompile!: () => void;
  const compiling = new Promise<void>((resolve) => { finishCompile = resolve; });
  await page.route("**/api/hpm/v1/compile", async (route) => {
    await compiling;
    await route.fulfill({ json: { success: true, program_id: PLAN_ID, positions: 4, contract_calls: 2 } });
  });
  await page.route("**/api/hpm/v1/plan", (route) => route.fulfill({
    json: { plan_id: PLAN_ID, wave_count: 2, dag: { atomic_bundles: [{}, {}] } },
  }));
  await page.route("**/api/hpm/v1/simulate", (route) => route.fulfill({
    json: {
      passed: true,
      plan_id: PLAN_ID,
      execution_id: EXECUTION_ID,
      simulation_mode: "live_fork",
      report: { gas_breakdown: { tx_gas_used: 184_220 } },
    },
  }));
  await openScore(page);
  const results = page.getByRole("region", { name: "Results" });
  const source = page.getByRole("region", { name: "strategy.hcl" });
  await expect(results).toBeInViewport();
  const sourceBox = await source.boundingBox();
  const resultsBox = await results.boundingBox();
  if (!sourceBox || !resultsBox) throw new Error("Source and results must render in the work surface");
  expect(resultsBox.y).toBeCloseTo(sourceBox.y, 0);
  expect(resultsBox.x).toBeGreaterThanOrEqual(sourceBox.x + sourceBox.width - 1);
  await expect(page.getByTestId("adr025-catalog-drawer")).not.toHaveAttribute("open", "");

  const compile = page.getByTestId("score-compile-btn");
  const plan = page.getByTestId("score-plan-btn");
  const simulate = page.getByTestId("score-simulate-btn");
  const primary = page.locator('[data-ui-actions="score-actions"] [data-variant="primary"]');
  await expect(primary).toHaveCount(1);
  await expect(compile).toHaveAttribute("data-variant", "primary");
  await compile.focus();
  await compile.press("Enter");
  await expect(page.getByTestId("score-status-banner")).toHaveText(/compiling/i);
  await expect(compile).toBeFocused();
  await expect(plan).toBeDisabled();
  finishCompile();
  await expect(plan).toHaveAttribute("data-variant", "primary");
  await expect(compile).toBeFocused();
  await expect(page.getByTestId("score-diagnostics-panel")).toContainText(/zero diagnostics/i);

  await plan.click();
  await expect(simulate).toHaveAttribute("data-variant", "primary");
  await expect(page.getByRole("tabpanel", { name: "Stages" })).toContainText(/Waves/);

  await simulate.click();
  const review = page.getByTestId("score-open-review-link");
  await expect(review).toHaveAttribute("data-variant", "primary");
  await expect(review).toBeInViewport();
  await expect(primary).toHaveCount(1);
  await expect(page.getByTestId("revm-trace-waterfall")).toContainText(/184,220/);
  const screenshot = testInfo.outputPath("score-simulated-workspace.png");
  await page.screenshot({ path: screenshot, animations: "disabled", scale: "css" });
  await testInfo.attach("score-simulated-workspace", { path: screenshot, contentType: "image/png" });
});
