import { expect, test, type Page } from "@playwright/test";
import { installCatalogFixture, installFixtureRoutes } from "./fixtures/scenarios";
import { attachRuntimeObservers, waitForStableRender } from "./helpers/audit";

function sourceEditor(page: Page) {
  return page.getByTestId("score-codemirror-editor").locator(".cm-content");
}

async function openScore(page: Page) {
  await page.goto("/score", { waitUntil: "domcontentloaded" });
  await page.locator('[data-app-ready="true"]').waitFor();
  await expect(sourceEditor(page)).toBeVisible();
  await waitForStableRender(page);
}

test.describe("Score Editor — Live WASM LSP IntelliSense & Live Solved Dependency Graph", () => {
  test("real Rust WASM loads cleanly in Chromium, renders live solved graph, and preserves Astra P1-8 invariants", async ({
    page,
  }) => {
    const diag = attachRuntimeObservers(page);
    await installFixtureRoutes(page, { reviewKind: "empty" });
    await installCatalogFixture(page);

    await openScore(page);

    const graphSection = page.getByTestId("score-live-graph-section");
    await expect(graphSection).toBeVisible();
    await expect(graphSection).toHaveAttribute("data-engine-mode", "wasm", { timeout: 10_000 });
    await expect(graphSection).toHaveAttribute("data-graph-mode", "solved", { timeout: 10_000 });

    // Starter HCL compiles live into a 3-node solved DAG on Base without mutating compileState
    await expect(page.locator('[data-testid^="score-graph-node-"]').first()).toBeVisible({
      timeout: 10_000,
    });
    const nodeCount = await page.locator('[data-testid^="score-graph-node-"]').count();
    expect(nodeCount).toBeGreaterThanOrEqual(3);
    await expect(page.getByTestId("score-graph-lane-base")).toBeVisible();

    // Astra P1-8: Live WASM lint MUST NEVER overwrite status banner or diagnostics panel before explicit Compile
    await expect(page.getByTestId("score-status-banner")).toContainText(/Catalog loaded/i);
    await expect(page.getByTestId("score-status-banner")).toContainText(/Not yet compiled/i);
    await expect(page.getByTestId("score-diagnostics-panel")).toContainText(/Not yet compiled/i);
    await expect(page.getByTestId("score-diagnostics-panel")).not.toContainText(
      /Clean Stage 1 compile/i,
    );

    // Single role="tablist" invariant preserved
    await expect(page.getByRole("tablist")).toHaveCount(1);

    // Zero console, page, or HTTP >= 400 errors (no unsolicited /v1/compile on mount!)
    expect(diag.consoleErrors).toEqual([]);
    expect(diag.pageErrors).toEqual([]);
    expect(diag.failedResponses).toEqual([]);
  });

  test("live linting flags errors with OKLCH squiggles, retains dimmed last-valid-graph with Jump to error, and applies undoable Quick Fix", async ({
    page,
  }) => {
    const diag = attachRuntimeObservers(page);
    await installFixtureRoutes(page, { reviewKind: "empty" });
    await installCatalogFixture(page);
    await openScore(page);

    const graphSection = page.getByTestId("score-live-graph-section");
    await expect(graphSection).toHaveAttribute("data-graph-mode", "solved", { timeout: 10_000 });

    // Edit line 3 (`default_backend`) in-place preserving the trailing newline
    const backendLine = page.locator(".cm-line", { hasText: "default_backend" }).first();
    await backendLine.click();
    await sourceEditor(page).press("Home");
    await sourceEditor(page).press("Shift+End");
    await page.keyboard.insertText('  default_backned = "multicall3"');

    // Closing quote `"` must NOT auto-open a spurious autocomplete popup
    await expect(page.locator(".cm-tooltip-autocomplete")).toHaveCount(0);

    // Banner still reflects Modified (not overwritten by live lint)
    await expect(page.getByTestId("score-status-banner")).toContainText(/Modified/i);

    // Live CM6 lint squiggle + gutter marker appear
    const lintErrorRange = page.locator(".cm-lintRange-error").first();
    await expect(lintErrorRange).toBeVisible({ timeout: 5_000 });
    await expect(page.locator(".cm-lint-marker-error").first()).toBeVisible({ timeout: 5_000 });

    // Verify CM6 default hex SVG underline is completely overridden (backgroundImage === "none")
    const bgImg = await lintErrorRange.evaluate((el) => getComputedStyle(el).backgroundImage);
    expect(bgImg).toBe("none");

    // Stale last-valid-graph Saffron banner appears with Jump to error button
    await expect(graphSection).toHaveAttribute("data-stale-graph", "true");
    const staleBanner = page.getByTestId("score-graph-stale-banner");
    await expect(staleBanner).toBeVisible();
    await page.getByTestId("score-graph-jump-error-btn").click();
    await expect(sourceEditor(page)).toBeFocused();

    // Hover the lint range to open the diagnostic tooltip (no duplicate .cm-diagnosticSource!) and click 1-click Quick Fix
    await lintErrorRange.hover();
    const quickFixBtn = page.locator(".cm-tooltip-lint .cm-diagnosticAction").first();
    await expect(quickFixBtn).toBeVisible({ timeout: 5_000 });
    await expect(page.locator(".cm-tooltip-lint .cm-diagnosticSource")).toHaveCount(0);
    await expect(quickFixBtn).toContainText(/default_backend/i);
    await quickFixBtn.click();

    // Error clears and graph becomes fresh solved DAG again
    await expect(page.locator(".cm-lintRange-error")).toHaveCount(0, { timeout: 5_000 });
    await expect(graphSection).toHaveAttribute("data-stale-graph", "false");

    // Undo (Mod-Z) cleanly reverts the Quick Fix
    await sourceEditor(page).press("ControlOrMeta+Z");
    await expect(page.locator(".cm-lintRange-error").first()).toBeVisible({ timeout: 5_000 });

    expect(diag.consoleErrors).toEqual([]);
    expect(diag.pageErrors).toEqual([]);
    expect(diag.failedResponses).toEqual([]);
  });

  test("autocomplete, hover tooltip, go-to-definition, and live multi-chain graph sync work cleanly", async ({
    page,
  }) => {
    const diag = attachRuntimeObservers(page);
    await installFixtureRoutes(page, { reviewKind: "empty" });
    await installCatalogFixture(page);
    await openScore(page);

    const graphSection = page.getByTestId("score-live-graph-section");
    await expect(graphSection).toHaveAttribute("data-graph-mode", "solved", { timeout: 10_000 });

    // 1. Go-to-Definition (F12) on `asset.usdc_base` (line 5) jumps caret to `asset "usdc_base"`
    const baseCurrencyLine = page.locator(".cm-line", { hasText: "asset.usdc_base" }).first();
    const lineBox = await baseCurrencyLine.boundingBox();
    expect(lineBox).not.toBeNull();
    if (lineBox) {
      await page.mouse.click(lineBox.x + 215, lineBox.y + lineBox.height / 2);
    }
    await sourceEditor(page).press("F12");
    await expect(page.locator(".cm-def-flash")).toBeVisible({ timeout: 5_000 });
    await expect(page.locator(".cm-def-flash")).toContainText('asset "usdc_base"');

    // 2. Click `wrap_eth` graph node -> selects node, focuses editor, verifies split title & neutral glyph
    const wrapNode = page.locator('[data-testid^="score-graph-node-"]', { hasText: "wrap_eth" }).first();
    await expect(wrapNode.locator(".score-graph-node-label")).toHaveText("wrap_eth_deposit_weth");
    await expect(wrapNode.locator(".score-graph-node-sub")).toContainText("weth_base::deposit");
    await expect(wrapNode.locator('[data-shape="simulated"]')).toHaveCount(0);
    await wrapNode.click();
    await expect(wrapNode).toHaveAttribute("data-relation", "selected");
    await expect(sourceEditor(page)).toBeFocused();

    // 3. Hover exact wei literal token (`amount = 1000000000000000000`, not the comment line above it)
    const weiSpan = page
      .locator(".cm-line", { hasText: "amount = 1000000000000000000" })
      .locator("span", { hasText: "1000000000000000000" })
      .first();
    await expect(weiSpan).toBeVisible({ timeout: 5_000 });
    await weiSpan.hover();
    const hoverCard = page.locator(".cm-hpm-hover");
    await expect(hoverCard).toBeVisible({ timeout: 5_000 });
    await expect(hoverCard).toContainText("1.0 WETH");

    // 4. Trigger autocomplete via `asset.` at end of doc and assert width stays bounded
    const editor = sourceEditor(page);
    await editor.click();
    await editor.press("ControlOrMeta+End");
    await page.keyboard.insertText('\nposition "probe" {\n  receipt_asset = asset.');
    const completionList = page.locator(".cm-tooltip-autocomplete");
    await expect(completionList).toBeVisible({ timeout: 5_000 });
    await expect(completionList).toContainText("weth_base");
    const compBox = await completionList.boundingBox();
    expect(compBox).not.toBeNull();
    if (compBox) {
      expect(compBox.width).toBeLessThanOrEqual(560);
    }

    // Dismiss completion with Escape and undo the probe edit cleanly
    await editor.press("Escape");
    await expect(completionList).toBeHidden();
    await editor.press("ControlOrMeta+Z");
    await expect(page.locator(".cm-lintRange-error")).toHaveCount(0, { timeout: 5_000 });

    // 5. Append a Mainnet WETH wrap and watch Ethereum Mainnet lane appear live in solved DAG
    await editor.press("ControlOrMeta+End");
    await page.keyboard.insertText(
      '\n\nuse "wrap_mainnet" {\n  template = "weth.wrap_mainnet"\n  params = {\n    amount = 500000000000000000\n  }\n}',
    );
    await expect(page.getByTestId("score-graph-lane-mainnet")).toBeVisible({ timeout: 5_000 });
    await expect(graphSection).toHaveAttribute("data-graph-mode", "solved");

    expect(diag.consoleErrors).toEqual([]);
    expect(diag.pageErrors).toEqual([]);
    expect(diag.failedResponses).toEqual([]);
  });

  test("offline WASM fallback degrades silently with zero console/page errors and functional LSP + AST graph", async ({
    page,
  }) => {
    const diag = attachRuntimeObservers(page);
    await installFixtureRoutes(page, { reviewKind: "empty" });
    await installCatalogFixture(page);

    // Abort all .wasm requests to simulate restricted/offline WASM failure
    await page.route("**/*.wasm", (route) => route.abort("failed"));

    await openScore(page);

    const graphSection = page.getByTestId("score-live-graph-section");
    await expect(graphSection).toHaveAttribute("data-engine-mode", "fallback", { timeout: 10_000 });
    await expect(page.locator('[data-testid^="score-graph-node-"]').first()).toBeVisible({
      timeout: 5_000,
    });

    // Offline fallback still lints attribute typos cleanly without mutating banner
    const backendLine = page.locator(".cm-line", { hasText: "default_backend" }).first();
    await backendLine.click();
    await sourceEditor(page).press("Home");
    await sourceEditor(page).press("Shift+End");
    await page.keyboard.insertText('  default_backned = "multicall3"');
    await expect(page.locator(".cm-lintRange-error").first()).toBeVisible({ timeout: 5_000 });

    // Zero console errors, zero page errors, zero HTTP >= 400 errors!
    expect(diag.consoleErrors).toEqual([]);
    expect(diag.pageErrors).toEqual([]);
    expect(diag.failedResponses).toEqual([]);
  });
});
