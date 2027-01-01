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

  test("resetting an invalid draft restores the solved graph without waiting for typing to settle", async ({ page }) => {
    await installFixtureRoutes(page, { reviewKind: "empty" });
    await installCatalogFixture(page);
    await page.addInitScript(() => {
      sessionStorage.setItem("hpm.score.source.v1", 'workspace "unfinished" {');
    });
    await openScore(page);

    const graph = page.getByTestId("score-live-graph-section");
    await expect(graph).toHaveAttribute("data-engine-mode", "wasm");
    await expect(sourceEditor(page).locator(".cm-lintRange-error, .cm-lintPoint-error").first()).toBeVisible();

    // Hold the typing debounce deadline in the future without slowing worker replies.
    await page.clock.setFixedTime(new Date());
    await page.getByTestId("score-reset-draft-btn").click();
    await expect(graph).toHaveAttribute("data-graph-mode", "solved");
    await expect(graph).toHaveAttribute("data-stale-graph", "false");
    await expect(sourceEditor(page)).toContainText("glacier_base_strategy");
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

  test("streams pre-compressed .wasm.gz with revalidating Cache-Control, falls back cleanly on 404, and preserves incremental cursor-delta parity", async ({
    page,
  }) => {
    const diag = attachRuntimeObservers(page);
    await installFixtureRoutes(page, { reviewKind: "empty" });
    await installCatalogFixture(page);

    const wasmResponses: Array<{ url: string; status: number; cacheControl: string }> = [];
    page.on("response", (res) => {
      if (res.url().includes("/wasm/")) {
        wasmResponses.push({
          url: new URL(res.url()).pathname,
          status: res.status(),
          cacheControl: res.headers()["cache-control"] ?? "",
        });
      }
    });

    // 1. Primary path fetches pre-compressed hpm_wasm_bg.wasm.gz without immutable unversioned caching.
    await openScore(page);
    const graphSection = page.getByTestId("score-live-graph-section");
    await expect(graphSection).toHaveAttribute("data-engine-mode", "wasm", { timeout: 10_000 });
    await expect(graphSection).toHaveAttribute("data-graph-mode", "solved", { timeout: 10_000 });

    const gzHit = wasmResponses.find(
      (r) => r.url === "/wasm/hpm_wasm_bg.wasm.gz" && r.status === 200,
    );
    expect(gzHit).toBeDefined();
    for (const r of wasmResponses.filter((x) => x.status === 200)) {
      expect(r.cacheControl.toLowerCase()).not.toContain("immutable");
    }

    // 2. Verify incremental cursor-only delta hit, stale doc_version miss, and edit invalidation in real Worker.
    const workerCheck = await page.evaluate(async () => {
      const worker = new Worker("/wasm/hcl-worker.js", { type: "module" });
      let nextId = 1;
      const rpc = (type: string, payload?: unknown) =>
        new Promise<Record<string, unknown>>((resolve, reject) => {
          const id = nextId++;
          const handler = (ev: MessageEvent) => {
            if (ev.data && ev.data.id === id) {
              worker.removeEventListener("message", handler);
              if (ev.data.ok) resolve(ev.data.data as Record<string, unknown>);
              else reject(new Error(String(ev.data.error)));
            }
          };
          worker.addEventListener("message", handler);
          worker.postMessage({ id, type, payload });
        });

      const sample = [
        'workspace "demo" {',
        '  schema_version  = "1.0.0"',
        '  default_backend = "multicall3"',
        '  async_strategy  = "parallel_pre_async"',
        "  base_currency   = asset.usdc_base",
        "}",
        "",
        'asset "eth_base" {',
        '  chain    = "base"',
        "  native   = true",
        "  decimals = 18",
        "}",
        "",
        'asset "usdc_base" {',
        '  chain    = "base"',
        '  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"',
        "  decimals = 6",
        "}",
        "",
        'position "pos_a" {',
        '  chain            = "base"',
        '  receipt_standard = "native"',
        "  receipt_asset    = asset.eth_base",
        "  base_currency    = asset.usdc_base",
        '  layer_kind       = "funding_root"',
        "}",
        "",
        'position "pos_b" {',
        "  parent           = position.pos_a",
        '  chain            = "base"',
        '  receipt_standard = "erc20"',
        "  receipt_asset    = asset.usdc_base",
        "  base_currency    = asset.usdc_base",
        '  layer_kind       = "vault"',
        "}",
      ].join("\n");

      const posA = sample.indexOf('position "pos_a"') + 10;
      const posB = sample.indexOf('position "pos_b"') + 10;

      const initRes = await rpc("init");
      const fullRes = await rpc("analyze", {
        version: 1,
        path: "strategy.hcl",
        source: sample,
        cursor_utf16: posA,
        client_doc_version: 0,
      });
      const docVersion = Number(fullRes.doc_version ?? 0);

      // Cursor-only RPC returns compact delta with zero graph field
      const cursorDelta = await rpc("cursor", {
        doc_version: docVersion,
        version: 2,
        cursor_utf16: posB,
      });

      // Analyze RPC with matching client_doc_version also returns compact delta
      const analyzeDelta = await rpc("analyze", {
        version: 3,
        path: "strategy.hcl",
        source: sample,
        cursor_utf16: posA,
        client_doc_version: docVersion,
      });

      // Stale client_doc_version forces full response
      const staleFull = await rpc("analyze", {
        version: 4,
        path: "strategy.hcl",
        source: sample,
        cursor_utf16: posB,
        client_doc_version: docVersion + 99,
      });

      // Source edit invalidates DOC_CACHE even with matching docVersion
      const edited = sample.replace("pos_b", "pos_c");
      const posC = edited.indexOf('position "pos_c"') + 10;
      const editRes = await rpc("analyze", {
        version: 5,
        path: "strategy.hcl",
        source: edited,
        cursor_utf16: posC,
        client_doc_version: docVersion,
      });

      // Old docVersion now misses on cursor RPC
      const oldCursorMiss = await rpc("cursor", {
        doc_version: docVersion,
        version: 6,
        cursor_utf16: posA,
      });

      worker.terminate();
      return {
        initOk: initRes.ok,
        docVersion,
        fullActive: fullRes.active_node_id,
        cursorDelta,
        analyzeDelta,
        staleUnchanged: staleFull.unchanged,
        staleHasGraph: Boolean(staleFull.graph),
        editUnchanged: editRes.unchanged,
        editDocVersion: Number(editRes.doc_version ?? 0),
        editActive: editRes.active_node_id,
        oldCursorMiss,
      };
    });

    expect(workerCheck.initOk).toBe(true);
    expect(workerCheck.docVersion).toBeGreaterThan(0);
    expect(workerCheck.fullActive).toBe("pos:pos_a");
    expect(workerCheck.cursorDelta).toEqual({
      unchanged: true,
      version: 2,
      doc_version: workerCheck.docVersion,
      active_node_id: "pos:pos_b",
    });
    expect(workerCheck.analyzeDelta).toEqual({
      unchanged: true,
      version: 3,
      doc_version: workerCheck.docVersion,
      active_node_id: "pos:pos_a",
    });
    expect(workerCheck.staleUnchanged).toBe(false);
    expect(workerCheck.staleHasGraph).toBe(true);
    expect(workerCheck.editUnchanged).toBe(false);
    expect(workerCheck.editDocVersion).not.toBe(workerCheck.docVersion);
    expect(workerCheck.editActive).toBe("pos:pos_c");
    expect(workerCheck.oldCursorMiss.unchanged).toBe(false);

    // 3. When .wasm.gz returns 404, hcl-worker.js transparently falls back to raw hpm_wasm_bg.wasm.
    await page.route("**/*.wasm.gz", (route) =>
      route.fulfill({ status: 404, contentType: "text/plain", body: "Not Found" }),
    );
    await openScore(page);
    await expect(graphSection).toHaveAttribute("data-engine-mode", "wasm", { timeout: 10_000 });
    await expect(graphSection).toHaveAttribute("data-graph-mode", "solved", { timeout: 10_000 });

    expect(diag.consoleErrors).toEqual([]);
    expect(diag.pageErrors).toEqual([]);
  });

  test("offline WASM fallback degrades silently with zero console/page errors and functional LSP + AST graph", async ({
    page,
  }) => {
    const diag = attachRuntimeObservers(page);
    await installFixtureRoutes(page, { reviewKind: "empty" });
    await installCatalogFixture(page);

    // Abort all .wasm and .wasm.gz requests to simulate restricted/offline WASM failure
    await page.route("**/*.wasm*", (route) => route.abort("failed"));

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
