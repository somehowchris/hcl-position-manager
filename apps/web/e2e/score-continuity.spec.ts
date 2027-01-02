import { expect, test, type Page } from "@playwright/test";
import { buildReviewLatestFixture, installCatalogFixture, installFixtureRoutes } from "./fixtures/scenarios";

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

test("Score can reopen after leaving while the editor is loading", async ({ page }) => {
  await installFixtureRoutes(page);
  await installCatalogFixture(page);
  await page.goto("/analytics/history");
  await expect(page.locator("#history-from")).toBeVisible();

  // Client navigation retrieves the catalog before loading the editor.
  // Gate only scripts requested after the Score page itself is available.
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  let waiting = false;
  let holdEditor = false;
  await page.route("**/api/hpm/v1/protocols", (route) => {
    holdEditor = true;
    return route.fallback();
  });
  await page.route("**/_next/static/chunks/**", async (route) => {
    if (holdEditor && route.request().resourceType() === "script") {
      waiting = true;
      await gate;
    }
    await route.continue();
  });
  const score = page.getByRole("link", { name: "Score", exact: true });
  try {
    await score.click();
    await expect(page.getByTestId("score-codemirror-loading")).toBeVisible();
    await expect.poll(() => waiting).toBe(true);
    holdEditor = false;
    await page.getByRole("link", { name: "History", exact: true }).click();
    await expect(page.locator("#history-from")).toBeVisible();
  } finally {
    release();
  }

  await score.click();
  await expect(sourceEditor(page)).toBeEditable();
  await expect(sourceEditor(page)).toContainText("glacier_base_strategy");
  await replaceSource(page, DRAFT);
  await page.getByRole("link", { name: "History", exact: true }).click();
  await expect(page.locator("#history-from")).toBeVisible();
  await score.click();
  await expect(sourceEditor(page)).toContainText("restored_step");
});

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

async function simulateAndWaitForReviewRoute(page: Page, kind: "hazard" | "clean") {
  // Keep the fixture stream from reconnecting and invalidating the catalog or review.
  await page.addInitScript(() => Object.defineProperty(window, "EventSource", { value: undefined }));
  await installCatalogFixture(page);
  const latest = buildReviewLatestFixture(kind);
  const simulation = latest.simulation as {
    plan_id: string;
    execution_id: string;
    report: { risk_alerts: { step_id: string }[] };
  };
  if (kind === "hazard") simulation.report.risk_alerts[0]!.step_id = "restored_step";
  await page.route("**/api/hpm/v1/simulate", route =>
    route.fulfill({ json: { ...simulation, passed: latest.passed } }),
  );
  await page.route("**/api/hpm/v1/review/latest", route => route.fulfill({ json: latest }));
  await openScore(page);
  await replaceSource(page, DRAFT);

  const calls: string[] = [];
  const routes: string[] = [];
  page.on("request", request => {
    const { pathname } = new URL(request.url());
    if (pathname.startsWith("/api/hpm/")) calls.push(`${request.method()} ${pathname}`);
  });
  page.on("requestfinished", request => {
    // A partial App Router prefetch still needs a round trip on click.
    const headers = request.headers();
    if (headers.rsc !== "1" || headers["next-router-prefetch"]) return;
    const url = new URL(request.url());
    url.searchParams.delete("_rsc");
    if (url.search && (url.pathname === "/" || url.pathname === "/score")) {
      routes.push(url.pathname + url.search);
    }
  });

  await page.getByTestId("score-simulate-btn").click();
  const review = page.getByTestId("score-open-review-link");
  const target = `/?plan=${simulation.plan_id}&execution=${simulation.execution_id}`;
  await expect(review).toHaveAttribute("href", target);
  await expect.poll(() => routes).toEqual([target]);
  expect(calls).toEqual(["POST /api/hpm/v1/simulate"]);
  return { review, target, latest, routes, calls };
}

test("a blocked simulation prefetches the exact review and correction routes without extra API calls", async ({ page }) => {
  const { review, target, routes, calls } = await simulateAndWaitForReviewRoute(page, "hazard");
  await review.click();
  await expect(page).toHaveURL(target);
  const correction = page.getByTestId("hazard-open-step-link");
  const step = "/score?step=restored_step";
  await expect(correction).toHaveAttribute("href", step);
  await expect(page.getByTestId("rail-open-step-link")).toHaveAttribute("href", step);
  await expect(page.getByTestId("mobile-sign-bar").locator("a")).toHaveAttribute("href", step);
  await correction.scrollIntoViewIfNeeded();
  await expect.poll(() => routes).toEqual([target, step]);
  await correction.click();
  await expect(page).toHaveURL(step);
  await expect(sourceEditor(page).locator(".cm-focus-target")).toHaveText('action "restored_step" {');
  expect(routes).toEqual([target, step]);
  expect(calls).toEqual(["POST /api/hpm/v1/simulate", "GET /api/hpm/v1/review/latest"]);
});

test("a prefetched review honors certificate expiry between simulation and navigation", async ({ page }) => {
  const { review, latest, calls } = await simulateAndWaitForReviewRoute(page, "clean");
  const { certificate } = latest.simulation as { certificate: { expires_at_unix_secs: number } };
  latest.server_unix_secs = certificate.expires_at_unix_secs;
  await review.click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText(/expired/i);
  await expect(page.getByTestId("sign-execute-btn")).toBeDisabled();
  await expect(page.getByTestId("download-unsigned-btn")).toBeDisabled();
  expect(calls).toEqual(["POST /api/hpm/v1/simulate", "GET /api/hpm/v1/review/latest"]);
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

test("Compile merges server diagnostics into Score before the typing debounce", async ({ page }) => {
  await page.clock.install();
  await installCatalogFixture(page);
  const message = "Diagnostic from Compile";
  await page.route("**/api/hpm/v1/compile", (route) => route.fulfill({
    json: {
      success: false,
      diagnostics: [{ code: "HPM-E0103", severity: "error", line: 1, col: 1, message }],
    },
  }));
  await openScore(page);
  const graph = page.getByTestId("score-live-graph-section");
  await expect(graph).toHaveAttribute("data-engine-mode", "wasm");
  await expect(graph).toHaveAttribute("data-graph-mode", "solved");
  await sourceEditor(page).focus();
  await expect(page.locator(".cm-lintRange-error")).toHaveCount(0);

  // Keep worker messages and the compile request live while the lint timer stays frozen.
  await page.clock.pauseAt((await page.evaluate(() => Date.now())) + 1_000);
  await page.keyboard.press("ControlOrMeta+Enter");
  await expect(page.getByTestId("score-diagnostics-panel")).toContainText(message);
  await expect(page.locator(".cm-lintRange-error").first()).toBeVisible();
  await expect(page.locator(".cm-lint-marker-error").first()).toBeVisible();
  await page.clock.resume();

  await page.keyboard.press("ControlOrMeta+Home");
  await page.keyboard.press("End");
  await page.keyboard.insertText(" # revision");
  await expect(page.getByTestId("score-status-banner")).toContainText(/modified/i);
  await expect(page.locator(".cm-lintRange-error")).toHaveCount(0);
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

test("replanning invalidates prior simulation handoff, simulates the active plan_id, and disables v2 provider insert", async ({ page }) => {
  const PLAN_B = `0x${"c".repeat(64)}`;
  const EXEC_B = `0x${"d".repeat(64)}`;
  await installCatalogFixture(page);

  let planCalls = 0;
  await page.route("**/api/hpm/v1/plan", (route) => {
    planCalls += 1;
    const planId = planCalls === 1 ? PLAN_ID : PLAN_B;
    return route.fulfill({
      json: { plan_id: planId, wave_count: planCalls, dag: { atomic_bundles: [{}] } },
    });
  });

  const simRequests: Array<{ plan_id?: string; source?: string; chain?: string }> = [];
  await page.route("**/api/hpm/v1/simulate", (route) => {
    const body = route.request().postDataJSON() as { plan_id?: string; source?: string; chain?: string };
    simRequests.push(body);
    const activePlan = body.plan_id ?? PLAN_ID;
    const execId = activePlan === PLAN_B ? EXEC_B : EXECUTION_ID;
    return route.fulfill({
      json: {
        passed: true,
        can_approve: true,
        plan_id: activePlan,
        execution_id: execId,
        simulation_mode: "local_revm",
        report: { gas_breakdown: { tx_gas_used: 184_220 } },
      },
    });
  });

  await openScore(page);
  const planBtn = page.getByTestId("score-plan-btn");
  const simBtn = page.getByTestId("score-simulate-btn");
  const reviewLink = page.getByTestId("score-open-review-link");

  // 1. Plan A -> Simulate A (must send plan_id=PLAN_ID without source)
  await planBtn.click();
  await expect(page.getByRole("tabpanel", { name: "Stages" })).toContainText(PLAN_ID.slice(0, 18));
  await simBtn.click();
  await expect(reviewLink).toHaveAttribute("href", `/?plan=${PLAN_ID}&execution=${EXECUTION_ID}`);
  expect(simRequests[0]?.plan_id).toBe(PLAN_ID);
  expect(simRequests[0]?.source).toBeUndefined();

  // 2. Replan -> Plan B MUST clear stale Plan A Review handoff and return primary CTA to Simulate
  await planBtn.click();
  await expect(page.getByRole("tabpanel", { name: "Stages" })).toContainText(PLAN_B.slice(0, 18));
  await expect(reviewLink).toHaveCount(0);
  await expect(simBtn).toHaveAttribute("data-variant", "primary");

  // 3. Simulate Plan B -> sends plan_id=PLAN_B and updates Review handoff to Plan B
  await simBtn.click();
  await expect(reviewLink).toHaveAttribute("href", `/?plan=${PLAN_B}&execution=${EXEC_B}`);
  expect(simRequests[1]?.plan_id).toBe(PLAN_B);
  expect(simRequests[1]?.source).toBeUndefined();

  // 4. Schema-v2 providers are badged as Schema v2 and cannot be inserted into v1 drafts
  await page.getByTestId("adr025-catalog-drawer").locator("summary").click();
  await page.getByRole("button", { name: "Provider (v2)" }).click();
  await expect(page.getByTestId("module-v2-badge-provider_aave_v3")).toBeVisible();
  await expect(page.getByTestId("insert-module-provider_aave_v3")).toBeDisabled();
  await expect(page.getByTestId("module-v2-badge-provider_erc4626")).toBeVisible();
  await expect(page.getByTestId("insert-module-provider_erc4626")).toBeDisabled();
});

test("a plan the server no longer holds leads back to planning instead of repeating its id", async ({ page }) => {
  const PLAN_B = `0x${"c".repeat(64)}`;
  const EXPIRED = "This plan is no longer on the server. Plan it again, then simulate.";
  await installCatalogFixture(page);

  let planCalls = 0;
  await page.route("**/api/hpm/v1/plan", (route) => {
    planCalls += 1;
    return route.fulfill({
      json: { plan_id: planCalls === 1 ? PLAN_ID : PLAN_B, wave_count: 1, dag: { atomic_bundles: [{}] } },
    });
  });
  const simulated: Array<string | undefined> = [];
  await page.route("**/api/hpm/v1/simulate", (route) => {
    const { plan_id: planId } = route.request().postDataJSON() as { plan_id?: string };
    simulated.push(planId);
    return planId === PLAN_B
      ? route.fulfill({
          json: {
            passed: true,
            can_approve: true,
            plan_id: PLAN_B,
            execution_id: EXECUTION_ID,
            simulation_mode: "local_revm",
            report: { gas_breakdown: { tx_gas_used: 184_220 } },
          },
        })
      : route.fulfill({
          status: 404,
          json: { title: "Resource Not Found", detail: `plan \`${planId}\` not found in server plan cache` },
        });
  });

  await openScore(page);
  const planBtn = page.getByTestId("score-plan-btn");
  const simBtn = page.getByTestId("score-simulate-btn");
  const reviewLink = page.getByTestId("score-open-review-link");
  await planBtn.click();
  await expect(simBtn).toHaveAttribute("data-variant", "primary");
  await simBtn.click();

  await expect(page.getByText(EXPIRED).first()).toBeVisible();
  await expect(page.getByText("Source modified since last run")).toHaveCount(0);
  await expect(planBtn).toHaveAttribute("data-variant", "primary");
  await expect(simBtn).not.toHaveAttribute("data-variant", "primary");
  await expect(reviewLink).toHaveCount(0);

  await planBtn.click();
  await expect(page.getByText(EXPIRED)).toHaveCount(0);
  await expect(simBtn).toHaveAttribute("data-variant", "primary");
  await simBtn.click();
  await expect(reviewLink).toHaveAttribute("href", `/?plan=${PLAN_B}&execution=${EXECUTION_ID}`);
  expect(simulated).toEqual([PLAN_ID, PLAN_B]);
});

test("Score worker requests a fresh legacy graph after a versioned analysis and reuses it on deltas", async ({ page }) => {
  // Isolate one worker from the editor and observe the real WASM calls at its module boundary.
  await page.route("**/score", (route) => route.fulfill({ contentType: "text/html", body: "<!doctype html>" }));
  await page.goto("/score");
  await page.route("**/wasm/hpm_wasm.js", (route) => route.fulfill({
    contentType: "application/javascript",
    body: `
      export { default, init_catalog_bytes } from "./hpm_wasm.js?original";
      import { analyze_incremental as analyze } from "./hpm_wasm.js?original";
      export function analyze_incremental(source, cursor, clientVersion, ...rest) {
        self.postMessage({ clientVersion });
        return analyze(source, cursor, clientVersion, ...rest);
      }
    `,
  }));

  const runWorker = () => page.evaluate(async (source) => {
    const worker = new Worker("/wasm/hcl-worker.js", { type: "module" });
    type Analysis = { doc_version?: number; graph?: unknown; version: number };
    const versions: number[] = [];
    function analyze(version: number, client_doc_version?: number) {
      return new Promise<Analysis>((resolve, reject) => {
        worker.onerror = (event) => reject(new Error(event.message));
        worker.onmessage = ({ data }) => {
          if ("clientVersion" in data) versions.push(data.clientVersion);
          else if (data.ok) resolve(data.data);
          else reject(new Error(data.error));
        };
        const payload = client_doc_version === undefined
          ? { source, version }
          : { source, version, client_doc_version };
        worker.postMessage({ id: version, type: "analyze", payload });
      });
    }
    try {
      const full = await analyze(1, 0);
      const second = await analyze(2, full.doc_version ?? 0);
      const legacy = await analyze(3);
      const repeated = await analyze(4);
      return { versions, full, second, legacy, repeated };
    } finally {
      worker.terminate();
    }
  }, DRAFT);

  const { versions, full, second, legacy, repeated } = await runWorker();
  expect(full.doc_version).toBeGreaterThan(0);
  expect(full.graph).toBeDefined();
  expect(versions).toEqual([0, full.doc_version, 0, full.doc_version]);
  expect(second).toMatchObject({ version: 2, unchanged: true });
  expect(second).not.toHaveProperty("graph");
  expect(legacy).toMatchObject({ graph: full.graph, version: 3 });
  expect(repeated).toMatchObject({ graph: full.graph, version: 4 });

  // Older binaries expose only analyze(req_json), which always supplies the full body.
  await page.route("**/wasm/hpm_wasm.js", (route) => route.fulfill({
    contentType: "application/javascript",
    body: `export { default, init_catalog_bytes, analyze } from "./hpm_wasm.js?original";`,
  }));
  const older = await runWorker();
  expect(older.full.graph).toEqual(full.graph);
  expect(older.full).not.toHaveProperty("doc_version");
  expect(older.second).toMatchObject({ graph: full.graph, version: 2 });
  expect(older.repeated).toMatchObject({ graph: full.graph, version: 4 });
});
