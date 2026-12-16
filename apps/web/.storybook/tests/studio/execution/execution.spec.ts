import { expect, test, type Page } from "@playwright/test";
import {
  assertSingleGlowClaimant,
  assertZeroExternalTraffic,
  assertZeroOverflowAndClipping,
  isolateStudio,
  runStrictAxeAudit,
  studioViewports,
} from "../shared/auditHelpers";
import { STUDIO_NOW, studioFixtures } from "../../../../stories/studio/shared/studioFixtures";

const families = [
  "RailMap",
  "RailToolbar",
  "StepInspector",
  "PearlChain",
  "OpWithdrawal",
  "HclEditor",
  "Diagnostics",
  "DependencyGraph",
  "ProtocolCatalog",
  "SimulationTrace",
] as const;
const options = ["A", "B", "C"] as const;
const captures = "/tmp/studio-screenshots/w6-execution";

test.beforeEach(async ({ page }) => {
  await isolateStudio(page);
  await page.clock.setFixedTime(new Date(STUDIO_NOW));
});
test.afterEach(async ({ page }) => {
  await assertZeroExternalTraffic(page);
});

async function visit(page: Page, family: string, option: string, globals = "") {
  const id = "studio-execution-" + family.toLowerCase() + "--option-" + option.toLowerCase();
  await page.goto(`/iframe.html?id=${id}&viewMode=story&globals=${globals}`);
  await expect(page.locator(".studio-canvas .ex")).toBeVisible();
  if (["HclEditor", "Diagnostics", "DependencyGraph", "ProtocolCatalog"].includes(family)) {
    await expect(page.locator("[data-engine]")).toHaveAttribute("data-engine", /wasm|fallback/);
    await expect(page.getByRole("textbox", { name: "HCL strategy source editor" })).toBeVisible();
  }
}

async function audit(page: Page, name: string) {
  await assertZeroOverflowAndClipping(page, page.viewportSize()!);
  await assertSingleGlowClaimant(page);
  for (const frame of page.frames()) {
    const clipped = await frame.locator(".ex-arcs path[marker-end]").evaluateAll(
      (paths) =>
        paths.filter((path) => {
          const svg = path.closest("svg")!.getBoundingClientRect();
          const box = path.getBoundingClientRect();
          return (
            box.left < svg.left - 1 || box.top < svg.top - 1 || box.right > svg.right + 1 || box.bottom > svg.bottom + 1
          );
        }).length,
    );
    expect(clipped, "Dependency edges must fit the visible map").toBe(0);
  }
  await page.screenshot({ path: `${captures}/${name}.png`, fullPage: true, animations: "disabled", scale: "css" });
  await runStrictAxeAudit(page);
}

for (const viewport of studioViewports) {
  test.describe(viewport.width + "px", () => {
    test.use({ viewport, hasTouch: viewport.width === 375 });
    for (const family of families) {
      for (const option of options) {
        test(`${family} ${option} renders without clipping or Axe violations`, async ({ page }) => {
          await visit(page, family, option);
          await audit(page, `${family}-${option}-${viewport.width}`);
          if (viewport.width === 375) {
            await page.setViewportSize({ width: 320, height: 568 });
            await assertZeroOverflowAndClipping(page, { width: 320 });
          }
          if (family === "RailMap") {
            const mobile = viewport.width === 375;
            await expect(page.getByRole("button", { name: mobile ? "Steps" : "Map", exact: true })).toHaveAttribute(
              "aria-pressed",
              "true",
            );
          }
        });
      }
    }
  });
}

function button(page: Page, name: string) {
  return page.getByRole("button", { name, exact: true });
}
function source(page: Page) {
  return page.getByRole("textbox", { name: "HCL strategy source editor" });
}

async function geometry(page: Page, sequential: boolean) {
  await expect(page.locator("[data-step]")).toHaveCount(7);
  await expect(page.locator("[data-bundle]")).toHaveCount(3);
  await expect(page.locator("[data-edge]")).toHaveCount(sequential ? 6 : 5);
  const plan = studioFixtures.rail.parallel_pre_async;
  const errors = await page.evaluate(async (bundles) => {
    await document.fonts.ready;
    const issues: string[] = [];
    const nodes = [...document.querySelectorAll<HTMLElement>("[data-step]")];
    const rects = nodes.map((el) => el.getBoundingClientRect());
    nodes.forEach((el, i) => {
      const a = rects[i]!;
      if (el.scrollHeight > el.clientHeight || el.scrollWidth > el.clientWidth) issues.push("label overflow " + i);
      for (const label of [el, ...el.querySelectorAll("*")]) {
        if (parseFloat(getComputedStyle(label).fontSize) < 11) issues.push("small type " + i);
      }
      rects.slice(i + 1).forEach((b) => {
        if (a.left < b.right && a.right > b.left && a.top < b.bottom && a.bottom > b.top) issues.push("overlap " + i);
      });
    });
    for (const label of document.querySelectorAll(".ex-bundle-name, .ex-lane")) {
      if (parseFloat(getComputedStyle(label).fontSize) < 11) issues.push("small label " + label.textContent);
    }
    for (const bundle of bundles) {
      const box = document.querySelector('[data-bundle="' + bundle.bundle_id + '"]')!.getBoundingClientRect();
      rects.forEach((r, i) => {
        const inside = r.left > box.left && r.right < box.right && r.top > box.top && r.bottom < box.bottom;
        if (inside !== bundle.node_indices.includes(i)) issues.push("bundle " + bundle.bundle_id + ", step " + i);
      });
    }
    for (const edge of document.querySelectorAll<SVGPathElement>("[data-edge]")) {
      const [from, to] = edge.dataset.edge!.split("-").map(Number);
      const screen = edge.getScreenCTM()!;
      const total = edge.getTotalLength();
      for (let distance = 0; distance <= total; distance++) {
        const { x, y } = edge.getPointAtLength(distance).matrixTransform(screen);
        rects.forEach((n, i) => {
          if (i !== from && i !== to && x >= n.left && x <= n.right && y >= n.top && y <= n.bottom) {
            issues.push("edge " + edge.dataset.edge + " crosses " + i);
          }
        });
      }
    }
    return issues;
  }, plan.dag.atomic_bundles);
  expect(errors).toEqual([]);
}

for (const option of options) {
  test("RailMap " + option + " preserves selected nodes, direction and atomic enclosures", async ({ page }) => {
    await visit(page, "RailMap", option);
    await geometry(page, false);
    const bridge = page.locator('[data-step="2"]');
    await bridge.focus();
    await page.keyboard.press("ArrowRight");
    const claim = page.locator('[data-step="3"]');
    await expect(claim).toBeFocused();
    await expect(claim).toHaveAttribute("aria-pressed", "true");
    await page.keyboard.press("End");
    await expect(page.locator('[data-step="6"]')).toBeFocused();
    await button(page, "Steps").click();
    await expect(page.locator('[data-step="6"]')).toHaveAttribute("aria-pressed", "true");
    await claim.click();
    await button(page, "Map").click();
    await expect(claim).toHaveAttribute("aria-pressed", "true");
    await page.getByLabel("Schedule").selectOption("sequential_source_first");
    await geometry(page, true);
    await expect(page.locator('[data-edge="2-3"]')).toHaveAttribute("stroke-width", "2");
    await button(page, "Replay live bridge").click();
    await expect(bridge).toHaveAttribute("data-glow", "true");
    await audit(page, "RailMap-" + option + "-live");
    await page.setViewportSize(studioViewports[0]);
    await expect(page.locator(".ex-map")).toHaveCSS("width", "343px");
    await geometry(page, true);
    await button(page, "Zoom in").click();
    await geometry(page, true);
    await button(page, "Fit").click();
    await audit(page, "RailMap-" + option + "-phone-map");
  });

  test("RailToolbar " + option + " operates by shortcut and filter", async ({ page }) => {
    await visit(page, "RailToolbar", option);
    await button(page, "Zoom in").click();
    await expect(page.getByText("110%")).toBeVisible();
    await page.keyboard.press("f");
    await expect(page.getByText("100%")).toBeVisible();
    await page.getByLabel("Filter chain").selectOption("mainnet");
    await expect(page.locator("[data-step]")).toHaveCount(3);
    await button(page, "Reset viewport").click();
    await expect(page.locator("[data-step]")).toHaveCount(7);
    await button(page, "Reveal selected").click();
    await page.keyboard.press("Home");
    await expect(page.locator('[data-step="0"]')).toBeFocused();
  });

  test("StepInspector " + option + " keeps evidence in sync and returns focus", async ({ page }) => {
    await visit(page, "StepInspector", option);
    if (option === "C") {
      await button(page, "Previous step").click();
      await button(page, "Next step").click();
      await button(page, "Next step").click();
    } else if (option === "B") {
      await page.getByRole("group", { name: "Dependency grid" }).getByText("04 Claim AERO").click();
    } else {
      await page.locator('[data-step="3"]').click();
    }
    const evidence = page.getByRole("complementary", { name: "Operation evidence" });
    await expect(evidence).toContainText("AerodromeCLGauge");
    await evidence.getByText("Calldata and execution ID").click();
    await expect(evidence).toContainText(studioFixtures.rail.parallel_pre_async.dag.atomic_bundles[1]!.calldata_hash);
    await audit(page, "StepInspector-" + option + "-evidence");
    if (option === "C") {
      await button(page, "Return to Map").click();
      await expect(page.locator('[data-step="3"]')).toBeFocused();
    }
    await expect(page.locator('[data-step="3"]')).toHaveAttribute("aria-pressed", "true");
  });

  test("PearlChain " + option + " revokes Wave 1 review through finality until re-simulation", async ({ page }) => {
    await visit(page, "PearlChain", option);
    const review = button(page, "Review Wave 1");
    await review.click();
    await expect(page.getByText("Wave 1 approval preview")).toBeVisible();
    await button(page, "Replay destination reorg").click();
    await expect(page.getByText("Wave 1 approval preview")).toHaveCount(0);
    await expect(review).toBeDisabled();
    await expect(page.getByRole("status")).toContainText("Settlement pending");
    await audit(page, "PearlChain-" + option + "-reorg");
    await button(page, "Observe new fill").click();
    await expect(review).toBeDisabled();
    await button(page, "Confirm finality").click();
    await expect(review).toBeDisabled();
    await button(page, "Re-simulate Wave 1").click();
    await expect(review).toBeEnabled();
    await review.click();
    await expect(page.getByText(/Base block 54218417/)).toBeVisible();
  });

  test(
    "OpWithdrawal " + option + " requires separate external receipts and a renewed challenge period",
    async ({ page }) => {
      for (const invalidate of [false, true]) {
        await visit(page, "OpWithdrawal", option);
        const phase = page.getByRole("status");
        await expect(phase).toHaveAttribute("data-phase", "Initiate");
        await button(page, "Load Initiate receipt").click();
        await expect(phase).toHaveAttribute("data-phase", "Prove");
        await button(page, "Load Prove receipt").click();
        const finalize = button(page, "Load Finalize receipt");
        await expect(finalize).toHaveCount(0);
        await expect(phase).toContainText("2026-12-23 13:00 UTC");
        if (invalidate) {
          await button(page, "Replay proof invalidation").click();
          await expect(phase).toHaveAttribute("data-phase", "ProofInvalidated");
          await expect(finalize).toHaveCount(0);
          await audit(page, "OpWithdrawal-" + option + "-invalidated");
          await button(page, "Load Prove receipt").click();
          await expect(phase).toHaveAttribute("data-phase", "Prove");
          await expect(phase).toContainText("2026-12-23 14:00 UTC");
          await expect(page.getByText("ETH-042 · R2")).toBeVisible();
          await expect(finalize).toHaveCount(0);
        }
        await button(page, "Advance replay 7 days").click();
        await expect(phase).toHaveAttribute("data-phase", "Finalize");
        await finalize.click();
        await expect(phase).toContainText("Withdrawal finalized");
        await page.getByText("External signature history", { exact: false }).click();
        await expect(page.locator("details p")).toHaveCount(invalidate ? 4 : 3);
      }
    },
  );
}

for (const option of options) {
  test("Editor " + option + " invalidates both dependent results on the first edit", async ({ page }) => {
    await visit(page, "HclEditor", option);
    await expect(page.locator("[data-engine]")).toHaveAttribute("data-engine", "wasm");
    const text = source(page);
    await expect(text).toHaveCSS("font-size", "13px");
    await expect(text).toHaveCSS("line-height", "20px");
    const width = await page.locator(".cm-gutters").evaluate((el) => el.clientWidth);
    expect(width).toBeGreaterThanOrEqual(48);
    expect(width).toBeLessThanOrEqual(64);
    await text.focus();
    await page.keyboard.press("Control+Home");
    await page.keyboard.press("Space");
    const state = page.getByRole("status").filter({ hasText: "Stale graph" });
    await expect(state).toContainText("Stale simulation");
    await audit(page, "HclEditor-" + option + "-stale");
    await button(page, "Recheck source").click();
    await expect(state).toHaveCount(0);
    await expect(page.getByText(/Stale simulation/)).toBeVisible();
    if (option === "C") {
      await button(page, "Library").click();
      await expect(page.getByRole("searchbox")).toBeVisible();
      await button(page, "Diagnostics").click();
      await expect(page.getByRole("searchbox")).not.toBeVisible();
    }
  });

  test("Diagnostics " + option + " jump, repair and undo keep the chosen chain", async ({ page }) => {
    await visit(page, "Diagnostics", option);
    const diag = studioFixtures.score.diagnostic_compile.diagnostics.diagnostics.find((d) => d.code === "E3013")!;
    const edit = diag.remediations[0]!.edits[0]!;
    const original = studioFixtures.score.diagnostic_sample_hcl.slice(edit.span.start, edit.span.end);
    const chain = page.getByRole("combobox", { name: "Chain" });
    await chain.selectOption("mainnet");
    await button(page, "Line 15 · 14").click();
    await expect(source(page)).toBeFocused();
    await expect(source(page).locator(".cm-activeLine")).toContainText(original);
    await page.getByText(/Approval evidence/).click();
    await audit(page, "Diagnostics-" + option + "-blocking");
    await button(page, "Quick fix · Apply checksum").click();
    await expect(source(page)).toContainText(edit.replacement);
    await expect(chain).toHaveValue("mainnet");
    await expect(page.getByText(/Stale simulation/)).toBeVisible();
    await button(page, "Undo").click();
    await expect(source(page)).toContainText(original);
    await expect(chain).toHaveValue("mainnet");
    await expect(button(page, "Quick fix · Apply checksum")).toBeVisible();
  });

  test(
    "DependencyGraph " + option + " follows CodeMirror in both directions and locks stale links",
    async ({ page }) => {
      await visit(page, "DependencyGraph", option);
      const wrap = page.locator('[data-source-line="66"]');
      if (option === "B") {
        await button(page, "Collapse graph").click();
        await expect(wrap).not.toBeVisible();
        await button(page, "Expand graph").click();
      }
      if (option === "C") await button(page, "Visual map").click();
      await wrap.click();
      await expect(source(page).locator(".cm-focus-target")).toContainText("weth_pos");
      await source(page).locator(".cm-line").filter({ hasText: 'position "eth_root"' }).click();
      await expect(page.locator('[data-source-line="58"]')).toHaveAttribute("aria-pressed", "true");
      await audit(page, "DependencyGraph-" + option + "-selection");
      await page.keyboard.press("Space");
      await expect(wrap).toBeDisabled();
      await expect(page.locator(".ex-graph")).toContainText("Stale graph");
    },
  );

  test(
    "ProtocolCatalog " + option + " filters recorded bindings and inserts an exact pinned module",
    async ({ page }) => {
      await visit(page, "ProtocolCatalog", option);
      const query = page.getByRole("searchbox");
      const entry = studioFixtures.score.catalog.modules.find((m) => m.id === "aave_v3")!;
      await query.fill("aave_v3");
      await page.getByRole("checkbox").check();
      await page.getByLabel("Module type").selectOption("provider");
      await expect(button(page, "Insert module")).toBeDisabled();
      await page.getByLabel("Module type").selectOption("protocol");
      await expect(page.getByRole("list", { name: "Catalog results" }).getByRole("button")).toHaveCount(1);
      if (option === "A") await page.getByText("Import snippet").click();
      await expect(page.locator(".ex-snippet pre")).toHaveText(entry.import_snippet);
      await button(page, "Insert module").click();
      await expect(source(page)).toContainText(entry.sha256);
      await expect(button(page, "Insert module")).toBeDisabled();
      await expect(page.getByText(/Stale simulation/)).toBeVisible();
      await button(page, "Undo").click();
      await expect(source(page)).not.toContainText(entry.sha256);
      await query.fill("no_such_protocol");
      await expect(page.getByText(/No matching modules/)).toBeVisible();
    },
  );

  test(
    "SimulationTrace " + option + " rejects mismatched and superseded runs, hands off the exact preview",
    async ({ page }) => {
      await visit(page, "SimulationTrace", option);
      const review = button(page, "Open in Review");
      const simulate = page.getByRole("button", { name: /Simulate$/ });
      const select = page.getByRole("combobox", { name: "Wave 0 bundle" });
      if (option === "B") {
        await page.getByRole("tab", { name: "Trace" }).focus();
        await page.keyboard.press("ArrowRight");
        await expect(page.getByRole("tabpanel")).toContainText("Solo exit");
        await page.keyboard.press("ArrowRight");
        await expect(page.getByRole("tabpanel")).toContainText("Guard checks");
      }
      for (const name of ["Different plan", "Different execution"]) {
        await page.getByText("Replay an unrelated result").click();
        await button(page, name).click();
        await expect(review).toBeDisabled();
        await expect(page.getByRole("status")).toContainText("Rejected");
        await audit(page, "SimulationTrace-" + option + "-" + name.replace(" ", "-"));
        await simulate.click();
        await expect(review).toBeEnabled();
      }
      await simulate.click();
      await select.selectOption("2");
      await expect(page.getByRole("status")).toContainText("Stale simulation");
      await page.waitForTimeout(450);
      await expect(review).toBeDisabled();
      await expect(simulate).toBeDisabled();
      await page.getByRole("button", { name: /Compile$/ }).click();
      await page.getByRole("button", { name: /Plan$/ }).click();
      await simulate.click();
      await review.click();
      const plan = studioFixtures.rail.parallel_pre_async;
      await expect(page.locator(".ex-review code")).toHaveText([
        plan.plan_id,
        plan.dag.atomic_bundles[1]!.execution_id,
      ]);
      await audit(page, "SimulationTrace-" + option + "-review");
      await button(page, "Return to trace").click();
      await expect(select).toHaveValue("2");
    },
  );
}

test("Worker unavailable keeps an editable local fallback with stale checks", async ({ page }) => {
  await page.addInitScript(() => Object.defineProperty(window, "Worker", { value: undefined }));
  await visit(page, "HclEditor", "A");
  await expect(page.locator("[data-engine]")).toHaveAttribute("data-engine", "fallback");
  await source(page).focus();
  await page.keyboard.press("Space");
  await expect(page.getByText(/Stale simulation/)).toBeVisible();
});

for (const family of families) {
  test(family + " Compare isolates three options, including dark high contrast on a phone", async ({ page }) => {
    const id = "studio-execution-" + family.toLowerCase() + "--compare";
    await page.setViewportSize(studioViewports[0]);
    await page.goto(`/iframe.html?id=${id}&viewMode=story&globals=scheme:dark;contrast:more;cvd:plus`);
    const frames = page.locator(".studio-frames iframe");
    await expect(frames).toHaveCount(3);
    for (let i = 0; i < 3; i++) {
      const frame = frames.nth(i).contentFrame();
      await expect(frame.locator("html[data-scheme=dark][data-contrast=more][data-cvd=plus] .ex")).toBeVisible();
      if (["HclEditor", "Diagnostics", "DependencyGraph", "ProtocolCatalog"].includes(family)) {
        await expect(frame.locator("[data-engine=wasm]")).toBeVisible();
      }
    }
    await audit(page, family + "-Compare-375");
  });
}

// The complete preference matrix is also runnable without duplicating the
// interaction cases for each combination. The default run covers both widths.
if (process.env.STUDIO_EXECUTION_MATRIX === "1") {
  for (const family of families) {
    for (const option of options) {
      test("Matrix " + family + " " + option, async ({ page }) => {
        test.setTimeout(180_000);
        const session = await page.context().newCDPSession(page);
        for (const viewport of studioViewports) {
          await page.setViewportSize(viewport);
          await session.send("Emulation.setTouchEmulationEnabled", { enabled: viewport.width === 375 });
          for (const scheme of ["light", "dark"])
            for (const contrast of ["standard", "more"])
              for (const cvd of ["off", "plus"]) {
                const globals = `scheme:${scheme};contrast:${contrast};cvd:${cvd}`;
                await visit(page, family, option, globals);
                await expect(
                  page.locator(`html[data-scheme="${scheme}"][data-contrast="${contrast}"][data-cvd="${cvd}"]`),
                ).toHaveCount(1);
                await audit(page, `matrix/${family}-${option}-${scheme}-${contrast}-${cvd}-${viewport.width}`);
              }
        }
        await session.detach();
      });
    }
  }
}
