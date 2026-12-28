import { expect, type Page } from "@playwright/test";
import {
  shouldCaptureStudioScreenshots,
  studioViewports,
} from "../shared/auditHelpers";
import {
  assertFastOverflowAndClipping,
  assertFastOverflowAndGlow,
  createPooledStorybookTest,
  openFastStudioStory,
  runFastStrictAxeAudit,
} from "../shared/fastAudit";
import { STUDIO_NOW, STUDIO_NOW_MS, studioFixtures } from "../../../../stories/studio/shared/studioFixtures";

const test = createPooledStorybookTest({ fixedTimeMs: STUDIO_NOW_MS });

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
const captures = "/tmp/studio-screenshots-r2/w6-execution";

async function visit(page: Page, family: string, option: string, globals = "", reuseStory = false) {
  const id = "studio-execution-" + family.toLowerCase() + "--option-" + option.toLowerCase();
  await openFastStudioStory(page, id, globals, { forceFresh: !reuseStory });
  await expect(page.locator(".studio-canvas .ex")).toBeVisible();
  if (["HclEditor", "Diagnostics", "DependencyGraph", "ProtocolCatalog"].includes(family)) {
    await expect(page.locator("[data-engine]")).toHaveAttribute("data-engine", /wasm|fallback/);
    await expect(page.getByRole("textbox", { name: "HCL strategy source editor" })).toBeVisible();
  }
}

async function audit(page: Page, name: string) {
  await assertFastOverflowAndGlow(page, page.viewportSize()!, { checkExecutionArcs: true });
  if (shouldCaptureStudioScreenshots(captures)) {
    await page.screenshot({ path: `${captures}/${name}.png`, fullPage: true, animations: "disabled", scale: "css" });
  }
  await runFastStrictAxeAudit(page);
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
            await assertFastOverflowAndClipping(page, { width: 320 });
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
    const captions = [...document.querySelectorAll(".ex-bundle-name, .ex-lane")].map((label) => {
      if (parseFloat(getComputedStyle(label).fontSize) < 14) issues.push("small label " + label.textContent);
      const range = document.createRange();
      range.selectNodeContents(label);
      return range.getBoundingClientRect();
    });
    captions.forEach((a, index) => {
      for (const b of [...rects, ...captions.slice(index + 1)]) {
        if (a.left < b.right && a.right > b.left && a.top < b.bottom && a.bottom > b.top)
          issues.push("caption overlap " + index);
      }
    });
    for (const el of nodes) {
      if (parseFloat(getComputedStyle(el).borderTopLeftRadius) < 24) issues.push("missing pill");
    }
    if (document.querySelectorAll(".ex-wires marker circle[r='3']").length !== 2) issues.push("missing ports");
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
      const active = [from, to].some((i) => nodes[i!]?.getAttribute("aria-pressed") === "true");
      if (edge.getAttribute("stroke-width") !== (active ? "2" : "1")) issues.push("edge weight");
      const total = edge.getTotalLength();
      for (let distance = 0; distance <= total; distance++) {
        const { x, y } = edge.getPointAtLength(distance).matrixTransform(screen);
        for (const box of captions) {
          if (x >= box.left && x <= box.right && y >= box.top && y <= box.bottom) issues.push("edge crosses caption");
        }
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
    await expect.poll(() => page.locator(".ex-pan").evaluate((el) => el.scrollHeight - el.clientHeight)).toBe(0);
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
    await button(page, "Line 15 · Column 14").click();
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
      await expect.poll(() => page.locator(".cm-scroller").evaluate((el) => el.scrollLeft)).toBe(0);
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
      await page.getByText(/Import snippet/).click();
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
      await expect(review).toBeFocused();
      await expect(select).toHaveValue("2");
    },
  );
}

test("Worker unavailable keeps an editable local fallback with stale checks", async ({ freshPage: page }) => {
  await page.clock.setFixedTime(new Date(STUDIO_NOW));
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
    await openFastStudioStory(page, id, "scheme:dark;contrast:more;cvd:plus", { forceFresh: true });
    const frames = page.locator(".studio-frames iframe");
    await expect(frames).toHaveCount(3);
    const needsWasm = ["HclEditor", "Diagnostics", "DependencyGraph", "ProtocolCatalog"].includes(family);
    await Promise.all(
      [0, 1, 2].map(async (i) => {
        const frame = frames.nth(i).contentFrame();
        await expect(frame.locator("html[data-scheme=dark][data-contrast=more][data-cvd=plus] .ex")).toBeVisible();
        if (needsWasm) {
          await expect(frame.locator("[data-engine=wasm]")).toBeVisible();
        }
      }),
    );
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
                await visit(page, family, option, globals, true);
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

// Check painted rings as well as computed foregrounds. Forced-colors emulation
// can paint a different canvas from the one reported by getComputedStyle.
async function editorContrast(page: Page, name: string) {
  const writeShot = shouldCaptureStudioScreenshots(captures);
  let clip: { x: number; y: number; width: number; height: number } | undefined;
  if (!writeShot) {
    clip = await page.evaluate(() => {
      const outer = document.querySelector(".ex-code")!.getBoundingClientRect();
      const inner = document.querySelector(".glacier-cm-host")!.getBoundingClientRect();
      const sy = window.scrollY;
      const xs = [Math.floor(outer.left + 12), Math.floor(inner.left + 12)];
      const ys = [
        Math.floor(outer.top + sy - 9),
        Math.floor(outer.top + sy - 5),
        Math.floor(inner.top + sy + 1),
        Math.floor(inner.top + sy + 6),
      ];
      const x = Math.max(0, Math.min(...xs));
      const y = Math.max(0, Math.min(...ys));
      return { x, y, width: Math.max(...xs) - x + 2, height: Math.max(...ys) - y + 2 };
    });
  }
  const png = await page.screenshot({
    ...(writeShot ? { path: `${captures}/${name}.png` } : { clip }),
    fullPage: true,
    scale: "css",
    caret: "hide",
  });
  const clipOrigin = clip ? { x: clip.x, y: clip.y } : { x: 0, y: 0 };
  const ratios = await page.evaluate(
    async ({ data, origin }) => {
      const canvas = document.createElement("canvas");
      const image = new Image();
      image.src = "data:image/png;base64," + data;
      await image.decode();
      canvas.width = image.width;
      canvas.height = image.height;
      const ctx = canvas.getContext("2d", { willReadFrequently: true })!;
      ctx.drawImage(image, 0, 0);
      const rgbLuminance = (r: number, g: number, b: number) => {
        const channel = (v: number) => {
          const u = v / 255;
          return u <= 0.04045 ? u / 12.92 : ((u + 0.055) / 1.055) ** 2.4;
        };
        return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
      };
      function luminance(x: number, y: number) {
        const pixels = ctx.getImageData(Math.floor(x) - origin.x, Math.floor(y) - origin.y, 1, 1).data;
        return rgbLuminance(pixels[0]!, pixels[1]!, pixels[2]!);
      }
      const contrast = (a: number, b: number) => (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
      function ring(selector: string, edge: number, background: number) {
        const rect = document.querySelector(selector)!.getBoundingClientRect();
        const x = rect.left + 12;
        const y = rect.top + window.scrollY;
        return contrast(luminance(x, y + edge), luminance(x, y + background));
      }
      const rgbRe = /^rgba?\(\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)(?:\s*,\s*[\d.]+)?\s*\)$/;
      const colorCache = new Map<string, number>();
      let scratchCtx: CanvasRenderingContext2D | null = null;
      function color(css: string) {
        const cached = colorCache.get(css);
        if (cached !== undefined) return cached;
        let lum: number;
        const match = rgbRe.exec(css);
        if (match) {
          lum = rgbLuminance(Number(match[1]), Number(match[2]), Number(match[3]));
        } else {
          if (!scratchCtx) {
            const scratch = document.createElement("canvas");
            scratch.width = 1;
            scratch.height = 1;
            scratchCtx = scratch.getContext("2d", { willReadFrequently: true })!;
          }
          scratchCtx.clearRect(0, 0, 1, 1);
          scratchCtx.fillStyle = css;
          scratchCtx.fillRect(0, 0, 1, 1);
          const px = scratchCtx.getImageData(0, 0, 1, 1).data;
          lum = rgbLuminance(px[0]!, px[1]!, px[2]!);
        }
        colorCache.set(css, lum);
        return lum;
      }
      const bgCache = new Map<Element, string>();
      function opaqueBackground(start: Element): string {
        const cached = bgCache.get(start);
        if (cached !== undefined) return cached;
        const chain: Element[] = [];
        let cur: Element = start;
        let bg = "";
        while (true) {
          const hit = bgCache.get(cur);
          if (hit !== undefined) {
            bg = hit;
            break;
          }
          chain.push(cur);
          bg = getComputedStyle(cur).backgroundColor;
          if (!cur.parentElement || !bg.endsWith(", 0)")) break;
          cur = cur.parentElement;
        }
        for (const node of chain) bgCache.set(node, bg);
        return bg;
      }
      const text = [
        ...document.querySelectorAll(
          ".ex-file, .ex-file span, .ex-file strong, .cm-line, .cm-line span, .cm-gutterElement",
        ),
      ];
      const foregrounds = text
        .filter((el) => el.textContent?.trim())
        .map((el) => contrast(color(getComputedStyle(el).color), color(opaqueBackground(el))));
      return {
        outer: ring(".ex-code", -5, -9),
        inner: ring(".glacier-cm-host", 1, 6),
        minimum: Math.min(...foregrounds),
      };
    },
    { data: png.toString("base64"), origin: clipOrigin },
  );
  expect(ratios.outer, "visible outer CodeMirror outline").toBeGreaterThanOrEqual(3);
  expect(ratios.inner, "visible inner viewport border").toBeGreaterThanOrEqual(3);
  expect(ratios.minimum, "editor text and gutter contrast").toBeGreaterThanOrEqual(7);
}

for (const option of options) {
  for (const family of ["HclEditor", "Diagnostics", "DependencyGraph", "ProtocolCatalog"]) {
    test(`${family} ${option} forced colors preserve editor contrast and a single tab stop`, async ({ page }) => {
      await page.setViewportSize(studioViewports[0]);
      await page.emulateMedia({ forcedColors: "active" });
      await visit(page, family, option, "scheme:dark");
      const region = page.getByRole("region", { name: "Source viewport" });
      await expect(region).toHaveAttribute("tabindex", "-1");
      await region.focus();
      await expect(region).toBeFocused();
      await editorContrast(page, `${family}-${option}-forced-region`);
      await button(page, "Wrap lines").focus();
      await page.keyboard.press("Tab");
      await expect(source(page)).toBeFocused();
      await page.keyboard.press("Control+End");
      await editorContrast(page, `${family}-${option}-forced-textbox`);
      await runFastStrictAxeAudit(page);
      if (family === "HclEditor") {
        await visit(page, family, option, "scheme:light", true);
        await source(page).focus();
        await editorContrast(page, `${family}-${option}-forced-light`);
        await runFastStrictAxeAudit(page);
      }
    });
  }

  test(`Score ${option} leads from edited source to a revision-bound offline Review`, async ({ page }) => {
    await page.setViewportSize(studioViewports[0]);
    await visit(page, "HclEditor", option, "scheme:dark");
    const compile = button(page, "Compile");
    const plan = button(page, "Plan");
    const simulate = button(page, "Simulate");
    const review = button(page, "Open in Review");
    const primary = page.locator(".ex-workflow button.ex-primary");
    await expect(primary).toHaveAccessibleName("Compile");
    await expect(compile).toBeInViewport({ ratio: 1 });
    await expect(plan).toBeDisabled();
    await expect(simulate).toBeDisabled();
    await expect(review).toBeDisabled();
    await expect(source(page)).toHaveCSS("white-space", "pre");
    await button(page, "Wrap lines").click();
    await expect(source(page)).toHaveCSS("white-space", /pre-wrap|break-spaces/);
    await button(page, "Jump to result").click();
    await expect(page.locator(".ex-problems")).toBeFocused();
    let previousId = "";
    for (let revision = 0; revision < 2; revision++) {
      if (revision) {
        await source(page).focus();
        await page.keyboard.press("Control+Home");
        await page.keyboard.press("Space");
        await expect(page.locator(".ex-source-status")).toContainText("Stale graph");
        await expect(page.locator(".ex-source-status")).toContainText("Stale simulation · Draft 1");
        await expect(review).toBeDisabled();
        await expect(compile).toBeDisabled();
        await expect(page.locator(".ex-review")).toHaveCount(0);
        await expect(page.locator(".ex-result")).toContainText("Invalidated run · " + previousId);
        await expect(page.locator(".ex-header .ex-primary")).toHaveText("Recheck source");
        await button(page, "Recheck source").click();
        await expect(primary).toHaveAccessibleName("Compile");
      }
      await compile.click();
      await expect(primary).toHaveAccessibleName("Plan");
      await plan.click();
      await expect(primary).toHaveAccessibleName("Simulate");
      await expect(review).toBeDisabled();
      await page.getByText("Plan ID and preview execution ID").click();
      const ids = await page.locator("details .ex-ledger code").allTextContents();
      expect(ids[0]).toMatch(/^0x[0-9a-f]{64}$/);
      expect(ids[1]).toContain(`preview-base-bundle-0-r${revision}-`);
      expect(ids[1]).not.toBe(previousId);
      previousId = ids[1]!;
      await simulate.press("Enter");
      await expect(primary).toHaveAccessibleName("Open in Review");
      await expect(page.locator(".ex-result")).toContainText("Plan and execution IDs match");
      await review.click();
      await expect(page.locator(".ex-review code")).toHaveText(ids);
    }
    await audit(page, "Score-" + option + "-bound-review-dark");
    await button(page, "Return to Score").click();
    await expect(review).toBeFocused();
    await expect(source(page).locator(".cm-line").first()).toHaveText(/^ workspace/);
    await page.getByRole("combobox", { name: "Chain", exact: true }).selectOption("mainnet");
    await expect(review).toBeDisabled();
    await button(page, "Recheck source").click();
    await expect(page.locator(".ex-result")).toContainText("Select a chain");
    await expect(plan).toBeDisabled();
  });

  test(`PearlChain ${option} keeps reorg guidance and keyboard recovery above the fold`, async ({ page }) => {
    await page.setViewportSize(studioViewports[0]);
    await visit(page, "PearlChain", option, "scheme:dark");
    const replay = button(page, "Replay destination reorg");
    await expect(page.locator(".ex-replay")).not.toContainText("Review Wave 1");
    await replay.press("Enter");
    const alert = page.locator("[data-state=SourceConfirmed]");
    await expect(alert).toContainText("Wave 1 pending · Destination reorg");
    await expect(alert).toContainText("old simulation and approval are void");
    await expect(alert).toBeInViewport({ ratio: 1 });
    await expect(button(page, "Observe new fill")).toBeInViewport({ ratio: 1 });
    await expect(button(page, "Observe new fill")).toBeFocused();
    await audit(page, `PearlChain-${option}-reorg-dark-375`);
    await expect(button(page, "Observe new fill")).toBeFocused();
    await page.getByText("Superseded blocks", { exact: false }).click();
    await expect(page.locator(".ex-replay")).toContainText("Base block 54218416 · Fill revoked");
    for (const step of ["Observe new fill", "Confirm finality", "Re-simulate Wave 1"]) {
      await button(page, step).press("Enter");
    }
    await expect(button(page, "Review Wave 1")).toBeFocused();
  });

  test(`OpWithdrawal ${option} leads with signature 1 and surfaces a disputed proof on mobile`, async ({ page }) => {
    await page.setViewportSize(studioViewports[0]);
    await visit(page, "OpWithdrawal", option, "scheme:dark");
    await expect(page.getByRole("status")).toContainText("Initiate · Signature 1");
    await expect(page.getByText("Awaiting proof")).toHaveCount(0);
    await button(page, "Load Initiate receipt").press("Enter");
    await button(page, "Load Prove receipt").press("Enter");
    await button(page, "Replay proof invalidation").press("Enter");
    await expect(page.getByText("ProofInvalidated → Prove")).toBeInViewport({ ratio: 1 });
    await expect(page.getByText(/Root R1 cannot be finalized/)).toBeInViewport({ ratio: 1 });
    await expect(button(page, "Load Prove receipt")).toBeFocused();
    await expect(button(page, "Load Prove receipt")).toBeInViewport({ ratio: 1 });
    await audit(page, `OpWithdrawal-${option}-invalidated-dark-375`);
  });

  test(`SimulationTrace ${option} keeps keyboard focus through receipt matching`, async ({ freshPage: page }) => {
    await page.clock.setFixedTime(new Date(STUDIO_NOW));
    await page.setViewportSize(studioViewports[0]);
    await visit(page, "SimulationTrace", option, "scheme:dark");
    const simulate = button(page, "Simulate");
    const review = button(page, "Open in Review");
    await page.clock.pauseAt(new Date(STUDIO_NOW));
    await simulate.press("Enter");
    await expect(simulate).toBeFocused();
    await expect(review).toBeDisabled();
    await page.clock.runFor(399);
    await expect(review).toBeDisabled();
    await page.clock.runFor(1);
    await page.clock.resume();
    await expect(review).toBeEnabled();
    await expect(simulate).toBeFocused();
    await expect(page.getByRole("status")).toContainText("Plan and execution IDs match");
    await expect(page.getByRole("status")).toContainText("Wave 1 pending · 3 steps");
    await expect(page.locator(".ex-first-trace")).toContainText("01 Wrap ETH");
    await expect(page.locator(".ex-first-trace")).toBeInViewport({ ratio: 1 });
    await expect(page.locator(".ex-ledger code").first()).toBeHidden();
    await expect(page.locator(".ex-workflow")).not.toContainText("Replay");
    await page.keyboard.press("Tab");
    await expect(review).toBeFocused();
    await audit(page, `SimulationTrace-${option}-matched-dark-375`);
    await page.getByText("Plan ID and execution ID").click();
    await expect(page.locator("section .ex-ledger code")).toHaveText([
      studioFixtures.rail.parallel_pre_async.plan_id,
      studioFixtures.rail.parallel_pre_async.dag.atomic_bundles[0]!.execution_id,
    ]);
  });
}

test("Diagnostics A exposes the next repair and keeps line 44 beside Undo", async ({ page }) => {
  await page.setViewportSize(studioViewports[0]);
  await visit(page, "Diagnostics", "A", "scheme:dark");
  const summary = button(page, "6 issues · line 15");
  await expect(summary).toBeInViewport({ ratio: 1 });
  await summary.press("Enter");
  await expect(page.locator(".ex-problems")).toBeFocused();
  await expect(page.getByRole("heading", { name: "Next repair" })).toBeVisible();
  await expect(button(page, "Line 15 · Column 14")).toBeVisible();
  const issues = page.locator(".ex-problems details");
  await issues.locator("summary").click();
  await expect(issues.getByRole("button")).toHaveCount(6);
  await expect(page.locator(".ex-example")).not.toBeInViewport();
  await button(page, "Quick fix · Apply checksum").click();
  await expect(button(page, "1 issue · line 44")).toBeVisible();
  await expect(page.locator(".ex-source-status")).toContainText("Undo");
  await expect(page.locator(".ex-problems")).toContainText("Pendle needs a fungible share");
  await audit(page, "Diagnostics-A-next-repair-dark");
  await button(page, "HPM-E3023 · Line 44 · Column 22").click();
  await expect(source(page).locator(".cm-activeLine")).toContainText("position.raw_clmm");
  await button(page, "Undo").click();
  await expect(summary).toBeVisible();
});

test("DependencyGraph C leads with source-linked hairlines and marks the stale list locally", async ({ page }) => {
  await page.setViewportSize(studioViewports[0]);
  await visit(page, "DependencyGraph", "C", "scheme:dark");
  const summary = button(page, "4 nodes · 4 dependencies");
  await expect(summary).toBeInViewport({ ratio: 1 });
  await summary.press("Enter");
  await expect(page.locator(".ex-graph")).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(button(page, "Visual map")).toBeFocused();
  const row = page.locator('[data-source-line="66"]');
  await expect(row).toHaveCSS("border-left-width", "0px");
  await expect(row).toHaveCSS("border-top-width", "1px");
  await expect(row.locator(".ex-requires")).toContainText("Requires L58, L76");
  await expect(row.locator(".ex-requires")).toHaveCSS("height", "18px");
  await row.click();
  await expect(source(page).locator(".cm-activeLine")).toContainText("weth_pos");
  await page.keyboard.press("Space");
  await expect(row).toBeDisabled();
  await expect(page.locator(".ex-stale-list")).toContainText("List out of date");
  await expect(page.locator(".ex-source-status")).toContainText("Stale graph");
  await audit(page, "DependencyGraph-C-stale-list-dark");
});

test("ProtocolCatalog B keeps the pinned import and chain warning accessible without forty tab stops", async ({
  page,
}) => {
  await page.setViewportSize(studioViewports[0]);
  await visit(page, "ProtocolCatalog", "B", "scheme:dark");
  const list = page.getByRole("list", { name: "Catalog results" });
  await expect(list.getByRole("button")).toHaveCount(40);
  expect((await list.boundingBox())!.height).toBeGreaterThanOrEqual(200);
  const draft = page.locator(".ex-draft");
  await expect(draft).toContainText("Draft only — no execution binding");
  await expect(draft).toContainText("Review locked until compiled & simulated");
  await expect(draft.locator("strong")).toHaveCSS("font-weight", "650");
  await expect(button(page, "Insert module")).toHaveAccessibleDescription(/Draft only.*Review locked/);
  const gap = (await button(page, "Insert module").boundingBox())!.y - (await draft.boundingBox())!.y - (await draft.boundingBox())!.height;
  expect(gap).toBeGreaterThanOrEqual(0);
  expect(gap).toBeLessThanOrEqual(16);
  const longest = list.getByRole("button").filter({ hasText: "archetype_lending_compound" });
  const identifier = longest.locator(":scope > span").first();
  await expect(identifier).toHaveCSS("overflow-wrap", "anywhere");
  expect(await identifier.evaluate(el => el.scrollWidth <= el.clientWidth &&
    el.getBoundingClientRect().height <= 2 * parseFloat(getComputedStyle(el).lineHeight))).toBe(true);
  await expect(list.locator('[tabindex="0"]')).toHaveCount(1);
  await expect(button(page, "Insert module")).toBeInViewport({ ratio: 1 });
  await expect(page.locator(".ex-snippet pre")).toBeHidden();
  await list.locator('[aria-pressed="true"]').press("Home");
  await expect(page.locator(".ex-snippet")).toContainText("Line 1 · No exact binding for base");
  await expect(button(page, "Insert module")).toBeInViewport({ ratio: 1 });
  await audit(page, "ProtocolCatalog-B-binding-dark");
  await page.keyboard.press("ArrowDown");
  await expect(list.locator('[aria-pressed="true"]')).toContainText("aave_v3");
  await page.keyboard.press("Tab");
  await expect(page.locator(".ex-snippet summary")).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.locator(".ex-snippet pre")).toContainText(
    studioFixtures.score.catalog.modules.find((m) => m.id === "aave_v3")!.sha256,
  );
  await button(page, "Jump to editor").click();
  await expect(source(page)).toBeFocused();
});

for (const family of ["RailMap", "RailToolbar"]) {
  test(`${family} B announces selection and keeps Wave 1 above mobile steps and replay`, async ({ page }) => {
    await page.setViewportSize(studioViewports[0]);
    await visit(page, family, "B", "scheme:dark");
    const gate = page.getByText("Wave 1 pending");
    await expect(gate).toBeInViewport({ ratio: 1 });
    await expect(page.locator(".ex-tools")).toContainText("2 waves · 3 bundles · Parallel");
    await expect(page.locator(".ex-tools")).toContainText("Map shows connections");
    await expect(page.locator(".ex-tools")).not.toContainText("Fit");
    await expect(page.locator(".ex-tools")).toContainText("Select step");
    await expect(page.locator('[data-step="4"]')).toContainText("Base finality required");
    if (family === "RailMap")
      await expect(page.locator(".ex-step-lane")).toHaveText(["Mainnet", "Base · Parallel claim"]);
    await page.locator('[data-step="2"]').press("End");
    await expect(page.locator('[data-step="6"]')).toBeFocused();
    await expect(gate).toBeInViewport({ ratio: 1 });
    await page.keyboard.press("Home");
    await page.getByLabel("Filter chain").selectOption("base");
    await expect(page.getByRole("status")).toContainText("Base only · Step 04 · Claim AERO");
    await expect(page.locator('[data-step="3"]')).toHaveAttribute("aria-pressed", "true");
    await button(page, "Replay live bridge").click();
    await expect(page.getByRole("status")).toContainText("executing on Mainnet");
    await expect(gate).toBeVisible();
    await button(page, "Map").click();
    await expect(page.locator(".ex-pan")).toHaveAttribute("tabindex", "-1");
    await expect(page.locator('.ex-map [data-step][tabindex="0"]')).toHaveCount(1);
    await button(page, "Reset viewport").press("Tab");
    await expect(page.locator('[data-step="3"]')).toBeFocused();
    await page.keyboard.press("ArrowDown");
    await button(page, "Steps").click();
    await expect(page.locator('[data-step="4"]')).toHaveAttribute("aria-pressed", "true");
    await audit(page, family + "-B-gate-dark");
  });
}

test("StepInspector C presents pending settlement, adjacent steps and readable WETH ahead of raw amounts", async ({
  page,
}) => {
  await page.setViewportSize(studioViewports[0]);
  await visit(page, "StepInspector", "C", "scheme:dark");
  const status = page.locator(".ex-bridge-state");
  await expect(status).toBeInViewport({ ratio: 1 });
  await expect(status).toContainText(/Bridge pending.*Wave 0 preview passed/);
  await expect(button(page, "Previous step")).toContainText("02 Merge swaps");
  await expect(button(page, "Next step")).toContainText("04 Claim AERO");
  await expect(page.locator(".ex-call bdi")).toHaveText(["12.500000 WETH", "12.498100 WETH"]);
  await expect(page.locator(".ex-call dt").first()).toHaveText("Input");
  await expect(page.locator(".ex-call dt").nth(1)).toHaveText("Expected output");
  await expect(page.locator(".ex-call dd")).toHaveCount(10);
  await expect(page.locator(".ex-call dt").filter({ hasText: "inputAmount" }).locator("+ dd")).toHaveText(
    "12500000000000000000",
  );
  await audit(page, "StepInspector-C-bridge-dark");
  await page.getByLabel("Schedule").selectOption("sequential_source_first");
  await button(page, "Next step").click();
  await expect(status).not.toContainText("Wave 0 preview passed");
});

test("RailToolbar B aligns viewport controls to the map edge without obstructing the route", async ({ page }) => {
  await visit(page, "RailToolbar", "B");
  for (const width of [1440, 1024, 768, 390, 320]) {
    await page.setViewportSize({ width, height: 900 });
    await button(page, "Fit").click();
    await expect
      .poll(() =>
        page.evaluate(() => {
          const tools = document.querySelector(".ex-viewport")!.getBoundingClientRect();
          const map = document.querySelector(".ex-pan")!.getBoundingClientRect();
          return Math.abs(tools.right - map.right);
        }),
      )
      .toBeLessThan(1);
    await geometry(page, false);
    await assertFastOverflowAndClipping(page, { width });
  }
});

test("Score blocks compilation on unresolved source errors and jumps to diagnostics", async ({ page }) => {
  await visit(page, "HclEditor", "A");
  await source(page).focus();
  await page.keyboard.press("Control+Home");
  await page.keyboard.insertText("}");
  await button(page, "Recheck source").click();
  await expect(page.locator(".ex-result")).toContainText("Repair source errors");
  await expect(button(page, "Compile")).toBeDisabled();
  await expect(button(page, "Open in Review")).toBeDisabled();
  await expect(page.locator(".ex-links button:enabled")).toHaveCount(0);
  await page.locator(".ex-source-status").getByRole("button", { name: /issue/ }).click();
  await expect(page.locator(".ex-problems")).toBeFocused();
  await audit(page, "Score-A-source-error");
});

test("StepInspector A puts the selected call, target, gas and guards above the phone fold", async ({ page }) => {
  await page.setViewportSize(studioViewports[0]);
  await visit(page, "StepInspector", "A");
  const evidence = page.getByRole("complementary", { name: "Operation evidence" });
  const steps = page.getByRole("list", { name: "Ordered steps" });
  const fourth = steps.locator('[data-step="3"]');
  await expect(fourth).toBeInViewport({ ratio: 1 });
  expect((await steps.boundingBox())!.height).toBeLessThanOrEqual(56);
  await expect(evidence.getByRole("heading", { name: "Decoded call" })).toBeInViewport({ ratio: 1 });
  await expect(evidence.getByText("AcrossV3SpokePool.depositV3", { exact: true })).toBeInViewport({ ratio: 1 });
  await expect(fourth).toHaveAccessibleName(/04 Claim AERO/);
  await fourth.click();
  await expect(evidence).toBeFocused();
  await expect(evidence).toContainText("Step 04 / 07");
  for (const value of ["AerodromeCLGauge.getReward", "multicall3", "Gas · whole plan", "HpmPostConditionGuard.verifyAll"]) {
    await expect(evidence.getByText(value, { exact: true })).toBeInViewport({ ratio: 1 });
  }
  await expect(evidence.locator(".ex-call")).toBeInViewport({ ratio: 1 });
  await expect(evidence.locator(".ex-step-facts")).toContainText("4.82");
  await audit(page, "StepInspector-A-claim-375");
  await page.setViewportSize(studioViewports[1]);
  expect((await evidence.boundingBox())!.width).toBeGreaterThanOrEqual(380);
});
