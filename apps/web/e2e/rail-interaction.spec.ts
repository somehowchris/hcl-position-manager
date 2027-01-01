import { expect, test, type Page } from "@playwright/test";
import { buildReviewLatestFixture, installFixtureRoutes } from "./fixtures/scenarios";

async function keepPlanStationary(page: Page) {
  // Keep the plan stationary. Reconnecting the finite fixture stream can refit it mid-gesture.
  await page.addInitScript(() => Object.defineProperty(window, "EventSource", { value: undefined }));
}

async function openRails(page: Page) {
  await installFixtureRoutes(page, { reviewKind: "clean" });
  await page.goto("/rails", { waitUntil: "domcontentloaded" });
  await expect(page.getByRole("heading", { level: 1 })).toContainText(/execution rail map/i);
}

async function openRefreshingRails(page: Page) {
  await page.addInitScript(() => {
    class ReviewStream extends EventTarget {
      constructor() {
        super();
        window.addEventListener("refresh-review", () => {
          this.dispatchEvent(new MessageEvent("review.updated", { data: "{}" }));
        });
      }
      close() {}
    }
    Object.defineProperty(window, "EventSource", { value: ReviewStream });
  });
  await openRails(page);
  return () => page.evaluate(() => window.dispatchEvent(new Event("refresh-review")));
}

test("a clock-only refresh keeps the map in place and expires the warm Review Desk", async ({ page }) => {
  const refresh = await openRefreshingRails(page);
  await page.getByTestId("rail-reset-view").click();
  const canvas = page.getByTestId("rail-map-canvas");
  const selected = canvas.locator('button[aria-pressed="true"]');
  await selected.press("End");
  const last = canvas.getByRole("button").last();
  await expect(last).toBeFocused();
  await expect(last).toHaveAttribute("aria-pressed", "true");

  const expired = buildReviewLatestFixture("clean");
  expired.server_unix_secs = Number(expired.server_unix_secs) + 120;
  let reads = 0;
  await page.route("**/api/hpm/v1/review/latest", (route) => {
    reads++;
    return route.fulfill({ json: expired });
  });
  const loaded = page.waitForEvent("requestfinished", (req) => req.url().endsWith("/v1/review/latest"));
  await refresh();
  await loaded;
  await expect(last).toBeFocused();
  await expect(selected).toBeFocused();
  await expect(page.getByTestId("rail-zoom-readout")).toHaveText("100%");

  await page.locator('nav[aria-label="Primary workstation views"] a[href="/"]').first().click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText(/expired/i);
  await expect(page.getByTestId("sign-execute-btn")).toBeDisabled();
  expect(reads).toBe(1);
});

test("keyboard navigation reveals a clipped step without turning wheel scroll into zoom", async ({ page }) => {
  await keepPlanStationary(page);
  await openRails(page);

  const canvas = page.getByTestId("rail-map-canvas");
  await expect(canvas).toBeVisible();
  // Zoom from the reset scale, independent of the graph's fitted layout.
  const zoom = page.getByTestId("rail-zoom-readout");
  await page.getByTestId("rail-reset-view").click();
  await expect(zoom).toHaveText("100%");
  for (let i = 0; i < 4; i += 1) await page.getByTestId("rail-zoom-in").click();
  await expect(zoom).toHaveText("200%");

  const nodes = canvas.locator('button[data-testid^="rail-node-"]');
  const last = nodes.last();
  await canvas.locator('button[aria-pressed="true"]').press("End");
  await expect(last).toBeFocused();
  await expect(last).toHaveAttribute("aria-pressed", "true");
  await expect(await canvas.locator('button[tabindex="0"]').count()).toBe(1);
  await expect.poll(async () => {
    const panel = await canvas.boundingBox();
    const step = await last.boundingBox();
    return panel !== null && step !== null &&
      step.x >= panel.x && step.x + step.width <= panel.x + panel.width &&
      step.y >= panel.y && step.y + step.height <= panel.y + panel.height;
  }).toBe(true);

  await canvas.scrollIntoViewIfNeeded();
  const box = await canvas.boundingBox();
  expect(box).not.toBeNull();
  const scrollY = await page.evaluate(() => window.scrollY);
  if (!box) throw new Error("No map bounds");
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await page.mouse.wheel(0, 170);
  await expect.poll(() => page.evaluate(() => window.scrollY)).toBeGreaterThan(scrollY);
  await expect(zoom).toHaveText("200%");
});

async function openWideRails(page: Page, count: number) {
  const review = buildReviewLatestFixture("clean");
  const nodes = Array.from({ length: count }, (_, idx) => ({
    idx, chain: "base", kind: "deposit", label: `Deposit ${idx + 1}`,
  }));
  const edges = nodes.slice(1).map(({ idx }) => ({ from: idx - 1, to: idx, kind: "token_flow" }));
  // At fit, the middle of this line is visible while both endpoints are clipped.
  edges.push({ from: 1, to: count - 2, kind: "snapshot_guard" });
  (review.plan as Record<string, unknown>).dag = { nodes, edges, atomic_bundles: [], async_boundaries: [] };
  await keepPlanStationary(page);
  await installFixtureRoutes(page);
  await page.route("**/api/hpm/v1/review/latest", (route) => route.fulfill({ json: review }));
  await page.goto("/rails", { waitUntil: "domcontentloaded" });
}

test("a long Steps grid keeps keyboard jumps and full-list search available", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await openWideRails(page, 180);
  await page.getByTestId("rails-view-steps").click();
  const grid = page.getByRole("grid", { name: /execution steps/i });
  const rows = grid.locator(".rail-step-row");
  const target = grid.locator('button[tabindex="0"]');
  await expect(grid).toHaveAttribute("aria-rowcount", "181");
  await expect(target).toHaveCount(1);
  await expect(target).toContainText("Deposit 1");
  expect(await rows.count()).toBeLessThan(90);
  await target.press("End");
  await expect(target).toBeFocused();
  await expect(target).toBeInViewport();
  await expect(grid.locator('[aria-selected="true"]')).toHaveAttribute("aria-rowindex", "181");
  await expect(page.locator("#rail-selected-step")).toHaveText("Deposit 180");
  await page.setViewportSize({ width: 320, height: 620 });
  await expect(target).toBeFocused();
  await expect(target).toBeInViewport();
  await target.press("ArrowUp");
  await expect(target).toBeFocused();
  await expect(target).toContainText("Deposit 179");
  await target.press("Home");
  await expect(target).toBeFocused();
  await expect(target).toBeInViewport();
  await expect(target).toContainText("Deposit 1");
  const all = page.getByRole("checkbox", { name: /all steps for browser search/i });
  await all.check();
  await expect(rows).toHaveCount(180);
  await expect(rows.nth(89)).toContainText("Deposit 90");
  await all.uncheck();
  await expect.poll(() => rows.count()).toBeLessThan(90);
  await target.press("End");
  await expect(target).toBeFocused();
  await page.evaluate(() => window.dispatchEvent(new Event("beforeprint")));
  await expect(rows).toHaveCount(180);
  await page.evaluate(() => window.dispatchEvent(new Event("afterprint")));
  await expect.poll(() => rows.count()).toBeLessThan(90);
  await expect(target).toBeFocused();
  await expect(target).toContainText("Deposit 180");
  await expect(page.locator("#rail-selected-step")).toHaveText("Deposit 180");
});

test("a keyboard reveal before measurement survives the first fit", async ({ page }) => {
  await page.addInitScript(() => {
    const pending: (() => void)[] = [];
    let hold = true;
    window.addEventListener("measure-rails", () => {
      hold = false;
      for (const deliver of pending) deliver();
    }, { once: true });
    window.ResizeObserver = class extends ResizeObserver {
      constructor(callback: ResizeObserverCallback) {
        super((entries, observer) => {
          if (hold && entries.some((entry) => entry.target.matches(".rail-stage"))) {
            pending.push(() => callback(entries, observer));
          } else {
            callback(entries, observer);
          }
        });
      }
    };
  });
  await openWideRails(page, 180);
  const canvas = page.getByTestId("rail-map-canvas");
  const buttons = canvas.getByRole("button");
  await expect(buttons.first()).toHaveAttribute("data-tier", "full");
  await expect(buttons.last()).toHaveAccessibleName(/Step 180 of 180, Deposit 180/);
  await expect(canvas.locator('g[data-kind="data"]').first()).toBeInViewport();
  await buttons.first().press("End");
  await expect(buttons.last()).toBeFocused();
  await page.evaluate(() => window.dispatchEvent(new Event("measure-rails")));
  await expect(buttons.nth(178)).toHaveAttribute("data-tier", "full");
  await expect(buttons.last()).toBeInViewport();
  await expect(buttons.last()).toBeFocused();
  await expect(page.getByTestId("rail-zoom-readout")).toHaveText("100%");
  await page.getByTestId("rail-fit-bounds").click();
  await expect(page.getByTestId("rail-zoom-readout")).toHaveText("45%");
  await expect(buttons.nth(90)).toBeInViewport();
});

test("a wide map keeps crossing edges, keyboard targets and detail during a drag", async ({ page }) => {
  const count = 180;
  await openWideRails(page, count);
  const canvas = page.getByTestId("rail-map-canvas");
  const buttons = canvas.getByRole("button");
  const zoom = page.getByTestId("rail-zoom-readout");
  await expect(zoom).toHaveText("45%");
  await expect(buttons).toHaveCount(count);
  await expect(buttons.last()).toHaveAccessibleName(/Step 180 of 180, Deposit 180/);
  await expect(canvas.locator('g[data-kind="guard"]')).toHaveCount(1);
  await expect.poll(() => canvas.locator(".rail-edge").count()).toBeLessThan(count);

  await page.getByTestId("rail-reset-view").click();
  await expect(zoom).toHaveText("100%");
  await canvas.scrollIntoViewIfNeeded();
  const box = await canvas.boundingBox();
  if (!box) throw new Error("No map bounds");
  const full = canvas.locator('.rail-node[data-tier="full"]');
  const initialLast = await full.last().getAttribute("id");
  await page.mouse.move(box.x + box.width - 12, box.y + 16);
  await page.mouse.down();
  await page.mouse.move(box.x + 12, box.y + 16, { steps: 8 });
  await expect(canvas).toHaveAttribute("data-dragging", "true");
  await expect.poll(() => full.last().getAttribute("id")).not.toBe(initialLast);
  await page.mouse.up();

  await buttons.first().press("End");
  await expect(buttons.last()).toBeFocused();
  await expect(buttons.last()).toBeInViewport();
  await expect(buttons.last()).toContainText("Deposit 180");
  await expect(canvas.locator('button[tabindex="0"]')).toBeFocused();
  await expect(page.locator("#rail-selected-step")).toContainText("Deposit 180");
  await page.keyboard.press("Home");
  await expect(buttons.first()).toBeFocused();
  await expect(buttons.first()).toBeInViewport();
  await expect(buttons.first()).toContainText("Deposit 1");
});

test("the selected operation traces its direct dependencies and updates evidence", async ({ page }) => {
  await openRails(page);

  const canvas = page.getByTestId("rail-map-canvas");
  const inspector = page.getByTestId("rail-node-inspector");
  const relationships = inspector.getByTestId("rail-relationships");
  const selection = page.locator("#rail-selected-step");
  await expect(selection).toContainText("Across v3");
  await expect(canvas.locator('[data-relation="selected"]')).toHaveCount(1);
  await expect(canvas.locator('g[data-rail-direction="inbound"]')).toHaveCount(1);
  await expect(canvas.locator('g[data-rail-direction="outbound"][data-kind="async_bridge"]')).toHaveCount(1);
  await expect(canvas.locator('[data-relation="remote"]')).not.toHaveCount(0);

  const next = relationships.locator('button[data-rail-direction="outbound"]');
  await expect(next).toContainText("Mint wstETH");
  await next.press("Enter");
  await expect(selection).toBeFocused();
  await expect(selection).toContainText("Mint wstETH");
  await expect(canvas.locator('[data-relation="selected"]')).toContainText("Mint wstETH");
  await expect(canvas.locator('g[data-rail-direction="inbound"][data-kind="async_bridge"]')).toHaveCount(1);
  await expect(relationships.locator('button[data-rail-direction="inbound"]')).toContainText("Across v3");
});

test("bundle labels restore position and visibility when panning back after a mid-pan step selection", async ({ page }) => {
  await keepPlanStationary(page);
  await openRails(page);

  const canvas = page.getByTestId("rail-map-canvas");
  await expect(canvas).toBeVisible();
  await page.getByTestId("rail-reset-view").click();
  await expect(page.getByTestId("rail-zoom-readout")).toHaveText("100%");

  const firstBundleLabel = canvas.locator("svg text[data-bundle-label-id]").first();
  await expect(firstBundleLabel).toBeVisible();
  const readLabelState = () =>
    firstBundleLabel.evaluate((el) => ({
      display: (el as SVGTextElement).style.display,
      transform: (el as SVGTextElement).style.transform,
      boxX: el.getBoundingClientRect().x,
    }));

  const initial = await readLabelState();
  expect(initial.display).toBe("");
  expect(initial.transform).toBe("");

  const clickVisibleUnselectedStep = async () => {
    const targetTestId = await canvas.evaluate((stage) => {
      const bounds = stage.getBoundingClientRect();
      const buttons = Array.from(
        stage.querySelectorAll<HTMLButtonElement>('button[data-testid^="rail-node-"][aria-pressed="false"]'),
      ).reverse();
      // Prefer an unselected step that is already fully inside the horizontal viewport so `revealBounds`
      // does not pan the camera back before we verify mid-pan label state.
      for (const strictHorizontal of [true, false]) {
        for (const btn of buttons) {
          const rect = btn.getBoundingClientRect();
          if (strictHorizontal && (rect.left < bounds.left + 14 || rect.right > bounds.right - 14)) {
            continue;
          }
          const visLeft = Math.max(rect.left, bounds.left + 4);
          const visRight = Math.min(rect.right, bounds.right - 4);
          const visTop = Math.max(rect.top, bounds.top + 4);
          const visBottom = Math.min(rect.bottom, bounds.bottom - 4);
          if (visRight - visLeft >= 24 && visBottom - visTop >= 24) {
            const hit = document.elementFromPoint((visLeft + visRight) / 2, (visTop + visBottom) / 2);
            if (hit && btn.contains(hit)) {
              return btn.getAttribute("data-testid");
            }
          }
        }
      }
      return null;
    });
    expect(targetTestId, "expected a visible unselected rail step inside the canvas").not.toBeNull();
    const target = canvas.getByTestId(targetTestId!);
    await target.click();
    await expect(target).toHaveAttribute("aria-pressed", "true");
  };

  // 1. Pan left until the first bundle label shifts rightward along its bracket
  const panRight = page.getByTestId("rail-pan-right");
  const panLeft = page.getByTestId("rail-pan-left");
  let shiftedPans = 0;
  for (let i = 0; i < 12; i += 1) {
    await panRight.click();
    shiftedPans += 1;
    const state = await readLabelState();
    if (state.transform !== "" && state.display === "") break;
  }
  const shifted = await readLabelState();
  expect(shifted.transform).not.toBe("");
  expect(shifted.display).toBe("");

  // 2. Select another visible step while the bundle label is shifted (re-renders RailGraphSvg)
  await clickVisibleUnselectedStep();
  const afterShiftedSelect = await readLabelState();
  expect(afterShiftedSelect.transform).not.toBe("");
  expect(afterShiftedSelect.display).toBe("");

  // 3. Pan back and verify the shifted label cleanly restores its default position & visibility
  for (let i = 0; i < shiftedPans + 4; i += 1) {
    await panLeft.click();
  }
  await expect.poll(async () => {
    const restored = await readLabelState();
    return { display: restored.display, transform: restored.transform };
  }).toEqual({ display: "", transform: "" });

  // 4. Repeat for the hidden case: pan past the first bundle's right edge until display === "none"
  let hiddenPans = 0;
  for (let i = 0; i < 30; i += 1) {
    await panRight.click();
    hiddenPans += 1;
    const state = await readLabelState();
    if (state.display === "none") break;
  }
  expect((await readLabelState()).display).toBe("none");

  // Change selection while the bundle label is hidden (re-renders RailGraphSvg)
  await clickVisibleUnselectedStep();
  expect((await readLabelState()).display).toBe("none");

  // Pan back and verify the hidden label becomes visible again at its default position
  for (let i = 0; i < hiddenPans + 4; i += 1) {
    await panLeft.click();
  }
  await expect.poll(async () => {
    const restored = await readLabelState();
    return { display: restored.display, transform: restored.transform };
  }).toEqual({ display: "", transform: "" });
  await expect(firstBundleLabel).toBeVisible();
});

test.describe("touch Rails", () => {
  test.use({ viewport: { width: 390, height: 844 }, hasTouch: true });

  test("Steps follows same-plan changes, demo transitions and revoked access", async ({ page }) => {
    const refresh = await openRefreshingRails(page);
    const grid = page.getByRole("grid", { name: /execution steps/i });
    const selected = grid.locator('button[tabindex="0"]');
    await selected.press("ArrowDown");
    await expect(selected).toContainText("Claim AERO");
    const review = buildReviewLatestFixture("clean");
    const plan = review.plan as { dag: { nodes: { label: string }[] } };
    plan.dag.nodes[3]!.label = "Updated claim";
    await page.route("**/api/hpm/v1/review/latest", (route) => route.fulfill({ json: review }));
    await refresh();
    await expect(page.locator("#rail-selected-step")).toContainText("Updated claim");
    await expect(selected).toBeFocused();
    await expect(selected).toHaveAttribute("aria-pressed", "true");

    review.source = "demo";
    await refresh();
    await expect(page.getByTestId("demo-mode-banner")).toBeVisible();
    review.source = "live";
    await refresh();
    await expect(page.getByTestId("demo-mode-banner")).toHaveCount(0);
    await expect(selected).toBeFocused();
    await page.route("**/api/hpm/v1/review/latest", (route) =>
      route.fulfill({ status: 403, json: { title: "Review access denied" } }), { times: 1 });
    await refresh();
    await expect(page.getByTestId("backend-offline-state")).toContainText("Review access denied");
    await expect(grid).toHaveCount(0);
    await page.getByTestId("retry-backend-btn").click();
    await expect(grid).toContainText("Updated claim");
  });

  test("Steps keeps one keyboard target and updates unselected rows when the schedule changes", async ({ page }) => {
    await page.emulateMedia({ reducedMotion: "reduce", forcedColors: "active" });
    await openRails(page);
    const grid = page.getByRole("grid", { name: /execution steps/i });
    const rows = grid.locator("tbody tr");
    const selected = grid.getByRole("row", { selected: true });
    const claim = rows.filter({ hasText: "Claim AERO" });
    const claimNumber = claim.locator("td").first();

    await expect(selected).toContainText("Across v3");
    await selected.getByRole("button").press("ArrowDown");
    await expect(selected).toContainText("Claim AERO");
    await expect(claim.getByRole("button")).toBeFocused();
    await expect(grid.locator('button[tabindex="0"]')).toBeFocused();
    await expect(grid.getByRole("button", { pressed: true })).toBeFocused();
    await expect(claimNumber).toHaveCSS("visibility", "visible", { pseudo: "before" });
    await expect(claimNumber).toHaveCSS("border-inline-start-width", "3px", { pseudo: "before" });

    await page.keyboard.press("End");
    await expect(rows.last().getByRole("button")).toBeFocused();
    await page.keyboard.press("Home");
    await expect(rows.first().getByRole("button")).toBeFocused();
    await expect(rows.first()).toHaveAttribute("aria-selected", "true");
    await expect(claimNumber).toHaveCSS("visibility", "hidden", { pseudo: "before" });

    // The claim keeps the same ID and stays unselected while its wave changes.
    await expect(claim.getByRole("button")).toContainText("Wave 0");
    await page.getByTestId("async-mode-sequential").tap();
    await expect(claim.getByRole("button")).toContainText("Wave 1");
    await claim.getByRole("button").tap();
    await expect(page.locator("#rail-selected-step")).toContainText("Claim AERO");
    await page.getByTestId("async-mode-parallel").tap();
    await expect(selected.getByRole("button")).toContainText("Wave 0");
  });

  test("steps fit the screen and the selected inspector keeps a return path", async ({ page }) => {
    await openRails(page);
    const steps = page.getByRole("grid", { name: /execution steps/i });
    await expect(steps).toBeVisible();
    await expect(page.getByTestId("rails-view-steps")).toHaveAttribute("aria-pressed", "true");
    await expect.poll(() => steps.evaluate((table) => {
      const wrapper = table.parentElement;
      return wrapper !== null && wrapper.scrollWidth <= wrapper.clientWidth + 1;
    })).toBe(true);

    const label = page.locator("#rail-selected-step");
    const previous = await label.textContent();
    await page.getByRole("button", { name: "Next step", exact: true }).tap();
    await expect(label).not.toHaveText(previous ?? "");
    await page.getByRole("link", { name: "Inspect step details" }).tap();
    const inspector = page.locator("#rail-detail-heading");
    await expect(inspector).toBeFocused();
    await expect(inspector).toHaveText((await label.textContent()) ?? "");
    await page.getByRole("link", { name: "Back to selected step" }).tap();
    await expect(label).toBeFocused();

    const currentStep = await label.textContent();
    const toggle = page.getByRole("button", { name: "Toggle navigation menu" });
    await toggle.tap();
    await expect(toggle).toHaveAttribute("aria-expanded", "true");
    await expect(page.locator('#mobile-nav-drawer a[aria-current="page"]')).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(toggle).toBeFocused();
    await expect(toggle).toHaveAttribute("aria-expanded", "false");
    await expect(label).toHaveText(currentStep ?? "");
  });

  test("vertical touch scrolls the page and canceled horizontal drag leaves the camera at rest", async ({ page }) => {
    await openRails(page);
    await page.getByTestId("rails-view-canvas").tap();
    const canvas = page.getByTestId("rail-map-canvas");
    const layer = page.getByTestId("rail-world-layer");
    await canvas.scrollIntoViewIfNeeded();
    const cdp = await page.context().newCDPSession(page);
    const transform = () => layer.evaluate((element) => element.style.transform);
    const initialTransform = await transform();
    const box = await canvas.boundingBox();
    if (!box) throw new Error("No map bounds");

    const scrollY = await page.evaluate(() => window.scrollY);
    const point = { x: box.x + box.width / 2, y: box.y + Math.min(180, box.height / 2) };
    await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [point] });
    await cdp.send("Input.dispatchTouchEvent", {
      type: "touchMove", touchPoints: [{ ...point, y: point.y - 70 }],
    });
    await cdp.send("Input.dispatchTouchEvent", {
      type: "touchMove", touchPoints: [{ ...point, y: point.y - 120 }],
    });
    await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
    await expect.poll(() => page.evaluate(() => window.scrollY)).toBeGreaterThan(scrollY);
    expect(await transform()).toBe(initialTransform);

    await canvas.scrollIntoViewIfNeeded();
    const graph = await canvas.boundingBox();
    if (!graph) throw new Error("No map bounds after scrolling");
    const origin = { x: graph.x + 24, y: Math.max(70, graph.y + 16) };
    await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [origin] });
    await cdp.send("Input.dispatchTouchEvent", {
      type: "touchMove", touchPoints: [{ ...origin, x: origin.x + 82 }],
    });
    await expect(canvas).toHaveClass(/cursor-grabbing/);
    await expect.poll(transform).not.toBe(initialTransform);
    await cdp.send("Input.dispatchTouchEvent", { type: "touchCancel", touchPoints: [] });
    await expect(canvas).not.toHaveClass(/cursor-grabbing/);
    const canceledTransform = await transform();
    await expect.poll(transform).toBe(canceledTransform);
    await cdp.detach();
  });
});

test("Steps follows fresh evidence and the new neighbor of an unchanged focused row", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await installFixtureRoutes(page);
  await page.addInitScript(() => {
    class Stream extends EventTarget {
      onopen?: () => void;
      constructor() {
        super();
        window.addEventListener("advance-steps", () => {
          this.dispatchEvent(new MessageEvent("review.updated", { data: "{}" }));
        });
        queueMicrotask(() => this.onopen?.());
      }
      close() {}
    }
    Object.defineProperty(window, "EventSource", { value: Stream });
  });
  let changed = false;
  await page.route("**/api/hpm/v1/review/latest", async (route) => {
    const review = buildReviewLatestFixture("clean");
    const nodes = (changed ? [0, 2, 1] : [0, 1, 2]).map((idx) => ({
      idx, label: `Deposit ${idx}`, chain: "base", kind: "deposit",
      state: changed && idx === 1 ? "confirmed" : "ready",
      token_in: [{ display: changed ? "Current input" : "Initial input" }],
    }));
    (review.plan as Record<string, unknown>).dag = { nodes, edges: [] };
    await route.fulfill({ json: review });
  });
  await page.goto("/rails");
  const grid = page.getByRole("grid", { name: /execution steps/i });
  const first = grid.getByRole("button", { name: /Deposit 0/ });
  const last = grid.getByRole("row").filter({ hasText: "Deposit 1" });
  const inspector = page.getByTestId("rail-node-inspector");
  await first.focus();
  await expect(inspector).toContainText("Initial input");
  changed = true;
  await page.evaluate(() => window.dispatchEvent(new Event("advance-steps")));
  await expect(last.getByRole("img")).toHaveAttribute("data-state", "succeeded");
  await expect(inspector).toContainText("Current input");
  await expect(first).toBeFocused();
  await first.press("ArrowDown");
  await expect(grid.getByRole("button", { name: /Deposit 2/ })).toBeFocused();
  await expect(page.locator("#rail-detail-heading")).toHaveText("Deposit 2");
  await last.getByRole("button").click();
  await expect(page.locator("#rail-detail-heading")).toHaveText("Deposit 1");
  await expect(grid.locator('button[tabindex="0"]')).toHaveCount(1);
});
