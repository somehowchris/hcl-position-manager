import { expect, test, type Page } from "@playwright/test";
import { installFixtureRoutes } from "./fixtures/scenarios";

async function openRails(page: Page) {
  await installFixtureRoutes(page, { reviewKind: "clean" });
  await page.goto("/rails", { waitUntil: "domcontentloaded" });
  await expect(page.getByRole("heading", { level: 1 })).toContainText(/execution rail map/i);
}

test("keyboard navigation reveals a clipped step without turning wheel scroll into zoom", async ({ page }) => {
  await openRails(page);

  const canvas = page.getByTestId("rail-map-canvas");
  await expect(canvas).toBeVisible();
  // At 200%, even the compact fixture has steps horizontally outside the canvas.
  for (let i = 0; i < 5; i += 1) await page.getByTestId("rail-zoom-in").click();
  await expect(page.getByTestId("rail-zoom-readout")).toHaveText("200%");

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
  await expect(page.getByTestId("rail-zoom-readout")).toHaveText("200%");
});

test.describe("touch Rails", () => {
  test.use({ viewport: { width: 390, height: 844 }, hasTouch: true });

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
