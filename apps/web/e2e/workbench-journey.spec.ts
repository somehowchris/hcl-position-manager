import { expect, test } from "@playwright/test";
import { buildReviewLatestFixture, FROZEN_ISO, installFixtureRoutes } from "./fixtures/scenarios";

test("the navigation opens in the viewport after scrolling and restores focus", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.clock.install({ time: new Date(FROZEN_ISO) });
  await installFixtureRoutes(page);
  await page.goto("/");
  await expect(page.getByTestId("mobile-sign-bar")).toBeVisible();
  await page.evaluate(() => window.scrollTo(0, 900));
  await expect.poll(() => page.evaluate(() => window.scrollY)).toBeGreaterThan(400);

  const trigger = page.getByRole("button", { name: "Toggle navigation menu" });
  const nav = page.locator("#mobile-nav-drawer");
  await trigger.click();
  await expect(nav).toBeInViewport();
  await expect(nav.getByRole("link", { name: "Review Desk" })).toBeFocused();
  await expect(nav.getByRole("heading", { name: "Portfolio" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(nav).toBeHidden();
  await expect(trigger).toBeFocused();

  await trigger.click();
  await page.getByTestId("unwind-solo-btn").focus();
  await expect(nav).toBeHidden();
  await expect(page.getByTestId("unwind-solo-btn")).toBeFocused();

  await trigger.click();
  await nav.getByRole("link", { name: "History" }).click();
  await expect(page).toHaveURL(/\/analytics\/history$/);
  await expect(nav).toBeHidden();
});

test("tablet navigation keeps connection status clear of preferences", async ({ page }) => {
  await page.setViewportSize({ width: 768, height: 900 });
  const url = new URL(test.info().project.use.baseURL ?? "http://127.0.0.1:3000");
  await page.context().addCookies([{ name: "hpm_locale", value: "pseudo", url: url.origin }]);
  await page.goto("/");
  const snapshot = page.locator('[data-slot="snapshot-pin"]');
  const status = page.getByTestId("sse-mode-label");
  const toolbar = page.getByTestId("locale-select");
  await expect(status).toBeVisible();
  await expect(toolbar).toBeVisible();
  const statusBox = await snapshot.boundingBox();
  const controls = await page.locator('[data-slot="toolbar"]').first().boundingBox();
  expect(statusBox).not.toBeNull();
  expect(controls).not.toBeNull();
  expect(statusBox!.x + statusBox!.width).toBeLessThanOrEqual(controls!.x);
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(768);
});

test("opening the locale picker prepares Swiss German without changing the current language", async ({ page }) => {
  await installFixtureRoutes(page);
  const ready = page.waitForRequest("**/api/hpm/v1/events*");
  await page.goto("/analytics/history");
  await ready;
  const picker = page.getByTestId("locale-select");
  await picker.focus();
  await picker.hover();

  // Check the lazy chunk by content, independent of the production build hash.
  const catalog = page.waitForResponse(async (response) =>
    response.request().resourceType() === "script" &&
    response.ok() && (await response.text()).includes("Anzeigesprache"),
  );
  await picker.click();
  await catalog;
  await page.keyboard.press("Escape");
  await expect(picker).toHaveValue("en-US");
  await expect(page.locator("html")).toHaveAttribute("lang", "en-US");
  await expect(page.locator("main h1")).toHaveText("Wallet history");

  await picker.selectOption("de-CH");
  await expect(page.locator("main h1")).toHaveText("Wallet-Verlauf");
  await expect(page.locator("html")).toHaveAttribute("lang", "de-CH");
});

test("changing locale leaves Fleet appearance attributes alone", async ({ page }) => {
  await installFixtureRoutes(page, { positionsKind: "fleet" });
  await page.goto("/fleet");
  await expect(page.locator("canvas.fleet-gap-canvas")).toBeVisible();

  // Same-value writes also notify the Fleet canvas observer.
  const appearanceWrites = await page.evaluateHandle(() => {
    const writes: string[] = [];
    const observer = new MutationObserver((records) => {
      for (const record of records) writes.push(record.attributeName!);
    });
    observer.observe(document.documentElement, {
      attributeFilter: ["data-scheme", "data-cvd", "data-contrast", "data-density"],
    });
    return () => {
      observer.disconnect();
      return writes;
    };
  });

  await page.getByTestId("locale-select").selectOption("de-CH");
  await expect(page.locator("html")).toHaveAttribute("lang", "de-CH");
  await page.getByTestId("scheme-dark-btn").click();
  await expect(page.locator("html")).toHaveAttribute("data-scheme", "dark");
  expect(await appearanceWrites.evaluate((read) => read())).toEqual(["data-scheme"]);
});

test("tabbing to Review proof controls clears the wrapped mobile export dock", async ({ page, baseURL }) => {
  await page.setViewportSize({ width: 320, height: 568 });
  await page.clock.setFixedTime(new Date(FROZEN_ISO));
  await page.context().addCookies([{ name: "hpm_locale", value: "pseudo", url: baseURL! }]);
  await installFixtureRoutes(page);
  await page.goto("/");

  const download = page.getByTestId("download-unsigned-btn");
  const proof = page.locator(".review-decision-proof button").first();
  const dock = page.getByTestId("mobile-sign-bar");
  await expect(proof).toBeVisible();
  const dockTop = (await dock.boundingBox())!.y;
  await proof.evaluate((element, top) => {
    window.scrollBy(0, element.getBoundingClientRect().top - top - 8);
  }, dockTop);
  expect((await proof.boundingBox())!.y).toBeGreaterThan(dockTop);
  await download.evaluate((element) => element.focus({ preventScroll: true }));
  await page.keyboard.press("Tab");
  await expect(proof).toBeFocused();
  await expect.poll(() => proof.evaluate((element) => {
    const { x, y, width, height } = element.getBoundingClientRect();
    return element.contains(document.elementFromPoint(x + width / 2, y + height / 2));
  })).toBe(true);
});

test("a Score handoff opens the intended review and locks a different or incomplete identity", async ({ page }) => {
  await page.clock.install({ time: new Date(FROZEN_ISO) });
  await installFixtureRoutes(page);
  const pendingReview = page.waitForResponse((response) =>
    response.url().endsWith("/v1/review/latest") && response.ok(),
  );
  await page.goto("/");
  const payload = await (await pendingReview).json();
  const planId: string = payload.simulation?.plan_id ?? payload.plan.plan_id;
  const executionId: string = payload.simulation.execution_id;
  const exact = new URLSearchParams({ plan: planId, execution: executionId });

  await page.goto(`/?${exact}`);
  await expect(page.getByTestId("sign-execute-btn")).toBeVisible();
  await expect(page.getByTestId("sign-execute-btn")).toBeInViewport();

  exact.set("execution", `${executionId}-different`);
  await page.goto(`/?${exact}`);
  await expect(page.getByRole("heading", { name: "This simulation is unavailable" })).toBeVisible();
  await expect(page.getByTestId("sign-execute-btn")).toHaveCount(0);
  await expect(page.getByTestId("mobile-export-btn")).toHaveCount(0);

  exact.delete("execution");
  await page.goto(`/?${exact}`);
  await expect(page.getByRole("heading", { name: "This simulation is unavailable" })).toBeVisible();
  await page.getByRole("link", { name: "Open latest review" }).click();
  await expect(page.getByTestId("sign-execute-btn")).toBeVisible();
});

test("Review flow keeps amounts readable and keyboard focus highlights its connected paths", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.clock.install({ time: new Date(FROZEN_ISO) });
  await installFixtureRoutes(page);
  await page.goto("/");
  const valuation = page.getByRole("tab", { name: "Valuation", exact: true });
  const flow = page.getByRole("tab", { name: "Flow", exact: true });
  await valuation.focus();
  await valuation.press("ArrowRight");
  await expect(flow).toBeFocused();
  await expect(flow).toHaveAttribute("aria-selected", "true");
  await expect(valuation).toHaveAttribute("tabindex", "-1");
  const chart = page.getByRole("tabpanel", { name: "Flow", exact: true });
  const nodes = chart.getByRole("img");
  const unrelatedLinks = chart.locator('g[opacity="0.25"]');
  await expect(chart).toBeVisible();
  await expect(nodes.first()).toHaveAccessibleName(/USDC/);
  const dimensions = await chart.evaluate((region) => {
    const svg = region.querySelector("svg");
    return {
      scrolls: region.scrollWidth > region.clientWidth,
      fontSize: svg ? (13 * svg.clientWidth) / svg.viewBox.baseVal.width : 0,
    };
  });
  expect(dimensions.scrolls).toBe(true);
  expect(dimensions.fontSize).toBeGreaterThanOrEqual(11);
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBe(390);

  await nodes.first().hover();
  await expect.poll(() => unrelatedLinks.count()).toBeGreaterThan(0);
  await nodes.last().focus();
  await expect(nodes.last()).toBeFocused();
  await expect.poll(() => chart.evaluate((element) => element.scrollLeft)).toBeGreaterThan(0);
  await page.mouse.move(1, 1);
  await expect.poll(() => unrelatedLinks.count()).toBeGreaterThan(0);
  await chart.focus();
  await expect(unrelatedLinks).toHaveCount(0);
  await flow.focus();
  await flow.press("Home");
  await expect(page.getByRole("tabpanel", { name: "Valuation", exact: true })).toBeVisible();
  await page.emulateMedia({ forcedColors: "active", reducedMotion: "reduce" });
  await expect(valuation).toHaveCSS("text-decoration-line", "underline");
});

test("certificate branches open the selected evidence with keyboard focus", async ({ page }) => {
  await page.clock.setFixedTime(new Date(FROZEN_ISO));
  await installFixtureRoutes(page);
  await page.goto("/");
  await page.getByRole("link", { name: "View certificate" }).press("Enter");
  await expect(page.getByRole("heading", { name: "Unsigned export" })).toBeFocused();
  const navigation = page.getByRole("navigation", { name: "Review evidence" });
  await navigation.getByRole("link", { name: "Flow", exact: true }).press("Enter");
  await expect(page.getByRole("heading", { name: "Dual Valuation & Exit Friction" })).toBeFocused();
  await expect(page.getByRole("tabpanel", { name: "Flow", exact: true })).toBeVisible();
  await navigation.getByRole("link", { name: "Valuation", exact: true }).press("Enter");
  await expect(page.getByRole("tabpanel", { name: "Valuation", exact: true })).toBeVisible();
  await navigation.getByRole("link", { name: "Safety & Invariant Guard", exact: true }).press("Enter");
  await expect(page.getByRole("heading", { name: "Safety & Invariant Guard" })).toBeFocused();
});

test("leaving Review while an export is pending closes its gate", async ({ page }) => {
  await page.clock.install({ time: new Date(FROZEN_ISO) });
  await installFixtureRoutes(page);
  let release!: () => void;
  const hold = new Promise<void>((resolve) => { release = resolve; });
  await page.route("**/api/hpm/v1/execute", async (route) => {
    await hold;
    await route.fallback();
  });
  await page.goto("/");
  const requestStarted = page.waitForRequest("**/api/hpm/v1/execute");
  await page.getByTestId("download-unsigned-btn").click();
  await requestStarted;

  await page.getByRole("link", { name: "History", exact: true }).click();
  await expect(page).toHaveURL(/\/analytics\/history$/);
  await expect(page.getByTestId("download-unsigned-btn")).toHaveCount(0);
  const response = page.waitForResponse("**/api/hpm/v1/execute");
  const download = page.waitForEvent("download", { timeout: 1000 }).catch(() => null);
  release();
  expect((await response).ok()).toBe(true);
  expect(await download).toBeNull();
});

test("Retry Connection resumes a restarted daemon without waiting for stream backoff", async ({ page }) => {
  await page.clock.install({ time: new Date(Date.parse(FROZEN_ISO) - 60_000) });
  await page.clock.pauseAt(new Date(FROZEN_ISO));
  await page.addInitScript(() => {
    let attempts = 0;
    class Stream extends EventTarget {
      onopen?: () => void;
      onerror?: () => void;
      constructor() {
        super();
        queueMicrotask(() => ++attempts === 1 ? this.onerror?.() : this.onopen?.());
      }
      close() {}
    }
    Object.defineProperty(window, "EventSource", { value: Stream });
  });
  await installFixtureRoutes(page);
  let reads = 0;
  await page.route("**/api/hpm/v1/review/latest", (route) => {
    if (++reads === 1) return route.fulfill({ status: 503, json: {} });
    return route.fulfill({ json: buildReviewLatestFixture(reads === 2 ? "clean" : "hazard") });
  });
  await page.goto("/");
  await expect.poll(() => reads).toBe(1);
  await expect(page.getByTestId("sse-mode-label")).toHaveText("Offline");
  await page.getByTestId("retry-backend-btn").click();
  await expect(page.getByTestId("sse-mode-label")).toHaveText("Live stream");
  // The normal reconnect read must still supersede the manual response.
  await expect(page.getByTestId("hazard-slab")).toBeVisible();
  await expect(page.getByTestId("sign-execute-btn")).toHaveCount(0);
  expect(reads).toBe(3);
});

test("Review Desk releases the first cached Rail graph after live updates", async ({ page }) => {
  await installFixtureRoutes(page);
  let reads = 0;
  await page.route("**/api/hpm/v1/review/latest", (route) => {
    reads++;
    return route.fulfill({ json: buildReviewLatestFixture(reads === 2 ? "hazard" : "clean") });
  });
  await page.addInitScript(() => {
    class Stream extends EventTarget {
      onopen?: () => void;
      constructor() {
        super();
        window.addEventListener("change-review", () => {
          this.dispatchEvent(new MessageEvent("review.updated", { data: "{}" }));
        });
        queueMicrotask(() => this.onopen?.());
      }
      close() {}
    }
    Object.defineProperty(window, "EventSource", { value: Stream });

    let probe: WeakRef<object> | undefined;
    Object.defineProperty(window, "hasOldRail", { value: () => !!probe?.deref() });
    const original = window.fetch;
    window.fetch = async (...args) => {
      const response = await original(...args);
      if (args[0] !== "/api/hpm/v1/review/latest" || probe) return response;
      const json = response.json.bind(response);
      response.json = async () => {
        const body = await json();
        // Only a pre-normalized graph passes through the adapter by identity.
        body.plan = {
          planId: body.plan.plan_id, chains: [], nodes: [], bundles: [], edges: [], boundaries: [],
          asyncStrategy: "parallel_pre_async", worldWidth: 640, worldHeight: 260,
        };
        probe = new WeakRef(body.plan);
        return body;
      };
      return response;
    };
  });

  await page.goto("/rails");
  await expect(page.getByTestId("rails-empty-state")).toBeVisible();
  await page.getByRole("link", { name: "Review Desk", exact: true }).click();
  const sign = page.getByTestId("sign-execute-btn");
  await expect(sign).toBeEnabled();
  expect(reads).toBe(1);

  const hasOldRail = async () => {
    await page.requestGC();
    return page.evaluate(() => (window as unknown as { hasOldRail: () => boolean }).hasOldRail());
  };
  expect(await hasOldRail()).toBe(true);
  await page.evaluate(() => window.dispatchEvent(new Event("change-review")));
  await expect(page.getByTestId("hazard-slab")).toBeVisible();
  await expect(sign).toHaveCount(0);
  await page.evaluate(() => window.dispatchEvent(new Event("change-review")));
  await expect(sign).toBeEnabled();
  await expect.poll(hasOldRail).toBe(false);

  await page.getByRole("link", { name: "Rail Map", exact: true }).first().click();
  await expect(page.getByTestId("rail-node-inspector")).toBeVisible();
  expect(reads).toBe(3);
});
