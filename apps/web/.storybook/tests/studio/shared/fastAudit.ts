import { createRequire } from "node:module";
import path from "node:path";
import {
  expect,
  test as baseTest,
  type Browser,
  type BrowserContext,
  type CDPSession,
  type Frame,
  type Page,
  type Request,
  type TestInfo,
} from "@playwright/test";
import { STUDIO_NOW_MS } from "../../../../stories/studio/shared/studioFixtures";

const STRICT_AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"] as const;

const DEFAULT_STUDIO_GLOBALS = {
  scheme: "light",
  contrast: "standard",
  cvd: "off",
  locale: "en-US",
  density: "standard",
} as const;

interface AxeViolationLike {
  readonly id: string;
  readonly [key: string]: unknown;
}

interface AxeAuditResult {
  readonly violations: AxeViolationLike[];
  readonly [key: string]: unknown;
}

interface AxeModule {
  readonly source: string;
  readonly finishRun: (partialResults: unknown[], options: Record<string, unknown>) => Promise<AxeAuditResult>;
}

interface FrameContextEntry {
  readonly frameSelector: string[];
  readonly frameContext: unknown;
}

interface WindowWithAxe {
  __hpmAxeSource?: string;
  __hpmAxeCleanCssFingerprint?: string;
  axe?: {
    run?: (context: unknown, options: Record<string, unknown>) => Promise<AxeAuditResult>;
    runPartial?: (context: unknown, options: Record<string, unknown>) => Promise<unknown>;
    configure?: (config: Record<string, unknown>) => void;
    utils?: {
      getFrameContexts?: (context: unknown, options: Record<string, unknown>) => FrameContextEntry[];
      shadowSelect?: (selector: string[]) => Element | null;
    };
  };
}

interface StorybookLoadedStory {
  readonly id: string;
  readonly initialArgs?: Record<string, unknown>;
  readonly parameters?: Record<string, unknown>;
  readonly originalStoryFn?: (args: unknown, context: Record<string, unknown>) => {
    readonly props?: {
      readonly storyId?: unknown;
      readonly order?: unknown;
      readonly blinded?: unknown;
      readonly allowReveal?: unknown;
    };
  };
}

interface StorybookStoryStore {
  readonly loadStory?: (args: { storyId: string }) => Promise<StorybookLoadedStory>;
}

interface WindowWithPreview {
  __STORYBOOK_PREVIEW__?: {
    channel?: {
      emit?: (event: string, payload: unknown) => void;
    };
    storyStoreValue?: StorybookStoryStore;
    storyStore?: StorybookStoryStore;
  };
}

interface NormalizedMatrixMode {
  readonly scheme: "light" | "dark";
  readonly contrast: "standard" | "more";
  readonly cvd: "off" | "plus";
  readonly locale: "en-US" | "de-CH" | "pseudo";
  readonly density: "calm" | "standard" | "dense";
  readonly expectedLang: string;
  readonly label: string;
}

interface FrameAuditEntry {
  readonly label: string;
  readonly width: number;
  readonly scroll: number;
  readonly clipped: string[];
  readonly glowCount: number;
  readonly clippedArcs: number;
  axeResult: AxeAuditResult | null;
}

const axeRequire = createRequire(path.resolve(__dirname, "fastAudit.ts"));
let cachedAxeModule: AxeModule | undefined;

function getAxeModule(): AxeModule {
  if (!cachedAxeModule) {
    cachedAxeModule = axeRequire("axe-core") as AxeModule;
  }
  return cachedAxeModule;
}

/**
 * Append `a11y.manual:!true` to Storybook `globals` query strings unless the
 * caller already configured `a11y.manual` explicitly. Prevents
 * `@storybook/addon-a11y` from running a duplicate background scan while
 * Playwright runs its strict audit.
 */
export function withManualA11yGlobals(globals = ""): string {
  const trimmed = globals.replace(/;+$/, "");
  if (/(?:^|;)a11y\.manual:/.test(trimmed)) return trimmed;
  return trimmed ? `${trimmed};a11y.manual:!true` : "a11y.manual:!true";
}

function parseStudioGlobals(globals: string): Record<string, string> {
  const parsed: Record<string, string> = { ...DEFAULT_STUDIO_GLOBALS };
  for (const pair of globals.split(";")) {
    const sep = pair.indexOf(":");
    if (sep <= 0) continue;
    const key = pair.slice(0, sep);
    if (key in DEFAULT_STUDIO_GLOBALS) {
      parsed[key] = pair.slice(sep + 1);
    }
  }
  return parsed;
}

function expectedLangForLocale(locale: string): string {
  if (locale === "de-CH") return "de-CH";
  if (locale === "pseudo") return "en-XA";
  return "en-US";
}

function htmlGlobalsSelector(parsed: Record<string, string>, expectedLang: string): string {
  return (
    `html[data-scheme="${parsed.scheme}"]` +
    `[data-contrast="${parsed.contrast}"]` +
    `[data-cvd="${parsed.cvd}"]` +
    `[data-density="${parsed.density}"]` +
    `[lang="${expectedLang}"]`
  );
}

function isUnexpectedStudioRequest(request: Request, origin: string): boolean {
  const url = new URL(request.url());
  if (url.protocol === "data:" || (url.protocol === "blob:" && url.origin === origin)) return false;
  if (url.origin !== origin || request.method() !== "GET" || /^\/api(?:\/|$)/.test(url.pathname)) return true;
  return ["fetch", "xhr", "eventsource", "websocket"].includes(request.resourceType()) && url.pathname !== "/index.json";
}

function isUnexpectedWorkbenchRequest(request: Request, origin: string): boolean {
  const url = new URL(request.url());
  return url.origin !== origin || url.pathname.startsWith("/api/");
}

interface IsolationState {
  readonly mode: "studio" | "workbench";
  readonly origin: string;
  failures: string[];
  consoleErrors: string[];
  pageErrors: string[];
  unexpectedWorkbenchUrls: string[];
}

const isolationStates = new WeakMap<Page, IsolationState>();

/**
 * Install per-page request blocking, console error, and pageerror capture once
 * per page. Re-calling on an already-isolated pooled page simply resets its
 * per-test error buffers.
 */
export async function isolateFastStudio(page: Page, mode: "studio" | "workbench" = "studio"): Promise<void> {
  const existing = isolationStates.get(page);
  if (existing) {
    existing.failures = [];
    existing.consoleErrors = [];
    existing.pageErrors = [];
    existing.unexpectedWorkbenchUrls = [];
    return;
  }

  const baseURL = baseTest.info().project.use.baseURL;
  if (!baseURL) throw new Error("Storybook baseURL is required for isolation");
  const origin = new URL(baseURL).origin;
  const state: IsolationState = {
    mode,
    origin,
    failures: [],
    consoleErrors: [],
    pageErrors: [],
    unexpectedWorkbenchUrls: [],
  };
  isolationStates.set(page, state);

  page.on("console", (message) => {
    if (message.type() === "error") state.consoleErrors.push(message.text());
  });
  page.on("pageerror", (error) => {
    state.pageErrors.push(error.message);
  });

  if (mode === "studio") {
    await page.route("**/*", (route) => {
      const request = route.request();
      if (!isUnexpectedStudioRequest(request, origin)) return route.continue();
      state.failures.push(request.url());
      return route.abort("blockedbyclient");
    });
    await page.routeWebSocket("**/*", (socket) => {
      state.failures.push(socket.url());
      return socket.close();
    });
  } else {
    page.on("request", (request) => {
      if (isUnexpectedWorkbenchRequest(request, origin)) {
        state.unexpectedWorkbenchUrls.push(request.url());
      }
    });
  }
}

export async function assertFastZeroExternalTraffic(page: Page): Promise<void> {
  const state = isolationStates.get(page);
  if (!state) {
    const baseURL = baseTest.info().project.use.baseURL;
    if (!baseURL) throw new Error("Storybook baseURL is required");
    const origin = new URL(baseURL).origin;
    const requests = (await page.requests())
      .filter((r) => isUnexpectedStudioRequest(r, origin))
      .map((r) => r.url());
    const consoleErrors = (await page.consoleMessages())
      .filter((m) => m.type() === "error")
      .map((m) => m.text());
    const exceptions = (await page.pageErrors()).map((e) => e.message);
    expect([...new Set([...requests, ...consoleErrors, ...exceptions])]).toEqual([]);
    return;
  }
  const combined =
    state.mode === "studio"
      ? [...state.failures, ...state.consoleErrors, ...state.pageErrors]
      : [...state.unexpectedWorkbenchUrls];
  expect([...new Set(combined)]).toEqual([]);
}

type PoolClockMode = "live" | "fixed" | "frozen" | "installed";
type PoolKind = "single" | "compare";

interface PooledSlot {
  readonly context: BrowserContext;
  readonly page: Page;
  readonly fixedTimeMs: number | null;
  readonly clockMode: PoolClockMode;
  readonly poolKind: PoolKind;
  cdpSession: CDPSession | null;
  viewport: { width: number; height: number };
  hasTouch: boolean;
  forcedColors: "active" | "none";
  poisoned: boolean;
}

const slotByPage = new WeakMap<Page, PooledSlot>();

/**
 * Toggle Chromium touch emulation on a pooled Storybook page reusing its cached
 * `CDPSession` (falling back to a short-lived session on non-pooled pages).
 * `StorybookPagePool.resetSlot` automatically restores `hasTouch` before the
 * next test so touch state can never leak across tests.
 */
export async function setFastTouchEmulation(page: Page, enabled: boolean): Promise<void> {
  const slot = slotByPage.get(page);
  if (slot) {
    if (slot.hasTouch === enabled) return;
    if (!slot.cdpSession) {
      slot.cdpSession = await slot.context.newCDPSession(page);
    }
    await slot.cdpSession.send("Emulation.setTouchEmulationEnabled", { enabled });
    slot.hasTouch = enabled;
    return;
  }
  const session = await page.context().newCDPSession(page);
  try {
    await session.send("Emulation.setTouchEmulationEnabled", { enabled });
  } finally {
    await session.detach().catch(() => {});
  }
}

class StorybookPagePool {
  private readonly slots = new Map<string, PooledSlot>();

  async acquire(
    browser: Browser,
    options: {
      readonly baseURL: string;
      readonly viewport: { width: number; height: number };
      readonly hasTouch: boolean;
      readonly forcedColors: "active" | "none";
      readonly fixedTimeMs: number | null;
      readonly clockMode: PoolClockMode;
      readonly poolKind: PoolKind;
      readonly mode: "studio" | "workbench";
    },
  ): Promise<PooledSlot> {
    const key = `${options.mode}:${options.poolKind}:${options.clockMode}:${options.fixedTimeMs ?? "live"}`;
    const existing = this.slots.get(key);
    if (existing && !existing.poisoned && !existing.page.isClosed()) {
      await this.resetSlot(existing, options.viewport, options.hasTouch, options.forcedColors);
      return existing;
    }
    if (existing) {
      await existing.cdpSession?.detach().catch(() => {});
      await existing.context.close().catch(() => {});
      this.slots.delete(key);
    }

    const context = await browser.newContext({
      baseURL: options.baseURL,
      viewport: options.viewport,
      hasTouch: options.hasTouch,
      forcedColors: options.forcedColors,
      deviceScaleFactor: 2,
      locale: "en-US",
      timezoneId: "UTC",
      reducedMotion: "reduce",
      serviceWorkers: "block",
    });
    const page = await context.newPage();
    if (options.clockMode === "frozen" && options.fixedTimeMs !== null) {
      await page.clock.install({ time: new Date(options.fixedTimeMs - 60_000) });
      await page.clock.pauseAt(new Date(options.fixedTimeMs));
    } else if (options.clockMode === "installed") {
      await page.clock.install(options.fixedTimeMs !== null ? { time: new Date(options.fixedTimeMs) } : undefined);
    } else if (options.clockMode === "fixed" && options.fixedTimeMs !== null) {
      await page.clock.setFixedTime(new Date(options.fixedTimeMs));
    }
    await isolateFastStudio(page, options.mode);

    const slot: PooledSlot = {
      context,
      page,
      fixedTimeMs: options.fixedTimeMs,
      clockMode: options.clockMode,
      poolKind: options.poolKind,
      cdpSession: null,
      viewport: { ...options.viewport },
      hasTouch: options.hasTouch,
      forcedColors: options.forcedColors,
      poisoned: false,
    };
    slotByPage.set(page, slot);
    this.slots.set(key, slot);
    return slot;
  }

  private async resetSlot(
    slot: PooledSlot,
    targetViewport: { width: number; height: number },
    targetHasTouch: boolean,
    targetForcedColors: "active" | "none",
  ): Promise<void> {
    const { page } = slot;
    await isolateFastStudio(page, isolationStates.get(page)?.mode ?? "studio");

    const curVp = page.viewportSize();
    const tasks: Promise<unknown>[] = [page.mouse.move(0, 0)];
    if (!curVp || curVp.width !== targetViewport.width || curVp.height !== targetViewport.height) {
      tasks.push(page.setViewportSize(targetViewport));
    }
    if (slot.hasTouch !== targetHasTouch) {
      tasks.push(
        (async () => {
          if (!slot.cdpSession) {
            slot.cdpSession = await slot.context.newCDPSession(page);
          }
          await slot.cdpSession.send("Emulation.setTouchEmulationEnabled", { enabled: targetHasTouch });
          slot.hasTouch = targetHasTouch;
        })(),
      );
    }
    if (slot.clockMode === "frozen" && slot.fixedTimeMs !== null) {
      const fixedTime = new Date(slot.fixedTimeMs);
      tasks.push(
        page.clock.setSystemTime(fixedTime).then(() => page.clock.pauseAt(fixedTime)),
      );
    } else if (slot.clockMode === "installed") {
      const fixedTime = slot.fixedTimeMs !== null ? new Date(slot.fixedTimeMs) : null;
      tasks.push(
        page.clock.resume().then(() => (fixedTime ? page.clock.setSystemTime(fixedTime) : undefined)),
      );
    }
    slot.viewport = { ...targetViewport };

    const wantForcedActive = targetForcedColors === "active";
    const resetEvalPromise = page.evaluate((expectForcedActive) => {
      window.scrollTo(0, 0);
      window.getSelection()?.removeAllRanges();
      document.documentElement.style.fontSize = "";
      for (const el of document.querySelectorAll('style[data-hpm-test-style="true"]')) {
        el.remove();
      }
      const active = document.activeElement;
      if (active instanceof HTMLElement && active !== document.body) {
        active.blur();
      }
      try {
        window.localStorage.clear();
        window.sessionStorage.clear();
      } catch {
        // Ignore opaque origins on initial about:blank.
      }
      const needsMediaReset =
        window.matchMedia("print").matches ||
        window.matchMedia("(prefers-color-scheme: dark)").matches ||
        window.matchMedia("(forced-colors: active)").matches !== expectForcedActive ||
        !window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      return { hasCookies: document.cookie.length > 0, needsMediaReset };
    }, wantForcedActive);
    tasks.push(resetEvalPromise);

    const childFrames = page.frames().slice(1);
    for (const child of childFrames) {
      tasks.push(
        child
          .evaluate(() => {
            window.scrollTo(0, 0);
            window.getSelection()?.removeAllRanges();
            document.documentElement.style.fontSize = "";
            for (const el of document.querySelectorAll('style[data-hpm-test-style="true"]')) {
              el.remove();
            }
            const active = document.activeElement;
            if (active instanceof HTMLElement && active !== document.body) {
              active.blur();
            }
          })
          .catch(() => {}),
      );
    }

    await Promise.all(tasks);
    const { hasCookies, needsMediaReset } = await resetEvalPromise;
    const followups: Promise<unknown>[] = [];
    if (needsMediaReset || slot.forcedColors !== targetForcedColors) {
      followups.push(
        page.emulateMedia({
          media: "screen",
          colorScheme: "light",
          forcedColors: targetForcedColors,
          reducedMotion: "reduce",
        }),
      );
    }
    if (hasCookies) {
      followups.push(slot.context.clearCookies());
    }
    slot.forcedColors = targetForcedColors;
    if (followups.length > 0) {
      await Promise.all(followups);
    }
  }

  async disposeSlot(slot: PooledSlot): Promise<void> {
    slot.poisoned = true;
    for (const [key, candidate] of this.slots) {
      if (candidate === slot) {
        this.slots.delete(key);
        break;
      }
    }
    await slot.cdpSession?.detach().catch(() => {});
    await slot.context.close().catch(() => {});
  }

  async disposeAll(): Promise<void> {
    const all = [...this.slots.values()];
    this.slots.clear();
    await Promise.allSettled(
      all.map(async (slot) => {
        await slot.cdpSession?.detach().catch(() => {});
        await slot.context.close();
      }),
    );
  }
}

export interface StudioPoolConfig {
  readonly mode?: "studio" | "workbench";
  readonly fixedTimeMs?: number | null;
  readonly clockMode?: PoolClockMode;
}

/**
 * Build a Playwright `test` instance backed by a worker-scoped warm Storybook
 * iframe pool. Every test receives strict per-test state isolation (viewport,
 * media emulation, focus, scroll, storage, cookies, per-test network/console
 * buffers, and guaranteed story remount), while amortizing the cold
 * `iframe.html` + React + font + 500 KB `axe-core` boot cost once per worker.
 */
export function createPooledStorybookTest(config: StudioPoolConfig = {}) {
  const mode = config.mode ?? "studio";
  const fixedTimeMs = config.fixedTimeMs ?? null;
  const defaultClockMode: PoolClockMode = config.clockMode ?? (fixedTimeMs !== null ? "fixed" : "live");

  async function runPooledTest(
    browser: Browser,
    storybookPool: StorybookPagePool,
    viewport: { width: number; height: number } | null | undefined,
    hasTouch: boolean | undefined,
    forcedColors: "active" | "none" | null | undefined,
    clockMode: PoolClockMode,
    poolKind: PoolKind,
    use: (page: Page) => Promise<void>,
    testInfo: TestInfo,
  ) {
    const baseURL = testInfo.project.use.baseURL ?? "http://127.0.0.1:6171";
    const targetViewport = viewport ?? { width: 1440, height: 900 };
    const targetForcedColors = forcedColors === "active" ? "active" : "none";
    const slot = await storybookPool.acquire(browser, {
      baseURL,
      viewport: targetViewport,
      hasTouch: Boolean(hasTouch),
      forcedColors: targetForcedColors,
      fixedTimeMs,
      clockMode,
      poolKind,
      mode,
    });

    let threw = false;
    let trafficError: unknown = null;
    try {
      await use(slot.page);
    } catch (error) {
      threw = true;
      throw error;
    } finally {
      if (!threw && testInfo.status === testInfo.expectedStatus) {
        try {
          await assertFastZeroExternalTraffic(slot.page);
        } catch (error) {
          trafficError = error;
        }
      }
      const failed =
        threw ||
        trafficError !== null ||
        testInfo.status !== testInfo.expectedStatus ||
        clockMode === "frozen";
      const iso = isolationStates.get(slot.page);
      const hadRuntimeErrors = Boolean(
        iso && (iso.failures.length > 0 || iso.consoleErrors.length > 0 || iso.pageErrors.length > 0),
      );
      if (failed || hadRuntimeErrors) {
        await storybookPool.disposeSlot(slot);
      }
    }
    if (trafficError !== null) {
      throw trafficError;
    }
  }

  return baseTest.extend<
    { page: Page; comparePage: Page; frozenPage: Page; clockPage: Page; freshPage: Page },
    { storybookPool: StorybookPagePool }
  >({
    storybookPool: [
      async ({ browserName }, use) => {
        void browserName;
        const pool = new StorybookPagePool();
        await use(pool);
        await pool.disposeAll();
      },
      { scope: "worker" },
    ],
    freshPage: async ({ browser, viewport, hasTouch, forcedColors }, use, testInfo: TestInfo) => {
      const baseURL = testInfo.project.use.baseURL ?? "http://127.0.0.1:6171";
      const targetViewport = viewport ?? { width: 1440, height: 900 };
      const context = await browser.newContext({
        baseURL,
        viewport: targetViewport,
        hasTouch: Boolean(hasTouch),
        forcedColors: forcedColors === "active" ? "active" : "none",
        deviceScaleFactor: 2,
        locale: "en-US",
        timezoneId: "UTC",
        reducedMotion: "reduce",
        serviceWorkers: "block",
      });
      const page = await context.newPage();
      await isolateFastStudio(page, mode);
      let threw = false;
      try {
        await use(page);
      } catch (error) {
        threw = true;
        throw error;
      } finally {
        try {
          if (!threw && testInfo.status === testInfo.expectedStatus) {
            await assertFastZeroExternalTraffic(page);
          }
        } finally {
          await context.close().catch(() => {});
        }
      }
    },
    frozenPage: async ({ browser, storybookPool, viewport, hasTouch, forcedColors }, use, testInfo: TestInfo) => {
      await runPooledTest(
        browser,
        storybookPool,
        viewport,
        hasTouch,
        forcedColors,
        "frozen",
        "single",
        use,
        testInfo,
      );
    },
    clockPage: async ({ browser, storybookPool, viewport, hasTouch, forcedColors }, use, testInfo: TestInfo) => {
      await runPooledTest(
        browser,
        storybookPool,
        viewport,
        hasTouch,
        forcedColors,
        "installed",
        "single",
        use,
        testInfo,
      );
    },
    comparePage: async ({ browser, storybookPool, viewport, hasTouch, forcedColors }, use, testInfo: TestInfo) => {
      await runPooledTest(
        browser,
        storybookPool,
        viewport,
        hasTouch,
        forcedColors,
        defaultClockMode,
        "compare",
        use,
        testInfo,
      );
    },
    page: async ({ browser, storybookPool, viewport, hasTouch, forcedColors }, use, testInfo: TestInfo) => {
      await runPooledTest(
        browser,
        storybookPool,
        viewport,
        hasTouch,
        forcedColors,
        defaultClockMode,
        "single",
        use,
        testInfo,
      );
    },
  });
}

/**
 * Shared worker-scoped Playwright `test` fixture pinned to `STUDIO_NOW_MS`.
 */
export const studioFixedTest = createPooledStorybookTest({ fixedTimeMs: STUDIO_NOW_MS });

export interface OpenStoryOptions {
  /**
   * When `true` (default), force a fresh component remount even if the page is
   * already showing `storyId` with identical globals. Pass `false` inside
   * preference-matrix loops to keep `StudioCompare`'s three child iframes
   * mounted across global switches.
   */
  readonly forceFresh?: boolean;
}

async function waitForCompareChildFramesReady(
  page: Page,
  parsed: Record<string, string>,
  expectedLang: string,
  prevChildSeqs?: readonly number[],
  explicitExpectedIds?: readonly string[],
): Promise<void> {
  const framesLocator = page.locator(".studio-frames iframe");
  await expect(framesLocator).toHaveCount(3);
  const expectedIds =
    explicitExpectedIds && explicitExpectedIds.length === 3
      ? explicitExpectedIds
      : await framesLocator.evaluateAll((nodes) =>
          nodes.map((node) => node.getAttribute("data-target-story-id") ?? ""),
        );
  const baseSelector = htmlGlobalsSelector(parsed, expectedLang);

  await Promise.all(
    expectedIds.map(async (targetId, index) => {
      const childFrameLocator = framesLocator.nth(index).contentFrame();
      const selector = targetId ? `${baseSelector}[data-story-id="${targetId}"]` : baseSelector;
      await expect(childFrameLocator.locator(selector)).toHaveCount(1);
    }),
  );

  const childFrames = page.frames().slice(1);
  await Promise.all(
    childFrames.map(async (frame, index) => {
      const minSeq = prevChildSeqs?.[index];
      await frame.evaluate(async (afterSeq) => {
        if (typeof afterSeq === "number") {
          const root = document.documentElement;
          if (Number(root.dataset.storyRenderSeq ?? "0") <= afterSeq) {
            await new Promise<void>((resolve) => {
              const observer = new MutationObserver(() => {
                if (Number(root.dataset.storyRenderSeq ?? "0") > afterSeq) {
                  observer.disconnect();
                  resolve();
                }
              });
              observer.observe(root, {
                attributes: true,
                attributeFilter: ["data-story-render-seq"],
              });
            });
          }
        }
        if (document.fonts.status !== "loaded") {
          await document.fonts.ready;
        }
      }, minSeq);
    }),
  );
}

/**
 * Open any Storybook story in-page via the Storybook preview channel when the
 * iframe runtime is already booted (`setCurrentStory` / `forceRemount` /
 * `updateGlobals`), avoiding full `iframe.html` reloads and keeping cached
 * `window.axe` hot across stories and tests.
 *
 * When switching between `StudioCompare` stories on an already-warm Compare
 * host, keeps the three child candidate iframes mounted and switches their
 * stories/globals in place, waiting until all three child frames match the
 * target `data-story-id`, globals, and font readiness before returning.
 */
export async function openFastStudioStory(
  page: Page,
  storyId: string,
  globals = "",
  options?: OpenStoryOptions,
): Promise<void> {
  const encodedId = encodeURIComponent(storyId);
  const manualGlobals = withManualA11yGlobals(globals);
  const targetUrl = `/iframe.html?id=${encodedId}&viewMode=story&globals=${manualGlobals}`;
  const parsed = parseStudioGlobals(globals);
  const expectedLang = expectedLangForLocale(parsed.locale ?? "en-US");
  const isCompare = storyId.endsWith("--compare");
  const forceFresh = options?.forceFresh ?? true;

  let onStorybookIframe = false;
  let sameStory = false;
  try {
    const current = new URL(page.url());
    onStorybookIframe = current.pathname === "/iframe.html";
    sameStory = onStorybookIframe && current.searchParams.get("id") === storyId;
  } catch {
    onStorybookIframe = false;
    sameStory = false;
  }

  if (onStorybookIframe) {
    const hasWarmCompareFrames = isCompare && page.frames().length === 4;
    let prevChildSeqs: number[] | undefined;
    if (sameStory && hasWarmCompareFrames && forceFresh) {
      prevChildSeqs = await Promise.all(
        page.frames().slice(1).map((frame) =>
          frame
            .evaluate(() => Number(document.documentElement.dataset.storyRenderSeq ?? "0"))
            .catch(() => 0),
        ),
      );
    }

    const switchResult = await page.evaluate(
      async ({ nextStoryId, nextGlobals, nextLang, nextUrl, isSame, wantFresh, wantCompare }) => {
        const preview = (window as unknown as WindowWithPreview).__STORYBOOK_PREVIEW__;
        const channel = preview?.channel;
        if (!channel || typeof channel.emit !== "function") {
          return { mode: "goto" as const };
        }
        const emitChannel = channel as { emit: (event: string, payload: unknown) => void };
        const root = document.documentElement;
        const prevSeq = Number(root.dataset.storyRenderSeq ?? "0");
        const targetSbKey = [
          nextGlobals.scheme,
          nextGlobals.contrast,
          nextGlobals.cvd,
          nextGlobals.density,
          nextGlobals.locale,
        ].join("/");
        let currentSbKey = root.dataset.sbGlobals;
        if (!currentSbKey) {
          const urlParams = new URLSearchParams(window.location.search).get("globals") ?? "";
          const urlParsed: Record<string, string> = {
            scheme: "light",
            contrast: "standard",
            cvd: "off",
            density: "standard",
            locale: "en-US",
          };
          for (const pair of urlParams.split(";")) {
            const sep = pair.indexOf(":");
            if (sep > 0) {
              const k = pair.slice(0, sep);
              if (k in urlParsed) urlParsed[k] = pair.slice(sep + 1);
            }
          }
          currentSbKey = [
            urlParsed.scheme,
            urlParsed.contrast,
            urlParsed.cvd,
            urlParsed.density,
            urlParsed.locale,
          ].join("/");
          root.dataset.sbGlobals = currentSbKey;
        }

        const sbGlobalsMatch = currentSbKey === targetSbKey;
        const domGlobalsMatch =
          root.dataset.scheme === nextGlobals.scheme &&
          root.dataset.contrast === nextGlobals.contrast &&
          root.dataset.cvd === nextGlobals.cvd &&
          root.dataset.density === nextGlobals.density &&
          root.lang === nextLang;
        const sameGlobals = sbGlobalsMatch && domGlobalsMatch;

        window.history.replaceState(null, "", nextUrl);

        if (isSame && sameGlobals && !wantFresh) {
          return { mode: "done" as const };
        }
        if (isSame && !sbGlobalsMatch && wantCompare && !wantFresh) {
          root.dataset.sbGlobals = targetSbKey;
          emitChannel.emit("updateGlobals", { globals: { ...nextGlobals, a11y: { manual: true } } });
          return { mode: "compare-globals" as const };
        }

        // Preserve exact sequential-focus reset semantics of a fresh story or
        // preference mount even when `PreferencesGlobalSync` updates single-frame
        // globals in-place (`element.blur()` alone leaves Chromium's Tab origin
        // at the previously focused element).
        const activeEl = document.activeElement;
        if (activeEl instanceof HTMLElement && activeEl !== document.body) {
          activeEl.blur();
        }
        if (document.body) {
          const sentinel = document.createElement("span");
          sentinel.tabIndex = -1;
          document.body.prepend(sentinel);
          sentinel.focus({ preventScroll: true });
          sentinel.remove();
        }

        const globalsMatch = () =>
          root.dataset.scheme === nextGlobals.scheme &&
          root.dataset.contrast === nextGlobals.contrast &&
          root.dataset.cvd === nextGlobals.cvd &&
          root.dataset.density === nextGlobals.density &&
          root.lang === nextLang;

        const waitForRoot = (predicate: () => boolean) =>
          new Promise<void>((resolve) => {
            if (predicate()) {
              resolve();
              return;
            }
            const observer = new MutationObserver(() => {
              if (predicate()) {
                observer.disconnect();
                resolve();
              }
            });
            observer.observe(root, {
              attributes: true,
              attributeFilter: [
                "data-story-id",
                "data-story-render-seq",
                "data-scheme",
                "data-contrast",
                "data-cvd",
                "data-density",
                "lang",
              ],
            });
          });

        if (isSame && wantCompare && wantFresh) {
          if (!sbGlobalsMatch) {
            const waitGlobals = waitForRoot(
              () =>
                root.dataset.storyId === nextStoryId &&
                Number(root.dataset.storyRenderSeq ?? "0") > prevSeq &&
                globalsMatch(),
            );
            root.dataset.sbGlobals = targetSbKey;
            emitChannel.emit("updateGlobals", { globals: { ...nextGlobals, a11y: { manual: true } } });
            await waitGlobals;
          }
          window.dispatchEvent(new CustomEvent("hpm:studio-compare-reset"));
          return { mode: "compare-reset" as const };
        }

        // Fast path: switching between two `StudioCompare` stories on an already
        // warm 3-iframe host without unmounting `#storybook-root` or reloading
        // any child iframes. Resolves the exact target story's real `StudioCompare`
        // props directly from Storybook's story store so custom candidate orders
        // are always authoritative.
        if (!isSame && wantCompare && document.querySelector("main.studio-compare") !== null) {
          const store = preview?.storyStoreValue ?? preview?.storyStore;
          if (typeof store?.loadStory === "function") {
            try {
              const loaded = await store.loadStory({ storyId: nextStoryId });
              const rendered = loaded.originalStoryFn?.(loaded.initialArgs ?? {}, {
                id: loaded.id,
                args: loaded.initialArgs ?? {},
                globals: { ...nextGlobals, a11y: { manual: true } },
                parameters: loaded.parameters ?? {},
              });
              const props = rendered?.props;
              if (props && typeof props.storyId === "string") {
                const familyPrefix = props.storyId.split("--")[0] ?? props.storyId;
                const resolvedOrder =
                  Array.isArray(props.order) && props.order.length === 3
                    ? props.order.map((opt) => String(opt).toLowerCase())
                    : ["a", "b", "c"];
                const expectedChildIds = resolvedOrder.map((opt) => `${familyPrefix}--option-${opt}`);
                root.dataset.storyId = nextStoryId;
                root.dataset.storyRenderSeq = String(prevSeq + 1);
                window.dispatchEvent(
                  new CustomEvent("hpm:studio-compare-switch", {
                    detail: {
                      storyId: props.storyId,
                      order: props.order,
                      blinded: props.blinded,
                      allowReveal: props.allowReveal,
                      forceFresh: wantFresh,
                    },
                  }),
                );
                if (!sbGlobalsMatch) {
                  const waitGlobals = waitForRoot(() => globalsMatch());
                  root.dataset.sbGlobals = targetSbKey;
                  emitChannel.emit("updateGlobals", { globals: { ...nextGlobals, a11y: { manual: true } } });
                  await waitGlobals;
                }
                if (document.fonts.status !== "loaded") {
                  await document.fonts.ready;
                }
                return { mode: "compare-switch" as const, expectedChildIds };
              }
            } catch {
              // Fall back cleanly to standard `setCurrentStory` below.
            }
          }
        }

        // Sequence `updateGlobals` and `setCurrentStory` / `forceRemount` instead
        // of emitting both in the same tick so Storybook's PreviewWeb never drops
        // `setCurrentStory` when `onUpdateGlobals` completes concurrently.
        if (!isSame && !sbGlobalsMatch) {
          const leavingHeavyStory =
            (root.dataset.storyId ?? "").endsWith("--compare") ||
            document.querySelector("[data-engine]") !== null;
          if (leavingHeavyStory) {
            const seqBeforeStory = Number(root.dataset.storyRenderSeq ?? "0");
            const waitStory = waitForRoot(
              () =>
                root.dataset.storyId === nextStoryId &&
                Number(root.dataset.storyRenderSeq ?? "0") > seqBeforeStory,
            );
            emitChannel.emit("setCurrentStory", { storyId: nextStoryId });
            await waitStory;
            const seqBeforeGlobals = Number(root.dataset.storyRenderSeq ?? "0");
            const waitGlobals = waitForRoot(
              () =>
                root.dataset.storyId === nextStoryId &&
                Number(root.dataset.storyRenderSeq ?? "0") > seqBeforeGlobals &&
                globalsMatch(),
            );
            root.dataset.sbGlobals = targetSbKey;
            emitChannel.emit("updateGlobals", { globals: { ...nextGlobals, a11y: { manual: true } } });
            await waitGlobals;
          } else {
            const seqBeforeGlobals = Number(root.dataset.storyRenderSeq ?? "0");
            const waitGlobals = waitForRoot(
              () => Number(root.dataset.storyRenderSeq ?? "0") > seqBeforeGlobals && globalsMatch(),
            );
            root.dataset.sbGlobals = targetSbKey;
            emitChannel.emit("updateGlobals", { globals: { ...nextGlobals, a11y: { manual: true } } });
            await waitGlobals;
            const seqBeforeStory = Number(root.dataset.storyRenderSeq ?? "0");
            const waitStory = waitForRoot(
              () =>
                root.dataset.storyId === nextStoryId &&
                Number(root.dataset.storyRenderSeq ?? "0") > seqBeforeStory &&
                globalsMatch(),
            );
            emitChannel.emit("setCurrentStory", { storyId: nextStoryId });
            await waitStory;
          }
        } else if (!isSame) {
          const waitStory = waitForRoot(
            () =>
              root.dataset.storyId === nextStoryId &&
              Number(root.dataset.storyRenderSeq ?? "0") > prevSeq &&
              globalsMatch(),
          );
          emitChannel.emit("setCurrentStory", { storyId: nextStoryId });
          await waitStory;
        } else if (!sbGlobalsMatch) {
          const waitGlobals = waitForRoot(
            () =>
              root.dataset.storyId === nextStoryId &&
              Number(root.dataset.storyRenderSeq ?? "0") > prevSeq &&
              globalsMatch(),
          );
          root.dataset.sbGlobals = targetSbKey;
          emitChannel.emit("updateGlobals", { globals: { ...nextGlobals, a11y: { manual: true } } });
          await waitGlobals;
          if (wantFresh) {
            const seqBeforeRemount = Number(root.dataset.storyRenderSeq ?? "0");
            const waitRemount = waitForRoot(
              () =>
                root.dataset.storyId === nextStoryId &&
                Number(root.dataset.storyRenderSeq ?? "0") > seqBeforeRemount &&
                globalsMatch(),
            );
            emitChannel.emit("forceRemount", { storyId: nextStoryId });
            await waitRemount;
          }
        } else {
          const waitRemount = waitForRoot(
            () =>
              root.dataset.storyId === nextStoryId &&
              Number(root.dataset.storyRenderSeq ?? "0") > prevSeq &&
              globalsMatch(),
          );
          emitChannel.emit("forceRemount", { storyId: nextStoryId });
          await waitRemount;
        }
        if (document.fonts.status !== "loaded") {
          await document.fonts.ready;
        }
        return { mode: "done" as const };
      },
      {
        nextStoryId: storyId,
        nextGlobals: parsed,
        nextLang: expectedLang,
        nextUrl: targetUrl,
        isSame: sameStory,
        wantFresh: forceFresh,
        wantCompare: hasWarmCompareFrames,
      },
    );

    if (switchResult.mode !== "goto") {
      if (switchResult.mode === "compare-globals") {
        await waitForCompareChildFramesReady(page, parsed, expectedLang);
        return;
      }
      if (switchResult.mode === "compare-reset") {
        await waitForCompareChildFramesReady(page, parsed, expectedLang, prevChildSeqs);
        return;
      }
      if (switchResult.mode === "compare-switch") {
        await waitForCompareChildFramesReady(
          page,
          parsed,
          expectedLang,
          undefined,
          switchResult.expectedChildIds,
        );
        return;
      }
      if (isCompare) {
        await waitForCompareChildFramesReady(page, parsed, expectedLang);
      }
      return;
    }
  }

  await page.goto(targetUrl);
  await page.evaluate(
    async ({ sbKey, axeSrc }) => {
      const win = window as unknown as WindowWithAxe;
      document.documentElement.dataset.sbGlobals = sbKey;
      if (window === window.top && !win.__hpmAxeSource) {
        win.__hpmAxeSource = axeSrc;
      }
      if (document.fonts.status !== "loaded") {
        await document.fonts.ready;
      }
    },
    {
      sbKey: [parsed.scheme, parsed.contrast, parsed.cvd, parsed.density, parsed.locale].join("/"),
      axeSrc: getAxeModule().source,
    },
  );
  if (isCompare) {
    await waitForCompareChildFramesReady(page, parsed, expectedLang);
  }
}

export interface FastAxeOptions {
  /** Optional CSS selector to scope analysis (e.g. `#storybook-root`). */
  readonly include?: string;
  /** Additional axe-core rule IDs to enable alongside the strict WCAG tag set. */
  readonly extraRules?: readonly string[];
}

function buildAxeRunOptions(options?: FastAxeOptions): Record<string, unknown> {
  const runOptions: Record<string, unknown> = {
    runOnly: { type: "tag", values: [...STRICT_AXE_TAGS] },
    reporter: "no-passes",
    resultTypes: ["violations"],
    // Skip CSS selector / ancestry / xpath synthesis on passing audits; if any
    // violation is detected, `evaluateFrameAuditsInBrowser` re-runs with full
    // selectors so failure diagnostics remain completely intact.
    selectors: false,
    ancestry: false,
    xpath: false,
  };
  if (options?.extraRules && options.extraRules.length > 0) {
    const rules: Record<string, { enabled: true }> = {};
    for (const ruleId of options.extraRules) {
      rules[ruleId] = { enabled: true };
    }
    runOptions.rules = rules;
  }
  return runOptions;
}

async function ensureAxeInFrame(frame: Frame): Promise<void> {
  const ready = await frame.evaluate(() => {
    const win = window as unknown as WindowWithAxe;
    if (typeof win.axe?.runPartial === "function") return true;
    try {
      const topWin = window.top as unknown as WindowWithAxe | null;
      const cached = topWin?.__hpmAxeSource;
      if (cached && document.documentElement) {
        const script = document.createElement("script");
        script.textContent = cached;
        (document.head ?? document.documentElement).appendChild(script);
        script.remove();
        win.axe?.configure?.({
          allowedOrigins: ["<same_origin>"],
          branding: { application: "playwright" },
        });
        return typeof win.axe?.runPartial === "function";
      }
    } catch {
      // Cross-origin top frame: fall back to direct evaluate below.
    }
    return false;
  });
  if (ready) return;

  const injected = await frame.evaluate((source) => {
    const win = window as unknown as WindowWithAxe;
    if (window === window.top) {
      win.__hpmAxeSource = source;
    }
    if (typeof win.axe?.runPartial !== "function" && document.documentElement) {
      const script = document.createElement("script");
      script.textContent = source;
      (document.head ?? document.documentElement).appendChild(script);
      script.remove();
    }
    win.axe?.configure?.({
      allowedOrigins: ["<same_origin>"],
      branding: { application: "playwright" },
    });
    return typeof win.axe?.runPartial === "function";
  }, getAxeModule().source);

  if (!injected) {
    await frame.evaluate(getAxeModule().source);
    await frame.evaluate(() => {
      (window as unknown as WindowWithAxe).axe?.configure?.({
        allowedOrigins: ["<same_origin>"],
        branding: { application: "playwright" },
      });
    });
  }
}

async function collectPartialResults(
  frame: Frame,
  context: unknown,
  runOptions: Record<string, unknown>,
): Promise<unknown[]> {
  await ensureAxeInFrame(frame);
  const frameContexts = await frame.evaluate(
    ({ ctx, opts }) => {
      const axe = (window as unknown as WindowWithAxe).axe;
      return axe?.utils?.getFrameContexts?.(ctx, opts) ?? [];
    },
    { ctx: context, opts: runOptions },
  );

  const parentPartialPromise = frame.evaluate(
    ({ ctx, opts }) => {
      const axe = (window as unknown as WindowWithAxe).axe;
      if (!axe?.runPartial) throw new Error("axe.runPartial unavailable in frame");
      return axe.runPartial(ctx, opts);
    },
    { ctx: context, opts: runOptions },
  );

  const childPartialsPromise = Promise.all(
    frameContexts.map(async ({ frameSelector, frameContext }) => {
      let handle: Awaited<ReturnType<Frame["evaluateHandle"]>> | null = null;
      try {
        handle = await frame.evaluateHandle((sel) => {
          const axe = (window as unknown as WindowWithAxe).axe;
          return axe?.utils?.shadowSelect?.(sel) ?? null;
        }, frameSelector);
        const element = handle.asElement();
        const childFrame = element ? await element.contentFrame() : null;
        if (!childFrame) return [null];
        return await collectPartialResults(childFrame, frameContext, runOptions);
      } catch {
        return [null];
      } finally {
        await handle?.dispose().catch(() => {});
      }
    }),
  );

  const [parentPartial, childPartials] = await Promise.all([parentPartialPromise, childPartialsPromise]);
  return [parentPartial, ...childPartials.flat()];
}

/**
 * Single canonical browser-side audit evaluator shared by
 * `assertFastOverflowAndGlow`, `runFastStrictAxeAudit`, `runFastStudioAudit`,
 * and `runFastStudioMatrixSweep`.
 *
 * Preload CSSOM optimization (100% mathematically equivalent to full preload):
 * The only two axe-core rules using `preload` are `css-orientation-lock` (CSSOM)
 * and `no-autoplay-audio` (`audio[autoplay], video[autoplay]`). When all
 * stylesheets in `document.styleSheets` are same-origin, contain zero `@import`
 * rules and zero `@media (...orientation...)` rules, match the exact fingerprint
 * (href, rule count, and FNV-1a inline `<style>` text hash) of a prior passing
 * `preload: true` audit in this frame, and the document has zero autoplay media
 * elements, passing `preload: false` avoids recreating a dynamic HTMLDocument
 * and reparsing every stylesheet on every audit. Any stylesheet addition, edit,
 * import, cross-origin sheet, orientation media query, or autoplay media node
 * immediately invalidates the fingerprint and runs native `preload: true`.
 */
async function evaluateFrameAuditsInBrowser(params: {
  readonly doLayout: boolean;
  readonly doGlow: boolean;
  readonly doArcs: boolean;
  readonly doAxe: boolean;
  readonly sel: string | null;
  readonly opts: Record<string, unknown> | null;
  readonly modes: readonly NormalizedMatrixMode[] | null;
}): Promise<FrameAuditEntry[]> {
  const { doLayout, doGlow, doArcs, doAxe, sel, opts, modes } = params;
  const root = document.documentElement;
  const win = window as unknown as WindowWithAxe;

  const selector = [
    "a[href]", "button", "label", "input", "select", "summary", "[role=button]", "[role=tab]",
    "[role=option]", "[role=menuitem]", "bdi", "figcaption", "th", "dt", "dd", "[data-ui-number]",
    "[role=link]", "[role=switch]", ".type-figure", "[data-studio-figure]",
    ".studio-type-label", ".studio-type-figure", ".studio-type-figure-xl", "[data-studio-label]",
  ].join(",");

  interface AncestorEnvelope {
    srOnly: boolean;
    skipText: boolean;
    scrollable: boolean;
    clipLeft: number;
    clipRight: number;
    clipTop: number;
    clipBottom: number;
  }

  const rootEnvelope: AncestorEnvelope = {
    srOnly: false,
    skipText: false,
    scrollable: false,
    clipLeft: -Infinity,
    clipRight: Infinity,
    clipTop: -Infinity,
    clipBottom: Infinity,
  };
  const scrollRe = /auto|scroll/;
  const clipRe = /hidden|clip/;
  const range = document.createRange();

  const waitForGlobals = (mode: NormalizedMatrixMode, minSeq: number) =>
    new Promise<void>((resolve) => {
      const matches = () =>
        Number(root.dataset.storyRenderSeq ?? "0") > minSeq &&
        root.dataset.scheme === mode.scheme &&
        root.dataset.contrast === mode.contrast &&
        root.dataset.cvd === mode.cvd &&
        root.dataset.density === mode.density &&
        root.lang === mode.expectedLang;
      if (matches()) {
        resolve();
        return;
      }
      const observer = new MutationObserver(() => {
        if (matches()) {
          observer.disconnect();
          resolve();
        }
      });
      observer.observe(root, {
        attributes: true,
        attributeFilter: [
          "data-story-render-seq",
          "data-scheme",
          "data-contrast",
          "data-cvd",
          "data-density",
          "lang",
        ],
      });
    });

  const computeCleanCssFingerprint = (): string | null => {
    if (document.querySelector("audio[autoplay], video[autoplay]")) return null;
    const sheets = document.styleSheets;
    let fp = String(sheets.length);
    for (let i = 0; i < sheets.length; i++) {
      const sheet = sheets[i];
      if (!sheet) continue;
      let rules: CSSRuleList;
      try {
        rules = sheet.cssRules;
      } catch {
        return null;
      }
      let inlineHash = 0;
      if (sheet.ownerNode instanceof HTMLStyleElement) {
        const text = sheet.ownerNode.textContent ?? "";
        let h = 2166136261;
        for (let k = 0; k < text.length; k++) {
          h ^= text.charCodeAt(k);
          h = Math.imul(h, 16777619);
        }
        inlineHash = h >>> 0;
      }
      fp += `|${sheet.href ?? ""}:${rules.length}:${inlineHash}`;
      for (let j = 0; j < rules.length; j++) {
        const rule = rules[j];
        if (!rule) continue;
        // CSSRule.IMPORT_RULE === 3, CSSRule.MEDIA_RULE === 4
        if (rule.type === 3) return null;
        if (rule.type === 4) {
          const mediaText = (rule as CSSMediaRule).media?.mediaText ?? "";
          if (/orientation/i.test(mediaText)) return null;
        }
      }
    }
    return fp;
  };

  const runOnePass = async (label: string): Promise<FrameAuditEntry> => {
    if (document.fonts.status !== "loaded") {
      await document.fonts.ready;
    }

    const clipped = new Set<string>();
    const viewportWidth = window.innerWidth;
    let glowCount = 0;
    let clippedArcs = 0;

    if (doLayout) {
      const envelopeCache = new Map<Element, AncestorEnvelope>();
      const chain: Element[] = [];
      const getEnvelope = (start: Element | null): AncestorEnvelope => {
        if (!start) return rootEnvelope;
        const cached = envelopeCache.get(start);
        if (cached) return cached;
        chain.length = 0;
        let cur: Element | null = start;
        while (cur && !envelopeCache.has(cur)) {
          chain.push(cur);
          cur = cur.parentElement;
        }
        let env = (cur ? envelopeCache.get(cur) : undefined) ?? rootEnvelope;
        for (let i = chain.length - 1; i >= 0; i--) {
          const host = chain[i];
          if (!host) continue;
          const srOnly = env.srOnly || host.classList.contains("sr-only");
          const skipText = env.skipText || srOnly || host.localName === "svg" || host.hasAttribute("hidden");
          let scrollable = env.scrollable;
          let clipLeft = env.clipLeft;
          let clipRight = env.clipRight;
          let clipTop = env.clipTop;
          let clipBottom = env.clipBottom;
          if (!skipText) {
            const style = getComputedStyle(host);
            const ox = style.overflowX;
            const oy = style.overflowY;
            if (!scrollable && scrollRe.test(ox) && host.scrollWidth > host.clientWidth) {
              scrollable = true;
            }
            const clipX = clipRe.test(ox);
            const clipY = clipRe.test(oy);
            if (clipX || clipY) {
              const bounds = host.getBoundingClientRect();
              if (clipX) {
                if (bounds.left > clipLeft) clipLeft = bounds.left;
                if (bounds.right < clipRight) clipRight = bounds.right;
              }
              if (clipY) {
                if (bounds.top > clipTop) clipTop = bounds.top;
                if (bounds.bottom < clipBottom) clipBottom = bounds.bottom;
              }
            }
          }
          env = { srOnly, skipText, scrollable, clipLeft, clipRight, clipTop, clipBottom };
          envelopeCache.set(host, env);
        }
        return env;
      };

      for (const element of document.querySelectorAll<HTMLElement>(selector)) {
        if (!element.checkVisibility({ checkVisibilityCSS: true }) || getEnvelope(element).srOnly) continue;
        if (element instanceof HTMLInputElement && element.scrollWidth > element.clientWidth + 1) {
          clipped.add(element.outerHTML.slice(0, 160));
          continue;
        }
        const text = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
        for (let node = text.nextNode(); node; node = text.nextNode()) {
          if (!node.textContent?.trim()) continue;
          const env = getEnvelope(node.parentElement);
          if (env.skipText) continue;
          range.selectNodeContents(node);
          let isClipped = false;
          for (const rect of range.getClientRects()) {
            if (!rect.width || !rect.height) continue;
            if (
              rect.left < env.clipLeft - 1 ||
              rect.right > env.clipRight + 1 ||
              rect.top < env.clipTop - 1 ||
              rect.bottom > env.clipBottom + 1 ||
              (!env.scrollable && (rect.left < -1 || rect.right > viewportWidth + 1))
            ) {
              clipped.add(element.outerHTML.slice(0, 160));
              isClipped = true;
              break;
            }
          }
          if (isClipped) break;
        }
      }

      if (doGlow) {
        glowCount = document.querySelectorAll('[data-glow="true"]').length;
      }
      if (doArcs) {
        const svgRectCache = new Map<Element, DOMRect>();
        for (const pathEl of document.querySelectorAll(".ex-arcs path[marker-end]")) {
          const svg = pathEl.closest("svg");
          if (!svg) continue;
          let svgRect = svgRectCache.get(svg);
          if (!svgRect) {
            svgRect = svg.getBoundingClientRect();
            svgRectCache.set(svg, svgRect);
          }
          const box = pathEl.getBoundingClientRect();
          if (
            box.left < svgRect.left - 1 ||
            box.top < svgRect.top - 1 ||
            box.right > svgRect.right + 1 ||
            box.bottom > svgRect.bottom + 1
          ) {
            clippedArcs += 1;
          }
        }
      }
    }

    let axeResult: AxeAuditResult | null = null;
    if (doAxe && opts) {
      if (typeof win.axe?.run !== "function") {
        try {
          const topWin = window.top as unknown as WindowWithAxe | null;
          const cached = topWin?.__hpmAxeSource;
          if (cached && document.documentElement) {
            const script = document.createElement("script");
            script.textContent = cached;
            (document.head ?? document.documentElement).appendChild(script);
            script.remove();
            win.axe?.configure?.({
              allowedOrigins: ["<same_origin>"],
              branding: { application: "playwright" },
            });
          }
        } catch {
          // Cross-origin top frame: handled via ensureAxeInFrame fallback.
        }
      }

      if (typeof win.axe?.run === "function") {
        const cssFp = computeCleanCssFingerprint();
        const canSkipPreload = cssFp !== null && win.__hpmAxeCleanCssFingerprint === cssFp;
        const effectiveOpts: Record<string, unknown> = canSkipPreload ? { ...opts, preload: false } : opts;
        const target = sel ? { include: [sel], exclude: [] } : document;
        axeResult = await win.axe.run(target, effectiveOpts);
        if (axeResult.violations.length > 0 && effectiveOpts.selectors === false) {
          axeResult = await win.axe.run(target, { ...effectiveOpts, selectors: true });
        }
        if (!canSkipPreload && cssFp !== null && axeResult.violations.length === 0) {
          win.__hpmAxeCleanCssFingerprint = cssFp;
        }
      }
    }

    return {
      label,
      width: viewportWidth,
      scroll: document.documentElement.scrollWidth,
      clipped: [...clipped],
      glowCount,
      clippedArcs,
      axeResult,
    };
  };

  if (!modes || modes.length === 0) {
    return [await runOnePass("")];
  }

  const preview = (window as unknown as WindowWithPreview).__STORYBOOK_PREVIEW__;
  const channel = preview?.channel;
  if (!channel || typeof channel.emit !== "function") {
    throw new Error("Storybook preview channel unavailable for matrix sweep");
  }
  const emitChannel = channel as { emit: (event: string, payload: unknown) => void };
  const results: FrameAuditEntry[] = [];

  for (const mode of modes) {
    const targetSbKey = [mode.scheme, mode.contrast, mode.cvd, mode.density, mode.locale].join("/");
    const domMatches =
      root.dataset.scheme === mode.scheme &&
      root.dataset.contrast === mode.contrast &&
      root.dataset.cvd === mode.cvd &&
      root.dataset.density === mode.density &&
      root.lang === mode.expectedLang;
    if (root.dataset.sbGlobals !== targetSbKey || !domMatches) {
      const prevSeq = Number(root.dataset.storyRenderSeq ?? "0");
      root.dataset.sbGlobals = targetSbKey;
      emitChannel.emit("updateGlobals", {
        globals: {
          scheme: mode.scheme,
          contrast: mode.contrast,
          cvd: mode.cvd,
          density: mode.density,
          locale: mode.locale,
          a11y: { manual: true },
        },
      });
      await waitForGlobals(mode, prevSeq);
    }
    results.push(await runOnePass(mode.label));
  }

  const last = modes[modes.length - 1];
  if (last) {
    const storyId = root.dataset.storyId ?? "";
    const globalsStr = `scheme:${last.scheme};contrast:${last.contrast};cvd:${last.cvd};density:${last.density};locale:${last.locale};a11y.manual:!true`;
    window.history.replaceState(
      null,
      "",
      `/iframe.html?id=${encodeURIComponent(storyId)}&viewMode=story&globals=${globalsStr}`,
    );
  }
  return results;
}

async function runAxeInFrame(
  frame: Frame,
  targetSelector: string | null,
  runOptions: Record<string, unknown>,
): Promise<AxeAuditResult> {
  const [quick] = await frame.evaluate(evaluateFrameAuditsInBrowser, {
    doLayout: false,
    doGlow: false,
    doArcs: false,
    doAxe: true,
    sel: targetSelector,
    opts: runOptions,
    modes: null,
  });
  if (quick?.axeResult) return quick.axeResult;

  await ensureAxeInFrame(frame);
  const [rerun] = await frame.evaluate(evaluateFrameAuditsInBrowser, {
    doLayout: false,
    doGlow: false,
    doArcs: false,
    doAxe: true,
    sel: targetSelector,
    opts: runOptions,
    modes: null,
  });
  if (!rerun?.axeResult) throw new Error("axe.run unavailable");
  return rerun.axeResult;
}

/**
 * Run the strict WCAG 2.0/2.1/2.2 A/AA axe-core audit without spawning a blank
 * Chromium tab, re-injecting axe-core on repeated audits of the same frame, or
 * shipping hundreds of kilobytes of passing-node partials across CDP.
 */
export async function runFastStrictAxeAudit(page: Page, options?: FastAxeOptions): Promise<AxeAuditResult> {
  const runOptions = buildAxeRunOptions(options);
  const include = options?.include ?? null;

  for (let attempt = 0; ; attempt++) {
    try {
      let audit: AxeAuditResult;
      const frames = page.frames();
      if (frames.length === 1) {
        audit = await runAxeInFrame(page.mainFrame(), include, runOptions);
      } else if (include) {
        const rootContext = { include: [include], exclude: [] };
        const partials = await collectPartialResults(page.mainFrame(), rootContext, runOptions);
        audit = await getAxeModule().finishRun(partials, runOptions);
      } else {
        const frameRunOptions = { ...runOptions, iframes: false };
        const results = await Promise.all(frames.map((frame) => runAxeInFrame(frame, null, frameRunOptions)));
        const violations = results.flatMap((result) => result.violations);
        audit = { ...results[0], violations };
      }

      expect(audit.violations).toEqual([]);
      return audit;
    } catch (error) {
      if (!(error instanceof Error) || !error.message.includes("Axe is already running") || attempt >= 29) {
        throw error;
      }
      await page.waitForTimeout(150);
    }
  }
}

export interface FastLayoutAuditOptions {
  /** Also assert single `[data-glow="true"]` claimant per frame (default `true`). */
  readonly checkGlow?: boolean;
  /** Also assert execution `.ex-arcs path[marker-end]` fit inside their SVG bounds. */
  readonly checkExecutionArcs?: boolean;
}

/**
 * Parallel single-roundtrip layout, clipping, glow, and optional execution-arc
 * verification across every frame on `page`.
 */
export async function assertFastOverflowAndGlow(
  page: Page,
  viewport: { width: number },
  options?: FastLayoutAuditOptions,
): Promise<void> {
  const checkGlow = options?.checkGlow ?? true;
  const checkExecutionArcs = options?.checkExecutionArcs ?? false;
  const mainFrame = page.mainFrame();

  const frameChecks = await Promise.all(
    page.frames().map(async (frame) => {
      const isMain = frame === mainFrame;
      const url = frame.url();
      const [result] = await frame.evaluate(evaluateFrameAuditsInBrowser, {
        doLayout: true,
        doGlow: checkGlow,
        doArcs: checkExecutionArcs,
        doAxe: false,
        sel: null,
        opts: null,
        modes: null,
      });
      if (!result) throw new Error(`Missing layout audit result for ${url}`);
      return { isMain, url, result };
    }),
  );

  for (const { isMain, url, result } of frameChecks) {
    expect(result.scroll, url).toBeLessThanOrEqual(isMain ? viewport.width : result.width);
    expect(result.clipped, url).toEqual([]);
    if (checkGlow) {
      expect(result.glowCount, url).toBeLessThanOrEqual(1);
    }
    if (checkExecutionArcs) {
      expect(result.clippedArcs, "Dependency edges must fit the visible map").toBe(0);
    }
  }
}

export async function assertFastOverflowAndClipping(
  page: Page,
  viewport: { width: number },
): Promise<void> {
  await assertFastOverflowAndGlow(page, viewport, { checkGlow: false, checkExecutionArcs: false });
}

export interface FastStudioAuditOptions extends FastLayoutAuditOptions, FastAxeOptions {}

/**
 * Fused single-roundtrip per-frame layout, clipping, single-glow, optional
 * execution-arc, and strict WCAG 2.0/2.1/2.2 A/AA axe-core audit.
 */
export async function runFastStudioAudit(
  page: Page,
  viewport: { width: number },
  options?: FastStudioAuditOptions,
): Promise<AxeAuditResult> {
  const checkGlow = options?.checkGlow ?? true;
  const checkExecutionArcs = options?.checkExecutionArcs ?? false;
  const include = options?.include ?? null;
  const frames = page.frames();

  if (include && frames.length > 1) {
    await assertFastOverflowAndGlow(page, viewport, { checkGlow, checkExecutionArcs });
    return runFastStrictAxeAudit(page, options);
  }

  const runOptions: Record<string, unknown> = { ...buildAxeRunOptions(options), iframes: false };
  const mainFrame = page.mainFrame();

  for (let attempt = 0; ; attempt++) {
    try {
      const frameChecks = await Promise.all(
        frames.map(async (frame) => {
          const isMain = frame === mainFrame;
          const url = frame.url();
          const [result] = await frame.evaluate(evaluateFrameAuditsInBrowser, {
            doLayout: true,
            doGlow: checkGlow,
            doArcs: checkExecutionArcs,
            doAxe: true,
            sel: include,
            opts: runOptions,
            modes: null,
          });
          if (!result) throw new Error(`Missing audit result for ${url}`);
          return { frame, isMain, url, result };
        }),
      );

      const missingFrames = frameChecks.filter((entry) => entry.result.axeResult === null);
      if (missingFrames.length > 0) {
        const mainMissing = missingFrames.find((entry) => entry.isMain);
        if (mainMissing) {
          await ensureAxeInFrame(mainMissing.frame);
        }
        await Promise.all(
          missingFrames.map(async (entry) => {
            entry.result.axeResult = await runAxeInFrame(entry.frame, include, runOptions);
          }),
        );
      }

      const violations: AxeViolationLike[] = [];
      let firstAudit: AxeAuditResult | undefined;
      for (const { isMain, url, result } of frameChecks) {
        expect(result.scroll, url).toBeLessThanOrEqual(isMain ? viewport.width : result.width);
        expect(result.clipped, url).toEqual([]);
        if (checkGlow) {
          expect(result.glowCount, url).toBeLessThanOrEqual(1);
        }
        if (checkExecutionArcs) {
          expect(result.clippedArcs, "Dependency edges must fit the visible map").toBe(0);
        }
        if (result.axeResult) {
          if (!firstAudit) firstAudit = result.axeResult;
          violations.push(...result.axeResult.violations);
        }
      }

      expect(violations).toEqual([]);
      return { ...(firstAudit ?? { violations: [] }), violations };
    } catch (error) {
      if (!(error instanceof Error) || !error.message.includes("Axe is already running") || attempt >= 29) {
        throw error;
      }
      await page.waitForTimeout(150);
    }
  }
}

export interface StudioMatrixMode {
  readonly scheme: "light" | "dark";
  readonly contrast: "standard" | "more";
  readonly cvd: "off" | "plus";
  readonly locale?: "en-US" | "de-CH" | "pseudo";
  readonly density?: "calm" | "standard" | "dense";
  readonly label?: string;
}

/**
 * Run a sequence of in-place theme-mode switches + full layout, clipping,
 * single-glow, and strict WCAG 2.0/2.1/2.2 A/AA `axe-core` audits for a
 * single-frame studio story in ONE browser-side round-trip.
 */
export async function runFastStudioMatrixSweep(
  page: Page,
  viewport: { width: number },
  modes: readonly StudioMatrixMode[],
  options?: FastStudioAuditOptions,
): Promise<void> {
  if (modes.length === 0) return;
  const checkGlow = options?.checkGlow ?? true;
  const checkExecutionArcs = options?.checkExecutionArcs ?? false;
  const include = options?.include ?? null;

  await ensureAxeInFrame(page.mainFrame());
  const runOptions: Record<string, unknown> = { ...buildAxeRunOptions(options), iframes: false };

  const normalizedModes: NormalizedMatrixMode[] = modes.map((mode) => {
    const locale = mode.locale ?? "en-US";
    const density = mode.density ?? "standard";
    return {
      scheme: mode.scheme,
      contrast: mode.contrast,
      cvd: mode.cvd,
      locale,
      density,
      expectedLang: expectedLangForLocale(locale),
      label: mode.label ?? `${mode.scheme}-${mode.contrast}-cvd-${mode.cvd}`,
    };
  });

  const results = await page.mainFrame().evaluate(evaluateFrameAuditsInBrowser, {
    doLayout: true,
    doGlow: checkGlow,
    doArcs: checkExecutionArcs,
    doAxe: true,
    sel: include,
    opts: runOptions,
    modes: normalizedModes,
  });

  for (const entry of results) {
    expect(entry.scroll, entry.label).toBeLessThanOrEqual(viewport.width);
    expect(entry.clipped, entry.label).toEqual([]);
    if (checkGlow) {
      expect(entry.glowCount, entry.label).toBeLessThanOrEqual(1);
    }
    if (checkExecutionArcs) {
      expect(entry.clippedArcs, `${entry.label}: Dependency edges must fit the visible map`).toBe(0);
    }
    expect(entry.axeResult?.violations ?? [], entry.label).toEqual([]);
  }
}
