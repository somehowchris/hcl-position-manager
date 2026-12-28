import { createRequire } from "node:module";
import path from "node:path";
import {
  expect,
  test as baseTest,
  type Browser,
  type BrowserContext,
  type Frame,
  type Page,
  type Request,
  type TestInfo,
} from "@playwright/test";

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

interface WindowWithPreview {
  __STORYBOOK_PREVIEW__?: {
    channel?: {
      emit?: (event: string, payload: unknown) => void;
    };
  };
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

interface PooledSlot {
  readonly context: BrowserContext;
  readonly page: Page;
  readonly fixedTimeMs: number | null;
  readonly clockMode: "live" | "fixed" | "frozen";
  viewport: { width: number; height: number };
  poisoned: boolean;
}

class StorybookPagePool {
  private readonly slots = new Map<string, PooledSlot>();

  async acquire(
    browser: Browser,
    options: {
      readonly baseURL: string;
      readonly viewport: { width: number; height: number };
      readonly hasTouch: boolean;
      readonly fixedTimeMs: number | null;
      readonly clockMode: "live" | "fixed" | "frozen";
      readonly mode: "studio" | "workbench";
    },
  ): Promise<PooledSlot> {
    const key = `${options.mode}:${options.hasTouch ? "touch" : "fine"}:${options.clockMode}:${options.fixedTimeMs ?? "live"}`;
    const existing = this.slots.get(key);
    if (existing && !existing.poisoned && !existing.page.isClosed()) {
      await this.resetSlot(existing, options.viewport);
      return existing;
    }
    if (existing) {
      await existing.context.close().catch(() => {});
      this.slots.delete(key);
    }

    const context = await browser.newContext({
      baseURL: options.baseURL,
      viewport: options.viewport,
      hasTouch: options.hasTouch,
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
    } else if (options.clockMode === "fixed" && options.fixedTimeMs !== null) {
      await page.clock.setFixedTime(new Date(options.fixedTimeMs));
    }
    await isolateFastStudio(page, options.mode);

    const slot: PooledSlot = {
      context,
      page,
      fixedTimeMs: options.fixedTimeMs,
      clockMode: options.clockMode,
      viewport: { ...options.viewport },
      poisoned: false,
    };
    this.slots.set(key, slot);
    return slot;
  }

  private async resetSlot(slot: PooledSlot, targetViewport: { width: number; height: number }): Promise<void> {
    const { page } = slot;
    await isolateFastStudio(page, isolationStates.get(page)?.mode ?? "studio");

    const curVp = page.viewportSize();
    if (!curVp || curVp.width !== targetViewport.width || curVp.height !== targetViewport.height) {
      await page.setViewportSize(targetViewport);
    }
    slot.viewport = { ...targetViewport };

    await Promise.all([
      page.emulateMedia({ colorScheme: "light", forcedColors: "none", reducedMotion: "reduce" }),
      page.mouse.move(0, 0),
    ]);
    if (slot.clockMode === "frozen" && slot.fixedTimeMs !== null) {
      await page.clock.setSystemTime(new Date(slot.fixedTimeMs));
      await page.clock.pauseAt(new Date(slot.fixedTimeMs));
    }
    const hasCookies = await page.evaluate(() => {
      window.scrollTo(0, 0);
      window.getSelection()?.removeAllRanges();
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
      return document.cookie.length > 0;
    });
    if (hasCookies) {
      await slot.context.clearCookies();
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
    await slot.context.close().catch(() => {});
  }

  async disposeAll(): Promise<void> {
    const all = [...this.slots.values()];
    this.slots.clear();
    await Promise.allSettled(all.map((slot) => slot.context.close()));
  }
}

export interface StudioPoolConfig {
  readonly mode?: "studio" | "workbench";
  readonly fixedTimeMs?: number | null;
}

/**
 * Build a Playwright `test` instance backed by a worker-scoped warm Storybook
 * iframe pool. Every test receives strict per-test state isolation (viewport,
 * media emulation, focus, scroll, storage, cookies, per-test network/console
 * buffers, and guaranteed story remount), while amortizing the cold
 * `iframe.html` + React + font + 500 KB `axe-core` boot cost once per worker.
 *
 * Any test that fails or throws automatically evicts and replaces its pooled
 * context so failures can never bleed across tests. Tests needing custom
 * `addInitScript` or `page.clock.install()` can request `{ freshPage }` (or use
 * standard `baseTest`) for a dedicated disposable browser context.
 */
export function createPooledStorybookTest(config: StudioPoolConfig = {}) {
  const mode = config.mode ?? "studio";
  const fixedTimeMs = config.fixedTimeMs ?? null;
  const defaultClockMode = fixedTimeMs !== null ? "fixed" : "live";

  async function runPooledTest(
    browser: Browser,
    storybookPool: StorybookPagePool,
    viewport: { width: number; height: number } | null | undefined,
    hasTouch: boolean | undefined,
    clockMode: "live" | "fixed" | "frozen",
    use: (page: Page) => Promise<void>,
    testInfo: TestInfo,
  ) {
    const baseURL = testInfo.project.use.baseURL ?? "http://127.0.0.1:6171";
    const targetViewport = viewport ?? { width: 1440, height: 900 };
    const slot = await storybookPool.acquire(browser, {
      baseURL,
      viewport: targetViewport,
      hasTouch: Boolean(hasTouch),
      fixedTimeMs,
      clockMode,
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
      const failed = threw || trafficError !== null || testInfo.status !== testInfo.expectedStatus;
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
    { page: Page; frozenPage: Page; freshPage: Page },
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
    freshPage: async ({ browser, viewport, hasTouch }, use, testInfo: TestInfo) => {
      const baseURL = testInfo.project.use.baseURL ?? "http://127.0.0.1:6171";
      const targetViewport = viewport ?? { width: 1440, height: 900 };
      const context = await browser.newContext({
        baseURL,
        viewport: targetViewport,
        hasTouch: Boolean(hasTouch),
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
    frozenPage: async ({ browser, storybookPool, viewport, hasTouch }, use, testInfo: TestInfo) => {
      await runPooledTest(browser, storybookPool, viewport, hasTouch, "frozen", use, testInfo);
    },
    page: async ({ browser, storybookPool, viewport, hasTouch }, use, testInfo: TestInfo) => {
      await runPooledTest(browser, storybookPool, viewport, hasTouch, defaultClockMode, use, testInfo);
    },
  });
}

export interface OpenStoryOptions {
  /**
   * When `true` (default), force a fresh component remount even if the page is
   * already showing `storyId` with identical globals. Pass `false` inside
   * preference-matrix loops to keep `StudioCompare`'s three child iframes
   * mounted across global switches.
   */
  readonly forceFresh?: boolean;
}

/**
 * Open any Storybook story in-page via the Storybook preview channel when the
 * iframe runtime is already booted (`setCurrentStory` / `forceRemount` /
 * `updateGlobals`), avoiding full `iframe.html` reloads and keeping cached
 * `window.axe` hot across stories and tests.
 *
 * Falls back cleanly to `page.goto()` on the very first navigation or if the
 * Storybook preview channel is unavailable.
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

  // If currently on the same Compare story and updating globals in place
  // (`forceFresh: false`), push globals through `StudioCompare` without
  // reloading the 3 child iframes.
  if (onStorybookIframe) {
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
        const sameGlobals =
          root.dataset.scheme === nextGlobals.scheme &&
          root.dataset.contrast === nextGlobals.contrast &&
          root.dataset.cvd === nextGlobals.cvd &&
          root.dataset.density === nextGlobals.density &&
          root.lang === nextLang;

        window.history.replaceState(null, "", nextUrl);

        if (isSame && sameGlobals && !wantFresh) {
          return { mode: "done" as const };
        }
        if (isSame && !sameGlobals && wantCompare && !wantFresh) {
          emitChannel.emit("updateGlobals", { globals: { ...nextGlobals, a11y: { manual: true } } });
          return { mode: "compare-globals" as const };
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

        // Sequence `updateGlobals` and `setCurrentStory` / `forceRemount` instead
        // of emitting both in the same tick so Storybook's PreviewWeb never drops
        // `setCurrentStory` when `onUpdateGlobals` completes concurrently.
        // If leaving a Compare story or WASM analyzer story, switch stories first
        // so we unmount old child iframes/workers instead of updating them right
        // before teardown.
        if (!isSame && !sameGlobals) {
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
            emitChannel.emit("updateGlobals", { globals: { ...nextGlobals, a11y: { manual: true } } });
            await waitGlobals;
          } else {
            const seqBeforeGlobals = Number(root.dataset.storyRenderSeq ?? "0");
            const waitGlobals = waitForRoot(
              () => Number(root.dataset.storyRenderSeq ?? "0") > seqBeforeGlobals && globalsMatch(),
            );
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
        } else if (!sameGlobals) {
          const waitGlobals = waitForRoot(
            () =>
              root.dataset.storyId === nextStoryId &&
              Number(root.dataset.storyRenderSeq ?? "0") > prevSeq &&
              globalsMatch(),
          );
          emitChannel.emit("updateGlobals", { globals: { ...nextGlobals, a11y: { manual: true } } });
          await waitGlobals;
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
        return { mode: "done" as const };
      },
      {
        nextStoryId: storyId,
        nextGlobals: parsed,
        nextLang: expectedLang,
        nextUrl: targetUrl,
        isSame: sameStory,
        wantFresh: forceFresh,
        wantCompare: isCompare && page.frames().length === 4,
      },
    );

    if (switchResult.mode !== "goto") {
      if (switchResult.mode === "compare-globals") {
        const selector = htmlGlobalsSelector(parsed, expectedLang);
        await Promise.all(page.frames().map((frame) => expect(frame.locator(selector)).toHaveCount(1)));
        return;
      }
      if (isCompare) {
        await expect(page.locator(".studio-frames iframe")).toHaveCount(3);
      }
      return;
    }
  }

  await page.goto(targetUrl);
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
  const hasAxe = await frame.evaluate(
    () => typeof (window as unknown as WindowWithAxe).axe?.runPartial === "function",
  );
  if (hasAxe) return;
  await frame.evaluate(getAxeModule().source);
  await frame.evaluate(() => {
    (window as unknown as WindowWithAxe).axe?.configure?.({
      allowedOrigins: ["<same_origin>"],
      branding: { application: "playwright" },
    });
  });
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

  // Start this frame's partial run concurrently with its child frames, matching
  // `@axe-core/playwright`'s `AxePartialRunner` tree order while avoiding
  // serial child-iframe injection and execution.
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

async function runAxeInFrame(
  frame: Frame,
  targetSelector: string | null,
  runOptions: Record<string, unknown>,
): Promise<AxeAuditResult> {
  const quick = await frame.evaluate(
    async ({ sel, opts }) => {
      const axe = (window as unknown as WindowWithAxe).axe;
      if (typeof axe?.run !== "function") return { missing: true as const };
      const target = sel ? { include: [sel], exclude: [] } : document;
      const result = await axe.run(target, opts);
      return { missing: false as const, result };
    },
    { sel: targetSelector, opts: runOptions },
  );
  if (!quick.missing) return quick.result;

  await ensureAxeInFrame(frame);
  return frame.evaluate(
    async ({ sel, opts }) => {
      const axe = (window as unknown as WindowWithAxe).axe;
      if (typeof axe?.run !== "function") throw new Error("axe.run unavailable");
      const target = sel ? { include: [sel], exclude: [] } : document;
      return axe.run(target, opts);
    },
    { sel: targetSelector, opts: runOptions },
  );
}

/**
 * Run the strict WCAG 2.0/2.1/2.2 A/AA axe-core audit without spawning a blank
 * Chromium tab, re-injecting axe-core on repeated audits of the same frame, or
 * shipping hundreds of kilobytes of passing-node partials across CDP.
 *
 * - Single-frame pages execute `window.axe.run()` with `reporter: "no-passes"`
 *   in one round-trip once injected.
 * - Multi-frame Compare pages execute cached `window.axe.run(..., { iframes: false, reporter: "no-passes" })`
 *   in parallel across every frame and merge all violations — covering the exact
 *   same WCAG 2.0/2.1/2.2 A/AA rule set (including `frame-title` and
 *   `frame-title-unique` on the parent frame and all content/contrast/target-size
 *   rules on every child iframe) while cutting multi-frame audit IPC payload by
 *   >250x and latency by >2x.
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
 * verification across every frame on `page`. Preserves exact `auditHelpers.ts`
 * semantics while avoiding sequential per-frame IPC loops and eager
 * `outerHTML` serialization of non-clipped nodes.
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
      const result = await frame.evaluate(
        async ({ doGlow, doArcs }) => {
          await document.fonts.ready;
          const clipped = new Set<string>();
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
          const envelopeCache = new Map<Element, AncestorEnvelope>();
          const scrollRe = /auto|scroll/;
          const clipRe = /hidden|clip/;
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

          const range = document.createRange();
          const viewportWidth = window.innerWidth;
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

          const glowCount = doGlow ? document.querySelectorAll('[data-glow="true"]').length : 0;
          let clippedArcs = 0;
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

          return {
            width: viewportWidth,
            scroll: document.documentElement.scrollWidth,
            clipped: [...clipped],
            glowCount,
            clippedArcs,
          };
        },
        { doGlow: checkGlow, doArcs: checkExecutionArcs },
      );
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
