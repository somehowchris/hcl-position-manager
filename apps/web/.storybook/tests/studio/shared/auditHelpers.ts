import { createRequire } from "node:module";
import path from "node:path";
import { AxeBuilder } from "@axe-core/playwright";
import { expect, test, type Locator, type Page, type Request } from "@playwright/test";
import { STUDIO_NOW } from "../../../../stories/studio/shared/studioFixtures";

export const studioViewports = [
  { width: 375, height: 812 },
  { width: 1440, height: 900 },
] as const;

const studioFailures = new WeakMap<Page, string[]>();

function unexpected(request: Request, origin: string) {
  const url = new URL(request.url());
  if (url.protocol === "data:" || (url.protocol === "blob:" && url.origin === origin)) return false;
  if (url.origin !== origin || request.method() !== "GET" || /^\/api(?:\/|$)/.test(url.pathname)) return true;
  return ["fetch", "xhr", "eventsource", "websocket"].includes(request.resourceType()) && url.pathname !== "/index.json";
}

/** Install before navigation. Block traffic at the source, even in comparison frames. */
export async function isolateStudio(page: Page) {
  if (studioFailures.has(page)) return;
  const origin = new URL(test.info().project.use.baseURL!).origin;
  const failures: string[] = [];
  studioFailures.set(page, failures);
  // Keep early failures across navigations and the browser's bounded event buffers.
  page.on("console", (message) => { if (message.type() === "error") failures.push(message.text()); });
  page.on("pageerror", (error) => failures.push(error.message));
  await page.route("**/*", (route) => {
    const request = route.request();
    if (!unexpected(request, origin)) return route.continue();
    failures.push(request.url());
    return route.abort("blockedbyclient");
  });
  await page.routeWebSocket("**/*", (socket) => {
    failures.push(socket.url());
    return socket.close();
  });
}

export async function assertZeroExternalTraffic(page: Page) {
  const origin = new URL(test.info().project.use.baseURL!).origin;
  const requests = (await page.requests()).filter((r) => unexpected(r, origin)).map((r) => r.url());
  const consoleErrors = (await page.consoleMessages()).filter((m) => m.type() === "error").map((m) => m.text());
  const exceptions = (await page.pageErrors()).map((e) => e.message);
  const failures = [...(studioFailures.get(page) ?? []), ...requests, ...consoleErrors, ...exceptions];
  expect([...new Set(failures)]).toEqual([]);
}

const STRICT_AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"] as const;
const axeRequire = createRequire(path.resolve(__dirname, "auditHelpers.ts"));
let cachedAxeSource: string | undefined;

function getAxeSource(): string {
  if (!cachedAxeSource) {
    const axeModule = axeRequire("axe-core") as { source: string };
    cachedAxeSource = axeModule.source;
  }
  return cachedAxeSource;
}

export async function runStrictAxeAudit(page: Page) {
  // No root selector. Axe traverses the document, including portals and child frames.
  for (let attempt = 0; ; attempt++) {
    try {
      if (page.frames().length === 1) {
        const hasAxe = await page.evaluate(
          () => typeof (window as unknown as { axe?: { run?: unknown } }).axe?.run === "function",
        );
        if (!hasAxe) {
          await page.evaluate(getAxeSource());
        }
        const audit = await page.evaluate(async (tags) => {
          const axe = (
            window as unknown as {
              axe: {
                run: (
                  context: Document,
                  options: { runOnly: { type: "tag"; values: string[] } },
                ) => Promise<{ violations: unknown[] }>;
              };
            }
          ).axe;
          // Only violations are asserted. Keep passing nodes in the browser instead
          // of serializing the whole document's audit over Playwright on every run.
          const { violations } = await axe.run(document, { runOnly: { type: "tag", values: tags } });
          return { violations };
        }, [...STRICT_AXE_TAGS]);
        expect(audit.violations).toEqual([]);
        return audit;
      }
      const audit = await new AxeBuilder({ page })
        .withTags([...STRICT_AXE_TAGS]).analyze();
      expect(audit.violations).toEqual([]);
      return audit;
    } catch (error) {
      // The Storybook a11y addon can still be completing its own initial scan.
      if (!(error instanceof Error) || !error.message.includes("Axe is already running") || attempt >= 29) throw error;
      await page.waitForTimeout(150);
    }
  }
}

const DISCARDED_CAPTURE_ROOT = "/tmp/studio-screenshots-r2";

const DEFAULT_STUDIO_GLOBALS = {
  scheme: "light",
  contrast: "standard",
  cvd: "off",
  locale: "en-US",
  density: "standard",
} as const;

/**
 * Default runs skip writing unuploaded review-packet PNGs under
 * `/tmp/studio-screenshots-r2` while preserving explicit test-artifact output
 * directories (such as `info.outputPath("matrix")` in `stage0-smoke.spec.ts`)
 * and opt-in capture modes (`STUDIO_CAPTURE_SCREENSHOTS=1` / `STUDIO_CAPTURE_MATRIX=1`).
 */
export function shouldCaptureStudioScreenshots(outDir?: string): boolean {
  if (process.env.STUDIO_CAPTURE_SCREENSHOTS === "1" || process.env.STUDIO_CAPTURE_MATRIX === "1") {
    return true;
  }
  if (!outDir) return false;
  const resolved = path.resolve(outDir);
  return resolved !== DISCARDED_CAPTURE_ROOT && !resolved.startsWith(`${DISCARDED_CAPTURE_ROOT}${path.sep}`);
}

function parseStudioGlobals(globals: string): Record<string, string> {
  const parsed: Record<string, string> = { ...DEFAULT_STUDIO_GLOBALS };
  for (const pair of globals.split(";")) {
    const sep = pair.indexOf(":");
    if (sep <= 0) continue;
    parsed[pair.slice(0, sep)] = pair.slice(sep + 1);
  }
  return parsed;
}

function expectedLangForLocale(locale: string): string {
  if (locale === "de-CH") return "de-CH";
  if (locale === "pseudo") return "en-XA";
  return "en-US";
}

/**
 * Open a studio story or switch its Storybook globals in-page when already on
 * the same single-frame story, avoiding redundant full iframe reloads across
 * preference matrix sweeps. Falls back cleanly to `page.goto()` when the story
 * is not yet loaded, uses comparison sub-frames, requests identical globals
 * (full component reset), or lacks the Storybook preview channel.
 */
export function withManualAddonA11y(globals = ""): string {
  if (/(?:^|;)a11y\.manual:/.test(globals)) return globals;
  return globals ? `${globals};a11y.manual:!true` : "a11y.manual:!true";
}

export async function openStudioStory(page: Page, storyId: string, globals = ""): Promise<void> {
  const encodedId = encodeURIComponent(storyId);
  const targetUrl = `/iframe.html?id=${encodedId}&viewMode=story&globals=${withManualAddonA11y(globals)}`;
  const parsed = parseStudioGlobals(globals);
  const expectedLang = expectedLangForLocale(parsed.locale ?? "en-US");

  let canUpdateInPlace = false;
  if (page.frames().length === 1) {
    try {
      const current = new URL(page.url());
      canUpdateInPlace = current.pathname === "/iframe.html" && current.searchParams.get("id") === storyId;
    } catch {
      canUpdateInPlace = false;
    }
  }

  if (canUpdateInPlace) {
    const updated = await page.evaluate(
      ({ nextGlobals, nextLang }) => {
        const root = document.documentElement;
        const alreadyMatches =
          root.dataset.scheme === nextGlobals.scheme &&
          root.dataset.contrast === nextGlobals.contrast &&
          root.dataset.cvd === nextGlobals.cvd &&
          root.dataset.density === nextGlobals.density &&
          root.lang === nextLang;
        if (alreadyMatches) return false;
        const preview = (
          window as unknown as {
            __STORYBOOK_PREVIEW__?: {
              channel?: { emit?: (event: string, payload: unknown) => void };
            };
          }
        ).__STORYBOOK_PREVIEW__;
        if (!preview?.channel?.emit) return false;
        preview.channel.emit("updateGlobals", { globals: { ...nextGlobals, a11y: { manual: true } } });
        return true;
      },
      { nextGlobals: parsed, nextLang: expectedLang },
    );

    if (updated) {
      await expect(
        page.locator(
          `html[data-scheme="${parsed.scheme}"][data-contrast="${parsed.contrast}"][data-cvd="${parsed.cvd}"][data-density="${parsed.density}"][lang="${expectedLang}"]`,
        ),
      ).toHaveCount(1);
      return;
    }
  }

  await page.goto(targetUrl);
}

export async function assertZeroOverflowAndClipping(page: Page, viewport: { width: number }) {
  for (const frame of page.frames()) {
    const result = await frame.evaluate(async () => {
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
        const name = element.outerHTML.slice(0, 160);
        if (element instanceof HTMLInputElement && element.scrollWidth > element.clientWidth + 1) {
          clipped.add(name);
          continue;
        }
        // Inspect actual text fragments. A child span can fit its own box while
        // getting cut off by an overflow-hidden parent or a line clamp.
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
              clipped.add(name);
              isClipped = true;
              break;
            }
          }
          if (isClipped) break;
        }
      }
      return { width: viewportWidth, scroll: document.documentElement.scrollWidth, clipped: [...clipped] };
    });
    expect(result.scroll, frame.url()).toBeLessThanOrEqual(frame === page.mainFrame() ? viewport.width : result.width);
    expect(result.clipped, frame.url()).toEqual([]);
  }
}

/** Pass the visible values of one numeric column. Measure digits, not cell boxes. */
export async function assertTabularAlignment(locator: Locator) {
  const edges = await locator.evaluateAll(async (cells) => {
    await document.fonts.ready;
    return cells.map((cell) => {
      const walker = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT);
      const range = document.createRange();
      let edge: number | undefined;
      for (let node = walker.nextNode(); node; node = walker.nextNode()) {
        const last = node.textContent?.search(/\d(?!.*\d)/s) ?? -1;
        if (last < 0) continue;
        range.setStart(node, last);
        range.setEnd(node, last + 1);
        const rect = range.getBoundingClientRect();
        if (rect.width) edge = rect.right;
      }
      if (edge === undefined) throw new Error(`Missing visible digits in ${cell.outerHTML.slice(0, 120)}`);
      return edge;
    });
  });
  expect(edges.length).toBeGreaterThanOrEqual(2);
  expect(Math.max(...edges) - Math.min(...edges), `Right edges ${edges.join(", ")}`).toBeLessThanOrEqual(0.5);
}

export async function assertSingleGlowClaimant(page: Page) {
  for (const frame of page.frames()) {
    expect(await frame.locator('[data-glow="true"]').count(), frame.url()).toBeLessThanOrEqual(1);
  }
}

export async function captureStudioMatrix(page: Page, storyId: string, outDir: string) {
  await isolateStudio(page);
  await page.clock.setFixedTime(new Date(STUDIO_NOW));
  const id = encodeURIComponent(storyId);
  const captures: string[] = [];
  const writeScreenshots = shouldCaptureStudioScreenshots(outDir);
  const initial = page.viewportSize();
  const session = await page.context().newCDPSession(page);
  const originallyTouch = await page.evaluate(() => navigator.maxTouchPoints > 0);
  try {
    for (const viewport of studioViewports) {
      await page.setViewportSize(viewport);
      await session.send("Emulation.setTouchEmulationEnabled", { enabled: viewport.width === 375 });
      for (const scheme of ["light", "dark"]) {
        for (const contrast of ["standard", "more"]) {
          for (const cvd of ["off", "plus"]) {
            const globals = `scheme:${scheme};contrast:${contrast};cvd:${cvd};locale:en-US;density:standard`;
            await openStudioStory(page, storyId, globals);
            const root = page.locator(`html[data-studio-theme][data-scheme="${scheme}"][data-contrast="${contrast}"][data-cvd="${cvd}"]`);
            await expect(root.locator(".studio-canvas")).toBeVisible();
            for (const frame of page.frames()) {
              await expect(frame.locator("#storybook-root > *").first()).toBeVisible();
              await frame.evaluate(async () => { await document.fonts.ready; });
            }
            const file = path.join(outDir, `${id}-${scheme}-${contrast}-cvd-${cvd}-${viewport.width}.png`);
            if (writeScreenshots) {
              await page.screenshot({ path: file, animations: "disabled", caret: "hide", scale: "css", fullPage: true });
            }
            captures.push(file);
            await assertZeroExternalTraffic(page);
          }
        }
      }
    }
  } finally {
    await session.send("Emulation.setTouchEmulationEnabled", { enabled: originallyTouch });
    await session.detach();
    if (initial) await page.setViewportSize(initial);
  }
  return captures;
}
