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

export async function runStrictAxeAudit(page: Page) {
  // No root selector. Axe traverses the document, including portals and child frames.
  for (let attempt = 0; ; attempt++) {
    try {
      const audit = await new AxeBuilder({ page })
        .withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]).analyze();
      expect(audit.violations).toEqual([]);
      return audit;
    } catch (error) {
      // The Storybook a11y addon can still be completing its own initial scan.
      if (!(error instanceof Error) || !error.message.includes("Axe is already running") || attempt >= 29) throw error;
      await page.waitForTimeout(150);
    }
  }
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
      for (const element of document.querySelectorAll<HTMLElement>(selector)) {
        if (!element.checkVisibility({ checkVisibilityCSS: true }) || element.closest(".sr-only")) continue;
        const name = element.outerHTML.slice(0, 160);
        if (element instanceof HTMLInputElement && element.scrollWidth > element.clientWidth + 1) clipped.add(name);
        // Inspect actual text fragments. A child span can fit its own box while
        // getting cut off by an overflow-hidden parent or a line clamp.
        const text = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
        const range = document.createRange();
        for (let node = text.nextNode(); node; node = text.nextNode()) {
          if (!node.textContent?.trim() || node.parentElement?.closest(".sr-only, svg, [hidden]")) continue;
          range.selectNodeContents(node);
          for (const rect of range.getClientRects()) {
            if (!rect.width || !rect.height) continue;
            let scrollable = false;
            for (let host = node.parentElement; host; host = host.parentElement) {
              const style = getComputedStyle(host);
              if (/auto|scroll/.test(style.overflowX) && host.scrollWidth > host.clientWidth) scrollable = true;
              if (!/hidden|clip/.test(style.overflowX + style.overflowY)) continue;
              const bounds = host.getBoundingClientRect();
              const outsideX = rect.left < bounds.left - 1 || rect.right > bounds.right + 1;
              const outsideY = rect.top < bounds.top - 1 || rect.bottom > bounds.bottom + 1;
              if ((outsideX && /hidden|clip/.test(style.overflowX)) ||
                  (outsideY && /hidden|clip/.test(style.overflowY))) {
                clipped.add(name);
                break;
              }
            }
            if (!scrollable && (rect.left < -1 || rect.right > window.innerWidth + 1)) clipped.add(name);
          }
        }
      }
      return { width: window.innerWidth, scroll: document.documentElement.scrollWidth, clipped: [...clipped] };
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
            await page.goto(`/iframe.html?id=${id}&viewMode=story&globals=${globals}`);
            const root = page.locator(`html[data-studio-theme][data-scheme="${scheme}"][data-contrast="${contrast}"][data-cvd="${cvd}"]`);
            await expect(root.locator(".studio-canvas")).toBeVisible();
            for (const frame of page.frames()) {
              await expect(frame.locator("#storybook-root > *").first()).toBeVisible();
              await frame.evaluate(async () => { await document.fonts.ready; });
            }
            const file = path.join(outDir, `${id}-${scheme}-${contrast}-cvd-${cvd}-${viewport.width}.png`);
            await page.screenshot({ path: file, animations: "disabled", caret: "hide", scale: "css", fullPage: true });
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
