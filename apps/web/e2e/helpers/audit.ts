import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import AxeBuilder from "@axe-core/playwright";
import {
  expect,
  type BrowserContext,
  type ConsoleMessage,
  type Page,
  type Request,
  type Response,
} from "@playwright/test";

export const SCREENSHOT_DIR = path.resolve(
  __dirname,
  "../../../../docs/reviews/screenshots/phase4",
);

export const REPORT_DATA_DIR = path.resolve(
  __dirname,
  "../../test-results/ux-gates",
);

export const ALL_ROUTES = [
  { path: "/", key: "review-desk", name: "Review Desk" },
  { path: "/rails", key: "rail-map", name: "Rail Map" },
  { path: "/positions", key: "strata", name: "Strata" },
  { path: "/fleet", key: "ledger-wall", name: "Ledger Wall" },
  {
    path: "/analytics/history",
    key: "historical-analytics",
    name: "Historical Analytics",
  },
  { path: "/score", key: "score-editor", name: "Score Editor" },
] as const;

export interface RuntimeDiagnostics {
  consoleErrors: string[];
  hydrationWarnings: string[];
  pageErrors: string[];
  failedResponses: Array<{ url: string; status: number }>;
  failedRequests: Array<{ url: string; reason: string }>;
  externalFontRequests: string[];
}

export interface AxeViolationSummary {
  id: string;
  impact: string;
  description: string;
  helpUrl: string;
  nodeCount: number;
  targets: string[];
}

export interface AxeAuditResult {
  label: string;
  criticalCount: number;
  seriousCount: number;
  moderateCount: number;
  minorCount: number;
  totalCount: number;
  violations: AxeViolationSummary[];
}

export interface CraftAuditResult {
  isProductionBuild: boolean;
  privateKeyInputsFound: string[];
  h1Count: number;
  glowCount: number;
  statusGlyphCount: number;
  tabularNumberCount: number;
  nonTabularNumbers: string[];
  bannedFontElements: string[];
  heavyWeightElements: string[];
  transitionAllElements: string[];
  emojiPictographHits: string[];
  emptyAgentConfirm: string[];
  agentConfirmCount: number;
  legacyMountBevelsFound: number;
  hasSkipLink: boolean;
  hasMainLandmark: boolean;
  hasNavLandmark: boolean;
  codeMirrorFontFamily: string | null;
  railMapMinRenderedFontPx: number | null;
}

export interface KeyboardAuditResult {
  tabStepsMoved: number;
  visibleFocusSteps: number;
  occludedFocusElements: string[];
  skipLinkPresent: boolean;
}

const HYDRATION_PATTERNS = [
  /hydration/i,
  /did not match/i,
  /text content does not match/i,
  /server html/i,
];

const EXTERNAL_FONT_HOSTS = [
  "fonts.googleapis.com",
  "fonts.gstatic.com",
  "use.typekit.net",
  "cdn.jsdelivr.net",
];

export interface ScopedRuntimeObservers {
  readonly diag: RuntimeDiagnostics;
  readonly detach: () => void;
}

export function attachScopedRuntimeObservers(
  page: Page,
  options?: { allow503?: boolean },
): ScopedRuntimeObservers {
  const diag: RuntimeDiagnostics = {
    consoleErrors: [],
    hydrationWarnings: [],
    pageErrors: [],
    failedResponses: [],
    failedRequests: [],
    externalFontRequests: [],
  };

  const onRequest = (request: Request): void => {
    const url = request.url();
    if (EXTERNAL_FONT_HOSTS.some((host) => url.includes(host))) {
      diag.externalFontRequests.push(url);
    }
  };

  const onConsole = (msg: ConsoleMessage): void => {
    const text = msg.text();
    if (HYDRATION_PATTERNS.some((pattern) => pattern.test(text))) {
      diag.hydrationWarnings.push(`[${msg.type()}] ${text}`);
    }
    if (msg.type() === "error") {
      if (options?.allow503 && text.includes("503")) {
        return;
      }
      diag.consoleErrors.push(text);
    }
  };

  const onPageError = (error: Error): void => {
    diag.pageErrors.push(error.message || String(error));
  };

  const onResponse = (response: Response): void => {
    const status = response.status();
    if (status >= 400) {
      if (options?.allow503 && status === 503) {
        return;
      }
      diag.failedResponses.push({ url: response.url(), status });
    }
  };

  const onRequestFailed = (request: Request): void => {
    const failure = request.failure();
    const reason = failure?.errorText ?? "unknown";
    if (reason === "net::ERR_ABORTED") {
      return;
    }
    diag.failedRequests.push({ url: request.url(), reason });
  };

  page.on("request", onRequest);
  page.on("console", onConsole);
  page.on("pageerror", onPageError);
  page.on("response", onResponse);
  page.on("requestfailed", onRequestFailed);

  return {
    diag,
    detach: () => {
      page.off("request", onRequest);
      page.off("console", onConsole);
      page.off("pageerror", onPageError);
      page.off("response", onResponse);
      page.off("requestfailed", onRequestFailed);
    },
  };
}

export function attachRuntimeObservers(
  page: Page,
  options?: { allow503?: boolean },
): RuntimeDiagnostics {
  return attachScopedRuntimeObservers(page, options).diag;
}

export async function installClsObserver(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const target = window as unknown as {
      __hpmClsValue?: number;
      __hpmClsEntries?: Array<{ value: number; startTime: number }>;
    };
    target.__hpmClsValue = 0;
    target.__hpmClsEntries = [];
    if (typeof PerformanceObserver === "undefined") {
      return;
    }
    try {
      const observer = new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          const shift = entry as PerformanceEntry & {
            value?: number;
            hadRecentInput?: boolean;
          };
          if (!shift.hadRecentInput && typeof shift.value === "number") {
            target.__hpmClsValue = (target.__hpmClsValue ?? 0) + shift.value;
            target.__hpmClsEntries?.push({
              value: shift.value,
              startTime: shift.startTime,
            });
          }
        }
      });
      observer.observe({ type: "layout-shift", buffered: true });
    } catch {
      // layout-shift unsupported
    }
  });
}

export async function readCls(page: Page): Promise<{
  cls: number;
  entries: Array<{ value: number; startTime: number }>;
}> {
  return page.evaluate(() => {
    const target = window as unknown as {
      __hpmClsValue?: number;
      __hpmClsEntries?: Array<{ value: number; startTime: number }>;
    };
    return {
      cls: Number((target.__hpmClsValue ?? 0).toFixed(6)),
      entries: target.__hpmClsEntries ?? [],
    };
  });
}

export async function waitForStableRender(page: Page): Promise<void> {
  await page.waitForLoadState("load");
  await page.evaluate(async () => {
    await document.fonts.ready;
    if (typeof document.getAnimations === "function") {
      const finiteAnimations = document.getAnimations().filter((animation) => {
        if (animation.playState !== "running") return false;
        const timing = animation.effect?.getComputedTiming();
        return (
          timing !== undefined &&
          timing.iterations !== Number.POSITIVE_INFINITY &&
          Number.isFinite(Number(timing.endTime))
        );
      });
      if (finiteAnimations.length > 0) {
        await Promise.race([
          Promise.allSettled(
            finiteAnimations.map((animation) => animation.finished),
          ),
          new Promise<void>((resolve) => {
            window.setTimeout(resolve, 100);
          }),
        ]);
      }
    }
    await new Promise<void>((resolve) => {
      requestAnimationFrame(() => {
        requestAnimationFrame(() => resolve());
      });
    });
  });
}

export async function checkHorizontalOverflow(page: Page): Promise<{
  scrollWidth: number;
  innerWidth: number;
  overflowPx: number;
}> {
  return page.evaluate(() => {
    const scrollWidth = document.documentElement.scrollWidth;
    const innerWidth = window.innerWidth;
    return {
      scrollWidth,
      innerWidth,
      overflowPx: Math.max(0, scrollWidth - innerWidth),
    };
  });
}

const WCAG_AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"] as const;

let cachedAxeInitScript: string | undefined;

function getConfiguredAxeSource(): string {
  if (cachedAxeInitScript !== undefined) {
    return cachedAxeInitScript;
  }
  const req = createRequire(__filename);
  const axePlaywrightEntry = req.resolve("@axe-core/playwright");
  const axeCorePath = req.resolve("axe-core", {
    paths: [path.dirname(axePlaywrightEntry), __dirname],
  });
  const axeMod = req(axeCorePath) as { source: string };
  // Configure branding to match `@axe-core/playwright` helpUrl query params verbatim.
  cachedAxeInitScript = `${axeMod.source};\nif (typeof window !== "undefined" && window.axe && typeof window.axe.configure === "function") { window.axe.configure({ branding: { application: "playwright" } }); }`;
  return cachedAxeInitScript;
}

/**
 * Pre-installs the configured `axe-core` runtime once on a `BrowserContext` so pooled pages
 * avoid re-transferring 1.48 MB of axe source over CDP on every audit.
 */
export async function preinstallAxeScript(
  context: BrowserContext,
): Promise<void> {
  await context.addInitScript(getConfiguredAxeSource());
}

export async function runAxeAudit(
  page: Page,
  label: string,
): Promise<AxeAuditResult> {
  let violations: AxeViolationSummary[];

  if (page.frames().length > 1) {
    // Multi-frame documents fall back to full cross-frame AxeBuilder orchestration.
    const results = await new AxeBuilder({ page })
      .withTags([...WCAG_AXE_TAGS])
      .analyze();
    violations = results.violations.map((v) => ({
      id: v.id,
      impact: v.impact ?? "unknown",
      description: v.description,
      helpUrl: v.helpUrl,
      nodeCount: v.nodes.length,
      targets: v.nodes
        .slice(0, 5)
        .map((n) => n.target.join(" "))
        .filter(Boolean),
    }));
  } else {
    // Fast single-frame path: run all WCAG 2.0/2.1/2.2 A/AA rules in-page with
    // `resultTypes: ["violations"]` to skip serializing thousands of pass/inapplicable nodes.
    const hasAxe = await page.evaluate(
      () =>
        typeof (window as unknown as { axe?: { run?: unknown } }).axe?.run ===
        "function",
    );
    if (!hasAxe) {
      await page.addScriptTag({ content: getConfiguredAxeSource() });
    }
    violations = await page.evaluate(async (tags) => {
      type AxeNode = { target: Array<string | string[]> };
      type AxeViolation = {
        id: string;
        impact?: string | null;
        description: string;
        helpUrl: string;
        nodes: AxeNode[];
      };
      const axeGlobal = (
        window as unknown as {
          axe: {
            run: (
              context: Document,
              options: Record<string, unknown>,
            ) => Promise<{ violations: AxeViolation[] }>;
          };
        }
      ).axe;
      const results = await axeGlobal.run(document, {
        runOnly: { type: "tag", values: tags },
        resultTypes: ["violations"],
      });
      return results.violations.map((v) => ({
        id: v.id,
        impact: v.impact ?? "unknown",
        description: v.description,
        helpUrl: v.helpUrl,
        nodeCount: v.nodes.length,
        targets: v.nodes
          .slice(0, 5)
          .map((n) =>
            n.target
              .map((sel) => (Array.isArray(sel) ? sel.join(" ") : sel))
              .join(" "),
          )
          .filter(Boolean),
      }));
    }, [...WCAG_AXE_TAGS]);
  }

  const countByImpact = (impact: string): number =>
    violations.filter((v) => v.impact === impact).length;

  return {
    label,
    criticalCount: countByImpact("critical"),
    seriousCount: countByImpact("serious"),
    moderateCount: countByImpact("moderate"),
    minorCount: countByImpact("minor"),
    totalCount: violations.length,
    violations,
  };
}

export async function auditGlacierDesignCraft(
  page: Page,
): Promise<CraftAuditResult> {
  return page.evaluate(() => {
    const isProductionBuild =
      document.querySelector("nextjs-portal") === null &&
      document.querySelector('script[src*="/_next/webpack-hmr"]') === null;

    // INV-CLI-06: Zero private-key / seed / mnemonic / keystore inputs anywhere.
    const secretKeyRegex =
      /\b(private[_\s-]?key|seed[_\s-]?phrase|mnemonic|keystore|passphrase|secret[_\s-]?key)\b/i;
    const privateKeyInputsFound: string[] = [];
    for (const el of Array.from(
      document.querySelectorAll("input, textarea"),
    )) {
      const htmlEl = el as HTMLInputElement | HTMLTextAreaElement;
      const attrs = [
        htmlEl.name,
        htmlEl.id,
        htmlEl.placeholder,
        htmlEl.getAttribute("aria-label") ?? "",
        htmlEl.type,
      ].join(" ");
      if (secretKeyRegex.test(attrs) || htmlEl.type === "password") {
        privateKeyInputsFound.push(
          `<${htmlEl.tagName.toLowerCase()} name="${htmlEl.name}" id="${htmlEl.id}" type="${htmlEl.type}">`,
        );
      }
    }

    const h1Count = document.querySelectorAll("h1").length;
    const glowCount = document.querySelectorAll("[data-glow]").length;
    const statusGlyphCount = document.querySelectorAll(
      "[data-status-glyph], [data-shape]",
    ).length;

    const legacyMountBevelsFound = document.querySelectorAll(
      ".glacier-mount, .glacier-plate",
    ).length;

    const numberNodes = Array.from(
      document.querySelectorAll("[data-ui-number], .tabular-nums"),
    );
    const nonTabularNumbers: string[] = [];
    for (const node of numberNodes) {
      const style = window.getComputedStyle(node);
      if (!style.fontVariantNumeric.includes("tabular-nums")) {
        nonTabularNumbers.push(
          `${node.tagName.toLowerCase()}:${(node.textContent ?? "").trim().slice(0, 24)}`,
        );
      }
    }

    const slotNodes = Array.from(document.querySelectorAll("[data-slot]")).filter(
      (node) => !node.closest(".cm-editor"),
    );
    const bannedFontRe = /^(inter|roboto|arial|helvetica|open sans)\b/i;
    const bannedFontElements: string[] = [];
    const heavyWeightElements: string[] = [];
    const transitionAllElements: string[] = [];

    for (const node of slotNodes) {
      const style = window.getComputedStyle(node);
      const slotName = node.getAttribute("data-slot") ?? "unknown";
      const primaryFont =
        style.fontFamily.split(",")[0]?.replace(/["']/g, "").trim() ?? "";
      if (bannedFontRe.test(primaryFont)) {
        bannedFontElements.push(`${slotName}:${primaryFont}`);
      }
      const weight = Number.parseInt(style.fontWeight, 10);
      if (!Number.isNaN(weight) && weight >= 600) {
        heavyWeightElements.push(`${slotName}:${weight}`);
      }
      const durations = style.transitionDuration
        .split(",")
        .map((d) => Number.parseFloat(d.trim()) || 0);
      const hasActiveTransition = durations.some((d) => d > 0);
      if (
        hasActiveTransition &&
        style.transitionProperty.split(",").some((p) => p.trim() === "all")
      ) {
        transitionAllElements.push(slotName);
      }
    }

    // Check for banned Unicode pictograph/emoji status icons in rendered text.
    const bannedPictographs = /[🚀🌙🔥🎉🎊⏸⬣◉◌⊘]/gu;
    const bodyText = document.body.innerText ?? "";
    const emojiMatches = bodyText.match(bannedPictographs) ?? [];
    const emojiPictographHits = Array.from(new Set(emojiMatches));

    // Agent safety contract check.
    const confirmNodes = Array.from(
      document.querySelectorAll("[data-agent-confirm]"),
    );
    const emptyAgentConfirm: string[] = [];
    for (const node of confirmNodes) {
      const val = (node.getAttribute("data-agent-confirm") ?? "").trim();
      if (val.length < 16 || val === "true" || val === "false") {
        emptyAgentConfirm.push(
          `${node.tagName.toLowerCase()}[data-agent-confirm="${val}"]`,
        );
      }
    }

    const skipLink = document.querySelector(
      'a[href^="#main"], a[href="#content"], a[data-skip-link]',
    );
    const hasMainLandmark =
      document.querySelector('main, [role="main"]') !== null;
    const hasNavLandmark =
      document.querySelector('nav, [role="navigation"]') !== null;

    // CodeMirror Geist Mono check (Opus 5.5 Major #9)
    const cmScroller = document.querySelector(".cm-scroller");
    const codeMirrorFontFamily = cmScroller
      ? window.getComputedStyle(cmScroller).fontFamily
      : null;

    // Rail Map rendered font-size floor check (SPEC-11 E6 >= 11px)
    let railMapMinRenderedFontPx: number | null = null;
    const railWorld = document.querySelector<HTMLElement>(
      '[data-testid="rail-world-layer"]',
    );
    if (railWorld) {
      const worldMatrix = window.getComputedStyle(railWorld).transform;
      let scale = 1;
      const match = worldMatrix.match(/^matrix\(([^,]+),/);
      if (match?.[1]) {
        const parsed = Number.parseFloat(match[1]);
        if (Number.isFinite(parsed) && parsed > 0) scale = parsed;
      }
      const textEls = railWorld.querySelectorAll("button, span, div, text");
      let minPx = Number.POSITIVE_INFINITY;
      for (const el of Array.from(textEls)) {
        const txt = (el.textContent ?? "").trim();
        if (!txt || el.children.length > 0) continue;
        const rect = el.getBoundingClientRect();
        if (rect.width === 0 || rect.height === 0) continue;
        const fsPx = Number.parseFloat(window.getComputedStyle(el).fontSize);
        if (Number.isFinite(fsPx) && fsPx > 0) {
          const eff = fsPx * scale;
          if (eff < minPx) minPx = eff;
        }
      }
      if (Number.isFinite(minPx)) {
        railMapMinRenderedFontPx = Number(minPx.toFixed(2));
      }
    }

    return {
      isProductionBuild,
      privateKeyInputsFound,
      h1Count,
      glowCount,
      statusGlyphCount,
      tabularNumberCount: numberNodes.length,
      nonTabularNumbers: nonTabularNumbers.slice(0, 10),
      bannedFontElements: bannedFontElements.slice(0, 10),
      heavyWeightElements: heavyWeightElements.slice(0, 10),
      transitionAllElements: transitionAllElements.slice(0, 10),
      emojiPictographHits,
      emptyAgentConfirm,
      agentConfirmCount: confirmNodes.length,
      legacyMountBevelsFound,
      hasSkipLink: skipLink !== null,
      hasMainLandmark,
      hasNavLandmark,
      codeMirrorFontFamily,
      railMapMinRenderedFontPx,
    };
  });
}

export async function auditKeyboardNavigation(
  page: Page,
  steps = 12,
): Promise<KeyboardAuditResult> {
  await page.evaluate(() => {
    if (document.activeElement instanceof HTMLElement) {
      document.activeElement.blur();
    }
  });

  const skipLinkPresent = await page.evaluate(
    () =>
      document.querySelector(
        'a[href^="#main"], a[href="#content"], a[data-skip-link]',
      ) !== null,
  );

  let tabStepsMoved = 0;
  let visibleFocusSteps = 0;
  const occludedFocusElements: string[] = [];
  let previousSignature = "";

  for (let i = 0; i < steps; i++) {
    await page.keyboard.press("Tab");
    const info = await page.evaluate(() => {
      const active = document.activeElement;
      if (
        !active ||
        active === document.body ||
        active === document.documentElement
      ) {
        return {
          signature: "BODY",
          visible: false,
          occluded: false,
          label: "body",
        };
      }
      const rect = active.getBoundingClientRect();
      const style = window.getComputedStyle(active);
      const outlineWidth = Number.parseFloat(style.outlineWidth || "0");
      const hasOutline = style.outlineStyle !== "none" && outlineWidth >= 1.5;
      const hasShadowRing = style.boxShadow !== "none";
      const visible =
        rect.width > 0 && rect.height > 0 && (hasOutline || hasShadowRing);

      let occluded = false;
      const cx = rect.left + rect.width / 2;
      const cy = rect.top + rect.height / 2;
      if (
        cx >= 0 &&
        cy >= 0 &&
        cx <= window.innerWidth &&
        cy <= window.innerHeight
      ) {
        const topEl = document.elementFromPoint(cx, cy);
        if (topEl && !active.contains(topEl) && !topEl.contains(active)) {
          const topStyle = window.getComputedStyle(topEl);
          if (
            topStyle.position === "fixed" ||
            topStyle.position === "sticky"
          ) {
            occluded = true;
          }
        }
      }

      const label = `${active.tagName.toLowerCase()}#${active.id || "-"}(${(
        active.getAttribute("aria-label") ||
        active.textContent ||
        ""
      )
        .trim()
        .slice(0, 32)})`;

      return {
        signature: `${active.tagName}:${active.id}:${Math.round(rect.x)}:${Math.round(rect.y)}:${label}`,
        visible,
        occluded,
        label,
      };
    });

    if (info.signature !== "BODY" && info.signature !== previousSignature) {
      tabStepsMoved += 1;
      previousSignature = info.signature;
      if (info.visible) {
        visibleFocusSteps += 1;
      }
      if (info.occluded) {
        occludedFocusElements.push(info.label);
      }
    }
  }

  return {
    tabStepsMoved,
    visibleFocusSteps,
    occludedFocusElements,
    skipLinkPresent,
  };
}

export async function captureRealScreenshot(
  page: Page,
  filename: string,
  options?: { fullPage?: boolean },
): Promise<string> {
  // Never overwrite archived v1 `before/` screenshots!
  if (filename.startsWith("before/") || filename.includes("..")) {
    throw new Error(`Invalid screenshot filename: ${filename}`);
  }
  fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
  const targetPath = path.join(SCREENSHOT_DIR, filename);
  if (process.env.E2E_SKIP_SCREENSHOTS === "1" && fs.existsSync(targetPath)) {
    const stat = fs.statSync(targetPath);
    expect(stat.size).toBeGreaterThan(5_000);
    return targetPath;
  }
  await waitForStableRender(page);
  await page.screenshot({
    path: targetPath,
    fullPage: options?.fullPage ?? false,
    animations: "disabled",
    caret: "hide",
  });
  const stat = fs.statSync(targetPath);
  expect(stat.size).toBeGreaterThan(5_000);
  return targetPath;
}

export function recordMetricsArtifact(filename: string, payload: unknown): void {
  fs.mkdirSync(REPORT_DATA_DIR, { recursive: true });
  fs.writeFileSync(
    path.join(REPORT_DATA_DIR, filename),
    JSON.stringify(payload, null, 2),
    "utf8",
  );
}
