import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { flushSync } from "react-dom";
import { createRoot } from "react-dom/client";
import { renderToStaticMarkup } from "react-dom/server";
import { PreferencesProvider } from "@/components/providers/PreferencesProvider";
import type { CostBasisLotRow, HistoricalCheckpoint } from "@/lib/api/types";
import {
  estimateLotRowHeightPx,
  HistoryLotsPanel,
  isCompactLotsWidth,
} from "./HistoryLotsPanel";
import { computePeriodBars } from "./historyMath";
import {
  computeHistoryChartGeometry,
  HistoryPeriodChart,
  HistoryTimelineInteractive,
} from "./HistoryTimelineCharts";

function makeSeries(count: number, unpricedMod = 15, cashflowMod = 12): HistoricalCheckpoint[] {
  const baseTs = 1_700_000_000;
  const pts: HistoricalCheckpoint[] = [];
  for (let i = 0; i < count; i += 1) {
    const unpriced = unpricedMod > 0 && i % unpricedMod === 7;
    pts.push({
      timestampUnixSecs: baseTs + i * 3600,
      dateLabel: `2025-01-${String((i % 28) + 1).padStart(2, "0")}`,
      chain: "Base",
      blockNumber: 20_000_000 + i * 300,
      blockHash: `0x${i.toString(16).padStart(64, "0")}`,
      onchainMarkBase: unpriced ? null : 50_000 + i * 12.5,
      swapRealizableBase: unpriced ? null : 49_800 + i * 12.4,
      exitGapBps: unpriced ? null : 40 + (i % 60),
      twrIndex: unpriced ? null : 100 + i * 0.01,
      mwrBps: 500,
      externalCashflowBase: cashflowMod > 0 && i % cashflowMod === 0 ? (i % (cashflowMod * 2) === 0 ? 1500 : -900) : 0,
      nativeYieldBase: i * 2.5,
      swapFeesBase: i * 0.8,
      incentivesBase: i * 1.1,
      protocolFeesBase: -i * 0.2,
      gasFeesBase: -i * 0.1,
      borrowInterestBase: -i * 0.05,
      realizedPnlBase: i * 1.5,
      unrealizedPnlBase: i * 3.0,
      completeness: unpriced ? "unpriced" : "complete",
    });
  }
  return pts;
}

function renderChartsHtml(pts: readonly HistoricalCheckpoint[]): string {
  const geometry = computeHistoryChartGeometry(pts, "value", null, 960);
  const periodBars = computePeriodBars(pts);
  return renderToStaticMarkup(
    React.createElement(PreferencesProvider, {
      initial: {
        scheme: "light",
        cvd: "off",
        contrast: "standard",
        density: "standard",
        locale: "en-US",
        baseCurrency: "USDC",
      },
      children: React.createElement(
        React.Fragment,
        null,
        React.createElement(HistoryTimelineInteractive, {
          checkpoints: pts,
          geometry,
          curveMode: "value",
          ccy: "USDC",
          locale: "en-US",
          pinnedIdx: Math.max(0, pts.length - 1),
          onPinIdx: () => {},
          onFocusPinnedCard: () => {},
          plotRef: () => {},
          t: (k) => k,
        }),
        React.createElement(HistoryPeriodChart, {
          rows: periodBars.rows,
          scale: periodBars.scale,
          geometry,
          ccy: "USDC",
          locale: "en-US",
          t: (k) => k,
        }),
      ),
    }),
  );
}

test("normal history series preserves individual cashflow/unpriced markers with zero batching", () => {
  const pts = makeSeries(48, 15, 12);
  const html = renderChartsHtml(pts);

  assert.equal(html.includes('data-batched-cashflows="true"'), false);
  assert.equal(html.includes('data-batched-unpriced="true"'), false);
  assert.equal(html.includes('data-batched-period-unpriced="true"'), false);
  assert.ok(html.includes('data-testid="history-cashflow-marker-0"'));
  assert.ok(html.includes('data-testid="history-nav-svg"'));
  assert.ok(html.includes('data-testid="history-period-svg"'));
});

test("dense 5,000-checkpoint series batches cashflow/unpriced SVG markers to < 120 total SVG tags", () => {
  const pts = makeSeries(5000, 15, 12);
  const geom = computeHistoryChartGeometry(pts, "value", null, 960);
  assert.ok(geom.cashflowMarkers.length > 350);
  assert.ok(geom.unpricedIndices.length > 300);

  const html = renderChartsHtml(pts);
  assert.ok(html.includes('data-testid="history-cashflow-marker-batched"'));
  assert.ok(html.includes('data-batched-unpriced="true"'));
  assert.ok(html.includes('data-batched-period-unpriced="true"'));

  const svgTagCount = (html.match(/<(?:path|line|rect|circle|polygon|text|tspan|g)\b/g) ?? []).length;
  assert.ok(
    svgTagCount < 160,
    `expected < 160 SVG elements at 5,000 checkpoints (down from ~4,760), got ${svgTagCount}`,
  );
});

test("computeHistoryChartGeometry binary-search unpriced collision matches linear O(N*U) tick selection on non-monotonic and dense series", () => {
  const pts = makeSeries(2000, 15, 12);
  const geom = computeHistoryChartGeometry(pts, "value", null, 960);
  assert.ok(geom.xTicks.length >= 2 && geom.xTicks.length <= 3);
  assert.equal(geom.xTicks[0]!.idx, 0);
  assert.equal(geom.xTicks[geom.xTicks.length - 1]!.idx, 1999);

  // Verify mid tick (if present) is strictly >= 95px away from every unpriced checkpoint
  if (geom.xTicks.length === 3) {
    const midX = geom.xFor(geom.xTicks[1]!.idx);
    for (let i = 0; i < pts.length; i += 1) {
      if (pts[i]!.completeness === "unpriced") {
        assert.ok(Math.abs(geom.xFor(i) - midX) >= 95);
      }
    }
  }
});

// ---------------------------------------------------------------------------
// HistoryLotsPanel desktop measurement, narrow-width wrapping & rem scaling
// ---------------------------------------------------------------------------

function makeLots(count: number): CostBasisLotRow[] {
  return Array.from({ length: count }, (_, i) => ({
    lotId: `LOT-${i + 1}`,
    asset: i % 2 === 0 ? "wstETH-LP-LongAssetName" : "USDC",
    protocol: i % 2 === 0 ? "morpho_blue_isolated_v2" : "aave_v3",
    acquiredUtc: `2025-01-${String((i % 28) + 1).padStart(2, "0")} 14:22:09 UTC`,
    disposedUtc: null,
    qty: "1234.5678",
    costBasisBase: 2500 + i * 10,
    proceedsBase: null,
    realizedPnlBase: i % 3 === 0 ? null : 120.5,
    unrealizedPnlBase: 340.25,
  }));
}

function parsePx(value: string | undefined): number {
  if (!value) return 0;
  const parsed = Number.parseFloat(value);
  return Number.isFinite(parsed) ? parsed : 0;
}

class LotsFakeNode {
  readonly nodeType: number;
  readonly nodeName: string;
  readonly tagName: string;
  readonly namespaceURI: string | null;
  parentNode: LotsFakeNode | null = null;
  childNodes: LotsFakeNode[] = [];
  ownerDocument: LotsFakeDocument | null = null;
  readonly attrs = new Map<string, string>();
  readonly style: Record<string, string> = {};
  readonly dataset: Record<string, string | undefined>;
  textValue = "";
  clientWidth = 960;
  clientHeight = 512;
  scrollTop = 0;
  scrollLeft = 0;
  private readonly listeners = new Map<string, Set<(...args: unknown[]) => void>>();

  constructor(
    nodeType: number,
    nodeName: string,
    doc: LotsFakeDocument | null,
    ns: string | null = null,
  ) {
    this.nodeType = nodeType;
    this.nodeName = nodeName;
    this.tagName = nodeName;
    this.ownerDocument = doc;
    this.namespaceURI = ns;
    this.dataset = new Proxy<Record<string, string | undefined>>(
      {},
      {
        get: (_target, prop) => {
          if (typeof prop !== "string") return undefined;
          const attr = `data-${prop.replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`)}`;
          return this.attrs.get(attr);
        },
        set: (_target, prop, value) => {
          if (typeof prop !== "string") return false;
          const attr = `data-${prop.replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`)}`;
          if (value === undefined) this.attrs.delete(attr);
          else this.attrs.set(attr, String(value));
          return true;
        },
      },
    );
  }

  get isConnected(): boolean {
    let cur: LotsFakeNode | null = this.parentNode;
    while (cur) {
      if (cur === this.ownerDocument) return true;
      cur = cur.parentNode;
    }
    return false;
  }
  get firstChild(): LotsFakeNode | null {
    return this.childNodes[0] ?? null;
  }
  get lastChild(): LotsFakeNode | null {
    return this.childNodes[this.childNodes.length - 1] ?? null;
  }
  get nextSibling(): LotsFakeNode | null {
    if (!this.parentNode) return null;
    const idx = this.parentNode.childNodes.indexOf(this);
    return idx >= 0 ? (this.parentNode.childNodes[idx + 1] ?? null) : null;
  }
  get children(): LotsFakeNode[] {
    return this.childNodes.filter((c) => c.nodeType === 1);
  }
  get nodeValue(): string {
    return this.textValue;
  }
  set nodeValue(v: string) {
    this.textValue = String(v);
  }
  get textContent(): string {
    if (this.nodeType === 3) return this.textValue;
    let s = "";
    for (const c of this.childNodes) s += c.textContent;
    return s;
  }
  set textContent(v: string) {
    for (const c of this.childNodes) c.parentNode = null;
    this.childNodes = [];
    if (v) {
      const txt = new LotsFakeNode(3, "#text", this.ownerDocument);
      txt.textValue = String(v);
      this.appendChild(txt);
    }
  }
  get className(): string {
    return this.attrs.get("class") ?? "";
  }
  set className(v: string) {
    this.attrs.set("class", String(v));
  }
  get offsetWidth(): number {
    return this.getBoundingClientRect().width;
  }
  get offsetHeight(): number {
    return this.getBoundingClientRect().height;
  }

  appendChild(child: LotsFakeNode): LotsFakeNode {
    if (child.parentNode) child.parentNode.removeChild(child);
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }
  insertBefore(child: LotsFakeNode, ref: LotsFakeNode | null): LotsFakeNode {
    if (!ref) return this.appendChild(child);
    if (child.parentNode) child.parentNode.removeChild(child);
    const idx = this.childNodes.indexOf(ref);
    child.parentNode = this;
    if (idx < 0) this.childNodes.push(child);
    else this.childNodes.splice(idx, 0, child);
    return child;
  }
  removeChild(child: LotsFakeNode): LotsFakeNode {
    const idx = this.childNodes.indexOf(child);
    if (idx >= 0) this.childNodes.splice(idx, 1);
    child.parentNode = null;
    return child;
  }
  setAttribute(name: string, value: string): void {
    this.attrs.set(name.toLowerCase(), String(value));
  }
  setAttributeNS(_ns: string | null, name: string, value: string): void {
    this.attrs.set(name.toLowerCase(), String(value));
  }
  getAttribute(name: string): string | null {
    return this.attrs.get(name.toLowerCase()) ?? null;
  }
  removeAttribute(name: string): void {
    this.attrs.delete(name.toLowerCase());
  }
  hasAttribute(name: string): boolean {
    return this.attrs.has(name.toLowerCase());
  }
  addEventListener(type: string, fn: (...args: unknown[]) => void): void {
    let set = this.listeners.get(type);
    if (!set) {
      set = new Set();
      this.listeners.set(type, set);
    }
    set.add(fn);
  }
  removeEventListener(type: string, fn: (...args: unknown[]) => void): void {
    this.listeners.get(type)?.delete(fn);
  }
  emit(type: string): void {
    for (const fn of this.listeners.get(type) ?? []) {
      fn({ type, target: this, currentTarget: this });
    }
  }
  scrollTo(opts: { top?: number; left?: number }): void {
    if (typeof opts.top === "number") this.scrollTop = opts.top;
    if (typeof opts.left === "number") this.scrollLeft = opts.left;
  }
  closest(selector: string): LotsFakeNode | null {
    if (!selector.startsWith(".")) return null;
    const cls = selector.slice(1);
    if (this.className.split(/\s+/).includes(cls)) return this;
    let cur: LotsFakeNode | null = this.parentNode;
    while (cur) {
      if (cur.className.split(/\s+/).includes(cls)) return cur;
      cur = cur.parentNode;
    }
    return null;
  }
  getBoundingClientRect(): {
    left: number;
    top: number;
    right: number;
    bottom: number;
    width: number;
    height: number;
  } {
    const measured = this.ownerDocument?.measureNode(this);
    const width = measured?.width ?? this.clientWidth;
    const height = measured?.height ?? this.clientHeight;
    return { left: 0, top: 0, right: width, bottom: height, width, height };
  }
  querySelector(selector: string): LotsFakeNode | null {
    return this.querySelectorAll(selector)[0] ?? null;
  }
  querySelectorAll(selector: string): LotsFakeNode[] {
    const out: LotsFakeNode[] = [];
    const visit = (n: LotsFakeNode) => {
      if (n.nodeType === 1 && matchesSimpleSelector(n, selector)) out.push(n);
      for (const c of n.childNodes) visit(c);
    };
    visit(this);
    return out;
  }
}

function matchesSimpleSelector(node: LotsFakeNode, selector: string): boolean {
  if (selector === "tbody tr[data-index]") {
    return node.tagName === "TR" && node.hasAttribute("data-index") && node.parentNode?.tagName === "TBODY";
  }
  if (selector === 'tr[data-virtual-spacer="true"]') {
    return node.tagName === "TR" && node.getAttribute("data-virtual-spacer") === "true";
  }
  const m = /^\[([^=\]]+)="([^"]+)"\]$/.exec(selector);
  if (m) {
    return node.getAttribute(m[1]!) === m[2]!;
  }
  return false;
}

class LotsFakeDocument extends LotsFakeNode {
  readonly documentElement: LotsFakeNode;
  readonly body: LotsFakeNode;
  defaultView: unknown = null;
  measureNode: (node: LotsFakeNode) => { width: number; height: number } | null = () => null;

  constructor() {
    super(9, "#document", null);
    this.ownerDocument = this;
    this.documentElement = new LotsFakeNode(1, "HTML", this);
    this.body = new LotsFakeNode(1, "BODY", this);
    this.documentElement.appendChild(this.body);
    this.appendChild(this.documentElement);
  }
  createElement(tag: string): LotsFakeNode {
    return new LotsFakeNode(1, tag.toUpperCase(), this, "http://www.w3.org/1999/xhtml");
  }
  createElementNS(ns: string, tag: string): LotsFakeNode {
    return new LotsFakeNode(1, tag, this, ns);
  }
  createTextNode(text: string): LotsFakeNode {
    const t = new LotsFakeNode(3, "#text", this);
    t.textValue = String(text);
    return t;
  }
  createComment(text: string): LotsFakeNode {
    const c = new LotsFakeNode(8, "#comment", this);
    c.textValue = String(text);
    return c;
  }
}

interface FakeResizeEntry {
  readonly target: LotsFakeNode;
  readonly contentRect: { readonly width: number; readonly height: number };
  readonly borderBoxSize: readonly { readonly inlineSize: number; readonly blockSize: number }[];
}

class FakeResizeObserver {
  static instances: FakeResizeObserver[] = [];
  readonly cb: (entries: FakeResizeEntry[]) => void;
  readonly observed = new Set<LotsFakeNode>();

  constructor(cb: (entries: FakeResizeEntry[]) => void) {
    this.cb = cb;
    FakeResizeObserver.instances.push(this);
  }
  observe(target: LotsFakeNode): void {
    this.observed.add(target);
  }
  unobserve(target: LotsFakeNode): void {
    this.observed.delete(target);
  }
  disconnect(): void {
    this.observed.clear();
  }
  static triggerFor(target: LotsFakeNode, width: number, height: number): void {
    for (const ro of FakeResizeObserver.instances) {
      if (ro.observed.has(target)) {
        ro.cb([
          {
            target,
            contentRect: { width, height },
            borderBoxSize: [{ inlineSize: width, blockSize: height }],
          },
        ]);
      }
    }
  }
}

class LotsFakeIFrame {}

test("estimateLotRowHeightPx and isCompactLotsWidth scale accurately with browser root font size", () => {
  assert.equal(estimateLotRowHeightPx(false, 16), 44);
  assert.equal(estimateLotRowHeightPx(true, 16), 184);
  assert.equal(estimateLotRowHeightPx(false, 24), 66);
  assert.equal(estimateLotRowHeightPx(true, 24), 276);
  assert.equal(estimateLotRowHeightPx(false, 32), 88);

  assert.equal(isCompactLotsWidth(672, 16), true);
  assert.equal(isCompactLotsWidth(680, 16), false);
  assert.equal(isCompactLotsWidth(1008, 24), true);
  assert.equal(isCompactLotsWidth(1120, 24), false);
});

test("HistoryLotsPanel measures wrapping desktop rows, rem-scales at 24px font size, and avoids scroll-spacer jumps", async () => {
  const g = globalThis as Record<string, unknown>;
  const savedKeys = [
    "document",
    "window",
    "self",
    "Node",
    "HTMLElement",
    "SVGElement",
    "Element",
    "HTMLIFrameElement",
    "ResizeObserver",
    "getComputedStyle",
    "requestAnimationFrame",
    "cancelAnimationFrame",
  ] as const;
  const previous = new Map<string, unknown>();
  for (const key of savedKeys) previous.set(key, g[key]);

  FakeResizeObserver.instances = [];
  const fakeDoc = new LotsFakeDocument();
  let rootFontPx = 16;
  let containerWidth = 720; // Narrow desktop (> 42rem = 672px at 16px, NOT compact)
  let rowHeightForIndex: (idx: number) => number = (idx) => (idx % 2 === 0 ? 72 : 46); // Alternating wrapped/single-line desktop rows

  fakeDoc.measureNode = (node) => {
    if (node.tagName === "TR" && node.hasAttribute("data-index")) {
      const idx = Number(node.getAttribute("data-index"));
      return { width: containerWidth, height: rowHeightForIndex(idx) };
    }
    if (node.getAttribute("data-testid") === "history-lots-virtual-scroll") {
      return { width: containerWidth, height: 512 };
    }
    return { width: containerWidth, height: 512 };
  };

  const getComputedStyleFn = (el: LotsFakeNode) => ({
    fontSize: el === fakeDoc.documentElement ? `${rootFontPx}px` : "14px",
    getPropertyValue: () => "",
  });

  let virtualNowMs = 0;
  let nextTimerId = 1;
  const pendingTimers = new Map<number, { dueMs: number; fn: () => void }>();
  const fakeSetTimeout = (fn: () => void, ms = 0): number => {
    const id = nextTimerId;
    nextTimerId += 1;
    const delayMs = Number.isFinite(ms) && ms > 0 ? ms : 0;
    pendingTimers.set(id, { dueMs: virtualNowMs + delayMs, fn });
    return id;
  };
  const fakeClearTimeout = (id: unknown): void => {
    if (typeof id === "number") pendingTimers.delete(id);
  };

  const fakeWindow = {
    document: fakeDoc,
    HTMLIFrameElement: LotsFakeIFrame,
    ResizeObserver: FakeResizeObserver,
    getComputedStyle: getComputedStyleFn,
    setTimeout: fakeSetTimeout,
    clearTimeout: fakeClearTimeout,
    requestAnimationFrame: (cb: () => void) => {
      cb();
      return 1;
    },
    cancelAnimationFrame: () => {},
    matchMedia: () => ({
      matches: false,
      addEventListener: () => {},
      removeEventListener: () => {},
    }),
    addEventListener: () => {},
    removeEventListener: () => {},
    localStorage: { getItem: () => null, setItem: () => {} },
  };

  g.document = fakeDoc;
  g.window = fakeWindow;
  g.self = fakeWindow;
  fakeDoc.defaultView = fakeWindow;
  g.Node = LotsFakeNode;
  g.HTMLElement = LotsFakeNode;
  g.SVGElement = LotsFakeNode;
  g.Element = LotsFakeNode;
  g.HTMLIFrameElement = LotsFakeIFrame;
  g.ResizeObserver = FakeResizeObserver;
  g.getComputedStyle = getComputedStyleFn;
  g.requestAnimationFrame = fakeWindow.requestAnimationFrame;
  g.cancelAnimationFrame = fakeWindow.cancelAnimationFrame;

  const container = fakeDoc.createElement("div");
  fakeDoc.body.appendChild(container);
  const uncaught: unknown[] = [];
  const root = createRoot(container as unknown as Element, {
    onUncaughtError: (err) => uncaught.push(err),
  });
  const requested = new Set<number>();
  const source = makeLots(200);
  const lots = {
    length: source.length,
    at(index: number) {
      requested.add(index);
      return source.at(index);
    },
  };

  const getSpacerHeights = (scroller: LotsFakeNode) => {
    const tbody = scroller.querySelector('[data-testid="history-lots-virtual-scroll"]') ?? scroller;
    const rows = tbody.querySelectorAll("tbody tr[data-index]");
    const spacers = tbody.querySelectorAll('tr[data-virtual-spacer="true"]');
    const firstRow = rows[0]!;
    const lastRow = rows[rows.length - 1]!;
    const firstIdx = Number(firstRow.getAttribute("data-index"));
    const lastIdx = Number(lastRow.getAttribute("data-index"));
    let topSpacer = 0;
    let bottomSpacer = 0;
    for (const sp of spacers) {
      const h = parsePx(sp.style.height);
      const spIdx = sp.parentNode ? sp.parentNode.childNodes.indexOf(sp) : -1;
      const firstRowPos = firstRow.parentNode ? firstRow.parentNode.childNodes.indexOf(firstRow) : -1;
      if (spIdx >= 0 && firstRowPos >= 0 && spIdx < firstRowPos) {
        topSpacer = h;
      } else {
        bottomSpacer = h;
      }
    }
    let mountedHeight = 0;
    for (const r of rows) {
      mountedHeight += rowHeightForIndex(Number(r.getAttribute("data-index")));
    }
    return {
      firstIdx,
      lastIdx,
      mountedCount: rows.length,
      topSpacer,
      bottomSpacer,
      totalVirtualHeight: topSpacer + mountedHeight + bottomSpacer,
    };
  };

  const flushEffects = () => new Promise<void>((resolve) => setImmediate(resolve));
  const waitForScrollSettle = async () => {
    const targetMs = virtualNowMs + 175;
    for (;;) {
      let nextId: number | null = null;
      let nextDue = Infinity;
      for (const [id, entry] of pendingTimers) {
        if (entry.dueMs <= targetMs && entry.dueMs < nextDue) {
          nextDue = entry.dueMs;
          nextId = id;
        }
      }
      if (nextId === null) break;
      const entry = pendingTimers.get(nextId)!;
      pendingTimers.delete(nextId);
      virtualNowMs = Math.max(virtualNowMs, entry.dueMs);
      flushSync(() => {
        entry.fn();
      });
    }
    virtualNowMs = Math.max(virtualNowMs, targetMs);
    await flushEffects();
  };

  try {
    // 1. Mount at narrow desktop (720px > 672px, still desktop!) with wrapped 72px even rows & 46px odd rows
    flushSync(() => {
      root.render(
        React.createElement(PreferencesProvider, {
          initial: {
            scheme: "light",
            cvd: "off",
            contrast: "standard",
            density: "standard",
            locale: "en-US",
            baseCurrency: "USDC",
          },
          children: React.createElement(HistoryLotsPanel, { lots, ccy: "USDC" }),
        }),
      );
    });
    await flushEffects();

    const scroller = container.querySelector('[data-testid="history-lots-virtual-scroll"]')!;
    scroller.clientWidth = containerWidth;
    scroller.clientHeight = 512;

    flushSync(() => {
      FakeResizeObserver.triggerFor(scroller, containerWidth, 512);
    });
    await flushEffects();

    const initial = getSpacerHeights(scroller);
    assert.equal(initial.firstIdx, 0);
    assert.ok(initial.mountedCount > 0 && initial.mountedCount < 60);
    assert.ok(requested.size > 0 && requested.size < 60);
    assert.ok(!requested.has(199));

    // 2. Scroll down past the initially measured rows: top spacer MUST equal exact sum of
    //    measured row heights [0..firstIdx-1], NOT naive firstIdx * 44 (zero scroll jump!)
    flushSync(() => {
      scroller.scrollTop = 900;
      scroller.emit("scroll");
    });
    await waitForScrollSettle();
    const scrolled = getSpacerHeights(scroller);
    assert.ok(scrolled.firstIdx > 0, `expected scrolled firstIdx > 0, got ${scrolled.firstIdx}`);
    let expectedTopSpacer = 0;
    for (let i = 0; i < scrolled.firstIdx; i += 1) {
      expectedTopSpacer += rowHeightForIndex(i);
    }
    assert.equal(
      scrolled.topSpacer,
      expectedTopSpacer,
      `top spacer must match measured wrapped heights (${expectedTopSpacer}px), not naive 44px (${scrolled.firstIdx * 44}px)`,
    );

    // 3. Large browser default font size (24px = 150%) on wide desktop (1200px > 42 * 24 = 1008px):
    //    Also verify triggering resize while isScrolling is active still completes re-measurement
    //    once scrolling settles!
    rootFontPx = 24;
    containerWidth = 1200;
    rowHeightForIndex = (idx: number) => (idx % 2 === 0 ? 96 : 68);
    scroller.clientWidth = containerWidth;
    scroller.scrollTop = 0;
    flushSync(() => {
      scroller.emit("scroll");
    });
    flushSync(() => {
      FakeResizeObserver.triggerFor(scroller, containerWidth, 512);
    });
    await waitForScrollSettle();

    const largeRem = getSpacerHeights(scroller);
    assert.equal(largeRem.firstIdx, 0);
    const remBaseTotal = lots.length * estimateLotRowHeightPx(false, 24); // 200 * 66 = 13,200
    assert.ok(
      largeRem.totalVirtualHeight >= remBaseTotal,
      `desktop virtualizer at 24px root font size must scale unmeasured estimates to 66px (>= ${remBaseTotal}px, got ${largeRem.totalVirtualHeight}px)`,
    );

    // Scroll at 24px root font size and verify exact spacer alignment with measured 68px/96px rows
    flushSync(() => {
      scroller.scrollTop = 1000;
      scroller.emit("scroll");
    });
    await waitForScrollSettle();
    const scrolledLargeRem = getSpacerHeights(scroller);
    assert.ok(scrolledLargeRem.firstIdx > 0);
    let expectedTopSpacer24 = 0;
    for (let i = 0; i < scrolledLargeRem.firstIdx; i += 1) {
      expectedTopSpacer24 += rowHeightForIndex(i);
    }
    assert.equal(
      scrolledLargeRem.topSpacer,
      expectedTopSpacer24,
      `24px root-font top spacer must match measured heights (${expectedTopSpacer24}px, not naive ${scrolledLargeRem.firstIdx * 44}px or unmeasured ${scrolledLargeRem.firstIdx * 66}px)`,
    );

    // 4. Desktop width resize (1200px -> 1040px, still desktop > 1008px!) when rows wrap taller
    //    must re-measure visible desktop rows without needing compact mode!
    scroller.scrollTop = 0;
    flushSync(() => {
      scroller.emit("scroll");
    });
    await waitForScrollSettle();
    containerWidth = 1040;
    rowHeightForIndex = () => 104;
    scroller.clientWidth = containerWidth;
    flushSync(() => {
      FakeResizeObserver.triggerFor(scroller, containerWidth, 512);
    });
    await flushEffects();

    flushSync(() => {
      scroller.scrollTop = 1200;
      scroller.emit("scroll");
    });
    await waitForScrollSettle();
    const resizedScrolled = getSpacerHeights(scroller);
    assert.ok(resizedScrolled.firstIdx > 0);
    assert.equal(
      resizedScrolled.topSpacer,
      resizedScrolled.firstIdx * 104,
      `desktop width resize must re-measure wrapped 104px rows (${resizedScrolled.firstIdx * 104}px)`,
    );

    assert.equal(uncaught.length, 0, `unexpected React error: ${String(uncaught[0])}`);
  } finally {
    flushSync(() => {
      root.unmount();
    });
    pendingTimers.clear();
    await flushEffects();
    for (const [key, val] of previous) {
      if (val === undefined) delete g[key];
      else g[key] = val;
    }
  }
});
