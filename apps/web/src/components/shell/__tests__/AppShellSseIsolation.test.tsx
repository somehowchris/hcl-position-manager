import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { AppRouterContext } from "next/dist/shared/lib/app-router-context.shared-runtime";
import { renderToStaticMarkup } from "react-dom/server";
import { flushSync } from "react-dom";
import { createRoot } from "react-dom/client";
import { PreferencesProvider, type PreferenceState } from "@/components/providers/PreferencesProvider";
import { AppShell, TopbarConnectionStatus } from "@/components/shell/AppShell";

const LIGHT_PREFS: PreferenceState = {
  scheme: "light",
  cvd: "off",
  contrast: "standard",
  density: "standard",
  locale: "en-US",
  baseCurrency: "USDC",
};

// Isolated renders need the same router context as the application. Neither
// rendering nor receiving SSE events should trigger navigation or prefetch.
function unexpectedNavigation(): never {
  assert.fail("AppShell navigated or prefetched without user interaction");
}

const router = {
  back: unexpectedNavigation,
  forward: unexpectedNavigation,
  push: unexpectedNavigation,
  replace: unexpectedNavigation,
  refresh: unexpectedNavigation,
  prefetch: unexpectedNavigation,
};

function ShellProviders({ children }: { readonly children: React.ReactNode }) {
  return (
    <AppRouterContext.Provider value={router}>
      <PreferencesProvider initial={LIGHT_PREFS}>{children}</PreferencesProvider>
    </AppRouterContext.Provider>
  );
}

const DE_CH_PREFS: PreferenceState = {
  ...LIGHT_PREFS,
  locale: "de-CH",
};

// ---------------------------------------------------------------------------
// Minimal DOM & EventSource harness for real React 19 createRoot testing in Node
// ---------------------------------------------------------------------------

class FakeNode {
  readonly nodeType: number;
  readonly nodeName: string;
  readonly tagName: string;
  readonly namespaceURI: string | null;
  parentNode: FakeNode | null = null;
  childNodes: FakeNode[] = [];
  ownerDocument: FakeDocument | null = null;
  readonly attrs = new Map<string, string>();
  readonly dataset: Record<string, string> = {};
  readonly style: Record<string, string> = {};
  textValue = "";
  value = "";
  selected = false;
  defaultSelected = false;
  disabled = false;
  multiple = false;
  readonly listeners = new Map<string, Set<(...args: unknown[]) => void>>();

  constructor(
    nodeType: number,
    nodeName: string,
    doc: FakeDocument | null,
    ns: string | null = null,
  ) {
    this.nodeType = nodeType;
    this.nodeName = nodeName;
    this.tagName = nodeName;
    this.ownerDocument = doc;
    this.namespaceURI = ns;
  }

  get firstChild(): FakeNode | null {
    return this.childNodes[0] ?? null;
  }
  get lastChild(): FakeNode | null {
    return this.childNodes[this.childNodes.length - 1] ?? null;
  }
  get nextSibling(): FakeNode | null {
    if (!this.parentNode) return null;
    const idx = this.parentNode.childNodes.indexOf(this);
    return idx >= 0 ? (this.parentNode.childNodes[idx + 1] ?? null) : null;
  }
  get options(): FakeNode[] {
    return this.childNodes;
  }
  get children(): FakeNode[] {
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
      const txt = new FakeNode(3, "#text", this.ownerDocument);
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

  appendChild(child: FakeNode): FakeNode {
    if (child.parentNode) child.parentNode.removeChild(child);
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }
  insertBefore(child: FakeNode, ref: FakeNode | null): FakeNode {
    if (!ref) return this.appendChild(child);
    if (child.parentNode) child.parentNode.removeChild(child);
    const idx = this.childNodes.indexOf(ref);
    child.parentNode = this;
    if (idx < 0) this.childNodes.push(child);
    else this.childNodes.splice(idx, 0, child);
    return child;
  }
  removeChild(child: FakeNode): FakeNode {
    const idx = this.childNodes.indexOf(child);
    if (idx >= 0) this.childNodes.splice(idx, 1);
    child.parentNode = null;
    return child;
  }
  setAttribute(name: string, value: string): void {
    this.attrs.set(name, String(value));
  }
  setAttributeNS(_ns: string | null, name: string, value: string): void {
    this.attrs.set(name, String(value));
  }
  getAttribute(name: string): string | null {
    return this.attrs.get(name) ?? null;
  }
  removeAttribute(name: string): void {
    this.attrs.delete(name);
  }
  hasAttribute(name: string): boolean {
    return this.attrs.has(name);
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
  contains(node: FakeNode | null): boolean {
    let cur = node;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode;
    }
    return false;
  }
  focus(): void {}

  querySelector(selector: string): FakeNode | null {
    const m = /^\[([^=\]]+)="([^"]+)"\]$/.exec(selector);
    if (!m) return null;
    const [, attr, val] = m;
    const visit = (n: FakeNode): FakeNode | null => {
      if (n.nodeType === 1 && n.attrs.get(attr!) === val) return n;
      for (const c of n.childNodes) {
        const hit = visit(c);
        if (hit) return hit;
      }
      return null;
    };
    return visit(this);
  }

  querySelectorAll(selector: string): FakeNode[] {
    const m = /^\[([^=\]]+)="([^"]+)"\]$/.exec(selector);
    if (!m) return [];
    const [, attr, val] = m;
    const out: FakeNode[] = [];
    const visit = (n: FakeNode) => {
      if (n.nodeType === 1 && n.attrs.get(attr!) === val) out.push(n);
      for (const c of n.childNodes) visit(c);
    };
    visit(this);
    return out;
  }
}

class FakeDocument extends FakeNode {
  readonly documentElement: FakeNode;
  readonly body: FakeNode;
  activeElement: FakeNode | null = null;
  defaultView: unknown = null;

  constructor() {
    super(9, "#document", null);
    this.ownerDocument = this;
    this.documentElement = new FakeNode(1, "HTML", this);
    this.body = new FakeNode(1, "BODY", this);
    this.documentElement.appendChild(this.body);
    this.appendChild(this.documentElement);
  }
  createElement(tag: string): FakeNode {
    return new FakeNode(1, tag.toUpperCase(), this, "http://www.w3.org/1999/xhtml");
  }
  createElementNS(ns: string, tag: string): FakeNode {
    return new FakeNode(1, tag, this, ns);
  }
  createTextNode(text: string): FakeNode {
    const t = new FakeNode(3, "#text", this);
    t.textValue = String(text);
    return t;
  }
  createComment(text: string): FakeNode {
    const c = new FakeNode(8, "#comment", this);
    c.textValue = String(text);
    return c;
  }
}

class FakeEventSource {
  static latest: FakeEventSource | null = null;
  readonly url: string;
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: string; lastEventId: string }) => void) | null = null;
  onerror: (() => void) | null = null;
  private readonly listeners = new Map<
    string,
    ((ev: { data: string; lastEventId: string }) => void)[]
  >();
  closed = false;

  constructor(url: string) {
    this.url = url;
    FakeEventSource.latest = this;
  }
  addEventListener(topic: string, fn: (ev: { data: string; lastEventId: string }) => void): void {
    const list = this.listeners.get(topic) ?? [];
    list.push(fn);
    this.listeners.set(topic, list);
  }
  close(): void {
    this.closed = true;
  }
  emitResync(reason: string, lastEventId: string): void {
    for (const notify of this.listeners.get("stream.resync_required") ?? []) {
      notify({ data: JSON.stringify({ data: { reason } }), lastEventId });
    }
  }
  emitMessage(payload: Record<string, unknown>, id: string): void {
    this.onmessage?.({ data: JSON.stringify(payload), lastEventId: id });
  }
}

class FakeIFrame {}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test("AppShell SSR renders exact desktop and mobile TopbarConnectionStatus markup and landmarks", () => {
  const html = renderToStaticMarkup(
    <ShellProviders>
      <AppShell>
        <div data-testid="page-child">Glacier Desk Content</div>
      </AppShell>
    </ShellProviders>,
  );

  // Desktop snapshot-pin and active offline label
  assert.ok(html.includes('data-slot="snapshot-pin"'));
  assert.ok(
    html.includes(
      '<div data-slot="snapshot-pin" class="hidden md:flex min-w-0 items-center gap-1.5 type-caption text-ink-2">',
    ),
  );
  assert.ok(html.includes('data-testid="sse-mode-label">Offline</span>'));
  assert.ok(html.includes('<span aria-hidden="true">Live stream</span>'));
  // Mobile topbar badge renders without duplicating desktop testid
  assert.ok(
    html.includes(
      '<div class="flex md:hidden min-w-0 items-center gap-1.5 type-caption text-ink-2">',
    ),
  );
  const sseModeMatches = html.match(/data-testid="sse-mode-label"/g) ?? [];
  assert.equal(sseModeMatches.length, 1);
  // Two status glyphs (desktop + mobile) in initial offline state
  const offlineGlyphs = html.match(/data-state="not-started"/g) ?? [];
  assert.equal(offlineGlyphs.length, 2);
  // Landmark & child preservation
  assert.ok(html.includes('<main id="main-content" data-app-ready="true" class="workbench-canvas">'));
  assert.ok(html.includes('data-testid="page-child">Glacier Desk Content</div>'));

  // Standalone TopbarConnectionStatus matches localized de-CH copy cleanly
  const deDesktop = renderToStaticMarkup(
    <PreferencesProvider initial={DE_CH_PREFS}>
      <TopbarConnectionStatus variant="desktop" />
    </PreferencesProvider>,
  );
  assert.ok(deDesktop.includes('data-slot="snapshot-pin"'));
  assert.ok(deDesktop.includes('data-testid="sse-mode-label"'));
});

test("AppShell and children render strictly once across 600 SSE ticks while TopbarConnectionStatus updates live", async () => {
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
    "EventSource",
    "requestAnimationFrame",
    "cancelAnimationFrame",
  ] as const;
  const previous = new Map<string, unknown>();
  for (const key of savedKeys) previous.set(key, g[key]);

  const fakeDoc = new FakeDocument();
  const rafQueue: (() => void)[] = [];
  const idleTimers = new Set<ReturnType<typeof setTimeout>>();
  FakeEventSource.latest = null;

  g.document = fakeDoc;
  g.window = {
    document: fakeDoc,
    HTMLIFrameElement: FakeIFrame,
    setTimeout,
    clearTimeout,
    requestIdleCallback: (cb: () => void) => {
      const id = setTimeout(() => {
        idleTimers.delete(id);
        cb();
      }, 0);
      idleTimers.add(id);
      return id;
    },
    cancelIdleCallback: (id: ReturnType<typeof setTimeout>) => {
      idleTimers.delete(id);
      clearTimeout(id);
    },
    matchMedia: () => ({
      matches: false,
      addEventListener: () => {},
      removeEventListener: () => {},
    }),
    addEventListener: () => {},
    removeEventListener: () => {},
    localStorage: { getItem: () => null, setItem: () => {} },
  };
  g.self = g.window;
  fakeDoc.defaultView = g.window;
  g.Node = FakeNode;
  g.HTMLElement = FakeNode;
  g.SVGElement = FakeNode;
  g.Element = FakeNode;
  g.HTMLIFrameElement = FakeIFrame;
  g.EventSource = FakeEventSource;
  g.requestAnimationFrame = (cb: () => void) => {
    rafQueue.push(cb);
    return rafQueue.length;
  };
  g.cancelAnimationFrame = () => {};

  const flushRaf = () => {
    const callbacks = rafQueue.splice(0, rafQueue.length);
    for (const cb of callbacks) flushSync(() => cb());
  };

  let appShellRenders = 0;
  let childRenders = 0;

  function SpiedAppShell({ children }: { readonly children: React.ReactNode }) {
    appShellRenders += 1;
    return AppShell({ children });
  }

  function ChildProbe() {
    childRenders += 1;
    return <div data-testid="isolated-child">Stable route content</div>;
  }

  const container = fakeDoc.createElement("div");
  fakeDoc.body.appendChild(container);
  const uncaught: unknown[] = [];
  const root = createRoot(container as unknown as Element, {
    onUncaughtError: (err) => uncaught.push(err),
  });

  try {
    flushSync(() => {
      root.render(
        <ShellProviders>
          <SpiedAppShell>
            <ChildProbe />
          </SpiedAppShell>
        </ShellProviders>,
      );
    });
    await new Promise((resolve) => setTimeout(resolve, 25));

    assert.equal(uncaught.length, 0, `unexpected React error: ${String(uncaught[0])}`);
    assert.equal(appShellRenders, 1);
    assert.equal(childRenders, 1);

    const es: FakeEventSource | null = FakeEventSource.latest;
    assert.ok(es, "TopbarConnectionStatus should subscribe to singleton GlacierSseStore");
    const source: FakeEventSource = es;
    assert.equal(container.querySelector('[data-testid="sse-mode-label"]')?.textContent, "Offline");
    assert.equal(container.querySelectorAll('[data-state="not-started"]').length, 2);

    // Transition 1: EventSource opens -> Live stream
    flushSync(() => source.onopen?.());
    assert.equal(
      container.querySelector('[data-testid="sse-mode-label"]')?.textContent,
      "Live stream",
    );
    assert.equal(container.querySelectorAll('[data-state="live"]').length, 2);
    assert.equal(appShellRenders, 1);
    assert.equal(childRenders, 1);

    // Transition 2: 600 Base Flashblock SSE ticks -> desktop snapshot-pin updates live, root stays at 1 render
    for (let i = 1; i <= 600; i += 1) {
      source.emitMessage(
        { topic: "snapshot.pinned", block_number: 25_000_000 + i, chain: "base" },
        `ev-${i}`,
      );
      flushRaf();
      if (i === 1 || i === 60 || i === 600) {
        const expectedBlock = (25_000_000 + i).toLocaleString("en-US");
        const pinText = container.querySelector('[data-slot="snapshot-pin"]')?.textContent ?? "";
        assert.ok(
          pinText.includes(`#${expectedBlock} · base`),
          `expected snapshot-pin to include #${expectedBlock} · base at tick ${i}, got ${pinText}`,
        );
      }
    }
    assert.equal(appShellRenders, 1, "AppShell must never reconcile on SSE block ticks");
    assert.equal(childRenders, 1, "AppShell children must never reconcile on SSE block ticks");

    // Ordinary eviction preserves the pin. A new sequence must retire both
    // the displayed pin and the previous stream's queued frame.
    const pin = () => container.querySelector('[data-slot="snapshot-pin"]')?.textContent ?? "";
    source.emitResync("last_event_id_evicted_from_ring_buffer", "601");
    flushRaf();
    assert.ok(pin().includes("· base"));
    source.emitMessage({ topic: "snapshot.pinned", block_number: 25_000_601, chain: "base" }, "602");
    source.emitResync("last_event_id_ahead_of_head", "0");
    flushRaf();
    assert.ok(!pin().includes("· base"));
    assert.equal(container.querySelector('[data-testid="sse-mode-label"]')?.textContent, "Live stream");
    source.emitMessage({ topic: "snapshot.pinned", block_number: 2, chain: "base" }, "1");
    flushRaf();
    assert.ok(pin().includes("#2 · base"));

    // Transition 3: EventSource error -> Offline status reflected live, root still 1 render
    flushSync(() => source.onerror?.());
    assert.equal(container.querySelector('[data-testid="sse-mode-label"]')?.textContent, "Offline");
    assert.equal(container.querySelectorAll('[data-state="not-started"]').length, 2);
    assert.equal(appShellRenders, 1);
    assert.equal(childRenders, 1);

    flushSync(() => root.unmount());
    await new Promise((resolve) => setTimeout(resolve, 15));
    assert.equal(source.closed, true);
  } finally {
    for (const id of idleTimers) clearTimeout(id);
    idleTimers.clear();
    for (const key of savedKeys) {
      const prev = previous.get(key);
      if (prev === undefined) delete g[key];
      else g[key] = prev;
    }
  }
});
