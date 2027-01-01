import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { flushSync } from "react-dom";
import { createRoot } from "react-dom/client";
import { renderToStaticMarkup } from "react-dom/server";
import { PreferencesProvider } from "@/components/providers/PreferencesProvider";
import type { LiveGraphDto, LiveGraphEdgeDto, LiveGraphNodeDto } from "../lsp/types";
import {
  computeGraphLayout,
  computeNodeRelations,
  computeSparseNodeRelations,
  getSparseEdgeRelation,
  getSparseNodeRelation,
  hasGraphNode,
} from "./graphLayout";
import {
  LiveDependencyGraph,
  selectDirectExtraDenseEdges,
} from "./LiveDependencyGraph";

function buildSyntheticGraph(
  nodeCount: number,
  edgeCount: number,
  opts: { withCycle?: boolean } = {},
): LiveGraphDto {
  const chains = ["base", "ethereum", "arbitrum", "optimism"];
  const cats: readonly LiveGraphNodeDto["category"][] = [
    "position",
    "read",
    "action",
    "bridge",
    "assert",
  ];
  const nodes: LiveGraphNodeDto[] = [];
  for (let i = 0; i < nodeCount; i += 1) {
    nodes.push({
      id: `n_${i}`,
      label: `step_${i} (proto_${i % 6}::exec)`,
      kind: "deposit",
      category: cats[i % cats.length]!,
      chain: chains[i % chains.length]!,
      protocol: `proto_${i % 6}`,
      wave: Math.floor(i / 15),
      bundle_id: Math.floor(i / 4),
      stage: "TX",
      state: "ready",
      position_id: null,
      inputs: ["100 USDC"],
      outputs: ["100 aUSDC"],
      span: {
        start_utf16: i * 50,
        end_utf16: i * 50 + 40,
        start_byte: i * 50,
        end_byte: i * 50 + 40,
        line: i + 1,
        col: 1,
        end_line: i + 1,
        end_col: 41,
        length: 40,
      },
      diagnostic_severity: null,
      diagnostic_count: 0,
    });
  }
  const edges: LiveGraphEdgeDto[] = [];
  for (let i = 0; i < edgeCount; i += 1) {
    const from = i % (nodeCount - 1);
    const to = Math.min(nodeCount - 1, from + 1 + (i % 4));
    edges.push({
      id: `e_${i}`,
      from: `n_${from}`,
      to: `n_${to}`,
      kind:
        i % 15 === 0
          ? "position_parent"
          : i % 10 === 0
            ? "order"
            : i % 17 === 0
              ? "guard"
              : "asset_flow",
      label: i % 3 === 0 ? "USDC" : i % 3 === 1 ? "WETH" : null,
      asset: i % 3 === 0 ? "USDC" : null,
      amount_display: null,
    });
  }
  if (opts.withCycle && nodeCount >= 10) {
    edges.push({
      id: "e_cycle_back",
      from: "n_8",
      to: "n_2",
      kind: "data_flow",
      label: "loop",
      asset: null,
      amount_display: null,
    });
  }
  return {
    mode: "solved",
    plan_id: "0xparity",
    async_strategy: "parallel_pre_async",
    chains,
    nodes,
    edges,
    bundles: Array.from({ length: Math.ceil(nodeCount / 4) }, (_, b) => ({
      bundle_id: b,
      wave: Math.floor((b * 4) / 15),
      chain: chains[b % chains.length]!,
      target: "weiroll",
      node_ids: Array.from({ length: 4 }, (_, k) => `n_${b * 4 + k}`).filter(
        (_, k) => b * 4 + k < nodeCount,
      ),
      required_boundaries: [],
    })),
    boundaries: [],
    summary: {
      node_count: nodeCount,
      edge_count: edges.length,
      position_count: Math.ceil(nodeCount / 5),
      action_count: nodeCount,
      wave_count: Math.ceil(nodeCount / 15),
      bundle_count: Math.ceil(nodeCount / 4),
      async_boundary_count: 0,
      chains,
      pooled_reads: 0,
      coalesced_approvals: 0,
      netted_flows: 0,
      merged_swaps: 0,
      eliminated_bridges: 0,
    },
  };
}

test("computeSparseNodeRelations matches computeNodeRelations 100% across DAGs, cycles, nulls, and missing IDs", () => {
  for (const withCycle of [false, true]) {
    const graph = buildSyntheticGraph(120, 420, { withCycle });
    const queries: readonly (string | null)[] = [
      null,
      "does_not_exist",
      "n_0",
      "n_5",
      "n_37",
      "n_60",
      "n_119",
    ];

    for (const selected of queries) {
      assert.equal(
        selected !== null && hasGraphNode(graph, selected),
        selected !== null && graph.nodes.some((n) => n.id === selected),
      );
      const full = computeNodeRelations(graph, selected);
      const sparse = computeSparseNodeRelations(graph, selected);

      for (const n of graph.nodes) {
        assert.equal(
          getSparseNodeRelation(sparse, n.id),
          full.nodeRelations.get(n.id),
          `node mismatch cycle=${withCycle} selected=${selected} node=${n.id}`,
        );
      }
      for (const e of graph.edges) {
        assert.equal(
          getSparseEdgeRelation(sparse, e.id),
          full.edgeRelations.get(e.id),
          `edge mismatch cycle=${withCycle} selected=${selected} edge=${e.id}`,
        );
      }
    }
  }
});

test("selectDirectExtraDenseEdges returns only missing 1-hop direct incident edges on dense graphs", () => {
  const graph = buildSyntheticGraph(150, 600);
  const layout = computeGraphLayout(graph);
  const sparseRel = computeSparseNodeRelations(graph, "n_42");
  const fullRel = computeNodeRelations(graph, "n_42");

  const extras = selectDirectExtraDenseEdges(layout.edges, null, sparseRel, false);
  for (const vis of extras) {
    assert.ok(vis.routed.edge.from === "n_42" || vis.routed.edge.to === "n_42");
    assert.equal(vis.relation, fullRel.edgeRelations.get(vis.routed.edge.id));
  }

  // Non-dense graph returns empty extras (all edges are already rendered in base)
  const smallGraph = buildSyntheticGraph(20, 45);
  const smallLayout = computeGraphLayout(smallGraph);
  const smallSparse = computeSparseNodeRelations(smallGraph, "n_5");
  assert.equal(
    selectDirectExtraDenseEdges(smallLayout.edges, null, smallSparse, false).length,
    0,
  );
});

test("LiveDependencyGraph SSR renders individual spatially-cullable edges with exact relations on small and dense graphs", () => {
  for (const [nodes, edges, active] of [
    [20, 45, "n_5"],
    [150, 600, "n_42"],
  ] as const) {
    const graph = buildSyntheticGraph(nodes, edges);
    const html = renderToStaticMarkup(
      React.createElement(PreferencesProvider, {
        initial: {
          scheme: "light",
          cvd: "off",
          contrast: "standard",
          density: "standard",
          locale: "en-US",
          baseCurrency: "USDC",
        },
        children: React.createElement(LiveDependencyGraph, {
          graph,
          engineMode: "wasm",
          activeNodeId: active,
          isStale: false,
          staleErrorLine: null,
          staleErrorCol: null,
          initialViewMode: "graph",
          onSelectNode: () => {},
        }),
      }),
    );

    assert.ok(html.includes('data-relation="selected"'));
    assert.ok(html.includes('data-relation="inbound"'));
    assert.ok(html.includes('data-relation="outbound"'));
    assert.ok(html.includes('class="score-graph-edge"'));
    // Zero giant un-cullable world-spanning compound paths
    assert.equal(html.includes('data-batched-edges="true"'), false);
  }
});

// ---------------------------------------------------------------------------
// Minimal browser-faithful DOM harness for React 19 createRoot regression tests
// ---------------------------------------------------------------------------

function camelToDataAttr(prop: string): string {
  return `data-${prop.replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`)}`;
}

class GraphFakeNode {
  readonly nodeType: number;
  readonly nodeName: string;
  readonly tagName: string;
  readonly namespaceURI: string | null;
  parentNode: GraphFakeNode | null = null;
  childNodes: GraphFakeNode[] = [];
  ownerDocument: GraphFakeDocument | null = null;
  readonly attrs = new Map<string, string>();
  readonly style: Record<string, string> = {};
  readonly dataset: Record<string, string | undefined>;
  textValue = "";
  disabled = false;
  clientWidth = 960;
  clientHeight = 240;
  readonly captureListeners = new Map<string, Set<(...args: unknown[]) => void>>();
  readonly bubbleListeners = new Map<string, Set<(...args: unknown[]) => void>>();

  constructor(
    nodeType: number,
    nodeName: string,
    doc: GraphFakeDocument | null,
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
          return this.attrs.get(camelToDataAttr(prop));
        },
        set: (_target, prop, value) => {
          if (typeof prop !== "string") return false;
          const attr = camelToDataAttr(prop);
          if (value === undefined) {
            this.attrs.delete(attr);
          } else {
            this.attrs.set(attr, String(value));
          }
          return true;
        },
        deleteProperty: (_target, prop) => {
          if (typeof prop !== "string") return false;
          this.attrs.delete(camelToDataAttr(prop));
          return true;
        },
      },
    );
  }

  get firstChild(): GraphFakeNode | null {
    return this.childNodes[0] ?? null;
  }
  get lastChild(): GraphFakeNode | null {
    return this.childNodes[this.childNodes.length - 1] ?? null;
  }
  get nextSibling(): GraphFakeNode | null {
    if (!this.parentNode) return null;
    const idx = this.parentNode.childNodes.indexOf(this);
    return idx >= 0 ? (this.parentNode.childNodes[idx + 1] ?? null) : null;
  }
  get children(): GraphFakeNode[] {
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
      const txt = new GraphFakeNode(3, "#text", this.ownerDocument);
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
  get tabIndex(): number {
    const raw = this.attrs.get("tabindex");
    if (raw === undefined) return this.tagName === "BUTTON" ? 0 : -1;
    const parsed = Number.parseInt(raw, 10);
    return Number.isNaN(parsed) ? -1 : parsed;
  }
  set tabIndex(v: number) {
    this.attrs.set("tabindex", String(v));
  }

  appendChild(child: GraphFakeNode): GraphFakeNode {
    if (child.parentNode) child.parentNode.removeChild(child);
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }
  insertBefore(child: GraphFakeNode, ref: GraphFakeNode | null): GraphFakeNode {
    if (!ref) return this.appendChild(child);
    if (child.parentNode) child.parentNode.removeChild(child);
    const idx = this.childNodes.indexOf(ref);
    child.parentNode = this;
    if (idx < 0) this.childNodes.push(child);
    else this.childNodes.splice(idx, 0, child);
    return child;
  }
  removeChild(child: GraphFakeNode): GraphFakeNode {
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
  addEventListener(
    type: string,
    fn: (...args: unknown[]) => void,
    options?: boolean | { capture?: boolean },
  ): void {
    const capture = typeof options === "boolean" ? options : Boolean(options?.capture);
    const table = capture ? this.captureListeners : this.bubbleListeners;
    let set = table.get(type);
    if (!set) {
      set = new Set();
      table.set(type, set);
    }
    set.add(fn);
  }
  removeEventListener(
    type: string,
    fn: (...args: unknown[]) => void,
    options?: boolean | { capture?: boolean },
  ): void {
    const capture = typeof options === "boolean" ? options : Boolean(options?.capture);
    const table = capture ? this.captureListeners : this.bubbleListeners;
    table.get(type)?.delete(fn);
  }
  contains(node: GraphFakeNode | null): boolean {
    let cur = node;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode;
    }
    return false;
  }
  focus(): void {
    if (this.ownerDocument) {
      this.ownerDocument.activeElement = this;
    }
  }
  getBoundingClientRect(): {
    left: number;
    top: number;
    right: number;
    bottom: number;
    width: number;
    height: number;
  } {
    return { left: 0, top: 0, right: this.clientWidth, bottom: this.clientHeight, width: this.clientWidth, height: this.clientHeight };
  }
  dispatchEvent(ev: {
    readonly type: string;
    readonly bubbles?: boolean;
    readonly key?: string;
    target?: GraphFakeNode;
    currentTarget?: GraphFakeNode;
    defaultPrevented?: boolean;
    preventDefault?: () => void;
    stopPropagation?: () => void;
  }): boolean {
    const path: GraphFakeNode[] = [this];
    let cur: GraphFakeNode | null = this.parentNode;
    while (cur) {
      path.push(cur);
      cur = cur.parentNode;
    }
    let stopped = false;
    const eventObj = {
      ...ev,
      target: this,
      currentTarget: this as GraphFakeNode,
      bubbles: ev.bubbles ?? true,
      cancelable: true,
      defaultPrevented: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
      stopPropagation() {
        stopped = true;
      },
    };
    for (let i = path.length - 1; i >= 0 && !stopped; i -= 1) {
      const node = path[i]!;
      eventObj.currentTarget = node;
      for (const fn of node.captureListeners.get(ev.type) ?? []) {
        fn(eventObj);
      }
    }
    if (eventObj.bubbles) {
      for (let i = 0; i < path.length && !stopped; i += 1) {
        const node = path[i]!;
        eventObj.currentTarget = node;
        for (const fn of node.bubbleListeners.get(ev.type) ?? []) {
          fn(eventObj);
        }
      }
    }
    return !eventObj.defaultPrevented;
  }
  querySelector(selector: string): GraphFakeNode | null {
    const m = /^\[([^=\]]+)="([^"]+)"\]$/.exec(selector);
    if (!m) return null;
    const [, attr, val] = m;
    const key = attr!.toLowerCase();
    const visit = (n: GraphFakeNode): GraphFakeNode | null => {
      if (n.nodeType === 1 && n.attrs.get(key) === val) return n;
      for (const c of n.childNodes) {
        const hit = visit(c);
        if (hit) return hit;
      }
      return null;
    };
    return visit(this);
  }
  querySelectorAll(selector: string): GraphFakeNode[] {
    const m = /^\[([^=\]]+)="([^"]+)"\]$/.exec(selector);
    if (!m) return [];
    const [, attr, val] = m;
    const key = attr!.toLowerCase();
    const out: GraphFakeNode[] = [];
    const visit = (n: GraphFakeNode) => {
      if (n.nodeType === 1 && n.attrs.get(key) === val) out.push(n);
      for (const c of n.childNodes) visit(c);
    };
    visit(this);
    return out;
  }
}

class GraphFakeDocument extends GraphFakeNode {
  readonly documentElement: GraphFakeNode;
  readonly body: GraphFakeNode;
  activeElement: GraphFakeNode | null = null;
  defaultView: unknown = null;

  constructor() {
    super(9, "#document", null);
    this.ownerDocument = this;
    this.documentElement = new GraphFakeNode(1, "HTML", this);
    this.body = new GraphFakeNode(1, "BODY", this);
    this.documentElement.appendChild(this.body);
    this.appendChild(this.documentElement);
  }
  createElement(tag: string): GraphFakeNode {
    return new GraphFakeNode(1, tag.toUpperCase(), this, "http://www.w3.org/1999/xhtml");
  }
  createElementNS(ns: string, tag: string): GraphFakeNode {
    return new GraphFakeNode(1, tag, this, ns);
  }
  createTextNode(text: string): GraphFakeNode {
    const t = new GraphFakeNode(3, "#text", this);
    t.textValue = String(text);
    return t;
  }
  createComment(text: string): GraphFakeNode {
    const c = new GraphFakeNode(8, "#comment", this);
    c.textValue = String(text);
    return c;
  }
}

class GraphFakeIFrame {}

async function withFakeDom(
  fn: (doc: GraphFakeDocument, container: GraphFakeNode) => void | Promise<void>,
): Promise<void> {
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
    "requestAnimationFrame",
    "cancelAnimationFrame",
  ] as const;
  const previous = new Map<string, unknown>();
  for (const key of savedKeys) previous.set(key, g[key]);

  const fakeDoc = new GraphFakeDocument();
  const fakeWindow = {
    document: fakeDoc,
    HTMLIFrameElement: GraphFakeIFrame,
    setTimeout,
    clearTimeout,
    matchMedia: () => ({
      matches: false,
      addEventListener: () => {},
      removeEventListener: () => {},
    }),
    addEventListener: () => {},
    removeEventListener: () => {},
    localStorage: { getItem: () => null, setItem: () => {} },
    getComputedStyle: () => ({ getPropertyValue: () => "" }),
  };

  g.document = fakeDoc;
  g.window = fakeWindow;
  g.self = fakeWindow;
  fakeDoc.defaultView = fakeWindow;
  g.Node = GraphFakeNode;
  g.HTMLElement = GraphFakeNode;
  g.SVGElement = GraphFakeNode;
  g.Element = GraphFakeNode;
  g.HTMLIFrameElement = GraphFakeIFrame;
  g.ResizeObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
  g.requestAnimationFrame = () => 1;
  g.cancelAnimationFrame = () => {};

  const container = fakeDoc.createElement("div");
  fakeDoc.body.appendChild(container);
  try {
    await fn(fakeDoc, container);
    await new Promise((resolve) => setTimeout(resolve, 15));
  } finally {
    for (const [key, val] of previous) {
      if (val === undefined) {
        delete g[key];
      } else {
        g[key] = val;
      }
    }
  }
}

function makeSimpleNode(
  id: string,
  wave: number,
  bundleId: number | null,
): LiveGraphNodeDto {
  return {
    id,
    label: `${id} (proto::exec)`,
    kind: "deposit",
    category: "action",
    chain: "base",
    protocol: "proto",
    wave,
    bundle_id: bundleId,
    stage: "TX",
    state: "ready",
    position_id: null,
    inputs: ["100 USDC"],
    outputs: [],
    span: {
      start_utf16: wave * 20,
      end_utf16: wave * 20 + 15,
      start_byte: wave * 20,
      end_byte: wave * 20 + 15,
      line: wave + 1,
      col: 1,
      end_line: wave + 1,
      end_col: 16,
      length: 15,
    },
    diagnostic_severity: null,
    diagnostic_count: 0,
  };
}

function makeSimpleGraph(
  nodes: readonly LiveGraphNodeDto[],
  edges: readonly LiveGraphEdgeDto[],
  bundleNodeIds: readonly string[],
): LiveGraphDto {
  return {
    mode: "solved",
    plan_id: "0xregression",
    async_strategy: "parallel_pre_async",
    chains: ["base"],
    nodes,
    edges,
    bundles:
      bundleNodeIds.length > 0
        ? [
            {
              bundle_id: 0,
              wave: 0,
              chain: "base",
              target: "multicall3",
              node_ids: bundleNodeIds,
              required_boundaries: [],
            },
          ]
        : [],
    boundaries: [],
    summary: {
      node_count: nodes.length,
      edge_count: edges.length,
      position_count: 0,
      action_count: nodes.length,
      wave_count: Math.max(1, ...nodes.map((n) => n.wave + 1)),
      bundle_count: bundleNodeIds.length > 0 ? 1 : 0,
      async_boundary_count: 0,
      chains: ["base"],
      pooled_reads: 0,
      coalesced_approvals: 0,
      netted_flows: 0,
      merged_swaps: 0,
      eliminated_bridges: 0,
    },
  };
}

const TEST_PREFS = {
  scheme: "light" as const,
  cvd: "off" as const,
  contrast: "standard" as const,
  density: "standard" as const,
  locale: "en-US" as const,
  baseCurrency: "USDC" as const,
};

test("List defers graph geometry and preserves mixed-cycle reading order across toggles and edits", async () => {
  await withFakeDom((doc, container) => {
    let bundleReads = 0;
    let labelReads = 0;
    const graph = makeSimpleGraph(
      ["B", "C", "A"].map((id) => makeSimpleNode(id, 0, 0)),
      ["AB", "BC", "CB"].map((id) => ({
        id, from: id[0]!, to: id[1]!, kind: "order", asset: null, amount_display: null,
        get label() {
          labelReads++;
          return id;
        },
      })),
      ["A", "B", "C"],
    );
    const observed = {
      ...graph,
      get bundles() {
        bundleReads++;
        return graph.bundles;
      },
    };
    const root = createRoot(container as unknown as Element);
    const render = (snapshot: LiveGraphDto) => flushSync(() => {
      root.render(
        <PreferencesProvider initial={TEST_PREFS}>
          <LiveDependencyGraph
            graph={snapshot}
            engineMode="wasm"
            activeNodeId="A"
            isStale={false}
            staleErrorLine={null}
            staleErrorCol={null}
            initialViewMode="list"
            onSelectNode={() => {}}
          />
        </PreferencesProvider>,
      );
    });
    const find = (id: string) => container.querySelector(`[data-testid="score-graph-${id}"]`);
    const toggle = (mode: "graph" | "list") => flushSync(() => {
      find(`view-${mode}`)!.dispatchEvent({ type: "click" });
    });

    try {
      render(observed);
      // Wave ranks put the cycle in C, B order, despite the incoming B, C, A sequence.
      flushSync(() => {
        find("node-A")!.dispatchEvent({ type: "keydown", key: "ArrowDown" });
      });
      assert.equal(doc.activeElement, find("node-C"));
      assert.equal(find("node-C")!.getAttribute("aria-current"), "true");
      assert.equal(bundleReads, 0);
      assert.equal(labelReads, 0);

      toggle("graph");
      assert.ok(bundleReads > 0 && labelReads > 0);
      assert.equal(find("node-C")!.tabIndex, 0);
      assert.equal(find("bundle-0")!.getAttribute("data-selected"), "true");
      const firstReads = bundleReads;
      toggle("list");
      toggle("graph");
      assert.equal(bundleReads, firstReads, "unchanged graph should reuse its geometry");

      toggle("list");
      render(makeSimpleGraph([makeSimpleNode("A", 0, null)], [], []));
      assert.equal(find("node-A")!.tabIndex, 0);
      toggle("graph");
      assert.equal(find("node-C"), null);
      assert.equal(find("bundle-0"), null);
      assert.equal(find("node-A")!.getAttribute("aria-current"), "true");
    } finally {
      flushSync(() => root.unmount());
    }
  });
});

test("Graph and List keep line badges and navigation on the last committed source", async () => {
  await withFakeDom(async (doc, container) => {
    // The visual order A, B is the reverse of the source array.
    const b = makeSimpleNode("B", 1, null);
    const a = makeSimpleNode("A", 0, null);
    const original = makeSimpleGraph([b, a], [], []);
    const shifted = {
      ...b,
      span: {
        ...b.span!, start_utf16: 25, end_utf16: 40, start_byte: 27, end_byte: 42,
        line: 7, end_line: 7, col: 4,
      },
    };
    const edited = makeSimpleGraph([shifted, a], [], []);
    const calls: LiveGraphNodeDto[] = [];
    const suspended = Promise.withResolvers<void>();
    const blocker = new Promise<void>(() => {});
    function Suspend(): never {
      suspended.resolve();
      throw blocker;
    }
    const root = createRoot(container as unknown as Element);
    const render = (graph: LiveGraphDto, pending = false) => root.render(
      <PreferencesProvider initial={TEST_PREFS}>
        <React.Suspense fallback={null}>
          <LiveDependencyGraph
            graph={graph}
            engineMode="wasm"
            activeNodeId={pending ? "B" : "A"}
            isStale={false}
            staleErrorLine={null}
            staleErrorCol={null}
            onSelectNode={graph === edited ? (node) => calls.push(node) : () => calls.push(b)}
          />
          {pending && <Suspend />}
        </React.Suspense>
      </PreferencesProvider>,
    );
    const find = (id: string) => container.querySelector(`[data-testid="score-graph-${id}"]`)!;
    const click = (id: string) => flushSync(() => { find(id).dispatchEvent({ type: "click" }); });

    try {
      flushSync(() => render(original));
      flushSync(() => { find("node-A").dispatchEvent({ type: "keydown", key: "End" }); });
      const button = find("node-B");
      assert.match(button.textContent, /L2/);
      flushSync(() => render(edited));
      assert.equal(find("node-B"), button);
      assert.match(button.textContent, /L7/);
      assert.match(find("node-A").textContent, /L1/);
      assert.equal(doc.activeElement, button);
      assert.equal(button.tabIndex, 0);
      assert.equal(button.getAttribute("aria-current"), "true");
      click("node-B");
      assert.equal(calls[0], shifted);

      React.startTransition(() => render(original, true));
      await suspended.promise;
      assert.match(button.textContent, /L7/);
      click("node-B");
      assert.equal(calls[1], shifted, "pending renders must not publish handlers or spans");
      assert.equal(button.tabIndex, 0);
      flushSync(() => render(edited));
      click("view-list");
      click("node-B");
      assert.equal(calls[2], shifted);
      click("view-graph");
      assert.match(find("node-B").textContent, /L7/, "restore badges after List unmounts Graph");
      flushSync(() => render(original));
      assert.match(find("node-B").textContent, /L2/, "undo to the original layout object");
      flushSync(() => render(edited));
      assert.match(find("node-B").textContent, /L7/);
      // React can reuse the button with its original line prop after an imperative update.
      const relabeled = { ...b, inputs: ["200 USDC"] };
      flushSync(() => render(makeSimpleGraph([relabeled, a], [], [])));
      assert.match(find("node-B").textContent, /L2/);
      assert.match(find("node-B").textContent, /200 USDC/);
    } finally {
      flushSync(() => root.unmount());
    }
  });
});

test("LiveDependencyGraph invalidates local selection after external activeNodeId transitions (A -> local B -> caret B -> caret A)", async () => {
  await withFakeDom((_doc, container) => {
    const graph = makeSimpleGraph(
      [makeSimpleNode("A", 0, 0), makeSimpleNode("B", 1, 0), makeSimpleNode("C", 2, null)],
      [
        { id: "e_ab", from: "A", to: "B", kind: "asset_flow", label: "USDC", asset: "USDC", amount_display: null },
        { id: "e_bc", from: "B", to: "C", kind: "asset_flow", label: "USDC", asset: "USDC", amount_display: null },
      ],
      ["A", "B"],
    );

    const uncaught: unknown[] = [];
    const root = createRoot(container as unknown as Element, {
      onUncaughtError: (err) => uncaught.push(err),
    });
    const selectedCallbackIds: string[] = [];

    const renderWith = (activeNodeId: string | null) => {
      flushSync(() => {
        root.render(
          React.createElement(PreferencesProvider, {
            initial: TEST_PREFS,
            children: React.createElement(LiveDependencyGraph, {
              graph,
              engineMode: "wasm",
              activeNodeId,
              isStale: false,
              staleErrorLine: null,
              staleErrorCol: null,
              initialViewMode: "graph",
              onSelectNode: (node) => {
                selectedCallbackIds.push(node.id);
              },
            }),
          }),
        );
      });
    };

    try {
      // 1. Caret starts on A
      renderWith("A");
      const btnA = container.querySelector('[data-testid="score-graph-node-A"]')!;
      const btnB = container.querySelector('[data-testid="score-graph-node-B"]')!;
      const btnC = container.querySelector('[data-testid="score-graph-node-C"]')!;
      assert.equal(btnA.getAttribute("data-relation"), "selected");
      assert.equal(btnA.getAttribute("aria-current"), "true");
      assert.equal(btnA.tabIndex, 0);
      assert.equal(btnB.getAttribute("data-relation"), "outbound");
      assert.equal(btnB.getAttribute("aria-current"), null);
      assert.equal(btnB.tabIndex, -1);

      // 2. User clicks B in the graph while external activeNodeId is still A
      flushSync(() => {
        btnB.dispatchEvent({ type: "click", bubbles: true });
      });
      assert.deepEqual(selectedCallbackIds, ["B"]);
      assert.equal(btnB.getAttribute("data-relation"), "selected");
      assert.equal(btnB.getAttribute("aria-current"), "true");
      assert.equal(btnB.tabIndex, 0);
      assert.equal(btnA.getAttribute("data-relation"), "inbound");
      assert.equal(btnA.getAttribute("aria-current"), null);
      assert.equal(btnA.tabIndex, -1);

      // 3. Editor caret transitions to B
      renderWith("B");
      assert.equal(btnB.getAttribute("data-relation"), "selected");
      assert.equal(btnB.getAttribute("aria-current"), "true");
      assert.equal(btnB.tabIndex, 0);
      assert.equal(btnA.getAttribute("data-relation"), "inbound");

      // 4. Editor caret returns from B back to A — stale local B MUST NOT resurrect!
      renderWith("A");
      assert.equal(btnA.getAttribute("data-relation"), "selected");
      assert.equal(btnA.getAttribute("aria-current"), "true");
      assert.equal(btnA.tabIndex, 0);
      assert.equal(btnB.getAttribute("data-relation"), "outbound");
      assert.equal(btnB.getAttribute("aria-current"), null);
      assert.equal(btnB.tabIndex, -1);
      assert.equal(btnC.getAttribute("data-relation"), "outbound");
      assert.equal(btnC.tabIndex, -1);

      // 5. Keyboard roving override (ArrowRight from A -> B), then external caret moves A -> C -> A
      flushSync(() => {
        btnA.dispatchEvent({ type: "keydown", key: "ArrowRight", bubbles: true });
      });
      assert.equal(btnB.getAttribute("data-relation"), "selected");
      assert.equal(btnB.tabIndex, 0);
      assert.equal(btnA.getAttribute("data-relation"), "inbound");
      assert.equal(btnA.tabIndex, -1);

      renderWith("C");
      assert.equal(btnC.getAttribute("data-relation"), "selected");
      assert.equal(btnC.getAttribute("aria-current"), "true");
      assert.equal(btnC.tabIndex, 0);
      assert.equal(btnB.getAttribute("data-relation"), "inbound");
      assert.equal(btnB.getAttribute("aria-current"), null);
      assert.equal(btnB.tabIndex, -1);

      renderWith("A");
      assert.equal(btnA.getAttribute("data-relation"), "selected");
      assert.equal(btnA.getAttribute("aria-current"), "true");
      assert.equal(btnA.tabIndex, 0);
      assert.equal(btnB.getAttribute("data-relation"), "outbound");
      assert.equal(btnB.getAttribute("aria-current"), null);
      assert.equal(btnB.tabIndex, -1);
      assert.equal(uncaught.length, 0, `unexpected React error: ${String(uncaught[0])}`);
    } finally {
      flushSync(() => {
        root.unmount();
      });
    }
  });
});

test("LiveDependencyGraph resynchronizes reused DOM nodes, edges, and bundles when layout changes after imperative selection", async () => {
  await withFakeDom((_doc, container) => {
    const graphInitial = makeSimpleGraph(
      [makeSimpleNode("A", 0, 0), makeSimpleNode("B", 1, 0), makeSimpleNode("C", 1, 0)],
      [
        { id: "e_ab", from: "A", to: "B", kind: "asset_flow", label: "USDC", asset: "USDC", amount_display: null },
        { id: "e_ac", from: "A", to: "C", kind: "order", label: null, asset: null, amount_display: null },
      ],
      ["A", "B", "C"],
    );

    // Refresh deleting B, keeping A, C, edge e_ac, and bundle 0
    const graphWithoutB = makeSimpleGraph(
      [makeSimpleNode("A", 0, 0), makeSimpleNode("C", 1, 0)],
      [
        { id: "e_ac", from: "A", to: "C", kind: "order", label: null, asset: null, amount_display: null },
      ],
      ["A", "C"],
    );

    // Second refresh adding D while deselecting C (tests surviving selected node + edge + bundle reset)
    const graphWithD = makeSimpleGraph(
      [makeSimpleNode("A", 0, 0), makeSimpleNode("C", 1, 0), makeSimpleNode("D", 2, null)],
      [
        { id: "e_ac", from: "A", to: "C", kind: "order", label: null, asset: null, amount_display: null },
      ],
      ["A", "C"],
    );

    const uncaught: unknown[] = [];
    const root = createRoot(container as unknown as Element, {
      onUncaughtError: (err) => uncaught.push(err),
    });

    const renderWith = (graph: LiveGraphDto, activeNodeId: string | null) => {
      flushSync(() => {
        root.render(
          React.createElement(PreferencesProvider, {
            initial: TEST_PREFS,
            children: React.createElement(LiveDependencyGraph, {
              graph,
              engineMode: "wasm",
              activeNodeId,
              isStale: false,
              staleErrorLine: null,
              staleErrorCol: null,
              initialViewMode: "graph",
              onSelectNode: () => {},
            }),
          }),
        );
      });
    };

    try {
      // 1. Mount with no selection: React fiber props record A/B/C="remote", bundle0="false", e_ac="context"
      renderWith(graphInitial, null);
      const btnA = container.querySelector('[data-testid="score-graph-node-A"]')!;
      const btnB = container.querySelector('[data-testid="score-graph-node-B"]')!;
      const btnC = container.querySelector('[data-testid="score-graph-node-C"]')!;
      const bundle0 = container.querySelector('[data-testid="score-graph-bundle-0"]')!;
      const edgeAC = container.querySelector('[data-edge-kind="order"]')!;

      assert.equal(btnA.getAttribute("data-relation"), "remote");
      assert.equal(btnA.tabIndex, 0);
      assert.equal(btnB.getAttribute("data-relation"), "remote");
      assert.equal(bundle0.getAttribute("data-selected"), "false");
      assert.equal(edgeAC.getAttribute("data-relation"), "context");

      // 2. Click B: imperatively marks A="inbound" (tabIndex=-1), B="selected" (aria-current="true", tabIndex=0), bundle0="true"
      flushSync(() => {
        btnB.dispatchEvent({ type: "click", bubbles: true });
      });
      assert.equal(btnA.getAttribute("data-relation"), "inbound");
      assert.equal(btnA.tabIndex, -1);
      assert.equal(btnB.getAttribute("data-relation"), "selected");
      assert.equal(btnB.getAttribute("aria-current"), "true");
      assert.equal(btnB.tabIndex, 0);
      assert.equal(bundle0.getAttribute("data-selected"), "true");

      // 3. Refresh graph deleting B (activeNodeId stays null): React reuses A and bundle0 with
      //    unchanged React props ("remote"/"false"), so imperative DOM must be actively resynced!
      renderWith(graphWithoutB, null);
      assert.equal(
        container.querySelector('[data-testid="score-graph-node-A"]'),
        btnA,
        "expected React to reuse keyed button DOM node for A",
      );
      assert.equal(
        container.querySelector('[data-testid="score-graph-bundle-0"]'),
        bundle0,
        "expected React to reuse keyed bundle DOM node for bundle 0",
      );
      assert.equal(btnA.getAttribute("data-relation"), "remote");
      assert.equal(btnA.getAttribute("aria-current"), null);
      assert.equal(btnA.tabIndex, 0);
      assert.equal(btnC.getAttribute("data-relation"), "remote");
      assert.equal(btnC.getAttribute("aria-current"), null);
      assert.equal(btnC.tabIndex, -1);
      assert.equal(bundle0.getAttribute("data-selected"), "false");

      // 4. Select C externally (imperatively marks A="inbound", C="selected"+aria-current, e_ac="inbound", bundle0="true"),
      //    then refresh graph with activeNodeId=null and verify ALL reused elements reset cleanly.
      renderWith(graphWithoutB, "C");
      assert.equal(btnA.getAttribute("data-relation"), "inbound");
      assert.equal(btnA.tabIndex, -1);
      assert.equal(btnC.getAttribute("data-relation"), "selected");
      assert.equal(btnC.getAttribute("aria-current"), "true");
      assert.equal(btnC.tabIndex, 0);
      assert.equal(edgeAC.getAttribute("data-relation"), "inbound");
      assert.equal(bundle0.getAttribute("data-selected"), "true");

      renderWith(graphWithD, null);
      assert.equal(container.querySelector('[data-testid="score-graph-node-C"]'), btnC);
      assert.equal(container.querySelector('[data-edge-kind="order"]'), edgeAC);
      assert.equal(btnA.getAttribute("data-relation"), "remote");
      assert.equal(btnA.getAttribute("aria-current"), null);
      assert.equal(btnA.tabIndex, 0);
      assert.equal(btnC.getAttribute("data-relation"), "remote");
      assert.equal(btnC.getAttribute("aria-current"), null);
      assert.equal(btnC.tabIndex, -1);
      assert.equal(edgeAC.getAttribute("data-relation"), "context");
      assert.equal(bundle0.getAttribute("data-selected"), "false");
      assert.equal(uncaught.length, 0, `unexpected React error: ${String(uncaught[0])}`);
    } finally {
      flushSync(() => {
        root.unmount();
      });
    }
  });
});
