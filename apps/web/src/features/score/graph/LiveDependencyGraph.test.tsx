import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { PreferencesProvider } from "@/components/providers/PreferencesProvider";
import type { AppLocale } from "@/lib/format/amount";
import type { LiveGraphDto } from "../lsp/types";
import { LiveDependencyGraph, splitNodeLabel } from "./LiveDependencyGraph";

const SAMPLE_GRAPH: LiveGraphDto = {
  mode: "solved",
  plan_id: "0xabc",
  async_strategy: "parallel_pre_async",
  chains: ["base", "arbitrum"],
  nodes: [
    {
      id: "pos:eth_root",
      label: "eth_root",
      kind: "position",
      category: "position",
      chain: "base",
      protocol: null,
      wave: 0,
      bundle_id: null,
      stage: "CONST",
      state: "ready",
      position_id: "eth_root",
      inputs: [],
      outputs: ["eth_base"],
      span: {
        start_utf16: 0,
        end_utf16: 40,
        start_byte: 0,
        end_byte: 40,
        line: 5,
        col: 1,
        end_line: 8,
        end_col: 2,
        length: 40,
      },
      diagnostic_severity: null,
      diagnostic_count: 0,
    },
    {
      id: "dag:0",
      label: "wrap_eth",
      kind: "deposit",
      category: "action",
      chain: "base",
      protocol: "weth",
      wave: 0,
      bundle_id: 0,
      stage: "TX",
      state: "failed",
      position_id: null,
      inputs: ["1.0 WETH"],
      outputs: [],
      span: {
        start_utf16: 45,
        end_utf16: 90,
        start_byte: 45,
        end_byte: 90,
        line: 10,
        col: 1,
        end_line: 14,
        end_col: 2,
        length: 45,
      },
      diagnostic_severity: "error",
      diagnostic_count: 2,
    },
    {
      id: "dag:1",
      label: "arb_guard",
      kind: "assert",
      category: "assert",
      chain: "arbitrum",
      protocol: "aave_v3",
      wave: 1,
      bundle_id: 1,
      stage: "RCPT",
      state: "ready",
      position_id: null,
      inputs: [],
      outputs: [],
      span: null,
      diagnostic_severity: null,
      diagnostic_count: 0,
    },
  ],
  edges: [
    { id: "e0", from: "pos:eth_root", to: "dag:0", kind: "position_parent", label: "parent", asset: null, amount_display: null },
    { id: "e1", from: "dag:0", to: "dag:1", kind: "async_bridge", label: "stargate", asset: "WETH", amount_display: "1.0" },
  ],
  bundles: [
    { bundle_id: 0, wave: 0, chain: "base", target: "multicall3", node_ids: ["dag:0"], required_boundaries: [] },
  ],
  boundaries: [
    {
      boundary_id: 0,
      from_wave: 0,
      to_wave: 1,
      source_chain: "base",
      dest_chain: "arbitrum",
      bridge_protocol: "stargate",
      source_bundle_id: 0,
      dependent_bundle_ids: [1],
      eta_p50_secs: 45,
      eta_p95_secs: 180,
    },
  ],
  summary: {
    node_count: 3,
    edge_count: 2,
    position_count: 1,
    action_count: 2,
    wave_count: 2,
    bundle_count: 1,
    async_boundary_count: 1,
    chains: ["base", "arbitrum"],
    pooled_reads: 0,
    coalesced_approvals: 0,
    netted_flows: 0,
    merged_swaps: 0,
    eliminated_bridges: 0,
  },
};

function renderGraphHtml(
  opts: {
    locale?: AppLocale;
    isStale?: boolean;
    staleErrorLine?: number | null;
    initialViewMode?: "graph" | "list";
  } = {},
): string {
  return renderToStaticMarkup(
    React.createElement(PreferencesProvider, {
      initial: {
        scheme: "light",
        cvd: "plus",
        contrast: "standard",
        density: "standard",
        locale: opts.locale ?? "en-US",
        baseCurrency: "USDC",
      },
      children: React.createElement(LiveDependencyGraph, {
        graph: SAMPLE_GRAPH,
        engineMode: "wasm",
        activeNodeId: "dag:0",
        isStale: opts.isStale ?? false,
        staleErrorLine: opts.staleErrorLine ?? null,
        staleErrorCol: 4,
        initialViewMode: opts.initialViewMode ?? "graph",
        onSelectNode: () => {},
        onJumpToError: () => {},
      }),
    }),
  );
}

test("LiveDependencyGraph SSR renders single-tablist-safe ARIA group, CVD+ distinct edges, bundles, boundaries, and error badges", () => {
  const html = renderGraphHtml();

  // Never renders a second role="tablist" (score-continuity contract)
  assert.equal(html.includes('role="tablist"'), false);
  assert.ok(html.includes('role="group"'));
  assert.ok(html.includes('aria-pressed="true"'));

  // Swimlanes, wave headers, bundle corner-tick group, and async bridge boundary checkpoint
  assert.ok(html.includes('data-testid="score-graph-lane-base"'));
  assert.ok(html.includes('data-testid="score-graph-lane-arbitrum"'));
  assert.ok(html.includes('data-testid="score-graph-wave-0"'));
  assert.ok(html.includes('data-testid="score-graph-wave-1"'));
  assert.ok(html.includes('data-testid="score-graph-bundle-0"'));
  assert.ok(html.includes("B0 · multicall3"));
  assert.ok(html.includes('data-testid="score-graph-boundary-0"'));
  assert.ok(html.includes("stargate ~45s"));

  // Distinct edge kinds & error badge
  assert.ok(html.includes('data-edge-kind="position_parent"'));
  assert.ok(html.includes('data-edge-kind="async_bridge"'));
  assert.ok(html.includes('data-relation="selected"'));
  assert.ok(html.includes("2 err"));

  // Roving tabindex: exactly one node has tabindex="0" and others have tabindex="-1"
  const zeroTabs = html.match(/data-testid="score-graph-node-[^"]+"[^>]*tabindex="0"/g) ?? [];
  assert.equal(zeroTabs.length, 1);
});

test("LiveDependencyGraph SSR renders dimmed last-valid-graph banner and Swiss-German de-CH copy", () => {
  const html = renderGraphHtml({ locale: "de-CH", isStale: true, staleErrorLine: 19 });
  assert.ok(html.includes('data-stale-graph="true"'));
  assert.ok(html.includes('data-testid="score-graph-stale-banner"'));
  assert.ok(html.includes("Live-Abhängigkeitsgraph"));
  assert.ok(html.includes("Gelöster DAG"));
  assert.ok(html.includes("Zum Fehler springen"));
  assert.ok(html.includes("Letzter gültiger Graph"));
  assert.ok(html.includes("2 Fehl."));
});

test("LiveDependencyGraph SSR list mode renders accessible mobile compact list with roving tabindex", () => {
  const html = renderGraphHtml({ initialViewMode: "list" });
  assert.ok(html.includes('data-testid="score-graph-list"'));
  assert.ok(html.includes("eth_root"));
  assert.ok(html.includes("wrap_eth"));
  assert.ok(html.includes("arb_guard"));
  // Zero bare middle-dot separator spans inside header metadata (prevents mobile 390px orphan trailing dot)
  const metaMatch = /<span class="score-graph-meta[^"]*">([\s\S]*?)<\/span><\/div>/.exec(html);
  assert.ok(metaMatch && metaMatch[1]);
  assert.equal(metaMatch[1].includes(">·<"), false);
});

test("splitNodeLabel separates action name and contract::method cleanly, and ready OP nodes use neutral atomic-bundle/queued glyph", () => {
  assert.deepEqual(splitNodeLabel("wrap_eth_deposit_weth (weth_base::deposit)"), {
    title: "wrap_eth_deposit_weth",
    callDetail: "weth_base::deposit",
  });
  assert.deepEqual(splitNodeLabel("eth_root"), {
    title: "eth_root",
    callDetail: null,
  });

  const readyActionGraph: LiveGraphDto = {
    ...SAMPLE_GRAPH,
    nodes: [
      {
        ...SAMPLE_GRAPH.nodes[1]!,
        id: "dag:ready_op",
        label: "wrap_eth_deposit_weth (weth_base::deposit)",
        state: "ready",
        diagnostic_severity: null,
        diagnostic_count: 0,
      },
    ],
    edges: [],
    bundles: [{ bundle_id: 0, wave: 0, chain: "base", target: "multicall3", node_ids: ["dag:ready_op"], required_boundaries: [] }],
    boundaries: [],
  };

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
        graph: readyActionGraph,
        engineMode: "wasm",
        activeNodeId: null,
        isStale: false,
        staleErrorLine: null,
        staleErrorCol: null,
        initialViewMode: "graph",
        onSelectNode: () => {},
      }),
    }),
  );

  // Ready OP node never uses red/alarming "simulated" glyph before simulation runs
  assert.equal(html.includes('data-shape="simulated"'), false);
  assert.ok(html.includes('data-shape="atomic-bundle"'));
  // Title and contract::method subtitle are separated cleanly
  assert.ok(html.includes(">wrap_eth_deposit_weth<"));
  assert.ok(html.includes("weth_base::deposit · 1.0 WETH"));
});
