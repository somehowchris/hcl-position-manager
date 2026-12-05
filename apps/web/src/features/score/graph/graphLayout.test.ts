import assert from "node:assert/strict";
import test from "node:test";
import type { HclAnalyzeResponse, LiveGraphDto } from "../lsp/types";
import {
  computeGraphLayout,
  computeNodeRelations,
  findActiveNodeForCursor,
  resolveDisplayGraph,
} from "./graphLayout";

const MULTI_CHAIN_GRAPH: LiveGraphDto = {
  mode: "solved",
  plan_id: "0x1234",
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
        start_utf16: 10,
        end_utf16: 90,
        start_byte: 10,
        end_byte: 90,
        line: 2,
        col: 1,
        end_line: 6,
        end_col: 2,
        length: 80,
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
      state: "ready",
      position_id: null,
      inputs: ["1.0 WETH"],
      outputs: [],
      span: {
        start_utf16: 100,
        end_utf16: 180,
        start_byte: 100,
        end_byte: 180,
        line: 8,
        col: 1,
        end_line: 12,
        end_col: 2,
        length: 80,
      },
      diagnostic_severity: null,
      diagnostic_count: 0,
    },
    {
      id: "dag:1",
      label: "bridge_to_arb",
      kind: "bridge",
      category: "bridge",
      chain: "base",
      protocol: "stargate",
      wave: 0,
      bundle_id: 0,
      stage: "TX",
      state: "ready",
      position_id: null,
      inputs: ["1.0 WETH"],
      outputs: [],
      span: {
        start_utf16: 190,
        end_utf16: 260,
        start_byte: 190,
        end_byte: 260,
        line: 14,
        col: 1,
        end_line: 18,
        end_col: 2,
        length: 70,
      },
      diagnostic_severity: null,
      diagnostic_count: 0,
    },
    {
      id: "dag:2",
      label: "arb_supply",
      kind: "deposit",
      category: "action",
      chain: "arbitrum",
      protocol: "aave_v3",
      wave: 1,
      bundle_id: 1,
      stage: "TX",
      state: "ready",
      position_id: null,
      inputs: ["1.0 WETH"],
      outputs: [],
      span: {
        start_utf16: 270,
        end_utf16: 340,
        start_byte: 270,
        end_byte: 340,
        line: 20,
        col: 1,
        end_line: 24,
        end_col: 2,
        length: 70,
      },
      diagnostic_severity: "warning",
      diagnostic_count: 1,
    },
  ],
  edges: [
    { id: "e0", from: "pos:eth_root", to: "dag:0", kind: "asset_flow", label: "1.0 ETH", asset: "ETH", amount_display: "1.0" },
    { id: "e1", from: "dag:0", to: "dag:1", kind: "data_flow", label: "1.0 WETH", asset: "WETH", amount_display: "1.0" },
    { id: "e2", from: "dag:1", to: "dag:2", kind: "async_bridge", label: "stargate", asset: "WETH", amount_display: "1.0" },
  ],
  bundles: [
    { bundle_id: 0, wave: 0, chain: "base", target: "multicall3", node_ids: ["dag:0", "dag:1"], required_boundaries: [] },
    { bundle_id: 1, wave: 1, chain: "arbitrum", target: "weiroll", node_ids: ["dag:2"], required_boundaries: [0] },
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
    node_count: 4,
    edge_count: 3,
    position_count: 1,
    action_count: 3,
    wave_count: 2,
    bundle_count: 2,
    async_boundary_count: 1,
    chains: ["base", "arbitrum"],
    pooled_reads: 0,
    coalesced_approvals: 1,
    netted_flows: 0,
    merged_swaps: 0,
    eliminated_bridges: 0,
  },
};

test("computeGraphLayout creates deterministic chain swimlanes, wave columns, bundle brackets, and cross-lane bridges", () => {
  const layout = computeGraphLayout(MULTI_CHAIN_GRAPH);

  assert.equal(layout.lanes.length, 2);
  assert.equal(layout.lanes[0]?.chain, "base");
  assert.equal(layout.lanes[1]?.chain, "arbitrum");
  assert.ok((layout.lanes[1]?.y ?? 0) > (layout.lanes[0]?.y ?? 0));

  assert.equal(layout.waves.length, 2);
  assert.equal(layout.waves[0]?.wave, 0);
  assert.equal(layout.waves[1]?.wave, 1);
  assert.ok((layout.waves[1]?.x ?? 0) > (layout.waves[0]?.x ?? 0));

  // Within wave 0, topological rank places eth_root < wrap_eth < bridge_to_arb left-to-right
  const nRoot = layout.nodes.find((n) => n.node.id === "pos:eth_root");
  const nWrap = layout.nodes.find((n) => n.node.id === "dag:0");
  const nBridge = layout.nodes.find((n) => n.node.id === "dag:1");
  const nArb = layout.nodes.find((n) => n.node.id === "dag:2");
  assert.ok(nRoot && nWrap && nBridge && nArb);
  assert.ok(nRoot.x < nWrap.x);
  assert.ok(nWrap.x < nBridge.x);
  assert.ok(nBridge.x < nArb.x);
  assert.ok(nArb.y > nBridge.y);

  // Atomic bundles enclose their member nodes
  assert.equal(layout.bundles.length, 2);
  const b0 = layout.bundles.find((b) => b.bundle.bundle_id === 0);
  assert.ok(b0);
  assert.ok(b0.x < nWrap.x);
  assert.ok(b0.x + b0.width > nBridge.x + nBridge.width);

  // Async boundary sits between Wave 0 and Wave 1
  assert.equal(layout.boundaries.length, 1);
  const bnd = layout.boundaries[0];
  assert.ok(bnd);
  assert.ok(bnd.x > (layout.waves[0]?.x ?? 0));
  assert.ok(bnd.x < (layout.waves[1]?.x ?? 0));

  // Cross-lane async bridge edge uses orthogonal drop
  const bridgeEdge = layout.edges.find((e) => e.edge.kind === "async_bridge");
  assert.ok(bridgeEdge?.crossLane);
  assert.ok(bridgeEdge.path.includes("Q "));
});

test("computeNodeRelations traces upstream inbound and downstream outbound chains accurately", () => {
  const rel = computeNodeRelations(MULTI_CHAIN_GRAPH, "dag:0");
  assert.equal(rel.nodeRelations.get("dag:0"), "selected");
  assert.equal(rel.nodeRelations.get("pos:eth_root"), "inbound");
  assert.equal(rel.nodeRelations.get("dag:1"), "outbound");
  assert.equal(rel.nodeRelations.get("dag:2"), "outbound");
  assert.equal(rel.edgeRelations.get("e0"), "inbound");
  assert.equal(rel.edgeRelations.get("e1"), "outbound");
  assert.equal(rel.edgeRelations.get("e2"), "outbound");
});

test("findActiveNodeForCursor and resolveDisplayGraph retain last-valid-graph on mid-keystroke syntax error", () => {
  assert.equal(findActiveNodeForCursor(MULTI_CHAIN_GRAPH, 125), "dag:0");
  assert.equal(findActiveNodeForCursor(MULTI_CHAIN_GRAPH, 999), null);

  const errorAnalysis: HclAnalyzeResponse = {
    schema_version: "1.0.0",
    version: 5,
    ok: false,
    program_id: null,
    schema_generation: "v1",
    diagnostics: [
      {
        id: "E0001:14:5:0",
        code: "E0001",
        hpm_code: "HPM-E0001",
        severity: "error",
        span: {
          start_utf16: 200,
          end_utf16: 205,
          start_byte: 200,
          end_byte: 205,
          line: 14,
          col: 5,
          end_line: 14,
          end_col: 10,
          length: 5,
        },
        message: "Unclosed brace",
        help: null,
        quick_fixes: [],
      },
    ],
    graph: {
      ...MULTI_CHAIN_GRAPH,
      mode: "empty",
      nodes: [],
      edges: [],
      bundles: [],
      boundaries: [],
    },
    active_node_id: null,
  };

  const resolved = resolveDisplayGraph(errorAnalysis, MULTI_CHAIN_GRAPH);
  assert.equal(resolved.isStale, true);
  assert.equal(resolved.displayGraph, MULTI_CHAIN_GRAPH);
  assert.equal(resolved.staleErrorLine, 14);
  assert.equal(resolved.staleErrorCol, 5);
});

test("computeGraphLayout gives stacked bundles vertical clearance, widens boundary corridor, and routes skip-node edges via lower bypass", () => {
  const stackedGraph: LiveGraphDto = {
    mode: "solved",
    plan_id: "0xstacked",
    async_strategy: "sequential_source_first",
    chains: ["mainnet", "base"],
    nodes: [
      {
        id: "pos:eth_usdc",
        label: "eth_usdc",
        kind: "position",
        category: "position",
        chain: "mainnet",
        protocol: null,
        wave: 0,
        bundle_id: null,
        stage: "CONST",
        state: "ready",
        position_id: "eth_usdc",
        inputs: [],
        outputs: ["usdc_eth"],
        span: null,
        diagnostic_severity: null,
        diagnostic_count: 0,
      },
      {
        id: "dag:bridge",
        label: "bridge.bridge_usdc_to_base",
        kind: "bridge",
        category: "bridge",
        chain: "mainnet",
        protocol: "across_v3",
        wave: 0,
        bundle_id: 0,
        stage: "TX",
        state: "ready",
        position_id: null,
        inputs: ["500 USDC"],
        outputs: [],
        span: null,
        diagnostic_severity: null,
        diagnostic_count: 0,
      },
      {
        id: "dag:swap",
        label: "swap.swap_on_base",
        kind: "swap",
        category: "action",
        chain: "base",
        protocol: "uniswap_v3",
        wave: 1,
        bundle_id: 1,
        stage: "TX",
        state: "ready",
        position_id: null,
        inputs: ["500 USDC"],
        outputs: [],
        span: null,
        diagnostic_severity: null,
        diagnostic_count: 0,
      },
    ],
    edges: [
      { id: "e_bridge", from: "dag:bridge", to: "dag:swap", kind: "async_bridge", label: "across_v3", asset: "USDC", amount_display: "500" },
    ],
    bundles: [
      { bundle_id: 0, wave: 0, chain: "mainnet", target: "multicall3", node_ids: ["dag:bridge"], required_boundaries: [] },
      { bundle_id: 1, wave: 1, chain: "base", target: "multicall3", node_ids: ["dag:swap"], required_boundaries: [0] },
    ],
    boundaries: [
      {
        boundary_id: 0,
        from_wave: 0,
        to_wave: 1,
        source_chain: "mainnet",
        dest_chain: "base",
        bridge_protocol: "across_v3",
        source_bundle_id: 0,
        dependent_bundle_ids: [1],
        eta_p50_secs: 45,
        eta_p95_secs: 180,
      },
    ],
    summary: {
      node_count: 3,
      edge_count: 1,
      position_count: 1,
      action_count: 2,
      wave_count: 2,
      bundle_count: 2,
      async_boundary_count: 1,
      chains: ["mainnet", "base"],
      pooled_reads: 0,
      coalesced_approvals: 0,
      netted_flows: 0,
      merged_swaps: 0,
      eliminated_bridges: 0,
    },
  };

  const stackedLayout = computeGraphLayout(stackedGraph);
  const topPos = stackedLayout.nodes.find((n) => n.node.id === "pos:eth_usdc");
  const b0 = stackedLayout.bundles.find((b) => b.bundle.bundle_id === 0);
  const bnd = stackedLayout.boundaries[0];
  const wave0MaxX = Math.max(...stackedLayout.nodes.filter((n) => n.wave === 0).map((n) => n.x + n.width));
  const wave1MinX = Math.min(...stackedLayout.nodes.filter((n) => n.wave === 1).map((n) => n.x));

  assert.ok(topPos && b0 && bnd);
  // Bundle caption top (`b0.y`) has >= 12px clearance below the stacked node above (`topPos.y + topPos.height`)
  assert.ok(b0.y >= topPos.y + topPos.height + 12, `expected bundle y (${b0.y}) clear of above node bottom (${topPos.y + topPos.height})`);
  // Inter-wave boundary corridor leaves >= 70px clearance on both left and right of boundary center x
  assert.ok(bnd.x - wave0MaxX >= 70, `expected boundary left clearance >= 70px, got ${bnd.x - wave0MaxX}`);
  assert.ok(wave1MinX - bnd.x >= 70, `expected boundary right clearance >= 70px, got ${wave1MinX - bnd.x}`);

  // Same-row skip-node edge (`eth_root` -> `weth_pos` skipping over `wrap_eth`) routes cleanly below middle node
  const skipGraph: LiveGraphDto = {
    ...MULTI_CHAIN_GRAPH,
    chains: ["base"],
    nodes: [
      { ...MULTI_CHAIN_GRAPH.nodes[0]!, id: "pos:eth_root", chain: "base", wave: 0, bundle_id: null },
      { ...MULTI_CHAIN_GRAPH.nodes[1]!, id: "dag:wrap", chain: "base", wave: 0, bundle_id: 0 },
      { ...MULTI_CHAIN_GRAPH.nodes[0]!, id: "pos:weth_pos", label: "weth_pos", chain: "base", wave: 0, bundle_id: null },
    ],
    edges: [
      { id: "e_in", from: "pos:eth_root", to: "dag:wrap", kind: "asset_flow", label: "1.0 ETH", asset: "ETH", amount_display: "1.0" },
      { id: "e_out", from: "dag:wrap", to: "pos:weth_pos", kind: "asset_flow", label: "weth_base", asset: "WETH", amount_display: null },
      { id: "e_parent", from: "pos:eth_root", to: "pos:weth_pos", kind: "position_parent", label: "parent", asset: null, amount_display: null },
    ],
    bundles: [{ bundle_id: 0, wave: 0, chain: "base", target: "multicall3", node_ids: ["dag:wrap"], required_boundaries: [] }],
    boundaries: [],
  };

  const skipLayout = computeGraphLayout(skipGraph);
  const midNode = skipLayout.nodes.find((n) => n.node.id === "dag:wrap");
  const parentEdge = skipLayout.edges.find((e) => e.edge.id === "e_parent");
  assert.ok(midNode && parentEdge);
  // Orthogonal bypass drops below midNode bottom + bundle bottom tick
  assert.ok(parentEdge.path.includes("Q "), "expected rounded orthogonal bypass path for skip-node edge");
  assert.ok(parentEdge.labelY > midNode.y + midNode.height + 10, "expected bypass label cleanly below middle node");
});
