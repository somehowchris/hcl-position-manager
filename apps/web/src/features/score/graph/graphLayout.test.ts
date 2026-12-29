import assert from "node:assert/strict";
import test from "node:test";
import type { HclAnalyzeResponse, LiveGraphDto } from "../lsp/types";
import {
  COL_GAP,
  NODE_WIDTH,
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
  const layout = assertReferenceRanks(MULTI_CHAIN_GRAPH);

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

function makeSyntheticNode(
  id: string,
  chain: string,
  wave: number,
  category: LiveGraphDto["nodes"][number]["category"] = "action",
): LiveGraphDto["nodes"][number] {
  return {
    id,
    label: id,
    kind: "deposit",
    category,
    chain,
    protocol: "aave_v3",
    wave,
    bundle_id: null,
    stage: "TX",
    state: "ready",
    position_id: null,
    inputs: [],
    outputs: [],
    span: null,
    diagnostic_severity: null,
    diagnostic_count: 0,
  };
}

test("same-row routes clear only intervening nodes and their bundles, in input edge order", () => {
  const graph: LiveGraphDto = {
    ...MULTI_CHAIN_GRAPH,
    nodes: [
      makeSyntheticNode("start", "base", 0),
      makeSyntheticNode("other", "arbitrum", 1),
      makeSyntheticNode("first", "base", 2),
      makeSyntheticNode("near", "base", 3),
      makeSyntheticNode("last", "base", 4),
      makeSyntheticNode("far", "base", 5),
    ],
    edges: ["far", "first", "near", "other"].map((to) => ({
      ...MULTI_CHAIN_GRAPH.edges[0]!, id: to, from: "start", to,
    })),
    bundles: [],
    boundaries: [],
  };
  const plain = computeGraphLayout(graph);
  const [far, first, near, other] = plain.edges;
  assert.ok(far && first && near && other);
  assert.deepEqual(plain.edges.map((e) => e.edge.id), ["far", "first", "near", "other"]);
  // The source already reaches the lane maximum, even on the unobstructed edge.
  assert.match(first.path, / C /);
  assert.ok(other.crossLane);
  assert.match(near.path, / Q /);
  assert.match(far.path, / Q /);
  assert.equal(far.labelY, near.labelY);

  // A later bracket can lower the far route after the first hit. The near
  // route must not inherit that bracket's height from the lane maximum.
  const bundled = computeGraphLayout({
    ...graph,
    bundles: [{ ...MULTI_CHAIN_GRAPH.bundles[0]!, wave: 4, node_ids: ["last"] }],
  });
  assert.deepEqual(bundled.edges.slice(1), plain.edges.slice(1));
  const bracket = bundled.bundles[0]!;
  assert.equal(bundled.edges[0]!.labelY, bracket.y + bracket.height + 14 + 13);

  // Centering the single nodes against a two-node stack makes both rows
  // overlap the route. The lower row must count even without a bundle.
  const stacked = computeGraphLayout({
    ...graph,
    nodes: [...graph.nodes, makeSyntheticNode("lower", "base", 4)],
  });
  const lower = stacked.nodes.find((p) => p.node.id === "lower")!;
  assert.equal(stacked.edges[0]!.labelY, lower.y + lower.height + 14 + 13);
  assert.ok(stacked.edges[0]!.labelY > stacked.edges[2]!.labelY);
});

function referenceBellmanFordRanks(graph: LiveGraphDto): Map<string, number> {
  const waves = Array.from(new Set(graph.nodes.map((n) => n.wave))).sort((a, b) => a - b);
  const subCol = new Map<string, number>();
  for (const wave of waves) {
    const waveNodes = graph.nodes.filter((n) => n.wave === wave);
    const waveIds = new Set(waveNodes.map((n) => n.id));
    const rank = new Map<string, number>(waveNodes.map((n) => [n.id, 0]));
    for (let iter = 0; iter < waveNodes.length; iter++) {
      let changed = false;
      for (const e of graph.edges) {
        if (!waveIds.has(e.from) || !waveIds.has(e.to)) continue;
        const fr = rank.get(e.from) ?? 0;
        const tr = rank.get(e.to) ?? 0;
        if (tr < fr + 1) {
          rank.set(e.to, fr + 1);
          changed = true;
        }
      }
      if (!changed) break;
    }
    for (const n of waveNodes) subCol.set(n.id, rank.get(n.id) ?? 0);
  }
  return subCol;
}

function assertReferenceRanks(graph: LiveGraphDto) {
  const layout = computeGraphLayout(graph);
  const ranks = referenceBellmanFordRanks(graph);
  const waveX = new Map(layout.waves.map((w) => [w.wave, w.x]));
  const order = graph.edges.map((e) => e.id).join(", ");
  assert.equal(layout.nodes.length, graph.nodes.length);
  for (const { node, x } of layout.nodes) {
    const expectedX = waveX.get(node.wave)! + 16 + ranks.get(node.id)! * (NODE_WIDTH + COL_GAP);
    assert.equal(x, expectedX, `x mismatch for ${node.id} with edges ${order}`);
  }
  return layout;
}

test("computeGraphLayout Kahn O(V+E) ranking and cycle fallback match reference Bellman-Ford ranks on acyclic and cyclic graphs", () => {
  // 1. Acyclic diamond + reverse-ordered edges + multi-node skip bypass
  const acyclic: LiveGraphDto = {
    ...MULTI_CHAIN_GRAPH,
    chains: ["base", "mainnet"],
    nodes: [
      makeSyntheticNode("a", "base", 0, "position"),
      makeSyntheticNode("b", "base", 0, "action"),
      makeSyntheticNode("c", "base", 0, "action"),
      makeSyntheticNode("d", "base", 0, "bridge"),
      makeSyntheticNode("e", "mainnet", 0, "read"),
      makeSyntheticNode("f", "base", 0, "assert"),
    ],
    edges: [
      // Deliberately reversed order relative to topological order
      { id: "e5", from: "d", to: "f", kind: "asset_flow", label: "", asset: null, amount_display: null },
      { id: "e4", from: "a", to: "f", kind: "position_parent", label: "skip", asset: null, amount_display: null },
      { id: "e3", from: "c", to: "d", kind: "asset_flow", label: "", asset: null, amount_display: null },
      { id: "e2", from: "b", to: "c", kind: "asset_flow", label: "", asset: null, amount_display: null },
      { id: "e1", from: "a", to: "b", kind: "asset_flow", label: "", asset: null, amount_display: null },
      { id: "e0", from: "a", to: "e", kind: "data_flow", label: "", asset: null, amount_display: null },
    ],
    bundles: [
      { bundle_id: 0, wave: 0, chain: "base", target: "multicall3", node_ids: ["b", "c"], required_boundaries: [] },
    ],
    boundaries: [],
  };

  const acyclicLayout = assertReferenceRanks(acyclic);
  const skipEdge = acyclicLayout.edges.find((e) => e.edge.id === "e4");
  assert.ok(skipEdge && skipEdge.path.includes("Q "), "skip edge across b/c/d must take lower bypass");

  // 2. Cyclic graph (3-cycle b -> c -> d -> b with feeder a -> b and sink d -> f)
  const cyclic: LiveGraphDto = {
    ...acyclic,
    edges: [
      { id: "c1", from: "a", to: "b", kind: "asset_flow", label: "", asset: null, amount_display: null },
      { id: "c2", from: "b", to: "c", kind: "asset_flow", label: "", asset: null, amount_display: null },
      { id: "c3", from: "c", to: "d", kind: "asset_flow", label: "", asset: null, amount_display: null },
      { id: "c4", from: "d", to: "b", kind: "asset_flow", label: "", asset: null, amount_display: null },
      { id: "c5", from: "d", to: "f", kind: "asset_flow", label: "", asset: null, amount_display: null },
    ],
  };

  assertReferenceRanks(cyclic);
});

test("mixed waves preserve Bellman-Ford timing for every ordering of a feeder, cycle and tail", () => {
  const nodes = Array.from("abcdef", (id) => makeSyntheticNode(id, "base", 0));
  const edge = (from: string, to: string) => ({
    ...MULTI_CHAIN_GRAPH.edges[0]!, id: `${from}->${to}`, from, to,
  });
  const check = (edges: LiveGraphDto["edges"]) => assertReferenceRanks({
    ...MULTI_CHAIN_GRAPH, chains: ["base"], nodes, edges, bundles: [], boundaries: [],
  });

  const chain = [edge("a", "b"), edge("b", "c"), edge("c", "d"), edge("d", "e"), edge("e", "f")];
  check(chain);
  check([...chain, edge("f", "a")]); // Fully cyclic, no Kahn-resolved nodes.
  check([edge("b", "b"), edge("b", "c"), edge("a", "b"), edge("c", "d"), edge("d", "c")]);

  // Reverse-ordered feeders can take several passes to settle. The order of
  // the remaining edges also determines how far the cycle advances per pass.
  function permute(prefix: LiveGraphDto["edges"], rest: LiveGraphDto["edges"]) {
    if (rest.length === 0) {
      check(prefix);
      return;
    }
    rest.forEach((e, i) => permute([...prefix, e], rest.filter((_, j) => i !== j)));
  }
  permute([], [...chain, edge("e", "d")]);

  // One reciprocal pair beside an independent DAG. Pin the original reading
  // order and both coordinates, including the vertically stacked DAG nodes.
  const layout = check([
    edge("a", "b"), edge("b", "a"), edge("c", "d"), edge("e", "f"), edge("c", "f"), edge("e", "d"),
  ]);
  assert.deepEqual(layout.nodes.map(({ node, x, y }) => [node.id, x, y]), [
    ["c", 160, 68], ["e", 160, 182], ["d", 448, 68], ["f", 448, 182],
    ["b", 3328, 125], ["a", 3616, 125],
  ]);
});

test("computeGraphLayout and computeNodeRelations scale cleanly to 1,000 nodes with exact topological ordering", () => {
  const chains = ["base", "mainnet", "arbitrum", "optimism"];
  const N = 1000;
  const nodes: LiveGraphDto["nodes"][number][] = [];
  const edges: LiveGraphDto["edges"][number][] = [];
  for (let i = 0; i < N; i++) {
    nodes.push(makeSyntheticNode(`n:${i}`, chains[i % chains.length]!, i < 500 ? 0 : 1));
  }
  let eid = 0;
  for (let i = 0; i < N; i++) {
    const waveEnd = i < 500 ? 500 : N;
    if (i + 4 < waveEnd) {
      edges.push({ id: `e:${eid++}`, from: `n:${i}`, to: `n:${i + 4}`, kind: "asset_flow", label: "", asset: null, amount_display: null });
    }
    if (i % 8 === 0 && i + 8 < waveEnd) {
      edges.push({ id: `e:${eid++}`, from: `n:${i}`, to: `n:${i + 8}`, kind: "position_parent", label: "", asset: null, amount_display: null });
    }
  }
  edges.reverse();

  const bigGraph: LiveGraphDto = {
    ...MULTI_CHAIN_GRAPH,
    chains,
    nodes,
    edges,
    bundles: [],
    boundaries: [],
  };

  const layout = computeGraphLayout(bigGraph);
  assert.equal(layout.nodes.length, N);
  assert.equal(layout.edges.length, edges.length);

  const posById = new Map(layout.nodes.map((pn) => [pn.node.id, pn]));
  for (const e of edges) {
    const src = posById.get(e.from)!;
    const dst = posById.get(e.to)!;
    assert.ok(src.x < dst.x, `expected topological x ordering for ${e.from} -> ${e.to}`);
  }

  const rel = computeNodeRelations(bigGraph, "n:200");
  assert.equal(rel.nodeRelations.get("n:200"), "selected");
  assert.equal(rel.nodeRelations.get("n:0"), "inbound");
  assert.equal(rel.nodeRelations.get("n:496"), "outbound");
  assert.equal(rel.nodeRelations.get("n:1"), "remote");
});

/** Independent O(E*V) reference router verifying exact obstruction & maxBottom parity. */
function assertEdgeRoutingMatchesReference(graph: LiveGraphDto, label: string): void {
  const layout = computeGraphLayout(graph);
  const posById = new Map(layout.nodes.map((pn) => [pn.node.id, pn]));
  const maxBundleBottom = new Map<string, number>();
  for (const pb of layout.bundles) {
    const bottom = pb.y + pb.height;
    for (const id of pb.bundle.node_ids) {
      const prev = maxBundleBottom.get(id);
      if (prev === undefined || bottom > prev) maxBundleBottom.set(id, bottom);
    }
  }

  let edgeIdx = 0;
  for (const edge of graph.edges) {
    const src = posById.get(edge.from);
    const dst = posById.get(edge.to);
    if (!src || !dst) continue;
    const routed = layout.edges[edgeIdx++]!;
    assert.equal(routed.edge.id, edge.id, `${label}: edge order mismatch`);

    const sx = src.x + src.width;
    const sy = src.y + src.height / 2;
    const tx = dst.x;
    const ty = dst.y + dst.height / 2;
    const crossLane = src.laneIndex !== dst.laneIndex;
    if (crossLane || edge.kind === "async_bridge" || tx < sx + 8 || Math.abs(src.y - dst.y) >= 1) {
      continue;
    }

    let expectedObs = false;
    let expectedMaxBottom = src.y + src.height;
    const yUpper = src.y + src.height + 4;
    const yLower = src.y - 4;
    for (const mid of layout.nodes) {
      if (
        mid.laneIndex === src.laneIndex &&
        mid.node.id !== src.node.id &&
        mid.node.id !== dst.node.id &&
        mid.x + mid.width > sx + 2 &&
        mid.x < tx - 2 &&
        mid.y < yUpper &&
        mid.y + mid.height > yLower
      ) {
        expectedObs = true;
        expectedMaxBottom = Math.max(
          expectedMaxBottom,
          mid.y + mid.height,
          maxBundleBottom.get(mid.node.id) ?? 0,
        );
      }
    }

    if (expectedObs) {
      const bypassY = expectedMaxBottom + 14;
      const bx1 = Math.round(src.x + src.width * 0.72);
      const by1 = src.y + src.height;
      const bx2 = Math.round(dst.x + dst.width * 0.28);
      const by2 = dst.y + dst.height;
      const r = Math.min(8, Math.max(2, (bypassY - by1) / 2), Math.max(2, (bx2 - bx1) / 4));
      const expectedPath = `M ${bx1} ${by1} L ${bx1} ${bypassY - r} Q ${bx1} ${bypassY} ${bx1 + r} ${bypassY} L ${bx2 - r} ${bypassY} Q ${bx2} ${bypassY} ${bx2} ${bypassY - r} L ${bx2} ${by2}`;
      assert.equal(routed.path, expectedPath, `${label}: bypass path mismatch on ${edge.id}`);
      assert.equal(routed.labelY, bypassY + 13, `${label}: bypass labelY mismatch on ${edge.id}`);
    } else {
      const dx = Math.max(24, (tx - sx) * 0.45);
      const expectedPath = `M ${sx} ${sy} C ${sx + dx} ${sy}, ${tx - dx} ${ty}, ${tx} ${ty}`;
      assert.equal(routed.path, expectedPath, `${label}: direct bezier mismatch on ${edge.id}`);
      assert.equal(routed.labelY, Math.round((sy + ty) / 2) - 7, `${label}: direct labelY mismatch on ${edge.id}`);
    }
  }
}

test("per-y-band RMQ routing matches reference on sparse multi-row bundles, half-row overlaps, and duplicate node IDs", () => {
  // 1. Wide 40-col x 4-row lane with sparse non-uniform multi-row bundles (exercises both inline probe & segtree RMQ)
  const cols = 40;
  const rows = 4;
  const cats: LiveGraphDto["nodes"][number]["category"][] = ["position", "read", "action", "assert"];
  const nodes: LiveGraphDto["nodes"][number][] = [];
  const edges: LiveGraphDto["edges"][number][] = [];
  const bundles: LiveGraphDto["bundles"][number][] = [];
  const grid: string[][] = [];
  let eid = 0;

  for (let c = 0; c < cols; c++) {
    grid[c] = [];
    // Vary column stack height (1, 2, 3, or 4 rows) to force half-row (57px) overlapping bands
    const colRows = c % 9 === 3 ? 1 : c % 9 === 6 ? 2 : c % 9 === 8 ? 3 : rows;
    for (let r = 0; r < colRows; r++) {
      const id = `c${c}_r${r}`;
      nodes.push(makeSyntheticNode(id, "base", 0, cats[r % cats.length]!));
      grid[c]![r] = id;
    }
    if (c > 0) {
      for (let r = 0; r < Math.min(grid[c - 1]!.length, grid[c]!.length); r++) {
        edges.push({
          ...MULTI_CHAIN_GRAPH.edges[0]!,
          id: `step_${eid++}`,
          from: grid[c - 1]![r]!,
          to: grid[c]![r]!,
        });
      }
    }
  }
  // Place non-uniform bundles at cols 11, 23, 34 (beyond the 6-entry inline probe window)
  bundles.push(
    { ...MULTI_CHAIN_GRAPH.bundles[0]!, bundle_id: 10, wave: 0, chain: "base", node_ids: [grid[11]![0]!, grid[11]![1]!] },
    { ...MULTI_CHAIN_GRAPH.bundles[0]!, bundle_id: 11, wave: 0, chain: "base", node_ids: [grid[23]![0]!, grid[23]![1]!, grid[23]![2]!] },
    { ...MULTI_CHAIN_GRAPH.bundles[0]!, bundle_id: 12, wave: 0, chain: "base", node_ids: [grid[34]![0]!] },
  );
  // Long skip edges spanning across all combinations of bundle windows & half-row stacks
  for (let c = 2; c < cols; c++) {
    for (let r = 0; r < grid[c]!.length; r++) {
      if (grid[0]![r]) {
        edges.push({
          ...MULTI_CHAIN_GRAPH.edges[0]!,
          id: `skip_0_${c}_${r}_${eid++}`,
          from: grid[0]![r]!,
          to: grid[c]![r]!,
        });
      }
      if (c >= 14 && grid[12]![r]) {
        edges.push({
          ...MULTI_CHAIN_GRAPH.edges[0]!,
          id: `skip_12_${c}_${r}_${eid++}`,
          from: grid[12]![r]!,
          to: grid[c]![r]!,
        });
      }
    }
  }
  assertEdgeRoutingMatchesReference(
    { ...MULTI_CHAIN_GRAPH, chains: ["base"], nodes, edges, bundles, boundaries: [] },
    "multi-row-mixed-stacks-and-bundles",
  );

  // 2. Duplicate node IDs (forces fallback path parity)
  const dupGraph: LiveGraphDto = {
    ...MULTI_CHAIN_GRAPH,
    chains: ["base"],
    nodes: [
      makeSyntheticNode("dup", "base", 0),
      makeSyntheticNode("mid", "base", 1),
      makeSyntheticNode("dup", "base", 2),
      makeSyntheticNode("dst", "base", 3),
    ],
    edges: [
      { ...MULTI_CHAIN_GRAPH.edges[0]!, id: "e_dup_dst", from: "dup", to: "dst" },
      { ...MULTI_CHAIN_GRAPH.edges[0]!, id: "e_mid_dst", from: "mid", to: "dst" },
    ],
    bundles: [{ ...MULTI_CHAIN_GRAPH.bundles[0]!, bundle_id: 1, wave: 1, chain: "base", node_ids: ["mid"] }],
    boundaries: [],
  };
  assertEdgeRoutingMatchesReference(dupGraph, "duplicate-node-ids");

  // 3. Deterministic 60-graph seeded randomized parity check
  let state = 0x51a7b00d;
  const nextRand = () => {
    state = (Math.imul(1664525, state) + 1013904223) >>> 0;
    return state / 4294967296;
  };
  const chainPool = ["base", "mainnet", "arbitrum"];
  for (let trial = 0; trial < 60; trial++) {
    const nNodes = 4 + Math.floor(nextRand() * 30);
    const nWaves = 1 + Math.floor(nextRand() * 4);
    const rNodes: LiveGraphDto["nodes"][number][] = [];
    for (let i = 0; i < nNodes; i++) {
      rNodes.push(
        makeSyntheticNode(
          `r${trial}_n${i}`,
          chainPool[Math.floor(nextRand() * chainPool.length)]!,
          Math.floor(nextRand() * nWaves),
          cats[Math.floor(nextRand() * cats.length)]!,
        ),
      );
    }
    const rEdges: LiveGraphDto["edges"][number][] = [];
    const nEdges = Math.floor(nextRand() * nNodes * 2.5);
    for (let e = 0; e < nEdges; e++) {
      const from = rNodes[Math.floor(nextRand() * nNodes)]!.id;
      const to = rNodes[Math.floor(nextRand() * nNodes)]!.id;
      rEdges.push({
        ...MULTI_CHAIN_GRAPH.edges[0]!,
        id: `r${trial}_e${e}`,
        from,
        to,
        kind: nextRand() < 0.1 ? "async_bridge" : "asset_flow",
      });
    }
    const rBundles: LiveGraphDto["bundles"][number][] = [];
    const nBundles = Math.floor(nextRand() * 6);
    for (let b = 0; b < nBundles; b++) {
      const memberCount = 1 + Math.floor(nextRand() * Math.min(5, nNodes));
      const ids: string[] = [];
      for (let k = 0; k < memberCount; k++) {
        ids.push(rNodes[Math.floor(nextRand() * nNodes)]!.id);
      }
      rBundles.push({
        ...MULTI_CHAIN_GRAPH.bundles[0]!,
        bundle_id: b,
        wave: 0,
        chain: "base",
        node_ids: ids,
      });
    }
    assertEdgeRoutingMatchesReference(
      { ...MULTI_CHAIN_GRAPH, chains: chainPool, nodes: rNodes, edges: rEdges, bundles: rBundles, boundaries: [] },
      `fuzz-${trial}`,
    );
  }
});
