import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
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
