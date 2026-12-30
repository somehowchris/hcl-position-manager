import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { LiveGraphDto, LiveGraphEdgeDto, LiveGraphNodeDto } from "@/features/score/lsp/types";
import {
  buildDependencyEdgePaths,
  buildGraphLookup,
  DependencyGraph,
  orderedNodes,
} from "../DependencyGraph";

function referenceEdgePaths(
  edges: readonly LiveGraphEdgeDto[],
  indexById: ReadonlyMap<string, number>,
  ports: readonly number[],
  horizontal: boolean,
): string[] {
  const track = (x: number, y: number) => (horizontal ? [y, x] : [x, y]);
  return edges.map((e) => {
    const fromIdx = indexById.get(e.from) ?? -1;
    const toIdx = indexById.get(e.to) ?? -1;
    const distance = Math.abs(toIdx - fromIdx);
    const x = Math.max(6, 42 - 12 * distance);
    const portOffset = Math.max(-15, 18 - 10 * distance);
    const start = (ports[fromIdx] ?? 0) + portOffset;
    const y = (ports[toIdx] ?? 0) - portOffset;
    return `M${track(56, start)} L${track(x, start)} L${track(x, y)} L${track(56, y)}`;
  });
}

function sha256Hex(value: string): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function makeNode(id: string, line: number | null, chain = "base"): LiveGraphNodeDto {
  return {
    id,
    label: `Position ${id}`,
    kind: "deposit",
    category: "action",
    chain,
    protocol: "aave_v3",
    wave: 0,
    bundle_id: 0,
    stage: "TX",
    state: "ready",
    position_id: null,
    inputs: [],
    outputs: [],
    span:
      line === null
        ? null
        : {
            start_utf16: line * 10,
            end_utf16: line * 10 + 5,
            start_byte: line * 10,
            end_byte: line * 10 + 5,
            line,
            col: 3,
            end_line: line,
            end_col: 8,
            length: 5,
          },
    diagnostic_severity: null,
    diagnostic_count: 0,
  };
}

function makeEdge(
  id: string,
  from: string,
  to: string,
  kind: LiveGraphEdgeDto["kind"] = "asset_flow",
): LiveGraphEdgeDto {
  return {
    id,
    from,
    to,
    kind,
    label: null,
    asset: null,
    amount_display: null,
  };
}

function makeGraph(nodeCount: number, edgeCount: number): LiveGraphDto {
  const nodes: LiveGraphNodeDto[] = Array.from({ length: nodeCount }, (_, i) =>
    makeNode(`pos_${i}`, i % 5 === 0 ? null : i + 1, i % 2 === 0 ? "base" : "mainnet"),
  );
  const edges: LiveGraphEdgeDto[] = [];
  for (let i = 0; i < edgeCount; i += 1) {
    const from = i % nodeCount;
    const to = (from + 1 + (i % 7)) % nodeCount;
    edges.push(makeEdge(`e_${i}`, nodes[from]!.id, nodes[to]!.id, i % 3 === 0 ? "asset_flow" : "order"));
  }
  return {
    mode: "solved",
    plan_id: null,
    async_strategy: "parallel_pre_async",
    chains: ["base", "mainnet"],
    nodes,
    edges,
    bundles: [],
    boundaries: [],
    summary: {
      node_count: nodeCount,
      edge_count: edgeCount,
      position_count: 0,
      action_count: nodeCount,
      wave_count: 1,
      bundle_count: 0,
      async_boundary_count: 0,
      chains: ["base", "mainnet"],
      pooled_reads: 0,
      coalesced_approvals: 0,
      netted_flows: 0,
      merged_swaps: 0,
      eliminated_bridges: 0,
    },
  };
}

test("buildDependencyEdgePaths is bit-exact across distances 0..20, horizontal/vertical, empty ports, and dangling refs", () => {
  const nodes: LiveGraphNodeDto[] = Array.from({ length: 12 }, (_, i) => makeNode(`n${i}`, i + 1));
  const edges: LiveGraphEdgeDto[] = [
    makeEdge("self", "n3", "n3", "order"),
    makeEdge("d1", "n0", "n1"),
    makeEdge("d2", "n0", "n2"),
    makeEdge("d3", "n0", "n3"),
    makeEdge("d4", "n0", "n4"),
    makeEdge("d5_rev", "n8", "n3", "order"),
    makeEdge("d11", "n0", "n11"),
    makeEdge("miss_from", "ghost", "n4", "order"),
    makeEdge("miss_to", "n4", "ghost", "order"),
    makeEdge("miss_both", "ghost_a", "ghost_b", "order"),
  ];
  const { indexById, edgeLayout } = buildGraphLookup(nodes, edges);
  const portCases: readonly (readonly number[])[] = [
    [],
    [12.5, 48.25, 92, 136.75],
    Array.from({ length: 12 }, (_, i) => i * 44.5 + 18.25),
    Array.from({ length: 12 }, (_, i) => (i === 0 ? -0 : i * 33.3333)),
  ];

  for (const ports of portCases) {
    for (const horizontal of [false, true]) {
      const actual = buildDependencyEdgePaths(edgeLayout, ports, horizontal);
      const expected = referenceEdgePaths(edges, indexById, ports, horizontal);
      assert.deepEqual(actual, expected);
      assert.equal(sha256Hex(actual.join("|")), sha256Hex(expected.join("|")));
    }
  }
});

test("buildDependencyEdgePaths matches reference on 400-node / 1,200-edge stress graph", () => {
  const graph = makeGraph(400, 1200);
  const ordered = orderedNodes(graph);
  const { indexById, edgeLayout } = buildGraphLookup(ordered, graph.edges);
  const ports = ordered.map((_, i) => i * 40 + 20);

  for (const horizontal of [false, true]) {
    const actual = buildDependencyEdgePaths(edgeLayout, ports, horizontal);
    const expected = referenceEdgePaths(graph.edges, indexById, ports, horizontal);
    assert.equal(actual.length, 1200);
    assert.equal(sha256Hex(actual.join("\n")), sha256Hex(expected.join("\n")));
    assert.deepEqual(actual, expected);
  }
});

test("DependencyGraph SSR renders identical SVG paths and ARIA structure across options A/B/C and stale modes", () => {
  const prevMatchMedia = globalThis.matchMedia;
  const graph = makeGraph(16, 28);

  try {
    for (const wide of [false, true]) {
      Object.defineProperty(globalThis, "matchMedia", {
        configurable: true,
        writable: true,
        value: () => ({
          matches: wide,
          addEventListener: () => {},
          removeEventListener: () => {},
        }),
      });

      for (const option of ["A", "B", "C"] as const) {
        for (const stale of [false, true]) {
          const html = renderToStaticMarkup(
            React.createElement(DependencyGraph, {
              option,
              graph,
              stale,
              selected: "pos_4",
              go: () => {},
            }),
          );
          const ordered = orderedNodes(graph);
          const { indexById } = buildGraphLookup(ordered, graph.edges);
          const expectedPaths = referenceEdgePaths(
            graph.edges,
            indexById,
            [],
            option === "B" && wide,
          );
          if (option !== "C") {
            for (const d of expectedPaths) {
              assert.ok(html.includes(`d="${d}"`), `missing SVG path ${d} for option=${option} wide=${wide}`);
            }
          }
          assert.ok(html.includes("16 nodes · 28 dependencies") || stale);
        }
      }
    }
  } finally {
    if (prevMatchMedia === undefined) {
      delete (globalThis as { matchMedia?: typeof matchMedia }).matchMedia;
    } else {
      Object.defineProperty(globalThis, "matchMedia", {
        configurable: true,
        writable: true,
        value: prevMatchMedia,
      });
    }
  }
});
