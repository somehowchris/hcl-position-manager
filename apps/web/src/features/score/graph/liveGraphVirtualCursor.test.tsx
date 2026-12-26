import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { PreferencesProvider } from "@/components/providers/PreferencesProvider";
import type { LiveGraphDto, LiveGraphNodeDto } from "../lsp/types";
import { computeGraphLayout, findActiveNodeForCursor } from "./graphLayout";
import { LiveDependencyGraph } from "./LiveDependencyGraph";
import { computeListItemBounds, computeListVirtualWindow } from "./LiveGraphLeaves";

function makeNode(
  id: string,
  span: { readonly start: number; readonly end: number } | null,
): LiveGraphNodeDto {
  return {
    id,
    label: id,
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
    span: span
      ? {
          start_utf16: span.start,
          end_utf16: span.end,
          start_byte: span.start,
          end_byte: span.end,
          line: 1,
          col: 1,
          end_line: 2,
          end_col: 1,
          length: span.end - span.start,
        }
      : null,
    diagnostic_severity: null,
    diagnostic_count: 0,
  };
}

function makeGraph(nodes: readonly LiveGraphNodeDto[]): LiveGraphDto {
  return {
    mode: "solved",
    plan_id: "0xtest",
    async_strategy: "parallel_pre_async",
    chains: ["base"],
    nodes,
    edges: [],
    bundles: [],
    boundaries: [],
    summary: {
      node_count: nodes.length,
      edge_count: 0,
      position_count: 0,
      action_count: nodes.length,
      wave_count: 1,
      bundle_count: 0,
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

function linearReferenceFindActiveNode(
  graph: LiveGraphDto,
  cursorUtf16: number | null,
): string | null {
  if (cursorUtf16 === null || cursorUtf16 < 0) return null;
  let bestId: string | null = null;
  let bestLen = Number.POSITIVE_INFINITY;
  for (const n of graph.nodes) {
    if (!n.span) continue;
    if (cursorUtf16 >= n.span.start_utf16 && cursorUtf16 <= n.span.end_utf16) {
      const len = n.span.end_utf16 - n.span.start_utf16;
      if (len < bestLen) {
        bestLen = len;
        bestId = n.id;
      }
    }
  }
  return bestId;
}

test("findActiveNodeForCursor matches linear scan identically across nested, overlapping, duplicate, adjacent, and boundary spans", () => {
  const graph = makeGraph([
    makeNode("outer_block", { start: 0, end: 200 }),
    makeNode("inner_wide", { start: 20, end: 120 }),
    makeNode("inner_tight", { start: 40, end: 60 }),
    makeNode("dup_first", { start: 40, end: 60 }), // equal length to inner_tight -> inner_tight (earlier order) wins
    makeNode("disjoint_inside_outer", { start: 130, end: 150 }), // cursor at 170 must still resolve back to outer_block!
    makeNode("adj_left", { start: 220, end: 260 }), // length 40
    makeNode("adj_right_shorter", { start: 260, end: 280 }), // length 20 -> wins at shared boundary 260
    makeNode("tie_left", { start: 300, end: 340 }), // length 40 -> earlier order wins at shared boundary 340
    makeNode("tie_right", { start: 340, end: 380 }), // length 40
    makeNode("zero_len_point", { start: 390, end: 390 }),
    makeNode("no_span", null),
  ]);

  assert.equal(findActiveNodeForCursor(graph, null), null);
  assert.equal(findActiveNodeForCursor(graph, -1), null);
  assert.equal(findActiveNodeForCursor(graph, 50), "inner_tight");
  assert.equal(findActiveNodeForCursor(graph, 170), "outer_block");
  assert.equal(findActiveNodeForCursor(graph, 260), "adj_right_shorter");
  assert.equal(findActiveNodeForCursor(graph, 340), "tie_left");
  assert.equal(findActiveNodeForCursor(graph, 390), "zero_len_point");
  assert.equal(findActiveNodeForCursor(graph, 400), null);

  // Exhaustively assert 100% parity at EVERY integer offset across the entire coordinate space
  for (let pos = -5; pos <= 410; pos += 1) {
    assert.equal(
      findActiveNodeForCursor(graph, pos),
      linearReferenceFindActiveNode(graph, pos),
      `mismatch at cursor=${pos}`,
    );
  }
});

test("LiveDependencyGraph list mode preserves unvirtualized markup <= 60 nodes and virtualizes with aria-setsize/aria-posinset > 60 nodes", () => {
  const renderList = (count: number) => {
    const nodes = Array.from({ length: count }, (_, i) =>
      makeNode(`step:${i}`, { start: i * 10, end: i * 10 + 8 }),
    );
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
        children: React.createElement(LiveDependencyGraph, {
          graph: makeGraph(nodes),
          engineMode: "wasm",
          activeNodeId: "step:0",
          isStale: false,
          staleErrorLine: null,
          staleErrorCol: null,
          initialViewMode: "list",
          onSelectNode: () => {},
        }),
      }),
    );
  };

  // Small graph (<= 60): renders all 10 rows without virtualization attributes/padding
  const smallHtml = renderList(10);
  assert.equal((smallHtml.match(/class="score-graph-list-item"/g) ?? []).length, 10);
  assert.equal(smallHtml.includes("aria-setsize"), false);
  assert.equal(smallHtml.includes("aria-posinset"), false);

  // Large graph (> 60): virtualizes to bounded window with exact aria-setsize & aria-posinset
  // and inner presentation spacer <li> (never border-box paddingTop/paddingBottom on <ul>).
  const bigHtml = renderList(200);
  const renderedItems = (bigHtml.match(/class="score-graph-list-item"/g) ?? []).length;
  assert.ok(renderedItems > 0 && renderedItems < 40, `expected virtualized window, got ${renderedItems}`);
  assert.ok(bigHtml.includes('aria-setsize="200"'));
  assert.ok(bigHtml.includes('aria-posinset="1"'));
  assert.equal(bigHtml.includes("padding-top:"), false, "must not apply virtual padding-top on <ul>");
  assert.equal(bigHtml.includes("padding-bottom:"), false, "must not apply virtual padding-bottom on <ul>");
  assert.ok(bigHtml.includes('data-virtual-spacer="bottom"'));
  assert.ok(bigHtml.includes('role="presentation"'));
});

test("computeListVirtualWindow handles wrapping/variable heights, scroll overshoot, and pinned keyboard targets", () => {
  const nodes = Array.from({ length: 200 }, (_, i) =>
    makeNode(`step:${i}`, { start: i * 10, end: i * 10 + 8 }),
  );
  const layout = computeGraphLayout(makeGraph(nodes));

  // 1. Scroll overshoot past total * default estimate must NEVER blank the list
  const overshot = computeListVirtualWindow(layout.nodes, 25_000, 416, 0);
  assert.equal(overshot.virtualized, true);
  assert.ok(overshot.items.length > 0, "overshot scrollTop must still render trailing rows");
  assert.equal(
    overshot.items[overshot.items.length - 1]!.index,
    199,
    "final row must stay reachable at max scrollTop",
  );
  assert.equal(overshot.bottomPad, 0);

  // 2. Heterogeneous wrapped row heights (e.g. mobile 390px viewport with 50px–118px rows)
  const heights = new Map<number, number>();
  let expectedTotal = 0;
  for (let i = 0; i < 200; i += 1) {
    const h = i % 3 === 0 ? 118 : i % 3 === 1 ? 86 : 52;
    if (i < 160) heights.set(i, h);
    expectedTotal += i < 160 ? h : 88;
  }
  const metrics = { heights, fallbackPx: 88 };

  const lastBounds = computeListItemBounds(200, 199, metrics);
  assert.equal(lastBounds.totalHeight, expectedTotal);
  assert.equal(lastBounds.height, 88);
  assert.equal(lastBounds.top, expectedTotal - 88);

  const bottomWin = computeListVirtualWindow(layout.nodes, expectedTotal + 500, 416, 0, metrics);
  assert.ok(bottomWin.items.length > 0);
  assert.equal(bottomWin.items[bottomWin.items.length - 1]!.index, 199);
  assert.equal(bottomWin.bottomPad, 0);

  // 3. Deferred keyboard focus jump (End from row 0 while scrollTop=0) pins target into window immediately
  const endJump = computeListVirtualWindow(layout.nodes, 0, 416, 199, metrics, 199);
  assert.ok(
    endJump.items.some((item) => item.index === 199),
    "pinned End target must mount in the very next render",
  );
  assert.ok(endJump.topPad > 10_000, "top spacer should reflect exact measured prefix height");

  // 4. Deferred keyboard focus jump back to Home (row 0 while scrolled at bottom)
  const homeJump = computeListVirtualWindow(layout.nodes, expectedTotal - 416, 416, 0, metrics, 0);
  assert.ok(
    homeJump.items.some((item) => item.index === 0),
    "pinned Home target must mount in the very next render",
  );
  assert.equal(homeJump.topPad, 0);
});
