import assert from "node:assert/strict";
import test from "node:test";
import type { LiveGraphNodeDto, SpanDto } from "@/features/score/lsp/types";
import { areBundleNodesReady, buildNodeSpanIndex, findNodeAtCursor } from "../HclEditor";

function makeSpan(start: number, end: number, line = 1): SpanDto {
  return {
    start_utf16: start,
    end_utf16: end,
    start_byte: start,
    end_byte: end,
    line,
    col: 1,
    end_line: line,
    end_col: Math.max(1, end - start + 1),
    length: Math.max(1, end - start),
  };
}

function makeNode(
  id: string,
  state: LiveGraphNodeDto["state"],
  span: SpanDto | null,
): LiveGraphNodeDto {
  return {
    id,
    label: id,
    kind: "action",
    category: "action",
    chain: "base",
    protocol: "aave_v3",
    wave: 0,
    bundle_id: 0,
    stage: "TX",
    state,
    position_id: null,
    inputs: [],
    outputs: [],
    span,
    diagnostic_severity: null,
    diagnostic_count: 0,
  };
}

function legacyAreBundleNodesReady(
  nodeIds: readonly string[],
  nodes: readonly LiveGraphNodeDto[],
): boolean {
  return nodeIds.every((id) => nodes.some((node) => node.id === id && node.state === "ready"));
}

function legacyFindNodeAtCursor(
  nodes: readonly LiveGraphNodeDto[] | undefined,
  cursor: number,
): LiveGraphNodeDto | undefined {
  return nodes?.find(
    (n) => n.span && cursor >= n.span.start_utf16 && cursor < n.span.end_utf16,
  );
}

test("areBundleNodesReady matches nested every/some across edge cases and stress sizes", () => {
  const mixedNodes: LiveGraphNodeDto[] = [
    makeNode("a", "ready", null),
    makeNode("b", "blocked", null),
    makeNode("b", "ready", null),
    makeNode("c", "ready", null),
    makeNode("c", "failed", null),
    makeNode("d", "optimized_away", null),
    makeNode("e", "partial", null),
  ];

  const bundleCases: readonly (readonly string[])[] = [
    [],
    ["a"],
    ["b"],
    ["c"],
    ["d"],
    ["e"],
    ["missing"],
    ["a", "b", "c"],
    ["a", "b", "c", "a"],
    ["a", "d"],
    ["missing", "a"],
    ["a", "missing"],
  ];

  for (const ids of bundleCases) {
    assert.equal(
      areBundleNodesReady(ids, mixedNodes),
      legacyAreBundleNodesReady(ids, mixedNodes),
      `mixedNodes mismatch for [${ids.join(",")}]`,
    );
    assert.equal(
      areBundleNodesReady(ids, []),
      legacyAreBundleNodesReady(ids, []),
      `empty nodes mismatch for [${ids.join(",")}]`,
    );
  }

  // Stress graph: 2,500 ready nodes + failure at last element & missing ID.
  const stressNodes: LiveGraphNodeDto[] = [];
  const stressIds: string[] = [];
  for (let i = 0; i < 2500; i += 1) {
    const id = `node_${i}`;
    stressNodes.push(makeNode(id, "ready", makeSpan(i * 40, i * 40 + 30, i + 1)));
    stressIds.push(id);
  }
  assert.equal(areBundleNodesReady(stressIds, stressNodes), true);
  assert.equal(
    areBundleNodesReady(stressIds, stressNodes),
    legacyAreBundleNodesReady(stressIds, stressNodes),
  );

  const stressWithFail = stressNodes.slice();
  stressWithFail[2499] = makeNode("node_2499", "blocked", makeSpan(99960, 99990, 2500));
  assert.equal(areBundleNodesReady(stressIds, stressWithFail), false);
  assert.equal(
    areBundleNodesReady(stressIds, stressWithFail),
    legacyAreBundleNodesReady(stressIds, stressWithFail),
  );
});

test("buildNodeSpanIndex and findNodeAtCursor match Array.prototype.find on disjoint, unsorted, nested, and degenerate spans", () => {
  // Undefined and empty inputs.
  assert.equal(findNodeAtCursor(buildNodeSpanIndex(undefined), 0), undefined);
  assert.equal(findNodeAtCursor(buildNodeSpanIndex([]), 0), undefined);

  // Degenerate spans (null, zero-width, inverted, NaN) + unsorted + overlapping + nested + duplicate spans.
  const trickyNodes: LiveGraphNodeDto[] = [
    makeNode("null_span", "ready", null),
    makeNode("empty_span", "ready", makeSpan(10, 10, 1)),
    makeNode("inverted_span", "ready", makeSpan(25, 15, 2)),
    makeNode("nan_span", "ready", makeSpan(Number.NaN, 50, 3)),
    makeNode("outer_first", "ready", makeSpan(100, 200, 10)),
    makeNode("inner_second", "ready", makeSpan(120, 150, 12)),
    makeNode("wider_later", "ready", makeSpan(50, 250, 5)),
    makeNode("disjoint_earlier_in_doc", "ready", makeSpan(0, 30, 1)),
    makeNode("dup_same_span_a", "ready", makeSpan(300, 340, 20)),
    makeNode("dup_same_span_b", "ready", makeSpan(300, 340, 20)),
    makeNode("touching_next", "ready", makeSpan(340, 380, 22)),
  ];

  const trickyIndex = buildNodeSpanIndex(trickyNodes);
  assert.equal(trickyIndex.isDisjoint, false);

  const probeCursors = [
    Number.NaN,
    Number.NEGATIVE_INFINITY,
    -10,
    -1,
    0,
    1,
    10,
    15,
    25,
    29,
    30,
    49,
    50,
    99,
    100,
    119,
    120,
    149,
    150,
    199,
    200,
    249,
    250,
    299,
    300,
    339,
    340,
    379,
    380,
    500,
    Number.POSITIVE_INFINITY,
    120.5,
  ];
  for (const cursor of probeCursors) {
    const actual = findNodeAtCursor(trickyIndex, cursor);
    const expected = legacyFindNodeAtCursor(trickyNodes, cursor);
    assert.equal(actual?.id, expected?.id, `trickyNodes mismatch at cursor=${String(cursor)}`);
  }

  // Unsorted but disjoint spans should still hit the disjoint fast path after sorting.
  const unsortedDisjoint: LiveGraphNodeDto[] = [
    makeNode("b2", "ready", makeSpan(200, 240, 20)),
    makeNode("b0", "ready", makeSpan(0, 40, 1)),
    makeNode("b3", "ready", makeSpan(240, 280, 25)),
    makeNode("b1", "ready", makeSpan(80, 120, 8)),
  ];
  const unsortedDisjointIdx = buildNodeSpanIndex(unsortedDisjoint);
  assert.equal(unsortedDisjointIdx.isDisjoint, true);
  for (let c = -5; c <= 290; c += 1) {
    assert.equal(
      findNodeAtCursor(unsortedDisjointIdx, c)?.id,
      legacyFindNodeAtCursor(unsortedDisjoint, c)?.id,
      `unsortedDisjoint mismatch at cursor=${c}`,
    );
  }

  // Realistic nested stress graph: 400 positions each enclosing 5 nested actions (2,400 nodes).
  const nestedStress: LiveGraphNodeDto[] = [];
  for (let p = 0; p < 400; p += 1) {
    const base = p * 500;
    nestedStress.push(makeNode(`pos_${p}`, "ready", makeSpan(base, base + 450, p * 20 + 1)));
    for (let a = 0; a < 5; a += 1) {
      const aStart = base + 20 + a * 80;
      nestedStress.push(
        makeNode(`act_${p}_${a}`, "ready", makeSpan(aStart, aStart + 60, p * 20 + 2 + a * 3)),
      );
    }
  }
  const nestedIdx = buildNodeSpanIndex(nestedStress);
  assert.equal(nestedIdx.isDisjoint, false);
  for (let probe = 0; probe < 500; probe += 1) {
    const cursor = (probe * 409) % (400 * 500 + 200);
    assert.equal(
      findNodeAtCursor(nestedIdx, cursor)?.id,
      legacyFindNodeAtCursor(nestedStress, cursor)?.id,
      `nestedStress mismatch at cursor=${cursor}`,
    );
  }
});

test("buildNodeSpanIndex and findNodeAtCursor match Array.prototype.find across 50 randomized overlapping/nested graphs and sequential snapshot updates", () => {
  let seed = 0x51a7_c0de;
  const nextRand = () => {
    seed = (seed + 0x6d2b_79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };

  for (let trial = 0; trial < 50; trial += 1) {
    const count = 8 + Math.floor(nextRand() * 40);
    const nodes: LiveGraphNodeDto[] = [];
    for (let i = 0; i < count; i += 1) {
      if (nextRand() < 0.1) {
        nodes.push(makeNode(`n_${trial}_${i}`, "ready", null));
        continue;
      }
      const start = Math.floor(nextRand() * 80);
      const width = Math.floor(nextRand() * 40) - 3; // includes 0-width and inverted spans
      nodes.push(makeNode(`n_${trial}_${i}`, "ready", makeSpan(start, start + width, i + 1)));
    }
    const idx = buildNodeSpanIndex(nodes);
    for (let cursor = -2; cursor <= 125; cursor += 1) {
      assert.equal(
        findNodeAtCursor(idx, cursor)?.id,
        legacyFindNodeAtCursor(nodes, cursor)?.id,
        `random trial=${trial} cursor=${cursor} mismatch`,
      );
    }
  }

  // Sequential snapshot replacement (simulating document edit -> re-analysis) has zero cross-call contamination.
  const snap1 = [makeNode("first_doc", "ready", makeSpan(10, 50, 1))];
  const snap2 = [
    makeNode("edited_inner", "ready", makeSpan(20, 30, 2)),
    makeNode("edited_outer", "ready", makeSpan(10, 50, 1)),
  ];
  const idx1 = buildNodeSpanIndex(snap1);
  const idx2 = buildNodeSpanIndex(snap2);
  assert.equal(findNodeAtCursor(idx1, 25)?.id, "first_doc");
  assert.equal(findNodeAtCursor(idx2, 25)?.id, "edited_inner");
  assert.equal(findNodeAtCursor(idx2, 15)?.id, "edited_outer");
  assert.equal(findNodeAtCursor(buildNodeSpanIndex(undefined), 25), undefined);
});
