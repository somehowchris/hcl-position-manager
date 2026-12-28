import assert from "node:assert/strict";
import test from "node:test";
import type { PositionedNode } from "./graphLayout";
import {
  LIST_ROW_ESTIMATE_PX,
  LIST_VIEWPORT_FALLBACK_PX,
  LIST_VIRTUALIZE_THRESHOLD,
  computeListItemBounds,
  computeListVirtualWindow,
  type VirtualListWindow,
  type VirtualRowHeightMetrics,
} from "./LiveGraphLeaves";

const MIN_H = 24;
const OVERSCAN = 6;

function makePositionedNodes(count: number): PositionedNode[] {
  return Array.from({ length: count }, (_, i) => ({
    node: {
      id: `n:${i}`,
      label: `step_${i}`,
      kind: "deposit",
      category: "action",
      chain: "base",
      protocol: "weth",
      wave: 0,
      bundle_id: 0,
      stage: "TX",
      state: "ready",
      position_id: null,
      inputs: [],
      outputs: [],
      span: null,
      diagnostic_severity: null,
      diagnostic_count: 0,
    },
    x: 0,
    y: i * 46,
    width: 200,
    height: 46,
    laneIndex: 0,
    wave: 0,
  }));
}

function refNormalize(value: number | undefined, fallback: number): number {
  return value !== undefined && Number.isFinite(value) && value >= MIN_H ? value : fallback;
}

function refBounds(total: number, index: number, metrics?: VirtualRowHeightMetrics) {
  const fallback = refNormalize(metrics?.fallbackPx, LIST_ROW_ESTIMATE_PX);
  if (total <= 0) return { top: 0, height: fallback, totalHeight: 0 };
  const clampedIdx = Math.max(0, Math.min(total - 1, index));
  let top = 0;
  let totalHeight = 0;
  let height = fallback;
  for (let i = 0; i < total; i += 1) {
    const h = refNormalize(metrics?.heights.get(i), fallback);
    if (i < clampedIdx) top += h;
    if (i === clampedIdx) height = h;
    totalHeight += h;
  }
  return { top, height, totalHeight };
}

function refWindow(
  nodes: readonly PositionedNode[],
  scrollTop: number,
  viewportHeight: number,
  focusedIndex: number,
  metrics?: VirtualRowHeightMetrics,
  pinnedIndex: number | null = null,
): VirtualListWindow {
  const total = nodes.length;
  if (total <= LIST_VIRTUALIZE_THRESHOLD) {
    return {
      virtualized: false,
      items: nodes.map((pn, index) => ({ pn, index })),
      topPad: 0,
      bottomPad: 0,
    };
  }
  const fallback = refNormalize(metrics?.fallbackPx, LIST_ROW_ESTIMATE_PX);
  const safeViewport = Math.max(
    fallback,
    Number.isFinite(viewportHeight) && viewportHeight > 0
      ? viewportHeight
      : LIST_VIEWPORT_FALLBACK_PX,
  );
  const safeScrollTop = Math.max(0, Number.isFinite(scrollTop) ? scrollTop : 0);
  const offsets = new Float64Array(total + 1);
  let acc = 0;
  for (let i = 0; i < total; i += 1) {
    offsets[i] = acc;
    acc += refNormalize(metrics?.heights.get(i), fallback);
  }
  offsets[total] = acc;
  const totalHeight = acc;
  const clampedScrollTop = Math.min(safeScrollTop, Math.max(0, totalHeight - safeViewport));
  const viewBottom = clampedScrollTop + safeViewport;
  let lo = 0;
  let hi = total - 1;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (offsets[mid + 1]! <= clampedScrollTop) lo = mid + 1;
    else hi = mid;
  }
  let visibleEnd = lo + 1;
  while (visibleEnd < total && offsets[visibleEnd]! < viewBottom) visibleEnd += 1;
  let start = Math.max(0, lo - OVERSCAN);
  let end = Math.min(total, visibleEnd + OVERSCAN);
  if (
    pinnedIndex !== null &&
    pinnedIndex >= 0 &&
    pinnedIndex < total &&
    (pinnedIndex < start || pinnedIndex >= end)
  ) {
    const targetTop = Math.max(
      0,
      Math.min(totalHeight - safeViewport, offsets[pinnedIndex]! - safeViewport * 0.5),
    );
    const targetBottom = targetTop + safeViewport;
    let pLo = 0;
    let pHi = total - 1;
    while (pLo < pHi) {
      const mid = (pLo + pHi) >>> 1;
      if (offsets[mid + 1]! <= targetTop) pLo = mid + 1;
      else pHi = mid;
    }
    let pEnd = pLo + 1;
    while (pEnd < total && offsets[pEnd]! < targetBottom) pEnd += 1;
    start = Math.max(0, Math.min(pLo - OVERSCAN, pinnedIndex));
    end = Math.min(total, Math.max(pEnd + OVERSCAN, pinnedIndex + 1));
  } else if (focusedIndex >= 0 && focusedIndex < total) {
    if (focusedIndex < start && start - focusedIndex <= OVERSCAN * 2) start = focusedIndex;
    else if (focusedIndex >= end && focusedIndex - end <= OVERSCAN * 2) end = Math.min(total, focusedIndex + 1);
  }
  return {
    virtualized: true,
    items: Array.from({ length: end - start }, (_, k) => ({ pn: nodes[start + k]!, index: start + k })),
    topPad: Math.round(offsets[start]!),
    bottomPad: Math.round(Math.max(0, totalHeight - offsets[end]!)),
  };
}

test("sparse and dense cached virtual window + bounds match dense linear reference identically", () => {
  const configs: ReadonlyArray<{
    readonly label: string;
    readonly total: number;
    readonly fallbackPx: number;
    readonly measured: ReadonlyArray<readonly [number, number]>;
  }> = [
    {
      label: "sparse_large_heterogeneous",
      total: 1200,
      fallbackPx: 64,
      measured: [
        [-1, 99], // out-of-range ignored
        [1200, 99], // out-of-range ignored
        [0, 118],
        [1, 30],
        [7, 150],
        [42, 24],
        [43, 12], // below MIN_H -> fallback
        [44, Number.NaN], // NaN -> fallback
        [300, 96],
        [600, 140],
        [1198, 88],
        [1199, 132],
      ],
    },
    {
      label: "sparse_with_only_out_of_range_keys",
      total: 600,
      fallbackPx: 50,
      measured: [
        [-5, 80],
        [999, 120],
      ],
    },
    {
      label: "dense_small_200",
      total: 200,
      fallbackPx: 88,
      measured: Array.from({ length: 160 }, (_, i) => [i, i % 3 === 0 ? 118 : i % 3 === 1 ? 86 : 52] as const),
    },
    {
      label: "dense_large_600",
      total: 600,
      fallbackPx: 52,
      measured: Array.from({ length: 400 }, (_, i) => [i, 40 + (i % 7) * 14] as const),
    },
  ];

  for (const cfg of configs) {
    const nodes = makePositionedNodes(cfg.total);
    const heights = new Map<number, number>(cfg.measured);
    const metrics: VirtualRowHeightMetrics = { heights, fallbackPx: cfg.fallbackPx };

    // Exhaustive bounds parity on key boundaries + strided sample
    const sampleIndices = [0, 1, 2, 7, 42, 43, 44, 159, 160, 299, 300, 301, cfg.total - 2, cfg.total - 1];
    for (const idx of sampleIndices) {
      if (idx >= cfg.total) continue;
      assert.deepEqual(
        computeListItemBounds(cfg.total, idx, metrics),
        refBounds(cfg.total, idx, metrics),
        `bounds mismatch in ${cfg.label} at idx=${idx}`,
      );
    }

    // Window parity across scroll offsets, exact row boundaries, overshoot, focus, and pins
    const { totalHeight } = refBounds(cfg.total, 0, metrics);
    const scrollPositions = [
      0,
      1,
      117,
      118,
      119,
      148,
      416,
      1500,
      Math.floor(totalHeight * 0.25),
      Math.floor(totalHeight * 0.5),
      Math.floor(totalHeight * 0.75),
      Math.max(0, totalHeight - 416),
      totalHeight + 1000,
    ];
    for (const scrollTop of scrollPositions) {
      for (const pinnedIndex of [null, 0, Math.floor(cfg.total / 2), cfg.total - 1]) {
        const fast = computeListVirtualWindow(nodes, scrollTop, 416, 10, metrics, pinnedIndex);
        const ref = refWindow(nodes, scrollTop, 416, 10, metrics, pinnedIndex);
        assert.equal(fast.virtualized, ref.virtualized, `${cfg.label} virtualized`);
        assert.equal(fast.topPad, ref.topPad, `${cfg.label} topPad @ scroll=${scrollTop} pin=${pinnedIndex}`);
        assert.equal(fast.bottomPad, ref.bottomPad, `${cfg.label} bottomPad @ scroll=${scrollTop} pin=${pinnedIndex}`);
        assert.deepEqual(
          fast.items.map((x) => x.index),
          ref.items.map((x) => x.index),
          `${cfg.label} item indices @ scroll=${scrollTop} pin=${pinnedIndex}`,
        );
      }
    }
  }
});
