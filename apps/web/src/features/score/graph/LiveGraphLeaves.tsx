"use client";

import React, { useCallback } from "react";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import type { StatusGlyphState } from "@/lib/domain/glyphForState";
import { formatInteger, type AppLocale } from "@/lib/format/amount";
import type { LiveGraphNodeDto } from "../lsp/types";
import { formatCategoryCode, type NodeRelation, type PositionedNode } from "./graphLayout";

export const LIST_VIRTUALIZE_THRESHOLD = 60;
export const LIST_ROW_ESTIMATE_PX = 46;
export const LIST_VIEWPORT_FALLBACK_PX = 416;
const LIST_OVERSCAN_ROWS = 6;
const NODE_LABEL_CALL_RE = /^(.+?)\s+\(([^)]+)\)$/;

function glyphForLeafNode(node: LiveGraphNodeDto): StatusGlyphState {
  if (node.diagnostic_severity === "error" || node.state === "failed") return "failed";
  if (node.diagnostic_severity === "warning" || node.state === "blocked") return "caution";
  if (node.category === "bridge") return "bridge-pending";
  if (node.state === "optimized_away") return "skipped";
  if (node.category === "position") return "succeeded";
  if (node.category === "read") return "queued";
  if (node.bundle_id !== null) return "atomic-bundle";
  return "queued";
}

function splitLeafNodeLabel(label: string): {
  readonly title: string;
  readonly callDetail: string | null;
} {
  const match = NODE_LABEL_CALL_RE.exec(label.trim());
  if (!match || !match[1] || !match[2]) {
    return { title: label, callDetail: null };
  }
  return { title: match[1].trim(), callDetail: match[2].trim() };
}

export interface VirtualListWindowItem {
  readonly pn: PositionedNode;
  readonly index: number;
}

export interface VirtualListWindow {
  readonly virtualized: boolean;
  readonly items: readonly VirtualListWindowItem[];
  readonly topPad: number;
  readonly bottomPad: number;
}

export interface VirtualRowHeightMetrics {
  readonly heights: ReadonlyMap<number, number>;
  readonly fallbackPx: number;
}

const MIN_VIRTUAL_ROW_HEIGHT_PX = 24;
const SPARSE_INDEX_MIN_TOTAL = 256;

function normalizeRowHeight(value: number | undefined, fallback: number): number {
  return value !== undefined && Number.isFinite(value) && value >= MIN_VIRTUAL_ROW_HEIGHT_PX
    ? value
    : fallback;
}

interface SparseHeightIndex {
  readonly kind: "sparse";
  readonly total: number;
  readonly fallback: number;
  readonly mapSize: number;
  readonly indices: Int32Array;
  readonly rowHeights: Float64Array;
  readonly prefixDelta: Float64Array;
  readonly totalHeight: number;
}

interface DenseHeightIndex {
  readonly kind: "dense";
  readonly total: number;
  readonly fallback: number;
  readonly mapSize: number;
  readonly offsets: Float64Array;
  readonly totalHeight: number;
}

type CachedHeightIndex = SparseHeightIndex | DenseHeightIndex;

const HEIGHT_INDEX_CACHE = new WeakMap<ReadonlyMap<number, number>, CachedHeightIndex>();

function lowerBoundInt32(sorted: Int32Array, target: number): number {
  let lo = 0;
  let hi = sorted.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (sorted[mid]! < target) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo;
}

function getOrBuildHeightIndex(
  total: number,
  fallback: number,
  heights: ReadonlyMap<number, number>,
): CachedHeightIndex {
  const mapSize = heights.size;
  const cached = HEIGHT_INDEX_CACHE.get(heights);
  if (
    cached !== undefined &&
    cached.total === total &&
    cached.fallback === fallback &&
    cached.mapSize === mapSize
  ) {
    return cached;
  }

  let built: CachedHeightIndex;
  if (total > SPARSE_INDEX_MIN_TOTAL && mapSize < (total >>> 2)) {
    const validKeys: number[] = [];
    for (const k of heights.keys()) {
      if (Number.isInteger(k) && k >= 0 && k < total) {
        validKeys.push(k);
      }
    }
    validKeys.sort((a, b) => a - b);
    const len = validKeys.length;
    const indices = new Int32Array(len);
    const rowHeights = new Float64Array(len);
    const prefixDelta = new Float64Array(len + 1);
    let deltaAcc = 0;
    for (let j = 0; j < len; j += 1) {
      const rowIdx = validKeys[j]!;
      const h = normalizeRowHeight(heights.get(rowIdx), fallback);
      indices[j] = rowIdx;
      rowHeights[j] = h;
      deltaAcc += h - fallback;
      prefixDelta[j + 1] = deltaAcc;
    }
    built = {
      kind: "sparse",
      total,
      fallback,
      mapSize,
      indices,
      rowHeights,
      prefixDelta,
      totalHeight: total * fallback + deltaAcc,
    };
  } else {
    const offsets = new Float64Array(total + 1);
    let acc = 0;
    for (let i = 0; i < total; i += 1) {
      offsets[i] = acc;
      acc += normalizeRowHeight(heights.get(i), fallback);
    }
    offsets[total] = acc;
    built = {
      kind: "dense",
      total,
      fallback,
      mapSize,
      offsets,
      totalHeight: acc,
    };
  }

  HEIGHT_INDEX_CACHE.set(heights, built);
  return built;
}

function offsetAtIndex(index: CachedHeightIndex, row: number): number {
  if (index.kind === "dense") {
    return index.offsets[row]!;
  }
  const count = lowerBoundInt32(index.indices, row);
  return row * index.fallback + index.prefixDelta[count]!;
}

function rowHeightAtIndex(index: CachedHeightIndex, row: number): number {
  if (index.kind === "dense") {
    return index.offsets[row + 1]! - index.offsets[row]!;
  }
  const pos = lowerBoundInt32(index.indices, row);
  return pos < index.indices.length && index.indices[pos] === row
    ? index.rowHeights[pos]!
    : index.fallback;
}

/** Finds the smallest row index `r` in `[0, total - 1]` with `offset(r + 1) > targetTop`. */
function findRowAtOffset(index: CachedHeightIndex, targetTop: number): number {
  const { total } = index;
  if (index.kind === "dense") {
    const { offsets } = index;
    let lo = 0;
    let hi = total - 1;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (offsets[mid + 1]! <= targetTop) {
        lo = mid + 1;
      } else {
        hi = mid;
      }
    }
    return lo;
  }

  const { indices, prefixDelta, fallback } = index;
  const len = indices.length;
  if (len === 0) {
    return Math.max(0, Math.min(total - 1, Math.floor(targetTop / fallback)));
  }

  // Binary search measured anchors for first measured row whose bottom exceeds `targetTop`.
  let jLo = 0;
  let jHi = len;
  while (jLo < jHi) {
    const mid = (jLo + jHi) >>> 1;
    const rowBottom = (indices[mid]! + 1) * fallback + prefixDelta[mid + 1]!;
    if (rowBottom <= targetTop) {
      jLo = mid + 1;
    } else {
      jHi = mid;
    }
  }

  const minRow = jLo > 0 ? indices[jLo - 1]! + 1 : 0;
  if (minRow >= total - 1) return total - 1;

  const deltaBefore = prefixDelta[jLo]!;
  const maxRow = jLo < len ? indices[jLo]! : total - 1;
  const maxRowTop = maxRow * fallback + deltaBefore;
  if (jLo < len && targetTop >= maxRowTop) {
    return maxRow;
  }

  const minRowTop = minRow * fallback + deltaBefore;
  let guess = minRow + Math.floor((targetTop - minRowTop) / fallback);
  if (guess < minRow) guess = minRow;
  if (guess > maxRow) guess = maxRow;

  // Exact boundary correction (at most 1 step under IEEE-754 rounding).
  while (guess < maxRow && offsetAtIndex(index, guess + 1) <= targetTop) {
    guess += 1;
  }
  while (guess > minRow && offsetAtIndex(index, guess) > targetTop) {
    guess -= 1;
  }
  return guess;
}

/** Finds the smallest `e` in `[visibleStart + 1, total]` with `offset(e) >= viewBottom`. */
function findRowEndAtOffset(
  index: CachedHeightIndex,
  visibleStart: number,
  viewBottom: number,
): number {
  const { total } = index;
  if (visibleStart + 1 >= total) return total;
  if (viewBottom >= index.totalHeight) return total;
  if (index.kind === "dense") {
    const { offsets } = index;
    let lo = visibleStart + 1;
    let hi = total;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (offsets[mid]! < viewBottom) {
        lo = mid + 1;
      } else {
        hi = mid;
      }
    }
    return lo;
  }
  // Exact row covering `viewBottom`: if `offset(r) < viewBottom <= offset(r + 1)`,
  // `visibleEnd` is `r + 1` unless `offset(r) === viewBottom` (then `r`).
  let row = findRowAtOffset(index, viewBottom);
  while (row < total && offsetAtIndex(index, row) < viewBottom) {
    row += 1;
  }
  while (row > visibleStart + 1 && offsetAtIndex(index, row - 1) >= viewBottom) {
    row -= 1;
  }
  return Math.max(visibleStart + 1, Math.min(total, row));
}

export function computeListItemBounds(
  total: number,
  index: number,
  metrics?: VirtualRowHeightMetrics,
): { readonly top: number; readonly height: number; readonly totalHeight: number } {
  const fallback = normalizeRowHeight(metrics?.fallbackPx, LIST_ROW_ESTIMATE_PX);
  if (total <= 0) {
    return { top: 0, height: fallback, totalHeight: 0 };
  }
  const clampedIdx = Math.max(0, Math.min(total - 1, index));
  if (!metrics || metrics.heights.size === 0) {
    return {
      top: clampedIdx * fallback,
      height: fallback,
      totalHeight: total * fallback,
    };
  }
  const heightIndex = getOrBuildHeightIndex(total, fallback, metrics.heights);
  return {
    top: offsetAtIndex(heightIndex, clampedIdx),
    height: rowHeightAtIndex(heightIndex, clampedIdx),
    totalHeight: heightIndex.totalHeight,
  };
}

export function computeListVirtualWindow(
  nodes: readonly PositionedNode[],
  scrollTop: number,
  viewportHeight: number,
  focusedIndex: number,
  metrics?: VirtualRowHeightMetrics,
  pinnedIndex: number | null = null,
): VirtualListWindow {
  const total = nodes.length;
  if (total <= LIST_VIRTUALIZE_THRESHOLD) {
    const items: VirtualListWindowItem[] = [];
    for (let i = 0; i < total; i += 1) {
      items.push({ pn: nodes[i]!, index: i });
    }
    return { virtualized: false, items, topPad: 0, bottomPad: 0 };
  }

  const fallback = normalizeRowHeight(metrics?.fallbackPx, LIST_ROW_ESTIMATE_PX);
  const safeViewport = Math.max(
    fallback,
    Number.isFinite(viewportHeight) && viewportHeight > 0
      ? viewportHeight
      : LIST_VIEWPORT_FALLBACK_PX,
  );
  const safeScrollTop = Math.max(0, Number.isFinite(scrollTop) ? scrollTop : 0);
  const hasMeasured = Boolean(metrics && metrics.heights.size > 0);

  let start = 0;
  let end = total;
  let topPad = 0;
  let bottomPad = 0;

  if (!hasMeasured) {
    const visibleCount = Math.max(1, Math.ceil(safeViewport / fallback) + 1);
    const maxVisibleStart = Math.max(0, total - visibleCount);
    const visibleStart = Math.min(maxVisibleStart, Math.floor(safeScrollTop / fallback));
    start = Math.max(0, visibleStart - LIST_OVERSCAN_ROWS);
    end = Math.min(total, visibleStart + visibleCount + LIST_OVERSCAN_ROWS);

    if (
      pinnedIndex !== null &&
      pinnedIndex >= 0 &&
      pinnedIndex < total &&
      (pinnedIndex < start || pinnedIndex >= end)
    ) {
      const anchorStart = Math.max(
        0,
        Math.min(maxVisibleStart, pinnedIndex - Math.floor(visibleCount / 2)),
      );
      start = Math.max(0, Math.min(anchorStart - LIST_OVERSCAN_ROWS, pinnedIndex));
      end = Math.min(
        total,
        Math.max(anchorStart + visibleCount + LIST_OVERSCAN_ROWS, pinnedIndex + 1),
      );
    } else if (focusedIndex >= 0 && focusedIndex < total) {
      if (focusedIndex < start && start - focusedIndex <= LIST_OVERSCAN_ROWS * 2) {
        start = focusedIndex;
      } else if (focusedIndex >= end && focusedIndex - end <= LIST_OVERSCAN_ROWS * 2) {
        end = Math.min(total, focusedIndex + 1);
      }
    }

    topPad = Math.round(start * fallback);
    bottomPad = Math.round(Math.max(0, (total - end) * fallback));
  } else {
    const heightIndex = getOrBuildHeightIndex(total, fallback, metrics!.heights);
    const { totalHeight } = heightIndex;
    const clampedScrollTop = Math.min(safeScrollTop, Math.max(0, totalHeight - safeViewport));
    const viewBottom = clampedScrollTop + safeViewport;

    const visibleStart = findRowAtOffset(heightIndex, clampedScrollTop);
    const visibleEnd = findRowEndAtOffset(heightIndex, visibleStart, viewBottom);

    start = Math.max(0, visibleStart - LIST_OVERSCAN_ROWS);
    end = Math.min(total, visibleEnd + LIST_OVERSCAN_ROWS);

    if (
      pinnedIndex !== null &&
      pinnedIndex >= 0 &&
      pinnedIndex < total &&
      (pinnedIndex < start || pinnedIndex >= end)
    ) {
      const targetTop = Math.max(
        0,
        Math.min(
          totalHeight - safeViewport,
          offsetAtIndex(heightIndex, pinnedIndex) - safeViewport * 0.5,
        ),
      );
      const targetBottom = targetTop + safeViewport;
      const pLo = findRowAtOffset(heightIndex, targetTop);
      const pEnd = findRowEndAtOffset(heightIndex, pLo, targetBottom);
      start = Math.max(0, Math.min(pLo - LIST_OVERSCAN_ROWS, pinnedIndex));
      end = Math.min(total, Math.max(pEnd + LIST_OVERSCAN_ROWS, pinnedIndex + 1));
    } else if (focusedIndex >= 0 && focusedIndex < total) {
      if (focusedIndex < start && start - focusedIndex <= LIST_OVERSCAN_ROWS * 2) {
        start = focusedIndex;
      } else if (focusedIndex >= end && focusedIndex - end <= LIST_OVERSCAN_ROWS * 2) {
        end = Math.min(total, focusedIndex + 1);
      }
    }

    topPad = Math.round(offsetAtIndex(heightIndex, start));
    bottomPad = Math.round(Math.max(0, totalHeight - offsetAtIndex(heightIndex, end)));
  }

  const items: VirtualListWindowItem[] = [];
  for (let i = start; i < end; i += 1) {
    items.push({ pn: nodes[i]!, index: i });
  }
  return {
    virtualized: true,
    items,
    topPad,
    bottomPad,
  };
}

export interface GraphNodeButtonProps {
  readonly pn: PositionedNode;
  readonly index: number;
  readonly relation: NodeRelation;
  readonly isFocused: boolean;
  readonly locale: AppLocale;
  readonly errShort: string;
  readonly warnShort: string;
  readonly onActivate: (node: LiveGraphNodeDto, index: number) => void;
  readonly onKeyDown: (ev: React.KeyboardEvent<HTMLButtonElement>, index: number) => void;
  readonly onRegisterRef: (index: number, el: HTMLButtonElement | null) => void;
}

export const GraphNodeButton = React.memo(function GraphNodeButton({
  pn,
  index,
  relation,
  isFocused,
  locale,
  errShort,
  warnShort,
  onActivate,
  onKeyDown,
  onRegisterRef,
}: GraphNodeButtonProps) {
  const { node } = pn;
  const isSelected = relation === "selected";
  const { title, callDetail } = splitLeafNodeLabel(node.label);
  const flowPart = node.inputs[0] ?? node.outputs[0] ?? null;
  const flowSummary =
    [callDetail, flowPart].filter(Boolean).join(" · ") || node.protocol || node.stage;

  const setRef = useCallback(
    (el: HTMLButtonElement | null) => {
      onRegisterRef(index, el);
    },
    [index, onRegisterRef],
  );

  const handleKeyDown = useCallback(
    (ev: React.KeyboardEvent<HTMLButtonElement>) => {
      onKeyDown(ev, index);
    },
    [index, onKeyDown],
  );

  const handleClick = useCallback(() => {
    onActivate(node, index);
  }, [index, node, onActivate]);

  return (
    <button
      type="button"
      ref={setRef}
      data-testid={`score-graph-node-${node.id}`}
      data-node-id={node.id}
      data-relation={relation}
      data-category={node.category}
      data-diag={node.diagnostic_severity ?? undefined}
      aria-current={isSelected ? "true" : undefined}
      tabIndex={isFocused ? 0 : -1}
      onKeyDown={handleKeyDown}
      onClick={handleClick}
      className="score-graph-node"
      style={{
        left: `${pn.x}px`,
        top: `${pn.y}px`,
        width: `${pn.width}px`,
        height: `${pn.height}px`,
      }}
    >
      <span className="score-graph-node-top">
        <span className="score-graph-node-kind">
          <StatusGlyph state={glyphForLeafNode(node)} size={14} decorative />
          <span className="score-graph-cat-tag type-hash">
            {formatCategoryCode(node.category)}
          </span>
        </span>
        <span className="score-graph-node-badges">
          {node.diagnostic_count > 0 && (
            <span
              className={`score-graph-diag-pill type-hash ${
                node.diagnostic_severity === "error"
                  ? "score-graph-diag-pill-error"
                  : "score-graph-diag-pill-warn"
              }`}
              data-ui-number="true"
            >
              {formatInteger(node.diagnostic_count, locale)}{" "}
              {node.diagnostic_severity === "error" ? errShort : warnShort}
            </span>
          )}
          {node.span && (
            <span data-graph-line="true" className="score-graph-line-tag type-hash" data-ui-number="true">
              {`L${node.span.line}`}
            </span>
          )}
        </span>
      </span>
      <span className="score-graph-node-label type-body-sm" title={node.label}>
        {title}
      </span>
      <span className="score-graph-node-sub type-caption" title={flowSummary}>
        {flowSummary}
      </span>
    </button>
  );
});
