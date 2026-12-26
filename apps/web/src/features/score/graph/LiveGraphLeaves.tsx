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

function normalizeRowHeight(value: number | undefined, fallback: number): number {
  return value !== undefined && Number.isFinite(value) && value >= MIN_VIRTUAL_ROW_HEIGHT_PX
    ? value
    : fallback;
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
  let top = 0;
  let totalHeight = 0;
  let height = fallback;
  for (let i = 0; i < total; i += 1) {
    const h = normalizeRowHeight(metrics.heights.get(i), fallback);
    if (i < clampedIdx) top += h;
    if (i === clampedIdx) height = h;
    totalHeight += h;
  }
  return { top, height, totalHeight };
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
    const offsets = new Float64Array(total + 1);
    let acc = 0;
    for (let i = 0; i < total; i += 1) {
      offsets[i] = acc;
      acc += normalizeRowHeight(metrics!.heights.get(i), fallback);
    }
    offsets[total] = acc;
    const totalHeight = acc;
    const clampedScrollTop = Math.min(safeScrollTop, Math.max(0, totalHeight - safeViewport));
    const viewBottom = clampedScrollTop + safeViewport;

    let lo = 0;
    let hi = total - 1;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (offsets[mid + 1]! <= clampedScrollTop) {
        lo = mid + 1;
      } else {
        hi = mid;
      }
    }
    const visibleStart = lo;

    let visibleEnd = visibleStart + 1;
    while (visibleEnd < total && offsets[visibleEnd]! < viewBottom) {
      visibleEnd += 1;
    }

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
        Math.min(totalHeight - safeViewport, offsets[pinnedIndex]! - safeViewport * 0.5),
      );
      const targetBottom = targetTop + safeViewport;
      let pLo = 0;
      let pHi = total - 1;
      while (pLo < pHi) {
        const mid = (pLo + pHi) >>> 1;
        if (offsets[mid + 1]! <= targetTop) {
          pLo = mid + 1;
        } else {
          pHi = mid;
        }
      }
      let pEnd = pLo + 1;
      while (pEnd < total && offsets[pEnd]! < targetBottom) {
        pEnd += 1;
      }
      start = Math.max(0, Math.min(pLo - LIST_OVERSCAN_ROWS, pinnedIndex));
      end = Math.min(total, Math.max(pEnd + LIST_OVERSCAN_ROWS, pinnedIndex + 1));
    } else if (focusedIndex >= 0 && focusedIndex < total) {
      if (focusedIndex < start && start - focusedIndex <= LIST_OVERSCAN_ROWS * 2) {
        start = focusedIndex;
      } else if (focusedIndex >= end && focusedIndex - end <= LIST_OVERSCAN_ROWS * 2) {
        end = Math.min(total, focusedIndex + 1);
      }
    }

    topPad = Math.round(offsets[start]!);
    bottomPad = Math.round(Math.max(0, totalHeight - offsets[end]!));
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
            <span className="score-graph-line-tag type-hash" data-ui-number="true">
              L{node.span.line}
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
