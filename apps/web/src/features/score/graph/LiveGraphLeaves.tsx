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

export function computeListVirtualWindow(
  nodes: readonly PositionedNode[],
  scrollTop: number,
  viewportHeight: number,
  focusedIndex: number,
): VirtualListWindow {
  const total = nodes.length;
  if (total <= LIST_VIRTUALIZE_THRESHOLD) {
    const items: VirtualListWindowItem[] = [];
    for (let i = 0; i < total; i += 1) {
      items.push({ pn: nodes[i]!, index: i });
    }
    return { virtualized: false, items, topPad: 0, bottomPad: 0 };
  }

  const visibleStart = Math.floor(scrollTop / LIST_ROW_ESTIMATE_PX);
  const visibleCount = Math.ceil(viewportHeight / LIST_ROW_ESTIMATE_PX) + 1;
  let start = Math.max(0, visibleStart - LIST_OVERSCAN_ROWS);
  let end = Math.min(total, visibleStart + visibleCount + LIST_OVERSCAN_ROWS);

  if (focusedIndex >= 0 && focusedIndex < total) {
    if (focusedIndex < start && start - focusedIndex <= LIST_OVERSCAN_ROWS * 2) {
      start = focusedIndex;
    } else if (focusedIndex >= end && focusedIndex - end <= LIST_OVERSCAN_ROWS * 2) {
      end = Math.min(total, focusedIndex + 1);
    }
  }

  const items: VirtualListWindowItem[] = [];
  for (let i = start; i < end; i += 1) {
    items.push({ pn: nodes[i]!, index: i });
  }
  return {
    virtualized: true,
    items,
    topPad: start * LIST_ROW_ESTIMATE_PX,
    bottomPad: Math.max(0, (total - end) * LIST_ROW_ESTIMATE_PX),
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
