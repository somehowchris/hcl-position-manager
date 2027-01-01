"use client";

import {
  computeListItemBounds,
  computeListVirtualWindow,
  GraphNodeButton,
  LIST_ROW_ESTIMATE_PX,
  LIST_VIEWPORT_FALLBACK_PX,
  type VirtualRowHeightMetrics,
} from "./LiveGraphLeaves";

/**
 * Live Solved Dependency Graph for `/score` (ADR-026 / Glacier Ledger Flat Swiss Schematic).
 *
 * - Full-width open hairline band below Editor + Results (zero boxed cards, zero drop shadows).
 * - Renders chain swimlanes, wave columns, corner-tick SVG atomic bundle brackets,
 *   async bridge diamond checkpoints, CVD+ distinct dash patterns & terminal markers.
 * - Dimmed last-valid-graph Saffron strip with "Jump to error" on mid-keystroke syntax error.
 * - Bidirectional sync: editor caret highlights node + traces upstream/downstream edges;
 *   clicking or pressing Enter on a node jumps the CodeMirror caret to its declaration line.
 * - Uses `role="group"` + `aria-pressed` for Graph/List switcher (never a second `role="tablist"`).
 */

import React, {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import type { StatusGlyphState } from "@/lib/domain/glyphForState";
import { formatInteger, type AppLocale } from "@/lib/format/amount";
import { useRailViewport } from "@/lib/rail-viewport/useRailViewport";
import { sameGraphLayout } from "../lsp/graphEquality";
import type {
  LiveGraphDto,
  LiveGraphEdgeKind,
  LiveGraphNodeDto,
  LspEngineMode,
} from "../lsp/types";
import {
  computeSparseNodeRelations,
  EDGE_REL_INBOUND,
  EDGE_REL_OUTBOUND,
  formatCategoryCode,
  formatChainDisplayName,
  getSparseEdgeRelation,
  getSparseNodeRelation,
  hasGraphNode,
  NODE_REL_REMOTE,
  NODE_REL_SELECTED,
  nodeRelationFromCode,
  prepareGraphLayout,
  type EdgeRelation,
  type GraphLayoutResult,
  type PositionedBundle,
  type RelationGraph,
  type RoutedEdge,
  type SparseRelationGraph,
} from "./graphLayout";
import "./score-graph.css";

const useIsomorphicLayoutEffect =
  typeof window !== "undefined" ? useLayoutEffect : useEffect;

const DENSE_EDGE_THRESHOLD = 300;
const DENSE_SELECTED_EDGE_CAP = 250;
const DENSE_REPEATED_LABEL_CAP = 8;
const DENSE_DIRECT_EXTRA_CAP = 64;

export interface VisibleGraphEdge {
  readonly routed: RoutedEdge;
  readonly relation: "inbound" | "outbound" | "context";
  readonly showLabel: boolean;
}

interface BaseVisualEdgeIndex {
  readonly isDense: boolean;
  readonly repeatedLabels: ReadonlySet<string>;
  readonly unselectedVisible: readonly VisibleGraphEdge[];
  readonly routedIdxByEdgeId: ReadonlyMap<string, number>;
  /** Maps routed edge index -> index inside `unselectedVisible` (or -1 if excluded from base skeleton). */
  readonly baseSlotByRoutedIdx: Int32Array;
  readonly isUniqueEndpointKind: Uint8Array;
}

interface EdgeIndexPair {
  withBoundaries?: BaseVisualEdgeIndex;
  withoutBoundaries?: BaseVisualEdgeIndex;
}

const visualEdgeIndexCache = new WeakMap<readonly RoutedEdge[], EdgeIndexPair>();

function buildBaseVisualEdgeIndex(
  edges: readonly RoutedEdge[],
  hasBoundaries: boolean,
): BaseVisualEdgeIndex {
  const isDense = edges.length > DENSE_EDGE_THRESHOLD;
  const routedIdxByEdgeId = new Map<string, number>();
  const baseSlotByRoutedIdx = new Int32Array(edges.length);
  baseSlotByRoutedIdx.fill(-1);
  const isUniqueEndpointKind = new Uint8Array(edges.length);

  if (!isDense) {
    const unselectedVisible: VisibleGraphEdge[] = [];
    isUniqueEndpointKind.fill(1);
    for (let i = 0; i < edges.length; i += 1) {
      const routed = edges[i]!;
      routedIdxByEdgeId.set(routed.edge.id, i);
      baseSlotByRoutedIdx[i] = i;
      unselectedVisible.push({
        routed,
        relation: "context",
        showLabel:
          Boolean(routed.edge.label) &&
          !(routed.edge.kind === "async_bridge" && hasBoundaries),
      });
    }
    return {
      isDense: false,
      repeatedLabels: new Set<string>(),
      unselectedVisible,
      routedIdxByEdgeId,
      baseSlotByRoutedIdx,
      isUniqueEndpointKind,
    };
  }

  const labelCounts = new Map<string, number>();
  for (let i = 0; i < edges.length; i += 1) {
    const routed = edges[i]!;
    routedIdxByEdgeId.set(routed.edge.id, i);
    const lbl = routed.edge.label;
    if (lbl) labelCounts.set(lbl, (labelCounts.get(lbl) ?? 0) + 1);
  }

  const repeatedLabels = new Set<string>();
  for (const [lbl, cnt] of labelCounts) {
    if (cnt > DENSE_REPEATED_LABEL_CAP) repeatedLabels.add(lbl);
  }

  const seenEndpointKind = new Set<string>();
  const seenOutgoingAsset = new Set<string>();
  const seenIncomingAsset = new Set<string>();
  const unselectedVisible: VisibleGraphEdge[] = [];

  for (let i = 0; i < edges.length; i += 1) {
    const routed = edges[i]!;
    const { edge } = routed;
    const endpointKey = `${edge.from}\0${edge.to}\0${edge.kind}`;
    if (seenEndpointKind.has(endpointKey)) continue;
    seenEndpointKind.add(endpointKey);
    isUniqueEndpointKind[i] = 1;

    const isStructural =
      edge.kind === "position_parent" ||
      edge.kind === "order" ||
      edge.kind === "async_bridge" ||
      edge.kind === "guard";

    let include = isStructural;
    if (!include) {
      const lblKey = edge.label ?? "";
      const outKey = `${edge.from}\0${edge.kind}\0${lblKey}`;
      const inKey = `${edge.to}\0${edge.kind}\0${lblKey}`;
      const needOut = !seenOutgoingAsset.has(outKey);
      const needIn = !seenIncomingAsset.has(inKey);
      if (needOut || needIn) {
        include = true;
        seenOutgoingAsset.add(outKey);
        seenIncomingAsset.add(inKey);
      }
    }

    if (!include) continue;

    const lbl = edge.label;
    const isRepeatedNoise = lbl !== null && lbl !== "" && repeatedLabels.has(lbl);
    const showLabel =
      Boolean(lbl) &&
      !isRepeatedNoise &&
      !(edge.kind === "async_bridge" && hasBoundaries);

    baseSlotByRoutedIdx[i] = unselectedVisible.length;
    unselectedVisible.push({ routed, relation: "context", showLabel });
  }

  return {
    isDense: true,
    repeatedLabels,
    unselectedVisible,
    routedIdxByEdgeId,
    baseSlotByRoutedIdx,
    isUniqueEndpointKind,
  };
}

function getBaseVisualEdgeIndex(
  edges: readonly RoutedEdge[],
  hasBoundaries: boolean,
): BaseVisualEdgeIndex {
  let pair = visualEdgeIndexCache.get(edges);
  if (!pair) {
    pair = {};
    visualEdgeIndexCache.set(edges, pair);
  }
  if (hasBoundaries) {
    if (!pair.withBoundaries) {
      pair.withBoundaries = buildBaseVisualEdgeIndex(edges, true);
    }
    return pair.withBoundaries;
  }
  if (!pair.withoutBoundaries) {
    pair.withoutBoundaries = buildBaseVisualEdgeIndex(edges, false);
  }
  return pair.withoutBoundaries;
}

const EMPTY_VISIBLE_EDGES: readonly VisibleGraphEdge[] = [];

/**
 * Selects only direct 1-hop highlighted edges incident on `selectedId` that were omitted
 * from the deduplicated dense base skeleton. Keeping every edge as an individual SVG `<path>`
 * preserves Skia's spatial viewport culling while avoiding O(E) re-selection on cursor moves.
 */
export function selectDirectExtraDenseEdges(
  edges: readonly RoutedEdge[],
  graphToRouted: Int32Array | null,
  sparseRelations: SparseRelationGraph | null,
  hasBoundaries: boolean,
): readonly VisibleGraphEdge[] {
  if (
    !sparseRelations ||
    sparseRelations.selectedId === null ||
    (sparseRelations.inboundEdgeIndices.length === 0 &&
      sparseRelations.outboundEdgeIndices.length === 0)
  ) {
    return EMPTY_VISIBLE_EDGES;
  }

  const index = getBaseVisualEdgeIndex(edges, hasBoundaries);
  if (!index.isDense) return EMPTY_VISIBLE_EDGES;

  const uniqueFlags = index.isUniqueEndpointKind;
  const baseSlots = index.baseSlotByRoutedIdx;
  const selectedId = sparseRelations.selectedId;
  const extras: VisibleGraphEdge[] = [];

  const collect = (edgeIndices: Int32Array, relation: "inbound" | "outbound") => {
    for (let i = 0; i < edgeIndices.length; i += 1) {
      if (extras.length >= DENSE_DIRECT_EXTRA_CAP) return;
      const gIdx = edgeIndices[i]!;
      const rIdx = graphToRouted ? graphToRouted[gIdx]! : gIdx;
      if (
        rIdx < 0 ||
        rIdx >= edges.length ||
        uniqueFlags[rIdx] === 0 ||
        baseSlots[rIdx] !== -1
      ) {
        continue;
      }
      const routed = edges[rIdx]!;
      const { edge } = routed;
      if (edge.from !== selectedId && edge.to !== selectedId) continue;
      const showLabel =
        Boolean(edge.label) &&
        !(edge.kind === "async_bridge" && hasBoundaries);
      extras.push({ routed, relation, showLabel });
    }
  };

  collect(sparseRelations.inboundEdgeIndices, "inbound");
  collect(sparseRelations.outboundEdgeIndices, "outbound");
  return extras.length > 0 ? extras : EMPTY_VISIBLE_EDGES;
}

/**
 * Deduplicates redundant Cartesian visual edge overlays when a dense graph
 * (>300 edges) arrives, while preserving 100% of structural dependency edges
 * (`position_parent`, `order`, `async_bridge`, `guard`), every node's primary
 * incoming/outgoing asset/data flows, and active selection traces.
 */
export function selectVisualEdges(
  edges: readonly RoutedEdge[],
  relations: RelationGraph | null,
  hasBoundaries: boolean,
): readonly VisibleGraphEdge[] {
  const index = getBaseVisualEdgeIndex(edges, hasBoundaries);
  if (relations === null) {
    return index.unselectedVisible;
  }

  if (!index.isDense) {
    const out: VisibleGraphEdge[] = [];
    for (let i = 0; i < edges.length; i += 1) {
      const routed = edges[i]!;
      out.push({
        routed,
        relation: relations.edgeRelations.get(routed.edge.id) ?? "context",
        showLabel:
          Boolean(routed.edge.label) &&
          !(routed.edge.kind === "async_bridge" && hasBoundaries),
      });
    }
    return out;
  }

  const repeatedLabels = index.repeatedLabels;
  const seenEndpointKind = new Set<string>();
  const seenOutgoingAsset = new Set<string>();
  const seenIncomingAsset = new Set<string>();
  let selectedKept = 0;
  const kept: VisibleGraphEdge[] = [];

  for (let i = 0; i < edges.length; i += 1) {
    const routed = edges[i]!;
    const { edge } = routed;
    const relation = relations.edgeRelations.get(edge.id) ?? "context";
    const endpointKey = `${edge.from}\0${edge.to}\0${edge.kind}`;
    if (seenEndpointKind.has(endpointKey)) continue;

    const isStructural =
      edge.kind === "position_parent" ||
      edge.kind === "order" ||
      edge.kind === "async_bridge" ||
      edge.kind === "guard";
    const isHighlighted = relation === "inbound" || relation === "outbound";

    let include = false;
    if (isStructural) {
      include = true;
    } else if (isHighlighted && selectedKept < DENSE_SELECTED_EDGE_CAP) {
      include = true;
      selectedKept += 1;
    } else {
      const lblKey = edge.label ?? "";
      const outKey = `${edge.from}\0${edge.kind}\0${lblKey}`;
      const inKey = `${edge.to}\0${edge.kind}\0${lblKey}`;
      const needOut = !seenOutgoingAsset.has(outKey);
      const needIn = !seenIncomingAsset.has(inKey);
      if (needOut || needIn) {
        include = true;
        seenOutgoingAsset.add(outKey);
        seenIncomingAsset.add(inKey);
      }
    }

    if (!include) continue;
    seenEndpointKind.add(endpointKey);

    const lbl = edge.label;
    const isRepeatedNoise =
      !isHighlighted &&
      lbl !== null &&
      lbl !== "" &&
      repeatedLabels.has(lbl);
    const showLabel =
      Boolean(lbl) &&
      !isRepeatedNoise &&
      !(edge.kind === "async_bridge" && hasBoundaries);

    kept.push({ routed, relation, showLabel });
  }

  return kept;
}

export interface LiveDependencyGraphProps {
  readonly graph: LiveGraphDto | null;
  readonly engineMode: LspEngineMode;
  readonly activeNodeId: string | null;
  readonly isStale: boolean;
  readonly staleErrorLine: number | null;
  readonly staleErrorCol: number | null;
  readonly onSelectNode: (node: LiveGraphNodeDto) => void;
  readonly onJumpToError?: (line: number, col: number) => void;
  /** Optional initial view mode override (useful for unit tests). */
  readonly initialViewMode?: "graph" | "list";
}

function glyphForNode(node: LiveGraphNodeDto): StatusGlyphState {
  if (node.diagnostic_severity === "error" || node.state === "failed") return "failed";
  if (node.diagnostic_severity === "warning" || node.state === "blocked") return "caution";
  if (node.category === "bridge") return "bridge-pending";
  if (node.state === "optimized_away") return "skipped";
  if (node.category === "position") return "succeeded";
  if (node.category === "read") return "queued";
  if (node.bundle_id !== null) return "atomic-bundle";
  return "queued";
}

const NODE_LABEL_CALL_RE = /^(.+?)\s+\(([^)]+)\)$/;

/**
 * Splits a Rust-formatted action label like `"wrap_eth_deposit_weth (weth_base::deposit)"`
 * into a clean primary title and optional `contract::method` detail so nodes never truncate
 * mid-parenthetical.
 */
export function splitNodeLabel(label: string): {
  readonly title: string;
  readonly callDetail: string | null;
} {
  const match = NODE_LABEL_CALL_RE.exec(label.trim());
  if (!match || !match[1] || !match[2]) {
    return { title: label, callDetail: null };
  }
  return { title: match[1].trim(), callDetail: match[2].trim() };
}

function markerIdForEdge(prefix: string, kind: LiveGraphEdgeKind): string {
  switch (kind) {
    case "position_parent":
      return `url(#${prefix}-diamond)`;
    case "guard":
      return `url(#${prefix}-bar)`;
    case "order":
      return `url(#${prefix}-chevron)`;
    case "asset_flow":
    case "data_flow":
    case "async_bridge":
      return `url(#${prefix}-arrow)`;
  }
}

const StaticGraphSvgDefs = React.memo(function StaticGraphSvgDefs({
  markerPrefix,
}: {
  readonly markerPrefix: string;
}) {
  return (
    <defs>
      <marker
        id={`${markerPrefix}-arrow`}
        viewBox="0 0 10 10"
        refX="8.5"
        refY="5"
        markerWidth="6.5"
        markerHeight="6.5"
        orient="auto-start-reverse"
      >
        <path d="M 1 1.5 L 9 5 L 1 8.5 Z" fill="currentColor" />
      </marker>
      <marker
        id={`${markerPrefix}-diamond`}
        viewBox="0 0 12 12"
        refX="10"
        refY="6"
        markerWidth="7"
        markerHeight="7"
        orient="auto"
      >
        <polygon
          points="6,1.5 10.5,6 6,10.5 1.5,6"
          fill="var(--sheet)"
          stroke="currentColor"
          strokeWidth="1.6"
        />
      </marker>
      <marker
        id={`${markerPrefix}-bar`}
        viewBox="0 0 8 12"
        refX="6"
        refY="6"
        markerWidth="6"
        markerHeight="8"
        orient="auto"
      >
        <line
          x1="6"
          y1="1.5"
          x2="6"
          y2="10.5"
          stroke="currentColor"
          strokeWidth="2.2"
          strokeLinecap="round"
        />
      </marker>
      <marker
        id={`${markerPrefix}-chevron`}
        viewBox="0 0 10 10"
        refX="8"
        refY="5"
        markerWidth="6"
        markerHeight="6"
        orient="auto"
      >
        <path
          d="M 2 1.8 L 8 5 L 2 8.2"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.8"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </marker>
    </defs>
  );
});

const StaticGraphStageChrome = React.memo(function StaticGraphStageChrome({
  layout,
  locale,
  waveLabel,
}: {
  readonly layout: GraphLayoutResult;
  readonly locale: "en-US" | "de-CH" | "pseudo";
  readonly waveLabel: string;
}) {
  return (
    <>
      {/* 1. Chain Swimlanes */}
      {layout.lanes.map((lane) => (
        <div
          key={lane.chain}
          data-testid={`score-graph-lane-${lane.chain}`}
          data-parity={lane.index % 2 === 0 ? "even" : "odd"}
          className="score-graph-lane"
          style={{
            top: `${lane.y}px`,
            height: `${lane.height}px`,
            width: "100%",
          }}
        >
          <span className="score-graph-lane-label type-caption">{lane.displayName}</span>
        </div>
      ))}

      {/* 2. Wave Column Headers & Hairlines */}
      {layout.waves.map((wave) => (
        <div
          key={wave.wave}
          data-testid={`score-graph-wave-${wave.wave}`}
          className="score-graph-wave-col"
          style={{
            left: `${wave.x}px`,
            width: `${wave.width}px`,
            height: `${layout.worldHeight}px`,
          }}
        >
          <span className="score-graph-wave-label type-hash" data-ui-number="true">
            {waveLabel} {formatInteger(wave.wave, locale)}
          </span>
        </div>
      ))}
    </>
  );
});

const StaticGraphBoundaries = React.memo(function StaticGraphBoundaries({
  layout,
}: {
  readonly layout: GraphLayoutResult;
}) {
  if (layout.boundaries.length === 0) return null;
  return (
    <>
      {layout.boundaries.map((pb) => (
        <div
          key={pb.boundary.boundary_id}
          data-testid={`score-graph-boundary-${pb.boundary.boundary_id}`}
          className="score-graph-boundary"
          style={{ left: `${pb.x}px`, top: `${pb.y}px` }}
        >
          <StatusGlyph state="bridge-pending" size={14} decorative />
          <span className="score-graph-boundary-text type-hash">
            {pb.boundary.bridge_protocol}
            {pb.boundary.eta_p50_secs > 0 ? ` ~${pb.boundary.eta_p50_secs}s` : ""}
          </span>
        </div>
      ))}
    </>
  );
});

const GraphBundleLeaf = React.memo(function GraphBundleLeaf({
  pb,
  isSelected,
  onRegisterRef,
}: {
  readonly pb: PositionedBundle;
  readonly isSelected: boolean;
  readonly onRegisterRef?: (bundleId: number, el: SVGGElement | null) => void;
}) {
  const tick = 9;
  const x1 = pb.x;
  const y1 = pb.y;
  const x2 = pb.x + pb.width;
  const y2 = pb.y + pb.height;
  const bundleId = pb.bundle.bundle_id;
  const setRef = useCallback(
    (el: SVGGElement | null) => {
      onRegisterRef?.(bundleId, el);
    },
    [bundleId, onRegisterRef],
  );
  return (
    <g
      ref={onRegisterRef ? setRef : undefined}
      data-testid={`score-graph-bundle-${bundleId}`}
      data-selected={isSelected ? "true" : "false"}
      className="score-graph-bundle"
    >
      <path
        d={`M ${x1} ${y1 + tick} V ${y1} H ${x1 + tick} M ${x2 - tick} ${y1} H ${x2} V ${y1 + tick} M ${x1} ${y2 - tick} V ${y2} H ${x1 + tick} M ${x2 - tick} ${y2} H ${x2} V ${y2 - tick}`}
        fill="none"
        stroke="currentColor"
        strokeWidth="1.25"
      />
      <text x={x1 + tick + 5} y={y1 + 4} className="score-graph-bundle-caption">
        B{bundleId} · {pb.bundle.target}
      </text>
    </g>
  );
});

const StaticGraphBundles = React.memo(function StaticGraphBundles({
  layout,
  selectedBundleIdsRef,
  onRegisterRef,
}: {
  readonly layout: GraphLayoutResult;
  readonly selectedBundleIdsRef: React.RefObject<ReadonlySet<number> | null>;
  readonly onRegisterRef: (bundleId: number, el: SVGGElement | null) => void;
}) {
  const sel = selectedBundleIdsRef.current;
  return (
    <>
      {layout.bundles.map((pb) => (
        <GraphBundleLeaf
          key={pb.bundle.bundle_id}
          pb={pb}
          isSelected={sel !== null && sel.has(pb.bundle.bundle_id)}
          onRegisterRef={onRegisterRef}
        />
      ))}
    </>
  );
});

const GraphEdgeLeaf = React.memo(function GraphEdgeLeaf({
  re,
  relation,
  showLabel,
  markerEnd,
  edgeIndex,
  onRegisterRef,
}: {
  readonly re: RoutedEdge;
  readonly relation: EdgeRelation;
  readonly showLabel: boolean;
  readonly markerEnd: string;
  readonly edgeIndex?: number;
  readonly onRegisterRef?: (index: number, el: SVGGElement | null) => void;
}) {
  const setRef = useCallback(
    (el: SVGGElement | null) => {
      if (edgeIndex !== undefined) {
        onRegisterRef?.(edgeIndex, el);
      }
    },
    [edgeIndex, onRegisterRef],
  );
  return (
    <g
      ref={onRegisterRef && edgeIndex !== undefined ? setRef : undefined}
      data-edge-kind={re.edge.kind}
      data-relation={relation}
      className="score-graph-edge"
    >
      <path
        d={re.path}
        fill="none"
        stroke="currentColor"
        markerEnd={markerEnd}
        className="score-graph-edge-path"
      />
      {showLabel && re.edge.label && (
        <text
          x={re.labelX}
          y={re.labelY}
          textAnchor="middle"
          className="score-graph-edge-label"
        >
          {re.edge.label}
        </text>
      )}
    </g>
  );
});

const StaticBaseGraphEdges = React.memo(function StaticBaseGraphEdges({
  edgeIndex,
  markerPrefix,
  sparseRelationsRef,
  onRegisterRef,
}: {
  readonly edgeIndex: BaseVisualEdgeIndex;
  readonly markerPrefix: string;
  readonly sparseRelationsRef: React.RefObject<SparseRelationGraph | null>;
  readonly onRegisterRef: (slot: number, el: SVGGElement | null) => void;
}) {
  const rel = sparseRelationsRef.current;
  return (
    <>
      {edgeIndex.unselectedVisible.map(({ routed: re, showLabel }, slot) => (
        <GraphEdgeLeaf
          key={re.edge.id}
          re={re}
          relation={getSparseEdgeRelation(rel, re.edge.id)}
          showLabel={showLabel}
          markerEnd={markerIdForEdge(markerPrefix, re.edge.kind)}
          edgeIndex={slot}
          onRegisterRef={onRegisterRef}
        />
      ))}
    </>
  );
});

const StaticGraphNodes = React.memo(function StaticGraphNodes({
  layout,
  locale,
  errShort,
  warnShort,
  sparseRelationsRef,
  focusedIndexRef,
  onActivate,
  onKeyDown,
  onRegisterRef,
}: {
  readonly layout: GraphLayoutResult;
  readonly locale: AppLocale;
  readonly errShort: string;
  readonly warnShort: string;
  readonly sparseRelationsRef: React.RefObject<SparseRelationGraph | null>;
  readonly focusedIndexRef: React.RefObject<number>;
  readonly onActivate: (node: LiveGraphNodeDto, index: number) => void;
  readonly onKeyDown: (ev: React.KeyboardEvent<HTMLButtonElement>, index: number) => void;
  readonly onRegisterRef: (index: number, el: HTMLButtonElement | null) => void;
}) {
  const rel = sparseRelationsRef.current;
  const focIdx = focusedIndexRef.current;
  return (
    <>
      {layout.nodes.map((pn, index) => (
        <GraphNodeButton
          key={pn.node.id}
          pn={pn}
          index={index}
          relation={getSparseNodeRelation(rel, pn.node.id)}
          isFocused={index === focIdx}
          locale={locale}
          errShort={errShort}
          warnShort={warnShort}
          onActivate={onActivate}
          onKeyDown={onKeyDown}
          onRegisterRef={onRegisterRef}
        />
      ))}
    </>
  );
});

interface AppliedGraphDomState {
  readonly layout: GraphLayoutResult;
  readonly sparse: SparseRelationGraph | null;
  readonly focusedIndex: number;
  readonly selectedBundleIds: ReadonlySet<number> | null;
}

export const LiveDependencyGraph = React.memo(function LiveDependencyGraph({
  graph: sourceGraph,
  engineMode,
  activeNodeId,
  isStale,
  staleErrorLine,
  staleErrorCol,
  onSelectNode,
  onJumpToError,
  initialViewMode,
}: LiveDependencyGraphProps) {
  const { locale, t } = usePreferences();
  const markerPrefix = useId().replace(/:/g, "");
  const [viewMode, setViewMode] = useState<"graph" | "list">(initialViewMode ?? "graph");
  const userToggledModeRef = useRef(false);
  const [localSelection, setLocalSelection] = useState<{
    readonly baseActiveId: string | null;
    readonly nodeId: string | null;
    readonly focusIdx: number | null;
  } | null>(null);
  const nodeRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const bundleRefs = useRef<Map<number, SVGGElement>>(new Map());
  const baseEdgeRefs = useRef<Array<SVGGElement | null>>([]);
  const appliedDomRef = useRef<AppliedGraphDomState | null>(null);
  const lastFittedShapeRef = useRef<string | null>(null);

  // Default to compact List view on < 48rem (mobile phones) unless operator toggled manually
  useEffect(() => {
    if (initialViewMode) return undefined;
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return undefined;
    const mq = window.matchMedia("(max-width: 47.99rem)");
    const apply = () => {
      if (!userToggledModeRef.current) {
        setViewMode(mq.matches ? "list" : "graph");
      }
    };
    apply();
    mq.addEventListener("change", apply);
    return () => mq.removeEventListener("change", apply);
  }, [initialViewMode]);

  // Compare once per input, never on cursor moves. List skips the comparison
  // so it can continue deferring bundle and edge-label work until Graph opens.
  const [snapshot, setSnapshot] = useState({ sourceGraph, graph: sourceGraph });
  let { graph } = snapshot;
  if (sourceGraph !== snapshot.sourceGraph) {
    if (viewMode !== "graph" || !graph || !sourceGraph || !sameGraphLayout(graph, sourceGraph)) {
      graph = sourceGraph;
    }
    setSnapshot({ sourceGraph, graph });
  }

  const nodeLayout = useMemo(
    () => (graph ? prepareGraphLayout(graph) : null),
    [graph],
  );
  const layout = viewMode === "graph" && nodeLayout ? nodeLayout.getGraphLayout() : null;

  const nodeIndexById = useMemo(() => {
    const map = new Map<string, number>();
    if (!nodeLayout) return map;
    for (let i = 0; i < nodeLayout.nodes.length; i += 1) {
      map.set(nodeLayout.nodes[i]!.node.id, i);
    }
    return map;
  }, [nodeLayout]);

  const graphNodeToLayoutIdx = useMemo(() => {
    if (!graph || !layout) return null;
    const arr = new Int32Array(graph.nodes.length);
    for (let i = 0; i < graph.nodes.length; i += 1) {
      arr[i] = nodeIndexById.get(graph.nodes[i]!.id) ?? -1;
    }
    return arr;
  }, [graph, layout, nodeIndexById]);

  const isLocalSelectionStale =
    localSelection !== null &&
    (localSelection.baseActiveId !== activeNodeId ||
      (localSelection.nodeId !== null &&
        (!graph || !hasGraphNode(graph, localSelection.nodeId))));
  if (isLocalSelectionStale) {
    setLocalSelection(null);
  }

  const useLocal = localSelection !== null && !isLocalSelectionStale;
  const requestedSelectedId =
    useLocal && localSelection.nodeId !== null ? localSelection.nodeId : activeNodeId;

  const effectiveSelectedId = useMemo(() => {
    if (!graph || graph.nodes.length === 0) return null;
    if (requestedSelectedId && hasGraphNode(graph, requestedSelectedId)) return requestedSelectedId;
    if (activeNodeId && hasGraphNode(graph, activeNodeId)) return activeNodeId;
    return null;
  }, [graph, requestedSelectedId, activeNodeId]);

  const focusedIndex = useMemo(() => {
    if (!nodeLayout || nodeLayout.nodes.length === 0) return 0;
    if (useLocal && localSelection.focusIdx !== null) {
      const clamped = Math.max(0, Math.min(nodeLayout.nodes.length - 1, localSelection.focusIdx));
      if (
        localSelection.nodeId === null ||
        nodeLayout.nodes[clamped]?.node.id === localSelection.nodeId
      ) {
        return clamped;
      }
    }
    if (effectiveSelectedId) {
      const idx = nodeIndexById.get(effectiveSelectedId);
      if (idx !== undefined) return idx;
    }
    return 0;
  }, [nodeLayout, useLocal, localSelection, effectiveSelectedId, nodeIndexById]);

  const sparseRelations = useMemo(
    () => (graph ? computeSparseNodeRelations(graph, effectiveSelectedId) : null),
    [graph, effectiveSelectedId],
  );

  const edgeIndex = useMemo(
    () =>
      layout
        ? getBaseVisualEdgeIndex(layout.edges, layout.boundaries.length > 0)
        : null,
    [layout],
  );

  const graphEdgeToRoutedIdx = useMemo(() => {
    if (!graph || !edgeIndex) return null;
    const arr = new Int32Array(graph.edges.length);
    for (let i = 0; i < graph.edges.length; i += 1) {
      arr[i] = edgeIndex.routedIdxByEdgeId.get(graph.edges[i]!.id) ?? -1;
    }
    return arr;
  }, [graph, edgeIndex]);

  const directExtraDenseEdges = useMemo(
    () =>
      layout && edgeIndex?.isDense
        ? selectDirectExtraDenseEdges(
            layout.edges,
            graphEdgeToRoutedIdx,
            sparseRelations,
            layout.boundaries.length > 0,
          )
        : EMPTY_VISIBLE_EDGES,
    [layout, edgeIndex, graphEdgeToRoutedIdx, sparseRelations],
  );

  const viewport = useRailViewport({
    initial: { x: 0, y: 6, zoom: 1 },
    minZoom: 0.45,
    maxZoom: 1.8,
  });

  const { fitBounds, revealBounds, reset } = viewport;

  // Auto-fit when graph topology (lanes/waves) changes and exceeds stage bounds; otherwise flush-left 100%
  useEffect(() => {
    if (!layout || layout.nodes.length === 0 || viewMode !== "graph") return;
    const shapeKey = `${layout.lanes.length}x${layout.waves.length}`;
    if (lastFittedShapeRef.current !== shapeKey) {
      lastFittedShapeRef.current = shapeKey;
      const el = viewport.containerRef.current;
      const cw = el?.clientWidth ?? 960;
      const ch = el?.clientHeight ?? 236;
      if (layout.worldWidth > cw - 8 || layout.worldHeight > ch - 8) {
        fitBounds(
          { minX: 0, minY: 0, maxX: layout.worldWidth, maxY: layout.worldHeight },
          12,
        );
      } else {
        reset();
      }
    }
  }, [layout, viewMode, fitBounds, reset, viewport.containerRef]);

  // A suspended render must not publish its source spans or callbacks to
  // handlers on the still-visible graph.
  const navigation = { nodeLayout, layout, activeNodeId, sourceGraph, graph, onSelectNode };
  const navigationRef = useRef(navigation);
  useIsomorphicLayoutEffect(() => {
    const previous = navigationRef.current;
    navigationRef.current = navigation;
    if (!layout || !graphNodeToLayoutIdx || !sourceGraph) return;
    if (previous.layout === layout && previous.sourceGraph === sourceGraph) return;

    // React renders the initial badges. Only a reused layout can leave them
    // out of sync, including across a refresh that keeps the same keyed buttons.
    const reused = sourceGraph !== graph;
    if (!reused && previous.sourceGraph === previous.graph) return;
    // Switching back from List mounts the original layout's badges again.
    const previousNodes = previous.layout === layout ? previous.sourceGraph?.nodes : graph?.nodes;
    const count = reused ? sourceGraph.nodes.length : layout.nodes.length;
    for (let i = 0; i < count; i += 1) {
      // Compare in source order, then map changed lines to visual order.
      // On a fresh layout read the rendered nodes directly, even for duplicate IDs.
      const node = reused ? sourceGraph.nodes[i]! : layout.nodes[i]!.node;
      const line = node.span?.line;
      if (line === undefined || (reused && previousNodes?.[i]?.span?.line === line)) continue;
      const button = nodeRefs.current[reused ? graphNodeToLayoutIdx[i]! : i];
      const badge = button?.querySelector('[data-graph-line="true"]');
      if (badge && badge.textContent !== `L${line}`) badge.textContent = `L${line}`;
    }
  });

  const listScrollRef = useRef<HTMLDivElement | null>(null);
  const lastListWidthRef = useRef<number>(0);
  const pendingKeyboardFocusRef = useRef<number | null>(null);
  const [pendingFocusIndex, setPendingFocusIndex] = useState<number | null>(null);
  const [listScrollTop, setListScrollTop] = useState(0);
  const [listViewportHeight, setListViewportHeight] = useState(LIST_VIEWPORT_FALLBACK_PX);
  const [rowMetrics, setRowMetrics] = useState<VirtualRowHeightMetrics>(() => ({
    heights: new Map<number, number>(),
    fallbackPx: LIST_ROW_ESTIMATE_PX,
  }));

  const rowMetricsRef = useRef(rowMetrics);
  rowMetricsRef.current = rowMetrics;

  // Reset per-row measured heights when graph identity changes
  useEffect(() => {
    setRowMetrics((prev) =>
      prev.heights.size === 0 && prev.fallbackPx === LIST_ROW_ESTIMATE_PX
        ? prev
        : { heights: new Map<number, number>(), fallbackPx: LIST_ROW_ESTIMATE_PX },
    );
    pendingKeyboardFocusRef.current = null;
    setPendingFocusIndex(null);
  }, [graph]);

  const bundleIdsByNodeId = useMemo(() => {
    const map = new Map<string, number[]>();
    if (!layout) return map;
    for (const pb of layout.bundles) {
      for (const nid of pb.bundle.node_ids) {
        let list = map.get(nid);
        if (!list) {
          list = [];
          map.set(nid, list);
        }
        list.push(pb.bundle.bundle_id);
      }
    }
    return map;
  }, [layout]);

  const selectedBundleIds = useMemo(() => {
    if (!effectiveSelectedId) return null;
    const ids = bundleIdsByNodeId.get(effectiveSelectedId);
    return ids && ids.length > 0 ? new Set(ids) : null;
  }, [bundleIdsByNodeId, effectiveSelectedId]);

  const listWindow = useMemo(
    () =>
      viewMode === "list" && nodeLayout
        ? computeListVirtualWindow(
            nodeLayout.nodes,
            listScrollTop,
            listViewportHeight,
            focusedIndex,
            rowMetrics,
            pendingFocusIndex,
          )
        : null,
    [viewMode, nodeLayout, listScrollTop, listViewportHeight, focusedIndex, rowMetrics, pendingFocusIndex],
  );

  const handleListScroll = useCallback((ev: React.UIEvent<HTMLDivElement>) => {
    setListScrollTop(ev.currentTarget.scrollTop);
  }, []);

  // Track list container height & reset measured wrapped heights on container width changes
  useEffect(() => {
    if (viewMode !== "list" || !listWindow?.virtualized) return undefined;
    const el = listScrollRef.current;
    if (!el) return undefined;
    const syncDimensions = () => {
      if (el.clientHeight > 0 && el.clientHeight !== listViewportHeight) {
        setListViewportHeight(el.clientHeight);
      }
      if (el.clientWidth > 0) {
        if (lastListWidthRef.current > 0 && Math.abs(el.clientWidth - lastListWidthRef.current) >= 4) {
          setRowMetrics({ heights: new Map<number, number>(), fallbackPx: LIST_ROW_ESTIMATE_PX });
        }
        lastListWidthRef.current = el.clientWidth;
      }
    };
    syncDimensions();
    if (typeof ResizeObserver === "undefined") return undefined;
    const observer = new ResizeObserver(syncDimensions);
    observer.observe(el);
    return () => observer.disconnect();
  }, [listViewportHeight, listWindow?.virtualized, viewMode]);

  // Measure actual rendered row heights so wrapped/variable rows stay aligned without overshooting
  useEffect(() => {
    if (viewMode !== "list" || !listWindow?.virtualized) return;
    const el = listScrollRef.current;
    if (!el) return;
    const rowNodes = el.querySelectorAll<HTMLLIElement>("li.score-graph-list-item[data-list-index]");
    if (rowNodes.length === 0) return;

    const prev = rowMetricsRef.current;
    let changed = false;
    const measuredVisible: Array<{ readonly index: number; readonly height: number }> = [];
    for (const li of rowNodes) {
      const idx = Number(li.dataset.listIndex);
      if (!Number.isInteger(idx) || idx < 0) continue;
      const h = Math.round(li.getBoundingClientRect().height);
      if (h < 24) continue;
      measuredVisible.push({ index: idx, height: h });
      const known = prev.heights.get(idx);
      const baseline = known ?? prev.fallbackPx;
      if (Math.abs(h - baseline) >= 2) {
        changed = true;
      }
    }
    if (!changed || measuredVisible.length === 0) return;

    const nextHeights = new Map(prev.heights);
    for (const item of measuredVisible) {
      nextHeights.set(item.index, item.height);
    }
    // Only adapt fallbackPx for unmeasured rows on initial/top measurement (topPad === 0)
    // so mid-list scrolling never shifts topPad underneath the user's scroll position.
    let nextFallback = prev.fallbackPx;
    if (prev.heights.size === 0 || listWindow.topPad === 0) {
      let sum = 0;
      for (const h of nextHeights.values()) sum += h;
      nextFallback = Math.max(24, Math.round(sum / nextHeights.size));
    }
    setRowMetrics({ heights: nextHeights, fallbackPx: nextFallback });
  }, [listWindow, viewMode]);

  // Keep focused row scrolled into view when focusedIndex changes (without snapping during manual scroll)
  useEffect(() => {
    if (viewMode !== "list" || !listWindow?.virtualized) return;
    const el = listScrollRef.current;
    const curLayout = navigationRef.current.nodeLayout;
    if (!el || !curLayout || curLayout.nodes.length === 0) return;
    const btn = nodeRefs.current[focusedIndex];
    const elRect = el.getBoundingClientRect();
    if (btn && elRect.height > 0) {
      const btnRect = btn.getBoundingClientRect();
      if (btnRect.height > 0) {
        const relTop = btnRect.top - elRect.top + el.scrollTop;
        const relBottom = btnRect.bottom - elRect.top + el.scrollTop;
        const viewH = el.clientHeight || listViewportHeight;
        if (relTop < el.scrollTop) {
          const nextTop = Math.max(0, Math.floor(relTop));
          el.scrollTop = nextTop;
          setListScrollTop(nextTop);
        } else if (relBottom > el.scrollTop + viewH) {
          const nextTop = Math.max(0, Math.ceil(relBottom - viewH));
          el.scrollTop = nextTop;
          setListScrollTop(nextTop);
        }
        return;
      }
    }
    const bounds = computeListItemBounds(curLayout.nodes.length, focusedIndex, rowMetricsRef.current);
    const viewH = el.clientHeight || listViewportHeight;
    if (bounds.top < el.scrollTop) {
      const nextTop = Math.max(0, Math.floor(bounds.top));
      el.scrollTop = nextTop;
      setListScrollTop(nextTop);
    } else if (bounds.top + bounds.height > el.scrollTop + viewH) {
      const nextTop = Math.max(0, Math.ceil(bounds.top + bounds.height - viewH));
      el.scrollTop = nextTop;
      setListScrollTop(nextTop);
    }
  }, [focusedIndex, listViewportHeight, listWindow?.virtualized, viewMode]);

  // Complete deferred keyboard focus as soon as the virtualized target row mounts
  useEffect(() => {
    const targetIdx = pendingFocusIndex ?? pendingKeyboardFocusRef.current;
    if (targetIdx === null) return;
    if (viewMode !== "list") {
      const graphBtn = nodeRefs.current[targetIdx];
      if (graphBtn) {
        pendingKeyboardFocusRef.current = null;
        setPendingFocusIndex(null);
        graphBtn.focus();
      }
      return;
    }
    const btn = nodeRefs.current[targetIdx];
    if (!btn) return;
    const el = listScrollRef.current;
    if (el) {
      const elRect = el.getBoundingClientRect();
      const btnRect = btn.getBoundingClientRect();
      const viewH = el.clientHeight || listViewportHeight;
      if (elRect.height > 0 && btnRect.height > 0) {
        const relTop = btnRect.top - elRect.top + el.scrollTop;
        const relBottom = btnRect.bottom - elRect.top + el.scrollTop;
        if (relTop < el.scrollTop) {
          el.scrollTop = Math.max(0, Math.floor(relTop));
        } else if (relBottom > el.scrollTop + viewH) {
          el.scrollTop = Math.max(0, Math.ceil(relBottom - viewH));
        }
        btn.focus({ preventScroll: true });
      } else {
        const curLayout = navigationRef.current.nodeLayout;
        if (curLayout) {
          const bounds = computeListItemBounds(curLayout.nodes.length, targetIdx, rowMetricsRef.current);
          if (bounds.top < el.scrollTop) {
            el.scrollTop = Math.max(0, Math.floor(bounds.top));
          } else if (bounds.top + bounds.height > el.scrollTop + viewH) {
            el.scrollTop = Math.max(0, Math.ceil(bounds.top + bounds.height - viewH));
          }
        }
        btn.focus();
      }
      setListScrollTop(el.scrollTop);
    } else {
      btn.focus();
    }
    pendingKeyboardFocusRef.current = null;
    setPendingFocusIndex(null);
  }, [focusedIndex, listViewportHeight, listWindow, pendingFocusIndex, viewMode]);

  const sparseRelationsRef = useRef<SparseRelationGraph | null>(sparseRelations);
  sparseRelationsRef.current = sparseRelations;
  const focusedIndexRef = useRef<number>(focusedIndex);
  focusedIndexRef.current = focusedIndex;
  const selectedBundleIdsRef = useRef<ReadonlySet<number> | null>(selectedBundleIds);
  selectedBundleIdsRef.current = selectedBundleIds;

  // Imperatively sync ONLY the changed DOM attributes (`data-relation`, `aria-current`,
  // `tabIndex`, bundle `data-selected`, and small-graph edge `data-relation`) on selection/focus
  // updates so StaticGraphNodes / StaticGraphBundles / StaticSmallGraphEdges do 0 React reconciles.
  useIsomorphicLayoutEffect(() => {
    if (!layout || viewMode !== "graph") {
      appliedDomRef.current = null;
      return;
    }

    const prev = appliedDomRef.current;
    if (!prev || prev.layout !== layout) {
      // React reuses keyed DOM leaves across layout refreshes and skips writing props whose
      // React-tracked values match the previous React render, even when earlier imperative
      // selection updates mutated the live DOM. Reconcile any drifted attributes in place.
      nodeRefs.current.length = layout.nodes.length;
      for (let lIdx = 0; lIdx < layout.nodes.length; lIdx += 1) {
        const btn = nodeRefs.current[lIdx];
        if (!btn) continue;
        const expectedRelation = getSparseNodeRelation(
          sparseRelations,
          layout.nodes[lIdx]!.node.id,
        );
        if (btn.dataset.relation !== expectedRelation) {
          btn.dataset.relation = expectedRelation;
        }
        if (expectedRelation === "selected") {
          if (btn.getAttribute("aria-current") !== "true") {
            btn.setAttribute("aria-current", "true");
          }
        } else if (btn.hasAttribute("aria-current")) {
          btn.removeAttribute("aria-current");
        }
        const expectedTabIndex = lIdx === focusedIndex ? 0 : -1;
        if (btn.tabIndex !== expectedTabIndex) {
          btn.tabIndex = expectedTabIndex;
        }
      }

      if (edgeIndex) {
        baseEdgeRefs.current.length = edgeIndex.unselectedVisible.length;
        for (let slot = 0; slot < edgeIndex.unselectedVisible.length; slot += 1) {
          const el = baseEdgeRefs.current[slot];
          if (!el) continue;
          const expectedEdgeRel = getSparseEdgeRelation(
            sparseRelations,
            edgeIndex.unselectedVisible[slot]!.routed.edge.id,
          );
          if (el.dataset.relation !== expectedEdgeRel) {
            el.dataset.relation = expectedEdgeRel;
          }
        }
      } else {
        baseEdgeRefs.current.length = 0;
      }

      for (let bIdx = 0; bIdx < layout.bundles.length; bIdx += 1) {
        const bid = layout.bundles[bIdx]!.bundle.bundle_id;
        const el = bundleRefs.current.get(bid);
        if (!el) continue;
        const expectedSelected =
          selectedBundleIds !== null && selectedBundleIds.has(bid) ? "true" : "false";
        if (el.dataset.selected !== expectedSelected) {
          el.dataset.selected = expectedSelected;
        }
      }

      appliedDomRef.current = {
        layout,
        sparse: sparseRelations,
        focusedIndex,
        selectedBundleIds,
      };
      return;
    }

    // 1. Node relation & aria-current diff (O(|changed component|))
    if (prev.sparse !== sparseRelations && graphNodeToLayoutIdx) {
      const prevSparse = prev.sparse;
      const nextSparse = sparseRelations;
      const prevCodes = prevSparse?.nodeRelationCodes;
      const nextCodes = nextSparse?.nodeRelationCodes;

      if (prevSparse && prevSparse.activeNodeIndices.length > 0) {
        const prevActive = prevSparse.activeNodeIndices;
        for (let i = 0; i < prevActive.length; i += 1) {
          const gIdx = prevActive[i]!;
          const nextCode =
            nextCodes && gIdx < nextCodes.length ? nextCodes[gIdx]! : NODE_REL_REMOTE;
          if (nextCode === NODE_REL_REMOTE) {
            const lIdx = graphNodeToLayoutIdx[gIdx]!;
            const btn = lIdx >= 0 ? nodeRefs.current[lIdx] : null;
            if (btn) {
              btn.dataset.relation = "remote";
              if (prevSparse.selectedIndex === gIdx) {
                btn.removeAttribute("aria-current");
              }
            }
          }
        }
      }

      if (nextSparse && nextSparse.activeNodeIndices.length > 0 && nextCodes) {
        const nextActive = nextSparse.activeNodeIndices;
        for (let i = 0; i < nextActive.length; i += 1) {
          const gIdx = nextActive[i]!;
          const nextCode = nextCodes[gIdx]!;
          const prevCode =
            prevCodes && gIdx < prevCodes.length ? prevCodes[gIdx]! : NODE_REL_REMOTE;
          if (nextCode !== prevCode) {
            const lIdx = graphNodeToLayoutIdx[gIdx]!;
            const btn = lIdx >= 0 ? nodeRefs.current[lIdx] : null;
            if (btn) {
              btn.dataset.relation = nodeRelationFromCode(nextCode);
              if (nextCode === NODE_REL_SELECTED) {
                btn.setAttribute("aria-current", "true");
              } else if (prevCode === NODE_REL_SELECTED) {
                btn.removeAttribute("aria-current");
              }
            }
          }
        }
      }

      // 2. Base edge relation diff (O(|changed edges|), works for BOTH small and dense graphs
      //    while keeping every edge an individual SVG <path> for Skia spatial culling!)
      if (edgeIndex && graphEdgeToRoutedIdx) {
        const baseSlots = edgeIndex.baseSlotByRoutedIdx;
        const prevECodes = prevSparse?.edgeRelationCodes;
        const nextECodes = nextSparse?.edgeRelationCodes;
        const resetEdges = (indices: Int32Array | undefined) => {
          if (!indices) return;
          for (let i = 0; i < indices.length; i += 1) {
            const gIdx = indices[i]!;
            const nextCode = nextECodes && gIdx < nextECodes.length ? nextECodes[gIdx]! : 0;
            if (nextCode === 0) {
              const rIdx = graphEdgeToRoutedIdx[gIdx]!;
              const slot = rIdx >= 0 ? baseSlots[rIdx]! : -1;
              const el = slot >= 0 ? baseEdgeRefs.current[slot] : null;
              if (el) el.dataset.relation = "context";
            }
          }
        };
        const applyEdges = (indices: Int32Array | undefined, code: number, relName: string) => {
          if (!indices) return;
          for (let i = 0; i < indices.length; i += 1) {
            const gIdx = indices[i]!;
            const prevCode = prevECodes && gIdx < prevECodes.length ? prevECodes[gIdx]! : 0;
            if (prevCode !== code) {
              const rIdx = graphEdgeToRoutedIdx[gIdx]!;
              const slot = rIdx >= 0 ? baseSlots[rIdx]! : -1;
              const el = slot >= 0 ? baseEdgeRefs.current[slot] : null;
              if (el) el.dataset.relation = relName;
            }
          }
        };
        resetEdges(prevSparse?.inboundEdgeIndices);
        resetEdges(prevSparse?.outboundEdgeIndices);
        applyEdges(nextSparse?.inboundEdgeIndices, EDGE_REL_INBOUND, "inbound");
        applyEdges(nextSparse?.outboundEdgeIndices, EDGE_REL_OUTBOUND, "outbound");
      }
    }

    // 3. Roving tabindex diff (O(1))
    if (prev.focusedIndex !== focusedIndex) {
      const prevBtn = nodeRefs.current[prev.focusedIndex];
      if (prevBtn) prevBtn.tabIndex = -1;
      const nextBtn = nodeRefs.current[focusedIndex];
      if (nextBtn) nextBtn.tabIndex = 0;
    }

    // 4. Atomic bundle selection diff (O(|bundles touched|))
    if (prev.selectedBundleIds !== selectedBundleIds) {
      if (prev.selectedBundleIds) {
        for (const bid of prev.selectedBundleIds) {
          if (!selectedBundleIds || !selectedBundleIds.has(bid)) {
            const el = bundleRefs.current.get(bid);
            if (el) el.dataset.selected = "false";
          }
        }
      }
      if (selectedBundleIds) {
        for (const bid of selectedBundleIds) {
          if (!prev.selectedBundleIds || !prev.selectedBundleIds.has(bid)) {
            const el = bundleRefs.current.get(bid);
            if (el) el.dataset.selected = "true";
          }
        }
      }
    }

    appliedDomRef.current = {
      layout,
      sparse: sparseRelations,
      focusedIndex,
      selectedBundleIds,
    };
  }, [
    layout,
    viewMode,
    sparseRelations,
    focusedIndex,
    selectedBundleIds,
    edgeIndex,
    graphNodeToLayoutIdx,
    graphEdgeToRoutedIdx,
  ]);

  useEffect(() => {
    if (!layout || !effectiveSelectedId || viewMode !== "graph") return;
    const idx = nodeIndexById.get(effectiveSelectedId);
    if (idx === undefined) return;
    const pn = layout.nodes[idx];
    if (!pn) return;
    revealBounds(
      { minX: pn.x - 16, minY: pn.y - 16, maxX: pn.x + pn.width + 16, maxY: pn.y + pn.height + 16 },
      24,
    );
  }, [effectiveSelectedId, layout, nodeIndexById, viewMode, revealBounds]);

  const handleRegisterNodeRef = useCallback((index: number, el: HTMLButtonElement | null) => {
    nodeRefs.current[index] = el;
  }, []);

  const handleRegisterBundleRef = useCallback((bundleId: number, el: SVGGElement | null) => {
    if (el) {
      bundleRefs.current.set(bundleId, el);
    } else {
      bundleRefs.current.delete(bundleId);
    }
  }, []);

  const handleRegisterBaseEdgeRef = useCallback((slot: number, el: SVGGElement | null) => {
    baseEdgeRefs.current[slot] = el;
  }, []);

  const handleFit = useCallback(() => {
    if (!layout || layout.nodes.length === 0) return;
    const el = viewport.containerRef.current;
    const cw = el?.clientWidth ?? 960;
    const ch = el?.clientHeight ?? 224;
    if (layout.worldWidth > cw - 8 || layout.worldHeight > ch - 8) {
      fitBounds(
        { minX: 0, minY: 0, maxX: layout.worldWidth, maxY: layout.worldHeight },
        12,
      );
    } else {
      reset();
    }
  }, [layout, fitBounds, reset, viewport.containerRef]);

  const handleActivateNode = useCallback(
    (node: LiveGraphNodeDto, index: number) => {
      const current = navigationRef.current;
      setLocalSelection({
        baseActiveId: current.activeNodeId,
        nodeId: node.id,
        focusIdx: index,
      });
      // Layout order differs from source order. Resolve by ID in the committed
      // graph so both Graph and List navigate with the latest span and callback.
      const target = current.graph === current.sourceGraph
        ? node
        : current.sourceGraph?.nodes.find((candidate) => candidate.id === node.id);
      if (target) current.onSelectNode(target);
    },
    [],
  );

  const handleNodeKeyDown = useCallback(
    (event: React.KeyboardEvent<HTMLButtonElement>, index: number) => {
      const curLayout = navigationRef.current.nodeLayout;
      if (!curLayout || curLayout.nodes.length === 0) return;
      const total = curLayout.nodes.length;
      let nextIdx: number | null = null;

      switch (event.key) {
        case "ArrowRight":
        case "ArrowDown":
          nextIdx = (index + 1) % total;
          break;
        case "ArrowLeft":
        case "ArrowUp":
          nextIdx = (index - 1 + total) % total;
          break;
        case "Home":
          nextIdx = 0;
          break;
        case "End":
          nextIdx = total - 1;
          break;
        default:
          return;
      }

      event.preventDefault();
      const nextNode = curLayout.nodes[nextIdx];
      setLocalSelection({
        baseActiveId: navigationRef.current.activeNodeId,
        nodeId: nextNode ? nextNode.node.id : null,
        focusIdx: nextIdx,
      });
      const targetBtn = nodeRefs.current[nextIdx];
      if (targetBtn) {
        pendingKeyboardFocusRef.current = null;
        setPendingFocusIndex(null);
        targetBtn.focus();
      } else {
        pendingKeyboardFocusRef.current = nextIdx;
        setPendingFocusIndex(nextIdx);
      }
    },
    [],
  );

  const nodeCount = graph?.summary.node_count ?? 0;
  const waveCount = graph?.summary.wave_count ?? 0;
  const bundleCount = graph?.summary.bundle_count ?? 0;
  const chainCount = graph?.summary.chains.length ?? 0;

  const modeLabel =
    graph?.mode === "solved"
      ? t("score.graph.modeSolved")
      : graph?.mode === "ast_fallback"
        ? t("score.graph.modeAst")
        : t("score.graph.modeEmpty");

  const engineLabel =
    engineMode === "wasm"
      ? t("score.lsp.engineWasm")
      : engineMode === "fallback"
        ? t("score.lsp.engineFallback")
        : t("score.lsp.engineLoading");

  return (
    <section
      aria-labelledby="score-graph-title"
      data-testid="score-live-graph-section"
      data-engine-mode={engineMode}
      data-graph-mode={graph?.mode ?? "empty"}
      data-stale-graph={isStale ? "true" : "false"}
      className="score-graph-section"
    >
      <div className="score-graph-header">
        <div className="score-graph-title-group">
          <h2 id="score-graph-title" className="score-section-title">
            {t("score.graph.title")}
          </h2>
          <span className="score-graph-meta type-caption">
            <span
              data-testid="score-graph-mode-label"
              className="score-graph-meta-item score-graph-mode-tag"
            >
              {modeLabel}
            </span>
            <span data-testid="score-lsp-engine-label" className="score-graph-meta-item">
              {engineLabel}
            </span>
            {nodeCount > 0 && (
              <>
                <span className="score-graph-meta-item" data-ui-number="true">
                  {formatInteger(nodeCount, locale)}{" "}
                  {t(nodeCount === 1 ? "score.graph.nodeSingular" : "score.graph.nodes")}
                </span>
                <span className="score-graph-meta-item" data-ui-number="true">
                  {formatInteger(waveCount, locale)}{" "}
                  {t(waveCount === 1 ? "score.graph.waveSingular" : "score.waves")}
                </span>
                <span className="score-graph-meta-item" data-ui-number="true">
                  {formatInteger(bundleCount, locale)}{" "}
                  {t(bundleCount === 1 ? "score.graph.bundleSingular" : "score.graph.bundlesShort")}
                </span>
                <span className="score-graph-meta-item" data-ui-number="true">
                  {formatInteger(chainCount, locale)}{" "}
                  {t(chainCount === 1 ? "score.graph.chainSingular" : "score.graph.chains")}
                </span>
              </>
            )}
          </span>
        </div>

        <div className="score-graph-controls">
          <div
            role="group"
            aria-label={t("score.graph.viewModeLabel")}
            className="score-graph-mode-switch"
          >
            <button
              type="button"
              data-testid="score-graph-view-graph"
              aria-pressed={viewMode === "graph"}
              onClick={() => {
                userToggledModeRef.current = true;
                setViewMode("graph");
              }}
              className="firn-toggle type-caption"
              data-text={t("score.graph.viewGraph")}
            >
              {t("score.graph.viewGraph")}
            </button>
            <button
              type="button"
              data-testid="score-graph-view-list"
              aria-pressed={viewMode === "list"}
              onClick={() => {
                userToggledModeRef.current = true;
                setViewMode("list");
              }}
              className="firn-toggle type-caption"
              data-text={t("score.graph.viewList")}
            >
              {t("score.graph.viewList")}
            </button>
          </div>

          {viewMode === "graph" && nodeCount > 0 && (
            <div
              role="group"
              aria-label={t("score.graph.cameraControlsAria")}
              className="score-graph-camera"
            >
              <button
                type="button"
                onClick={viewport.zoomOut}
                aria-label={t("score.graph.zoomOut")}
                className="firn-ghost-btn score-graph-cam-btn type-caption"
              >
                −
              </button>
              <span
                className="score-graph-zoom-readout type-hash"
                data-ui-number="true"
                aria-live="off"
              >
                {viewport.zoomPercent}%
              </span>
              <button
                type="button"
                onClick={viewport.zoomIn}
                aria-label={t("score.graph.zoomIn")}
                className="firn-ghost-btn score-graph-cam-btn type-caption"
              >
                +
              </button>
              <button
                type="button"
                onClick={handleFit}
                className="firn-ghost-btn score-graph-cam-btn type-caption"
              >
                {t("score.graph.fitView")}
              </button>
            </div>
          )}
        </div>
      </div>

      {isStale && staleErrorLine !== null && (
        <div
          role="status"
          data-testid="score-graph-stale-banner"
          className="score-graph-stale-banner"
        >
          <span className="score-graph-stale-text type-body-sm">
            <StatusGlyph state="caution" size={14} decorative />
            <span>
              {t("score.graph.stalePrefix")}{" "}
              <span data-ui-number="true">{formatInteger(staleErrorLine, locale)}</span>{" "}
              {t("score.graph.staleSuffix")}
            </span>
          </span>
          {onJumpToError && (
            <button
              type="button"
              data-testid="score-graph-jump-error-btn"
              onClick={() => onJumpToError(staleErrorLine, staleErrorCol ?? 1)}
              className="firn-ghost-btn score-graph-jump-btn type-caption"
            >
              {t("score.graph.jumpToError")}
            </button>
          )}
        </div>
      )}

      {!graph || !nodeLayout || nodeLayout.nodes.length === 0 ? (
        <div data-testid="score-graph-empty" className="score-graph-empty type-body-sm">
          <StatusGlyph state="queued" size={14} decorative />
          <span>{t("score.graph.empty")}</span>
        </div>
      ) : !layout ? (
        <div
          ref={listWindow?.virtualized ? listScrollRef : undefined}
          onScroll={listWindow?.virtualized ? handleListScroll : undefined}
          data-testid="score-graph-list"
          data-stale-graph={isStale ? "true" : "false"}
          className="score-graph-list-wrap"
          style={listWindow?.virtualized ? { maxHeight: "26rem", overflowY: "auto" } : undefined}
        >
          <ul
            aria-label={t("score.graph.listAria")}
            className="score-graph-list divide-y divide-rule"
          >
            {listWindow?.virtualized && listWindow.topPad > 0 && (
              <li
                aria-hidden="true"
                role="presentation"
                data-virtual-spacer="top"
                style={{ height: `${listWindow.topPad}px`, borderTopWidth: 0 }}
              />
            )}
            {(listWindow?.items ?? []).map(({ pn, index }) => {
              const { node } = pn;
              const relation = getSparseNodeRelation(sparseRelations, node.id);
              const isSelected = relation === "selected";
              const { title, callDetail } = splitNodeLabel(node.label);
              const flowDetail = node.inputs[0] ?? node.outputs[0] ?? null;
              const listSubtitle = [callDetail, flowDetail].filter(Boolean).join(" · ");
              return (
                <li
                  key={node.id}
                  data-list-index={index}
                  className="score-graph-list-item"
                  aria-setsize={listWindow?.virtualized ? nodeLayout.nodes.length : undefined}
                  aria-posinset={listWindow?.virtualized ? index + 1 : undefined}
                >
                  <button
                    type="button"
                    ref={(el) => {
                      handleRegisterNodeRef(index, el);
                    }}
                    data-testid={`score-graph-node-${node.id}`}
                    data-node-id={node.id}
                    data-relation={relation}
                    data-category={node.category}
                    aria-current={isSelected ? "true" : undefined}
                    tabIndex={index === focusedIndex ? 0 : -1}
                    onKeyDown={(ev) => handleNodeKeyDown(ev, index)}
                    onClick={() => handleActivateNode(node, index)}
                    className="score-graph-list-btn"
                  >
                    <span className="score-graph-list-main">
                      <StatusGlyph state={glyphForNode(node)} size={14} decorative />
                      <span className="score-graph-cat-tag type-hash">
                        {formatCategoryCode(node.category)}
                      </span>
                      <span className="score-graph-node-label type-body-sm" title={node.label}>
                        {title}
                      </span>
                      {listSubtitle && (
                        <span className="score-graph-node-sub type-caption" title={listSubtitle}>
                          {listSubtitle}
                        </span>
                      )}
                    </span>
                    <span className="score-graph-list-meta type-caption">
                      <span>{formatChainDisplayName(node.chain)}</span>
                      <span aria-hidden="true">·</span>
                      <span data-ui-number="true">
                        {t("rails.wave")} {formatInteger(node.wave, locale)}
                      </span>
                      {node.bundle_id !== null && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="type-hash" data-ui-number="true">
                            B{node.bundle_id}
                          </span>
                        </>
                      )}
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
                          {node.diagnostic_severity === "error"
                            ? t("score.graph.errShort")
                            : t("score.graph.warnShort")}
                        </span>
                      )}
                    </span>
                  </button>
                </li>
              );
            })}
            {listWindow?.virtualized && listWindow.bottomPad > 0 && (
              <li
                aria-hidden="true"
                role="presentation"
                data-virtual-spacer="bottom"
                style={{ height: `${listWindow.bottomPad}px`, borderTopWidth: 0 }}
              />
            )}
          </ul>
        </div>
      ) : (
        <div
          ref={viewport.containerRef}
          data-testid="score-graph-canvas"
          data-stale-graph={isStale ? "true" : "false"}
          data-dragging={viewport.isDragging ? "true" : "false"}
          role="region"
          aria-label={t("score.graph.canvasAria")}
          tabIndex={0}
          className="score-graph-stage"
          {...viewport.bindContainer}
        >
          <div
            ref={viewport.worldRef}
            className="score-graph-world"
            style={{
              minWidth: "100%",
              width: `${layout.worldWidth}px`,
              height: `${layout.worldHeight}px`,
              transform: viewport.transform,
            }}
          >
            <StaticGraphStageChrome
              layout={layout}
              locale={locale}
              waveLabel={t("rails.wave")}
            />

            {/* 3. SVG Layer: Atomic Bundle Corner Ticks + CVD+ Directed Edges */}
            <svg
              aria-hidden="true"
              className="score-graph-svg"
              width={layout.worldWidth}
              height={layout.worldHeight}
              viewBox={`0 0 ${layout.worldWidth} ${layout.worldHeight}`}
            >
              <StaticGraphSvgDefs markerPrefix={markerPrefix} />

              {/* Corner-tick SVG atomic bundle brackets */}
              <StaticGraphBundles
                layout={layout}
                selectedBundleIdsRef={selectedBundleIdsRef}
                onRegisterRef={handleRegisterBundleRef}
              />

              {/* CVD+ Separable Edges: individual spatially-cullable leaves with O(|changed|) imperative relation sync */}
              {edgeIndex && (
                <StaticBaseGraphEdges
                  edgeIndex={edgeIndex}
                  markerPrefix={markerPrefix}
                  sparseRelationsRef={sparseRelationsRef}
                  onRegisterRef={handleRegisterBaseEdgeRef}
                />
              )}
              {directExtraDenseEdges.length > 0 &&
                directExtraDenseEdges.map(({ routed: re, relation: edgeRel, showLabel }) => (
                  <GraphEdgeLeaf
                    key={`direct-extra-${re.edge.id}`}
                    re={re}
                    relation={edgeRel}
                    showLabel={showLabel}
                    markerEnd={markerIdForEdge(markerPrefix, re.edge.kind)}
                  />
                ))}
            </svg>

            {/* 4. Async Bridge Diamond Checkpoints */}
            <StaticGraphBoundaries layout={layout} />

            {/* 5. Interactive Roving-Tabindex Graph Nodes */}
            <StaticGraphNodes
              layout={layout}
              locale={locale}
              errShort={t("score.graph.errShort")}
              warnShort={t("score.graph.warnShort")}
              sparseRelationsRef={sparseRelationsRef}
              focusedIndexRef={focusedIndexRef}
              onActivate={handleActivateNode}
              onKeyDown={handleNodeKeyDown}
              onRegisterRef={handleRegisterNodeRef}
            />
          </div>
        </div>
      )}

      {nodeCount > 0 && (
        <div className="score-graph-legend type-caption" aria-label={t("score.graph.legendAria")}>
          <span className="score-graph-legend-item">
            <svg width="24" height="10" viewBox="0 0 24 10" aria-hidden="true">
              <line x1="1" y1="5" x2="18" y2="5" stroke="currentColor" strokeWidth="2" />
              <polygon points="17,2 23,5 17,8" fill="currentColor" />
            </svg>
            <span>{t("score.graph.legendFlow")}</span>
          </span>
          <span className="score-graph-legend-item score-graph-legend-parent">
            <svg width="24" height="10" viewBox="0 0 24 10" aria-hidden="true">
              <line x1="1" y1="5" x2="15" y2="5" stroke="currentColor" strokeWidth="1.8" strokeDasharray="6 3" />
              <polygon points="19,1.5 23,5 19,8.5 15,5" fill="var(--sheet)" stroke="currentColor" strokeWidth="1.4" />
            </svg>
            <span>{t("score.graph.legendParent")}</span>
          </span>
          <span className="score-graph-legend-item score-graph-legend-bridge">
            <svg width="24" height="10" viewBox="0 0 24 10" aria-hidden="true">
              <line x1="1" y1="5" x2="18" y2="5" stroke="currentColor" strokeWidth="1.8" strokeDasharray="4 3" />
              <polygon points="17,2 23,5 17,8" fill="currentColor" />
            </svg>
            <span>{t("score.graph.legendBridge")}</span>
          </span>
          <span className="score-graph-legend-item score-graph-legend-guard">
            <svg width="24" height="10" viewBox="0 0 24 10" aria-hidden="true">
              <line x1="1" y1="5" x2="19" y2="5" stroke="currentColor" strokeWidth="1.8" strokeDasharray="5 2 2 2" />
              <line x1="20" y1="1.5" x2="20" y2="8.5" stroke="currentColor" strokeWidth="2" />
            </svg>
            <span>{t("score.graph.legendGuard")}</span>
          </span>
          <span className="score-graph-legend-hint">{t("score.graph.syncHint")}</span>
        </div>
      )}
    </section>
  );
});
