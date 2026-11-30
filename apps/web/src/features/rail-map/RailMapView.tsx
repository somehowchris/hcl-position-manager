"use client";

/**
 * Route 2 (`/rails`): The Rail Map — Lonser-Inspired Execution Flow DAG Canvas (ADR-026 / SPEC-10 §6.2).
 *
 * - Powered by internalized `ui-sdk.dev` `createViewport` behind `useRailViewport()` hook.
 * - Live DAG fetched from `GET /api/hpm/v1/review/latest` (honest 503 offline & empty states).
 * - Fits to content on mount so every node (including the terminal guard step) is visible.
 *   Full cards render at zoom >= 0.9; below that, compact pills counter-scale their type so
 *   rendered text never drops below the 11px legibility floor.
 * - Parallel / Sequential are quiet ink-weight toggles, kept apart from the underline view
 *   tabs by a hairline divider (never two active underlines on one row).
 * - The canvas spans the full content width (nodes get the room instead of an empty column under
 *   a short canvas); compact pills show up to 3 label lines with soft camelCase breaks and carry a
 *   `title` tooltip with the full label and value.
 * - The Inspector is the ONLY elevated card and shows real lowered-call evidence from the DTO, one
 *   argument per line like the Hazard decoded call, or says plainly that per-step calldata is
 *   unavailable (never a fabricated call).
 */

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { useRailViewport, type SemanticZoomTier } from "@/lib/rail-viewport/useRailViewport";
import { useGlowClaim } from "@/components/glacier/GlowProvider";
import { StatusBadge, StatusGlyph } from "@/components/glacier/StatusGlyph";
import { STATUS_GLYPH_META, type StatusGlyphState } from "@/lib/domain/glyphForState";
import {
  DemoModeBanner,
  EmptyStateCard,
  OfflineStateCard,
} from "@/components/glacier/BrandArt";
import {
  EditorialSheet,
  HairlineRows,
  PageHeader,
  QuietToggleGroup,
  ToggleDivider,
  type HairlineRow,
} from "@/components/glacier/Surfaces";
import { fetchLatestReview } from "@/lib/api/client";
import {
  RAIL_LANE_HEIGHT,
  RAIL_NODE_GAP_X,
  RAIL_NODE_H,
  RAIL_NODE_TOP,
  RAIL_NODE_W,
  RAIL_ORIGIN_X,
} from "@/lib/api/adapters";
import type {
  ApiResult,
  LatestReviewPayload,
  RailAsyncBoundaryData,
  RailBundleData,
  RailDagData,
  RailEdgeData,
  RailNodeData,
} from "@/lib/api/types";
import { formatDecimalString } from "@/lib/format/amount";
import { humanizeIdentifier, splitDecodedCall } from "@/lib/format/evm";
import type { MessageKey } from "@/lib/i18n/messages";

/** Minimum rendered (post-zoom) text size the canvas guarantees (SPEC-11 E6). */
const TEXT_FLOOR_PX = 11.5;
const METRO_NODE = 48;
const FIT_PADDING = 20;

type AsyncStrategy = "parallel_pre_async" | "sequential_source_first";

/** Compact pills show up to this many label lines before clamping (full text stays in `title`). */
const COMPACT_LABEL_LINES = 3;

/** ASCII `...` elisions from the backend render as a true ellipsis. */
function tidyEllipsis(text: string): string {
  return text.replace(/\.\.\./g, "…");
}

/**
 * Soft-wraps long camelCase / PascalCase identifiers (`HpmPostConditionGuard`) at their word
 * boundaries with `<wbr>`, so node labels wrap cleanly instead of being cut mid-word.
 */
function softBreakLabel(label: string): React.ReactNode {
  return label.split(/(\s+)/).map((token, idx) => {
    if (token.length < 12 || /^\s+$/.test(token)) return token;
    const pieces = token.split(/(?<=[a-z0-9])(?=[A-Z])/);
    return (
      <React.Fragment key={`${idx}-${token}`}>
        {pieces.map((piece, pIdx) => (
          <React.Fragment key={`${pIdx}-${piece}`}>
            {pIdx > 0 && <wbr />}
            {piece}
          </React.Fragment>
        ))}
      </React.Fragment>
    );
  });
}

function boundaryStatusKey(raw: string): MessageKey {
  switch (raw) {
    case "in_flight":
      return "rails.boundary.in_flight";
    case "awaiting_resimulation":
      return "rails.boundary.awaiting_resimulation";
    case "settled":
      return "rails.boundary.settled";
    case "approved":
      return "rails.boundary.approved";
    default:
      return "rails.boundary.pending";
  }
}

function tierKey(tier: SemanticZoomTier): MessageKey {
  return tier === "full" ? "rails.tier.full" : tier === "compact" ? "rails.tier.compact" : "rails.tier.metro";
}

function ChevronIcon({ direction }: { readonly direction: "left" | "right" }) {
  return (
    <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
      <path
        d={direction === "left" ? "M10 3.5L5.5 8L10 12.5" : "M6 3.5L10.5 8L6 12.5"}
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function ZoomIcon({ sign }: { readonly sign: "plus" | "minus" }) {
  return (
    <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
      <path
        d={sign === "plus" ? "M3.5 8H12.5M8 3.5V12.5" : "M3.5 8H12.5"}
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
      />
    </svg>
  );
}

export interface RailMapViewProps {
  readonly initialResult: ApiResult<LatestReviewPayload>;
}

export function RailMapView({ initialResult }: RailMapViewProps) {
  const { locale, t } = usePreferences();
  const [result, setResult] = useState<ApiResult<LatestReviewPayload>>(initialResult);
  const [strategyOverride, setStrategyOverride] = useState<AsyncStrategy | null>(null);
  const [viewMode, setViewMode] = useState<"canvas" | "steps">("canvas");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [hoveredId, setHoveredId] = useState<string | null>(null);

  // `Reset 100%` honestly returns to 1.0x; the initial view is fitted to content on mount.
  const viewport = useRailViewport({
    initial: { x: 16, y: 12, zoom: 1 },
    minZoom: 0.45,
    maxZoom: 2.0,
  });
  const { fitBounds } = viewport;

  const refresh = useCallback(async () => {
    const fresh = await fetchLatestReview();
    setResult(fresh);
  }, []);

  useEffect(() => {
    let active = true;
    void fetchLatestReview().then((fresh) => {
      if (active) setResult(fresh);
    });
    return () => {
      active = false;
    };
  }, []);

  const isDemo = result.ok && result.source === "demo";
  const dag: RailDagData | null = result.ok ? result.data.railDag : null;
  const certifiedStrategy: AsyncStrategy = dag?.asyncStrategy ?? "parallel_pre_async";
  const strategy: AsyncStrategy = strategyOverride ?? certifiedStrategy;
  const isStrategyPreview = dag !== null && strategy !== certifiedStrategy;

  // Derive ONE consistent graph (nodes, edges, bundles, boundaries, worldWidth) for the selected strategy.
  const derivedGraph = useMemo(() => {
    if (!dag) {
      return {
        nodes: [] as RailNodeData[],
        edges: [] as RailEdgeData[],
        bundles: [] as RailBundleData[],
        boundaries: [] as RailAsyncBoundaryData[],
        worldWidth: 640,
      };
    }

    if (strategy === certifiedStrategy) {
      return {
        nodes: dag.nodes,
        edges: dag.edges,
        bundles: dag.bundles,
        boundaries: dag.boundaries,
        worldWidth: dag.worldWidth,
      };
    }

    const firstChain = dag.chains[0];
    const bridgeEdge = dag.edges.find((e) => e.kind === "async_bridge");
    const bridgeNode =
      dag.nodes.find((n) => n.id === bridgeEdge?.from) ??
      dag.nodes.find((n) => n.kind === "bridge") ??
      null;
    const bridgeCol = bridgeNode
      ? Math.round((bridgeNode.x - RAIL_ORIGIN_X) / (RAIL_NODE_W + RAIL_NODE_GAP_X))
      : 2;

    const shiftedIds = new Set<string>();
    const updatedNodes: RailNodeData[] = dag.nodes.map((n) => {
      if (strategy === "sequential_source_first" && n.chain !== firstChain && n.wave === 0) {
        shiftedIds.add(n.id);
        return {
          ...n,
          wave: 1,
          dependsOn: n.dependsOn.length > 0 ? n.dependsOn : [t("rails.asyncBoundaryDep")],
        };
      }
      if (
        strategy === "parallel_pre_async" &&
        n.chain !== firstChain &&
        n.wave === 1 &&
        n.dependsOn.length === 0
      ) {
        return { ...n, wave: 0 };
      }
      return n;
    });

    // Build consistent edges for the derived strategy (adding explicit ordering edge for shifted pre-async steps)
    const derivedEdges: RailEdgeData[] = [...dag.edges];
    if (strategy === "sequential_source_first" && bridgeNode) {
      for (const shiftedId of shiftedIds) {
        const hasIncoming = derivedEdges.some((e) => e.to === shiftedId);
        if (!hasIncoming) {
          derivedEdges.push({
            id: `e-seq-${bridgeNode.id}-${shiftedId}`,
            from: bridgeNode.id,
            to: shiftedId,
            kind: "order",
            live: false,
          });
        }
      }
    }

    // Recompute non-overlapping X coordinates per lane consistently from derived edges & waves
    const laneCursors = new Map<string, number>();
    const colById = new Map<string, number>();
    const chainById = new Map<string, string>();
    for (const n of updatedNodes) chainById.set(n.id, n.chain);

    const laidOutNodes: RailNodeData[] = updatedNodes.map((n) => {
      const laneIdx = Math.max(0, dag.chains.indexOf(n.chain));
      let col = laneCursors.get(n.chain) ?? 0;
      if (strategy === "sequential_source_first" && n.chain !== firstChain && n.wave >= 1) {
        col = Math.max(col, bridgeCol);
      }
      for (const e of derivedEdges) {
        if (e.to !== n.id) continue;
        const srcCol = colById.get(e.from);
        if (srcCol === undefined) continue;
        const sameLane = chainById.get(e.from) === n.chain;
        col = Math.max(col, sameLane ? srcCol + 1 : srcCol);
      }
      colById.set(n.id, col);
      laneCursors.set(n.chain, col + 1);
      return {
        ...n,
        x: RAIL_ORIGIN_X + col * (RAIL_NODE_W + RAIL_NODE_GAP_X),
        y: RAIL_NODE_TOP + laneIdx * RAIL_LANE_HEIGHT,
      };
    });

    const nodeLookup = new Map<string, RailNodeData>();
    for (const n of laidOutNodes) nodeLookup.set(n.id, n);

    // Recompute bundle brackets directly around the derived node coordinates & updated waves
    const derivedBundles: RailBundleData[] = dag.bundles
      .map((b) => {
        const members = b.nodeIds
          .map((id) => nodeLookup.get(id))
          .filter((n): n is RailNodeData => n !== undefined);
        if (members.length === 0) return null;
        const minX = Math.min(...members.map((m) => m.x));
        const maxX = Math.max(...members.map((m) => m.x + RAIL_NODE_W));
        const minY = Math.min(...members.map((m) => m.y));
        const wave = Math.max(...members.map((m) => m.wave));
        return {
          ...b,
          wave,
          x: minX - 16,
          y: minY - 26,
          width: maxX - minX + 32,
          height: RAIL_NODE_H + 38,
        };
      })
      .filter((b): b is RailBundleData => b !== null);

    // Position every async boundary badge on its OWN bridge edge midpoint (supports multi-bridge plans cleanly!)
    const asyncBridgeEdges = derivedEdges.filter((e) => e.kind === "async_bridge");
    const usedEdgeIds = new Set<string>();
    const derivedBoundaries: RailAsyncBoundaryData[] = dag.boundaries.map((ab, idx) => {
      const [srcLabel = "", dstLabel = ""] = ab.label.split("→").map((s) => s.trim().toLowerCase());
      const matchedEdge =
        asyncBridgeEdges.find((e) => {
          if (usedEdgeIds.has(e.id)) return false;
          const s = nodeLookup.get(e.from);
          const d = nodeLookup.get(e.to);
          return (
            s !== undefined &&
            d !== undefined &&
            s.chain.toLowerCase() === srcLabel &&
            d.chain.toLowerCase() === dstLabel
          );
        }) ??
        asyncBridgeEdges[idx] ??
        null;
      if (matchedEdge) usedEdgeIds.add(matchedEdge.id);
      const srcNode = matchedEdge ? nodeLookup.get(matchedEdge.from) : null;
      const dstNode = matchedEdge ? nodeLookup.get(matchedEdge.to) : null;
      const midX =
        srcNode && dstNode
          ? (srcNode.x + dstNode.x) / 2 + RAIL_NODE_W / 2
          : srcNode
            ? srcNode.x + RAIL_NODE_W / 2
            : ab.x;
      const midY =
        srcNode && dstNode
          ? (srcNode.y + RAIL_NODE_H + dstNode.y) / 2
          : RAIL_LANE_HEIGHT + 4;
      return {
        ...ab,
        x: midX,
        y: midY,
      };
    });

    const maxNodeX = Math.max(...laidOutNodes.map((n) => n.x + RAIL_NODE_W));
    return {
      nodes: laidOutNodes,
      edges: derivedEdges,
      bundles: derivedBundles,
      boundaries: derivedBoundaries,
      worldWidth: maxNodeX + 40,
    };
  }, [dag, strategy, certifiedStrategy, t]);

  const activeNodes = derivedGraph.nodes;

  // Single Cherenkov glow claimed only by a genuinely live executing node (never pre-broadcast)
  const hasLiveNode = Boolean(activeNodes.some((n) => n.status === "live"));
  const { isGlowing: isLiveNodeGlowing } = useGlowClaim("rail-live-node", "live-node", hasLiveNode);

  const selectedNode = useMemo(
    () =>
      activeNodes.find((n) => n.id === selectedId) ??
      activeNodes.find((n) => n.status === "live") ??
      activeNodes.find((n) => n.kind === "bridge") ??
      activeNodes[0] ??
      null,
    [activeNodes, selectedId],
  );

  const nodeMap = useMemo(() => {
    const map = new Map<string, RailNodeData>();
    for (const n of activeNodes) map.set(n.id, n);
    return map;
  }, [activeNodes]);

  const connectedToHovered = useMemo(() => {
    if (!hoveredId || !dag) return null;
    const set = new Set<string>([hoveredId]);
    for (const e of derivedGraph.edges) {
      if (e.from === hoveredId || e.to === hoveredId) {
        set.add(e.from);
        set.add(e.to);
      }
    }
    return set;
  }, [hoveredId, dag, derivedGraph.edges]);

  // Content bounds: every lane plus the right edge of the furthest derived node.
  const contentBounds = useMemo(() => {
    if (!dag || activeNodes.length === 0) return null;
    const maxX = Math.max(...activeNodes.map((n) => n.x + RAIL_NODE_W)) + 24;
    return { minX: 0, minY: 0, maxX, maxY: dag.chains.length * RAIL_LANE_HEIGHT };
  }, [dag, activeNodes]);

  const fitCanvas = useCallback(() => {
    if (contentBounds) fitBounds(contentBounds, FIT_PADDING);
  }, [contentBounds, fitBounds]);

  // Auto-fit to content on first canvas paint of each plan and when switching strategies.
  const fittedKeyRef = useRef<string | null>(null);
  useEffect(() => {
    if (!dag || viewMode !== "canvas") {
      fittedKeyRef.current = null;
      return undefined;
    }
    const fitKey = `${dag.planId}:${strategy}`;
    if (fittedKeyRef.current === fitKey) return undefined;
    const raf = window.requestAnimationFrame(() => {
      fitCanvas();
      fittedKeyRef.current = fitKey;
    });
    return () => window.cancelAnimationFrame(raf);
  }, [dag, strategy, viewMode, fitCanvas]);

  if (!result.ok) {
    return (
      <div key="rails-offline" className="space-y-6">
        <OfflineStateCard
          onRetry={refresh}
          status={result.status}
          title={result.title}
          detail={result.detail}
        />
      </div>
    );
  }

  if (!dag || activeNodes.length === 0 || !selectedNode) {
    return (
      <div key="rails-empty" className="space-y-6">
        {isDemo && <DemoModeBanner />}
        <EmptyStateCard
          title={t("rails.emptyTitle")}
          detail={t("rails.emptyDetail")}
          testId="rails-empty-state"
        />
      </div>
    );
  }

  const zoom = viewport.state.zoom;
  const tier = viewport.zoomTier;
  // Counter-scaled world type so rendered text stays >= TEXT_FLOOR_PX at any zoom.
  const labelPx = Math.max(12, TEXT_FLOOR_PX / Math.max(zoom, 0.01));
  const compactPx = Math.max(13, TEXT_FLOOR_PX / Math.max(zoom, 0.01));
  const compactLine = Math.round(compactPx * 1.3);
  const compactH = Math.min(RAIL_NODE_H, Math.round(compactLine * COMPACT_LABEL_LINES + 16));
  const nodeW = tier === "metro" ? METRO_NODE : RAIL_NODE_W;
  const nodeH = tier === "metro" ? METRO_NODE : tier === "compact" ? compactH : RAIL_NODE_H;

  const strategyLabel =
    strategy === "parallel_pre_async" ? t("rails.strategyParallel") : t("rails.strategySequential");
  const certifiedStrategyShort =
    certifiedStrategy === "parallel_pre_async"
      ? t("rails.strategyParallel")
      : t("rails.strategySequential");

  const statusToneFor = (
    status: StatusGlyphState,
  ): "neutral" | "signal" | "lagoon" | "saffron" | "ember" | "garnet" => {
    switch (status) {
      case "succeeded":
      case "final-sealed":
        return "lagoon";
      case "caution":
        return "saffron";
      case "failed":
        return "ember";
      case "critical":
        return "garnet";
      case "live":
      case "simulated":
      case "awaiting-approval":
        return "signal";
      default:
        return "neutral";
    }
  };

  const formatValue = (node: RailNodeData): string =>
    node.valueBase !== null && node.valueBase !== undefined
      ? `${formatDecimalString(node.valueBase, {
          locale,
          minimumFractionDigits: 2,
          maximumFractionDigits: 2,
        })} ${node.baseCurrency ?? ""}`.trim()
      : "—";

  const tokenOutText = (node: RailNodeData): string =>
    node.tokenOut ?? (node.stage === "RCPT" ? t("rails.balanceFloor") : t("rails.receiptPosition"));
  const tokenInText = (node: RailNodeData): string => node.tokenIn ?? t("rails.declaredFunding");

  const boundaryText = (ab: RailAsyncBoundaryData): string =>
    `${humanizeIdentifier(ab.protocol)} · ${t(boundaryStatusKey(ab.actualElapsed))} · ${ab.scheduledEta}`;

  const inspectorRows: HairlineRow[] = [
    { id: "kind", term: t("rails.inspector.kind"), detail: humanizeIdentifier(selectedNode.kind ?? "") },
    {
      id: "protocol",
      term: t("rails.inspector.protocol"),
      detail: selectedNode.protocol ? (
        <span className="type-code">{selectedNode.protocol}</span>
      ) : (
        <span className="text-ink-3">{t("rails.inspector.protocolUnknown")}</span>
      ),
    },
    {
      id: "stage",
      term: t("rails.inspector.stage"),
      detail: t(`rails.stage.${selectedNode.stage}` as MessageKey),
    },
    { id: "in", term: t("rails.inspector.input"), detail: tokenInText(selectedNode) },
    { id: "out", term: t("rails.inspector.output"), detail: tokenOutText(selectedNode) },
    {
      id: "value",
      term: t("rails.inspector.value"),
      detail: <span data-ui-number="true">{formatValue(selectedNode)}</span>,
    },
    {
      id: "deps",
      term: <span className="whitespace-nowrap">{t("rails.dependencies")}</span>,
      detail:
        selectedNode.dependsOn.length > 0 ? (
          <span className="text-ink-2">{selectedNode.dependsOn.join(" · ")}</span>
        ) : (
          <span className="text-ink-2">{t("rails.root")}</span>
        ),
    },
  ];
  if (selectedNode.executionTarget) {
    inspectorRows.push({
      id: "target",
      term: t("rails.inspector.target"),
      detail: <span className="type-code">{selectedNode.executionTarget}</span>,
    });
  }

  // Lowered call, one argument per line (same grammar as the Hazard decoded call).
  const loweredCallRows: HairlineRow[] = (() => {
    if (!selectedNode.abiCall) return [];
    const call = tidyEllipsis(selectedNode.abiCall);
    const parts = splitDecodedCall(call);
    if (!parts) {
      return [{ id: "call", term: t("review.hazard.function"), detail: call, mono: true }];
    }
    return [
      { id: "fn", term: t("review.hazard.function"), detail: parts.fn, mono: true },
      ...parts.args.map((arg, idx) => ({
        id: `arg-${idx}`,
        term: arg.key ?? `${t("review.hazard.argument")} ${idx + 1}`,
        detail: arg.value,
        mono: true,
      })),
    ];
  })();

  return (
    <div key={`rails-${dag.planId}`} className="space-y-6">
      {isDemo && <DemoModeBanner />}

      <PageHeader
        title={t("rails.titleLead")}
        subtitle={t("rails.titleContext")}
        rightSlot={
          <div className="flex flex-wrap items-center gap-4">
            <QuietToggleGroup<AsyncStrategy>
              label={t("rails.strategyLabel")}
              value={strategy}
              onChange={(next) => setStrategyOverride(next)}
              options={[
                {
                  value: "parallel_pre_async",
                  label: t("rails.strategyParallel"),
                  testId: "async-mode-parallel",
                },
                {
                  value: "sequential_source_first",
                  label: t("rails.strategySequential"),
                  testId: "async-mode-sequential",
                },
              ]}
            />
            <ToggleDivider />
            <div role="group" aria-label={t("rails.modeLabel")} className="inline-flex gap-4">
              <button
                type="button"
                data-testid="rails-view-canvas"
                aria-pressed={viewMode === "canvas"}
                onClick={() => setViewMode("canvas")}
                className="firn-tab type-caption whitespace-nowrap"
              >
                {t("rails.viewCanvas")}
              </button>
              <button
                type="button"
                data-testid="rails-view-steps"
                aria-pressed={viewMode === "steps"}
                onClick={() => setViewMode("steps")}
                className="firn-tab type-caption whitespace-nowrap"
              >
                {t("rails.viewSteps")}
              </button>
            </div>
            {/* Announces the strategy switch for screen readers (no duplicate visible pill). */}
            <span data-testid="dag-async-mode-badge" role="status" className="sr-only">
              {t("rails.strategyStatus")}: {strategyLabel}
            </span>
          </div>
        }
      />

      {/* Hairline toolbar: semantic tier + scheduling preview notice + drag-free viewport controls */}
      <div
        data-testid="plan-toolbar"
        className="flex flex-wrap items-center justify-between gap-3 border-y border-rule py-2"
      >
        <div className="flex flex-wrap items-center gap-3">
          <span className="type-caption text-ink-2">
            {t("rails.tierLabel")}: <span className="font-medium text-ink">{t(tierKey(tier))}</span>
          </span>
          {isStrategyPreview && (
            <span
              data-testid="rail-scheduling-preview"
              role="status"
              className="inline-flex items-center gap-1.5 rounded-full border border-saffron-ink bg-saffron-wash px-2.5 py-0.5 type-caption font-medium text-saffron-ink"
            >
              <StatusGlyph state="caution" size={12} decorative />
              <span>
                {t("rails.previewBadge")} ({t("rails.certifiedLabel")}: {certifiedStrategyShort})
              </span>
            </span>
          )}
        </div>

        {viewMode === "canvas" && (
          <div className="flex flex-wrap items-center gap-1">
            <button
              type="button"
              data-testid="rail-pan-left"
              aria-label={t("rails.panLeft")}
              onClick={() => viewport.panBy(64, 0)}
              className="firn-ghost-btn type-caption min-h-8 min-w-8"
            >
              <ChevronIcon direction="left" />
            </button>
            <button
              type="button"
              data-testid="rail-pan-right"
              aria-label={t("rails.panRight")}
              onClick={() => viewport.panBy(-64, 0)}
              className="firn-ghost-btn type-caption min-h-8 min-w-8"
            >
              <ChevronIcon direction="right" />
            </button>
            <button
              type="button"
              data-testid="rail-zoom-out"
              aria-label={t("rails.zoomOut")}
              onClick={viewport.zoomOut}
              className="firn-ghost-btn type-caption min-h-8 min-w-8"
            >
              <ZoomIcon sign="minus" />
            </button>
            <span
              data-testid="rail-zoom-readout"
              data-ui-number="true"
              aria-live="polite"
              className="min-w-12 text-center type-caption font-medium text-ink"
            >
              {viewport.zoomPercent}%
            </span>
            <button
              type="button"
              data-testid="rail-zoom-in"
              aria-label={t("rails.zoomIn")}
              onClick={viewport.zoomIn}
              className="firn-ghost-btn type-caption min-h-8 min-w-8"
            >
              <ZoomIcon sign="plus" />
            </button>
            <ToggleDivider className="mx-1" />
            <button
              type="button"
              data-testid="rail-fit-bounds"
              onClick={fitCanvas}
              className="firn-ghost-btn type-caption min-h-8 whitespace-nowrap"
            >
              {t("rails.fitBounds")}
            </button>
            <button
              type="button"
              data-testid="rail-reset-view"
              onClick={viewport.reset}
              className="firn-ghost-btn type-caption min-h-8 whitespace-nowrap"
            >
              {t("rails.resetView")}
            </button>
          </div>
        )}
      </div>

      {/* Main Layout: full-width Rail Canvas / Steps Grid, then the single elevated Step Inspector */}
      <div className="space-y-6">
        <div className="min-w-0">
          {viewMode === "canvas" ? (
            <div
              ref={viewport.containerRef}
              tabIndex={0}
              role="region"
              aria-label={t("rails.canvasAria")}
              data-testid="rail-map-canvas"
              {...viewport.bindContainer}
              style={{
                aspectRatio: `${derivedGraph.worldWidth} / ${dag.chains.length * RAIL_LANE_HEIGHT + FIT_PADDING * 2}`,
                minHeight: "20rem",
                maxHeight: "34rem",
              }}
              className={`viz-stage viz-route-stage relative w-full select-none ${
                viewport.isDragging ? "cursor-grabbing" : "cursor-grab"
              }`}
            >
              {/* Transformed World Layer */}
              <div
                data-testid="rail-world-layer"
                style={{
                  transform: viewport.transform,
                  transformOrigin: "0 0",
                  width: `${derivedGraph.worldWidth}px`,
                  height: `${dag.chains.length * RAIL_LANE_HEIGHT}px`,
                }}
                className="relative"
              >
                {/* Whisper-tinted horizontal chain swimlanes — label always top-left */}
                {dag.chains.map((chainName, laneIdx) => (
                  <div
                    key={chainName}
                    style={{ top: `${laneIdx * RAIL_LANE_HEIGHT}px`, height: `${RAIL_LANE_HEIGHT}px` }}
                    className={`absolute inset-x-0 pointer-events-none border-b border-rule ${
                      laneIdx % 2 === 0 ? "firn-lane-a" : "firn-lane-b"
                    }`}
                  >
                    <span
                      style={{ fontSize: `${labelPx}px`, lineHeight: 1.25 }}
                      className="absolute top-0 start-0 px-4 py-1.5 font-medium text-ink-2"
                    >
                      {chainName}
                    </span>
                  </div>
                ))}

                {/* SVG layer: corner-tick atomic bundle brackets + 1px metro edges with port dots */}
                <svg
                  width={derivedGraph.worldWidth}
                  height={dag.chains.length * RAIL_LANE_HEIGHT}
                  viewBox={`0 0 ${derivedGraph.worldWidth} ${dag.chains.length * RAIL_LANE_HEIGHT}`}
                  className="absolute inset-0 pointer-events-none overflow-visible"
                  aria-hidden="true"
                >
                  {derivedGraph.bundles.map((b) => {
                    const tick = 14;
                    const x1 = b.x;
                    const y1 = b.y;
                    const x2 = b.x + b.width;
                    const y2 = b.y + nodeH + 38;
                    return (
                      <g key={b.id}>
                        <path
                          d={`M ${x1} ${y1 + tick} L ${x1} ${y1} L ${x1 + tick} ${y1}
                              M ${x2 - tick} ${y1} L ${x2} ${y1} L ${x2} ${y1 + tick}
                              M ${x1} ${y2 - tick} L ${x1} ${y2} L ${x1 + tick} ${y2}
                              M ${x2 - tick} ${y2} L ${x2} ${y2} L ${x2} ${y2 - tick}`}
                          fill="none"
                          stroke="var(--line-control)"
                          strokeWidth="1.25"
                        />
                      </g>
                    );
                  })}

                  {derivedGraph.edges.map((edge) => {
                    const src = nodeMap.get(edge.from);
                    const dst = nodeMap.get(edge.to);
                    if (!src || !dst) return null;

                    const x1 = src.x + nodeW;
                    const y1 = src.y + nodeH / 2;
                    const x2 = dst.x;
                    const y2 = dst.y + nodeH / 2;

                    const isDimmed =
                      connectedToHovered !== null &&
                      (!connectedToHovered.has(edge.from) || !connectedToHovered.has(edge.to));

                    let pathD = "";
                    let portStart = { x: x1, y: y1 };
                    let portEnd = { x: x2, y: y2 };

                    if (
                      (edge.kind === "async_bridge" || edge.kind === "order") &&
                      Math.abs(src.y - dst.y) > 40
                    ) {
                      const sx = src.x + nodeW / 2;
                      const sy = src.y + nodeH;
                      const dx = dst.x + nodeW / 2;
                      const dy = dst.y;
                      const midY = (sy + dy) / 2;
                      portStart = { x: sx, y: sy };
                      portEnd = { x: dx, y: dy };
                      pathD =
                        Math.abs(sx - dx) < 1
                          ? `M ${sx} ${sy} L ${dx} ${dy}`
                          : `M ${sx} ${sy} L ${sx} ${midY} L ${dx} ${midY} L ${dx} ${dy}`;
                    } else if (Math.abs(y1 - y2) < 8) {
                      pathD = `M ${x1} ${y1} L ${x2} ${y2}`;
                    } else {
                      const midX = (x1 + x2) / 2;
                      pathD = `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`;
                    }

                    const isAsyncOrOrder = edge.kind === "async_bridge" || edge.kind === "order";
                    const strokeColor = isAsyncOrOrder
                      ? "var(--glacier)"
                      : edge.kind === "guard"
                        ? "var(--lagoon-ink)"
                        : "var(--viz-plum)";

                    const traceNode = hoveredId ?? selectedId;
                    const onTrace = traceNode !== null && (edge.from === traceNode || edge.to === traceNode);
                    return (
                      <g key={edge.id} className="viz-route-edge" data-trace={onTrace} opacity={isDimmed ? 0.25 : 1}>
                        <path
                          d={pathD}
                          fill="none"
                          stroke={strokeColor}
                          strokeWidth={edge.kind === "async_bridge" ? "1.75" : edge.kind === "guard" ? "1.5" : "1.25"}
                          strokeDasharray={isAsyncOrOrder ? "5 4" : undefined}
                          className={edge.live ? "glacier-edge-live" : undefined}
                        />
                        <circle
                          cx={portStart.x}
                          cy={portStart.y}
                          r="3.25"
                          fill="var(--sheet)"
                          stroke={strokeColor}
                          strokeWidth="1.5"
                        />
                        <circle cx={portEnd.x} cy={portEnd.y} r="3.25" fill={strokeColor} />
                      </g>
                    );
                  })}

                  {/* Bundle header labels positioned clear of any vertical cross-chain drop line */}
                  {derivedGraph.bundles.map((b) => {
                    let labelX = b.x + 18;
                    for (const edge of derivedGraph.edges) {
                      const src = nodeMap.get(edge.from);
                      const dst = nodeMap.get(edge.to);
                      if (!src || !dst || Math.abs(src.y - dst.y) <= 40) continue;
                      const dropX = dst.x + nodeW / 2;
                      if (
                        src.y < b.y &&
                        dst.y >= b.y &&
                        dropX >= labelX - 6 &&
                        dropX <= labelX + 240
                      ) {
                        labelX = dropX + 14;
                      }
                    }
                    return (
                      <text
                        key={`lbl-${b.id}`}
                        x={labelX}
                        y={b.y + labelPx * 0.35}
                        textAnchor="start"
                        fill="var(--ink-2)"
                        stroke="var(--canvas)"
                        strokeWidth="5"
                        strokeLinejoin="round"
                        paintOrder="stroke"
                        fontSize={labelPx}
                        fontWeight="500"
                      >
                        {`${t("rails.wave")} ${b.wave} · ${b.label}`}
                      </text>
                    );
                  })}
                </svg>

                {/* Cross-chain async boundary checkpoints, centred on their bridge drop line */}
                {derivedGraph.boundaries.map((ab) => (
                  <div
                    key={ab.id}
                    title={boundaryText(ab)}
                    style={{
                      left: ab.x,
                      top: ab.y,
                      transform: "translate(-50%, -50%)",
                      fontSize: `${labelPx}px`,
                      lineHeight: 1.3,
                    }}
                    className="absolute z-10 inline-flex items-center gap-2 rounded-full border border-glacier bg-signal-wash px-3 py-1 whitespace-nowrap"
                  >
                    <StatusGlyph state={ab.status} size={16} decorative />
                    <span className="font-medium text-ink">{boundaryText(ab)}</span>
                  </div>
                ))}

                {/* Flat pill / card nodes (zoom-tier adaptive; text never drops below the floor) */}
                {activeNodes.map((node) => {
                  const isSelected = selectedNode.id === node.id;
                  const isLive = node.status === "live";
                  const isDimmed = connectedToHovered !== null && !connectedToHovered.has(node.id);
                  const nodeAria = `${t("rails.step")} ${node.stepIndex} ${t("rails.of")} ${activeNodes.length}, ${node.label} ${t("rails.on")} ${node.chain}, ${formatValue(node)}`;

                  return (
                    <div
                      key={node.id}
                      style={{
                        left: node.x,
                        top: node.y,
                        width: nodeW,
                        height: nodeH,
                        opacity: isDimmed ? 0.28 : 1,
                      }}
                      onMouseEnter={() => setHoveredId(node.id)}
                      onMouseLeave={() => setHoveredId(null)}
                      className="absolute z-10 transition-opacity transition-quick"
                    >
                      <button
                        type="button"
                        data-testid={`rail-node-${node.id}`}
                        aria-pressed={isSelected}
                        aria-label={nodeAria}
                        title={`${node.label} · ${formatValue(node)}`}
                        onClick={() => setSelectedId(node.id)}
                        onFocus={() => setHoveredId(node.id)}
                        onBlur={() => setHoveredId(null)}
                        data-glow={isLive && isLiveNodeGlowing ? "true" : undefined}
                        className={`viz-route-node h-full w-full text-start transition-colors transition-quick ${
                          tier === "metro"
                            ? "flex items-center justify-center rounded-full border bg-sheet"
                            : tier === "compact"
                              ? "flex items-center gap-2.5 rounded-3xl border bg-sheet px-4"
                              : "flex flex-col rounded-xl border bg-sheet px-3.5 py-2.5"
                        } ${
                          isSelected ? "border-glacier ring-1 ring-glacier" : "border-rule hover:border-line-control"
                        }`}
                      >
                        {tier === "metro" ? (
                          <StatusGlyph state={node.status} size={20} decorative />
                        ) : tier === "compact" ? (
                          <>
                            <StatusGlyph state={node.status} size={20} decorative />
                            <span
                              style={{ fontSize: `${compactPx}px`, lineHeight: `${compactLine}px` }}
                              className="min-w-0 flex-1 font-medium text-ink line-clamp-3"
                            >
                              {softBreakLabel(node.label)}
                            </span>
                          </>
                        ) : (
                          <>
                            <span className="flex items-start gap-2 min-w-0">
                              <StatusGlyph state={node.status} size={16} decorative className="mt-0.5" />
                              <span className="min-w-0 flex-1 type-body-sm font-medium text-ink line-clamp-2">
                                {softBreakLabel(node.label)}
                              </span>
                              <span className="type-caption text-ink-3 shrink-0" data-ui-number="true">
                                #{node.stepIndex}
                              </span>
                            </span>
                            <span className="mt-auto block space-y-0.5 pt-2 border-t border-rule type-caption">
                              <span className="flex items-center justify-between gap-2">
                                <span className="text-ink-3 shrink-0">{t("rails.out")}</span>
                                <span className="text-ink font-medium truncate" title={tokenOutText(node)}>
                                  {tokenOutText(node)}
                                </span>
                              </span>
                              <span className="flex items-center justify-between gap-2">
                                <span className="text-ink-3 shrink-0">{t("rails.value")}</span>
                                <span className="text-ink shrink-0" data-ui-number="true">
                                  {formatValue(node)}
                                </span>
                              </span>
                            </span>
                          </>
                        )}
                      </button>
                    </div>
                  );
                })}
              </div>
            </div>
          ) : (
            /* Synchronized accessible Steps grid */
            <EditorialSheet>
              <div tabIndex={0} role="region" aria-label={t("rails.grid.aria")} className="overflow-x-auto">
                <table role="grid" aria-label={t("rails.grid.aria")} className="w-full border-collapse text-start">
                  <thead>
                    <tr className="border-b border-rule">
                      <th className="py-2.5 pe-3 type-th text-start">{t("rails.grid.step")}</th>
                      <th className="py-2.5 pe-3 type-th text-start">{t("rails.grid.operation")}</th>
                      <th className="py-2.5 pe-3 type-th text-start whitespace-nowrap">{t("rails.grid.chainWave")}</th>
                      <th className="py-2.5 pe-3 type-th text-start">{t("rails.grid.bundle")}</th>
                      <th className="py-2.5 pe-3 type-th text-start whitespace-nowrap">{t("rails.dependencies")}</th>
                      <th className="py-2.5 pe-3 type-th text-start">{t("rails.grid.status")}</th>
                      <th className="py-2.5 type-th text-end">{t("rails.grid.value")}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-rule">
                    {activeNodes.map((node) => {
                      const active = selectedNode.id === node.id;
                      return (
                        <tr
                          key={node.id}
                          onClick={() => setSelectedId(node.id)}
                          className={`cursor-pointer transition-colors transition-quick ${
                            active ? "bg-signal-wash" : "hover:bg-paper"
                          }`}
                        >
                          <td className="py-3 pe-3 type-caption text-ink-2" data-ui-number="true">
                            #{node.stepIndex}
                          </td>
                          <td className="py-3 pe-3 type-body-sm font-medium text-ink">
                            <button
                              type="button"
                              onClick={() => setSelectedId(node.id)}
                              aria-pressed={active}
                              className="text-start hover:underline"
                            >
                              {node.label}
                            </button>
                          </td>
                          <td className="py-3 pe-3 type-caption text-ink-2 whitespace-nowrap">
                            {node.chain} · {t("rails.wave")} {node.wave}
                          </td>
                          <td className="py-3 pe-3 type-caption text-ink-2">{node.bundleId ?? "—"}</td>
                          <td className="py-3 pe-3 type-caption text-ink-2">
                            {node.dependsOn.length > 0 ? node.dependsOn.join(" · ") : t("rails.root")}
                          </td>
                          <td className="py-3 pe-3">
                            <StatusGlyph state={node.status} />
                          </td>
                          <td className="py-3 text-end type-body-sm text-ink whitespace-nowrap" data-ui-number="true">
                            {formatValue(node)}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </EditorialSheet>
          )}

          {/* Legend explaining status glyphs, solid vs. dashed edges, and atomic bundle brackets */}
          <ul
            aria-label={t("rails.legend.aria")}
            data-testid="rail-map-legend"
            className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-1.5 type-caption text-ink-2"
          >
            <li className="inline-flex items-center gap-1.5">
              <StatusGlyph state="simulated" size={14} decorative />
              <span>{t("rails.legend.simulated")}</span>
            </li>
            <li className="inline-flex items-center gap-1.5">
              <span aria-hidden="true" className="inline-block w-5 border-t-2" style={{ borderColor: "var(--viz-plum)" }} />
              <span>{t("rails.legend.solidEdge")}</span>
            </li>
            <li className="inline-flex items-center gap-1.5">
              <span aria-hidden="true" className="inline-block w-5 border-t-2 border-lagoon-ink" />
              <span>{t("rails.legend.guardEdge")}</span>
            </li>
            <li className="inline-flex items-center gap-1.5">
              <span aria-hidden="true" className="inline-block w-5 border-t-2 border-dashed border-glacier" />
              <span>{t("rails.legend.dashedEdge")}</span>
            </li>
            <li className="inline-flex items-center gap-1.5">
              <StatusGlyph state="atomic-bundle" size={14} decorative />
              <span>{t("rails.legend.bundle")}</span>
            </li>
          </ul>
        </div>

        {/* The ONE elevated card on this view: Step Inspector (details | lowered call) */}
        <aside aria-label={t("rails.inspectorTitle")}>
          <EditorialSheet elevated data-testid="rail-node-inspector" className="p-5 sm:p-6 space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-rule">
              <div className="min-w-0 space-y-0.5">
                <h2 className="type-title text-ink">{selectedNode.label}</h2>
                <p className="type-caption text-ink-2">
                  {t("rails.step")} {selectedNode.stepIndex} · {selectedNode.chain} · {t("rails.wave")}{" "}
                  {selectedNode.wave}
                  {selectedNode.bundleId ? ` · ${selectedNode.bundleId}` : ""}
                </p>
              </div>
              <StatusBadge
                state={selectedNode.status}
                label={t(STATUS_GLYPH_META[selectedNode.status].labelKey as MessageKey)}
                tone={statusToneFor(selectedNode.status)}
              />
            </div>

            <div className="grid grid-cols-1 gap-x-10 gap-y-4 lg:grid-cols-2">
              <HairlineRows rows={inspectorRows} className="min-w-0" />

              <div className="min-w-0 space-y-4">
                <section className="space-y-1.5" aria-labelledby="rail-lowered-heading">
                  <h3 id="rail-lowered-heading" className="type-caption font-medium text-ink-2">
                    {t("rails.inspector.lowered")}
                  </h3>
                  {loweredCallRows.length > 0 ? (
                    <HairlineRows
                      layout="stack"
                      rows={loweredCallRows}
                      ariaLabel={t("rails.inspector.lowered")}
                      className="border-t border-rule"
                    />
                  ) : (
                    <div className="space-y-1 border-t border-rule pt-2.5">
                      <p className="type-body-sm font-medium text-ink">{t("rails.inspector.loweredUnavailable")}</p>
                      {selectedNode.bundleCalldataHash && (
                        <p className="type-caption text-ink-2">{t("rails.inspector.loweredHint")}</p>
                      )}
                    </div>
                  )}
                  {selectedNode.bundleCalldataHash && (
                    <HairlineRows
                      layout="stack"
                      rows={[
                        {
                          id: "bundle-hash",
                          term: t("rails.inspector.bundleHash"),
                          detail: selectedNode.bundleCalldataHash,
                          mono: true,
                        },
                      ]}
                      className="border-t border-rule"
                    />
                  )}
                </section>

                {selectedNode.guardPin && (
                  <section className="space-y-1.5" aria-labelledby="rail-guard-heading">
                    <h3 id="rail-guard-heading" className="type-caption font-medium text-ink-2">
                      {t("rails.guardPins")}
                    </h3>
                    <HairlineRows
                      layout="stack"
                      rows={[
                        {
                          id: "guard",
                          term: t("rails.guardLabel"),
                          detail: <bdi dir="ltr">{selectedNode.guardPin}</bdi>,
                          mono: true,
                        },
                      ]}
                      className="border-t border-rule"
                    />
                  </section>
                )}
              </div>
            </div>
          </EditorialSheet>
        </aside>
      </div>
    </div>
  );
}
