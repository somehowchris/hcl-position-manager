"use client";

/**
 * Route 3 (`/positions`): Strata — Recursive Claim-Graph Position Tree (ADR-026 / SPEC-10 §6.3).
 *
 * - Strictly live portfolio fetched from `GET /api/hpm/v1/positions` (fail-closed 503 offline & empty states).
 * - 40px standard rows in a fixed-layout table: the label column is wide and every text span
 *   truncates on itself (never mid-glyph on a flex container).
 * - Virtualizes `<tbody>` via `@tanstack/react-virtual` above 80 total nodes while rendering small
 *   trees directly for SSR/CUJ parity, keeping ONE shared `<SvgPatternsDefs>` and O(N) bottom-up
 *   subtree metadata.
 * - Continuous vertical + elbow tree connectors (dashed for look-through layers).
 * - Expand / collapse controls live in the table header row.
 * - Sticky `<tfoot>`: "Owned total … · look-through not summed" (0 double-counting).
 * - Composition bars (principal / yield / incentives / fees / debt) with an inline legend.
 * - The ownership summary precedes the interactive claim path and inline Layer Attribution.
 *   Owned PnL is computed as
 *   NAV_end − NAV_start − net contributions and reconciled against backend realized + unrealized;
 *   look-through layers show "n/a — look-through (not owned)".
 */

import React, { useCallback, useEffect, useId, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { flushSync } from "react-dom";
import { defaultRangeExtractor, useVirtualizer } from "@tanstack/react-virtual";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { StatusBadge, StatusGlyph } from "@/components/glacier/StatusGlyph";
import {
  DemoModeBanner,
  EmptyStateCard,
  OfflineStateCard,
} from "@/components/glacier/BrandArt";
import {
  FigureStrip,
  HairlineRows,
  type HairlineRow,
} from "@/components/glacier/Surfaces";
import { Amount, SvgPatternsDefs } from "@/components/glacier/FinancialPrimitives";
import { fetchPortfolioPositions } from "@/lib/api/client";
import {
  fetchPortfolioCached,
  getPortfolioCacheVersion,
  invalidatePortfolioCache,
  reconcileInitialPortfolio,
  subscribePortfolioInvalidation,
} from "@/lib/api/workbenchCache";
import { type CanDisplay, useInvalidationRefresh } from "@/lib/api/useInvalidationRefresh";
import type { ApiResult, PortfolioData, StrataNodeData } from "@/lib/api/types";
import { RISK_THRESHOLDS } from "@/lib/domain/riskThresholds";
import { formatBps, formatDecimalString, formatInteger } from "@/lib/format/amount";
import { humanizeIdentifier } from "@/lib/format/evm";
import {
  InlineStrataBar,
  SHARED_STRATA_PATTERN_PREFIX,
  StrataRow,
  humanizeStrataFlag,
} from "./StrataRow";
import "./strata.css";

const portfolioCache = { invalidate: invalidatePortfolioCache };

/** Render small tables directly (SSR/SEO/CUJ parity); virtualize larger claim graphs. */
const VIRTUALIZE_THRESHOLD = 80;
const COMPACT_STRATA_QUERY = "(width < 48rem)";
const COARSE_POINTER_QUERY = "(pointer: coarse)";
// Keep the guides prop stable for memoized roots and their immediate children across toggles.
const EMPTY_GUIDES: readonly boolean[] = [];

function subscribeCompactStrata(listener: () => void) {
  const media = window.matchMedia(COMPACT_STRATA_QUERY);
  media.addEventListener("change", listener);
  return () => media.removeEventListener("change", listener);
}

function compactStrataSnapshot() {
  return window.matchMedia(COMPACT_STRATA_QUERY).matches;
}

function serverCompactStrataSnapshot() {
  return false;
}

function subscribeCoarsePointer(listener: () => void) {
  const media = window.matchMedia(COARSE_POINTER_QUERY);
  media.addEventListener("change", listener);
  return () => media.removeEventListener("change", listener);
}

function coarsePointerSnapshot() {
  return window.matchMedia(COARSE_POINTER_QUERY).matches;
}

function serverCoarsePointerSnapshot() {
  return false;
}

function collectAllExpandableIds(nodes: readonly StrataNodeData[]): string[] {
  const ids: string[] = [];
  const walk = (list: readonly StrataNodeData[]) => {
    for (const n of list) {
      if (n.children.length > 0) {
        ids.push(n.positionId);
        walk(n.children);
      }
    }
  };
  walk(nodes);
  return ids;
}

function findFirstOwnedId(nodes: readonly StrataNodeData[]): string | null {
  for (const node of nodes) {
    if (!node.isLookThroughOnly) return node.positionId;
    const nested = findFirstOwnedId(node.children);
    if (nested) return nested;
  }
  return nodes[0]?.positionId ?? null;
}

interface SubtreeWarnings {
  readonly hasCaution: boolean;
  readonly hasDebt: boolean;
}

interface TreeIndex {
  readonly expandableIds: readonly string[];
  readonly parentById: ReadonlyMap<string, string>;
  readonly nodeById: ReadonlyMap<string, StrataNodeData>;
  readonly subtreeWarningsById: ReadonlyMap<string, SubtreeWarnings>;
  readonly ownsMaturityById: ReadonlyMap<string, boolean>;
  readonly ownedTotals: {
    readonly yieldSum: number;
    readonly count: number;
    readonly minHf: number | null;
  };
}

/** Precomputes all tree indexes & bottom-up subtree warnings in a single O(N) pass. */
function indexStrataTree(tree: readonly StrataNodeData[]): TreeIndex {
  const expandableIds: string[] = [];
  const parentById = new Map<string, string>();
  const nodeById = new Map<string, StrataNodeData>();
  const subtreeWarningsById = new Map<string, SubtreeWarnings>();
  const ownsMaturityById = new Map<string, boolean>();
  let yieldSum = 0;
  let count = 0;
  let minHf: number | null = null;

  const walk = (node: StrataNodeData, parentId: string | null): SubtreeWarnings => {
    nodeById.set(node.positionId, node);
    if (parentId !== null) parentById.set(node.positionId, parentId);
    if (node.children.length > 0) expandableIds.push(node.positionId);

    if (!node.isLookThroughOnly) {
      count += 1;
      yieldSum += Number(node.yieldBase);
      if (node.healthFactorBps !== null) {
        minHf = minHf === null ? node.healthFactorBps : Math.min(minHf, node.healthFactorBps);
      }
    }

    const ownsMat =
      Boolean(node.maturityDate) &&
      !node.children.some((child) => child.maturityDate === node.maturityDate);
    ownsMaturityById.set(node.positionId, ownsMat);

    let hasCaution = node.riskFlags.length > 0;
    let hasDebt = Number(node.debtBase) < 0;
    for (const child of node.children) {
      const sub = walk(child, node.positionId);
      hasCaution = hasCaution || sub.hasCaution;
      hasDebt = hasDebt || sub.hasDebt;
    }
    const summary: SubtreeWarnings = { hasCaution, hasDebt };
    subtreeWarningsById.set(node.positionId, summary);
    return summary;
  };

  for (const root of tree) {
    walk(root, null);
  }

  return {
    expandableIds,
    parentById,
    nodeById,
    subtreeWarningsById,
    ownsMaturityById,
    ownedTotals: { yieldSum, count, minHf },
  };
}

function findLineageFromIndex(index: TreeIndex, id: string | null): StrataNodeData[] {
  if (id === null) return [];
  const path: StrataNodeData[] = [];
  let current: string | undefined = id;
  while (current !== undefined) {
    const node = index.nodeById.get(current);
    if (!node) break;
    path.push(node);
    current = index.parentById.get(current);
  }
  path.reverse();
  return path;
}

function visibleSelectionFromIndex(
  tree: readonly StrataNodeData[],
  index: TreeIndex,
  id: string | null,
  expanded: ReadonlySet<string>,
): StrataNodeData | null {
  const lineage = findLineageFromIndex(index, id);
  return lineage.find((node) => !expanded.has(node.positionId)) ?? lineage.at(-1) ?? tree[0] ?? null;
}

function LegendSwatch({ patternId }: { readonly patternId: string }) {
  return (
    <svg width="16" height="10" viewBox="0 0 16 10" aria-hidden="true" className="shrink-0">
      <rect x="0.5" y="0.5" width="15" height="9" rx="1.5" fill={`url(#${patternId})`} stroke="var(--line-control)" strokeWidth="0.75" />
    </svg>
  );
}

interface VisibleRow {
  readonly node: StrataNodeData;
  readonly posInSet: number;
  readonly setSize: number;
  /** For each ancestor level L < depth − 1: does the ancestor at depth L + 1 have a next sibling? */
  readonly guides: readonly boolean[];
  readonly isLast: boolean;
}

export interface StrataViewProps {
  readonly initialResult: ApiResult<PortfolioData> | null;
}

// The virtualizer retains its first options. Give it only the latest row ref
// and small layout values so it never captures an old portfolio or indexes.
const useStrataVirtualizer = function useStrataVirtualizer(
  visibleRows: readonly VisibleRow[],
  shouldVirtualize: boolean,
  selectedRowIndex: number,
  isCompact: boolean,
  isCoarse: boolean,
  scrollParentRef: React.RefObject<HTMLDivElement | null>,
) {
  // TanStack rebuilds all measurements when getItemKey changes, even on selection or scroll.
  const rows = useRef(visibleRows);
  rows.current = visibleRows;
  const getItemKey = useCallback(
    (index: number) => rows.current[index]?.node.positionId ?? index,
    [visibleRows],
  );
  return useVirtualizer({
    count: shouldVirtualize ? visibleRows.length : 0,
    getScrollElement: () => scrollParentRef.current,
    getItemKey,
    estimateSize: () => (isCompact ? 112 : isCoarse ? 48 : 40),
    rangeExtractor: (range) => {
      const indexes = defaultRangeExtractor(range);
      if (selectedRowIndex < 0 || indexes.includes(selectedRowIndex)) return indexes;
      return [...indexes, selectedRowIndex].sort((a, b) => a - b);
    },
    scrollPaddingStart: 36,
    scrollPaddingEnd: 48,
    overscan: 8,
  });
};

// Window listeners live until unmount. Give them a separate scope so they
// cannot retain the portfolio captured by the model's mount-time closures.
const useStrataPrinting = function useStrataPrinting() {
  const [printing, setPrinting] = useState(false);
  useEffect(() => {
    // The browser takes its print snapshot immediately after beforeprint.
    const before = () => flushSync(() => setPrinting(true));
    const after = () => setPrinting(false);
    window.addEventListener("beforeprint", before);
    window.addEventListener("afterprint", after);
    return () => {
      window.removeEventListener("beforeprint", before);
      window.removeEventListener("afterprint", after);
    };
  }, []);
  return printing;
};

const useStrataModel = function useStrataModel(initialResult: StrataViewProps["initialResult"]) {
  // Keep the mount-time fetch decision, but let each refresh replace the entire snapshot.
  const [{ result, shouldFetch }, setPortfolio] = useState(() => reconcileInitialPortfolio(initialResult));
  const hasInitializedTreeRef = useRef(Boolean(result?.ok && result.data.strataTree.length > 0));
  const [expandedIds, setExpandedIds] = useState<ReadonlySet<string>>(() =>
    result?.ok ? new Set(collectAllExpandableIds(result.data.strataTree)) : new Set(),
  );
  const [selectedId, setSelectedId] = useState<string | null>(() =>
    result?.ok ? findFirstOwnedId(result.data.strataTree) : null,
  );
  const scrollParentRef = useRef<HTMLDivElement | null>(null);
  const isCompact = useSyncExternalStore(
    subscribeCompactStrata,
    compactStrataSnapshot,
    serverCompactStrataSnapshot,
  );
  const isCoarse = useSyncExternalStore(
    subscribeCoarsePointer,
    coarsePointerSnapshot,
    serverCoarsePointerSnapshot,
  );

  const isDemo = Boolean(result?.ok && result.source === "demo");
  const tree = useMemo(() => (result?.ok ? result.data.strataTree : []), [result]);
  const baseCurrency = result?.ok ? result.data.baseCurrency : "USDC";

  const treeIndex = useMemo(() => indexStrataTree(tree), [tree]);

  const visibleRows = useMemo(() => {
    const rows: VisibleRow[] = [];
    const walk = (list: readonly StrataNodeData[], guides: readonly boolean[], depth: number) => {
      list.forEach((node, idx) => {
        const isLast = idx === list.length - 1;
        rows.push({ node, posInSet: idx + 1, setSize: list.length, guides, isLast });
        if (node.children.length > 0 && expandedIds.has(node.positionId)) {
          walk(node.children, depth === 0 ? EMPTY_GUIDES : [...guides, !isLast], depth + 1);
        }
      });
    };
    walk(tree, EMPTY_GUIDES, 0);
    return rows;
  }, [tree, expandedIds]);

  const rowIndexById = useMemo(() => {
    const map = new Map<string, number>();
    for (let i = 0; i < visibleRows.length; i += 1) {
      map.set(visibleRows[i]!.node.positionId, i);
    }
    return map;
  }, [visibleRows]);

  const selectedNode = useMemo(
    () => visibleSelectionFromIndex(tree, treeIndex, selectedId, expandedIds),
    [tree, treeIndex, selectedId, expandedIds],
  );

  const selectedRowIndex = selectedNode ? (rowIndexById.get(selectedNode.positionId) ?? -1) : -1;
  // Keep the rendering mode stable across expansion changes. Collapsing a
  // branch must not mount dozens of offscreen rows when the visible count drops.
  const largeTree = treeIndex.nodeById.size > VIRTUALIZE_THRESHOLD;
  const canShowAllRows = largeTree && visibleRows.length <= VIRTUALIZE_THRESHOLD;
  const [showAllRows, setShowAllRows] = useState(false);
  const printing = useStrataPrinting();
  const shouldVirtualize = largeTree && !(canShowAllRows && (showAllRows || printing));

  const rowVirtualizer = useStrataVirtualizer(
    visibleRows, shouldVirtualize, selectedRowIndex, isCompact, isCoarse, scrollParentRef,
  );

  useEffect(() => {
    if (!shouldVirtualize) return;
    rowVirtualizer.measure();
    const scrollEl = scrollParentRef.current;
    if (!scrollEl) return;
    for (const rowEl of scrollEl.querySelectorAll<HTMLElement>('tbody tr[role="row"][data-index]')) {
      rowVirtualizer.measureElement(rowEl);
    }
  }, [isCompact, isCoarse, shouldVirtualize, rowVirtualizer]);

  // Read even the empty range. Otherwise the virtualizer can keep its last
  // key and range callbacks (and the previous large tree) after switching
  // to a small, empty, or offline view.
  const virtualItems = rowVirtualizer.getVirtualItems();

  // Keep refs to mutable lookup tables so row callbacks stay referentially stable for React.memo.
  const stateRef = useRef({
    tree,
    treeIndex,
    expandedIds,
    visibleRows,
    rowIndexById,
    selectedNodeId: selectedNode?.positionId ?? null,
    shouldVirtualize,
  });
  stateRef.current = {
    tree,
    treeIndex,
    expandedIds,
    visibleRows,
    rowIndexById,
    selectedNodeId: selectedNode?.positionId ?? null,
    shouldVirtualize,
  };

  return {
    result, shouldFetch, setPortfolio, hasInitializedTreeRef, setExpandedIds, setSelectedId,
    tree, treeIndex, expandedIds, visibleRows, selectedNode, shouldVirtualize,
    stateRef, scrollParentRef, rowVirtualizer, virtualItems, isDemo, baseCurrency,
    canShowAllRows, showAllRows, setShowAllRows,
  };
};

// Long-lived callbacks share a lexical environment. Keep only the current refs
// and setters in it so the tree cached at mount can be collected after refresh.
const useStrataControls = function useStrataControls({
  shouldFetch, setPortfolio, hasInitializedTreeRef, setExpandedIds, setSelectedId, stateRef, rowVirtualizer,
}: ReturnType<typeof useStrataModel>) {
  const read = useCallback(async (signal: AbortSignal, canDisplay: CanDisplay) => {
    const fresh = await fetchPortfolioCached(() => fetchPortfolioPositions(signal));
    if (!canDisplay(fresh)) return;
    setPortfolio((state) => state.result === fresh ? state : { ...state, result: fresh });
    if (fresh.ok) {
      if (!hasInitializedTreeRef.current && fresh.data.strataTree.length > 0) {
        hasInitializedTreeRef.current = true;
        setExpandedIds(new Set(collectAllExpandableIds(fresh.data.strataTree)));
      }
      setSelectedId((prev) => prev ?? findFirstOwnedId(fresh.data.strataTree));
    }
  }, [hasInitializedTreeRef, setExpandedIds, setPortfolio, setSelectedId]);
  const refresh = useInvalidationRefresh(
    shouldFetch,
    subscribePortfolioInvalidation,
    getPortfolioCacheVersion,
    read,
    portfolioCache,
  );

  const treeControlPrefix = useId();
  const treeControlId = useCallback(
    (id: string) => `${treeControlPrefix}-${encodeURIComponent(id)}`,
    [treeControlPrefix],
  );

  const changeExpansion = useCallback((next: ReadonlySet<string>) => {
    const cur = stateRef.current;
    setExpandedIds(next);
    setSelectedId(
      visibleSelectionFromIndex(cur.tree, cur.treeIndex, cur.selectedNodeId, next)?.positionId ?? null,
    );
  }, [stateRef, setExpandedIds, setSelectedId]);

  const handleSelectRow = useCallback((positionId: string) => {
    setSelectedId(positionId);
  }, [setSelectedId]);

  const handleToggleExpand = useCallback(
    (id: string) => {
      const next = new Set(stateRef.current.expandedIds);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      changeExpansion(next);
    },
    [changeExpansion, stateRef],
  );

  const focusInspector = useCallback(() => {
    const inspector = document.getElementById("strata-layer-inspector");
    inspector?.scrollIntoView({ block: "start" });
    inspector?.focus({ preventScroll: true });
  }, []);

  const scrollAndFocusRow = useCallback(
    (targetId: string) => {
      setSelectedId(targetId);
      const cur = stateRef.current;
      if (cur.shouldVirtualize) {
        const idx = cur.rowIndexById.get(targetId);
        if (idx !== undefined) rowVirtualizer.scrollToIndex(idx, { align: "auto" });
      }
      window.requestAnimationFrame(() => {
        const el = document.getElementById(treeControlId(targetId));
        el?.scrollIntoView({ block: "nearest" });
        el?.focus({ preventScroll: true });
      });
    },
    [rowVirtualizer, treeControlId, stateRef, setSelectedId],
  );

  const followClaimPath = useCallback(
    (id: string) => {
      const cur = stateRef.current;
      setSelectedId(id);
      if (cur.shouldVirtualize) {
        const idx = cur.rowIndexById.get(id);
        if (idx !== undefined) rowVirtualizer.scrollToIndex(idx, { align: "auto" });
      }
      const control = document.getElementById(treeControlId(id));
      if (control) {
        control.scrollIntoView({ block: "nearest" });
        control.focus({ preventScroll: true });
      } else {
        window.requestAnimationFrame(() => {
          const el = document.getElementById(treeControlId(id));
          el?.scrollIntoView({ block: "nearest" });
          el?.focus({ preventScroll: true });
        });
      }
    },
    [rowVirtualizer, treeControlId, stateRef, setSelectedId],
  );

  const onTreeKeyDown = useCallback(
    (ev: React.KeyboardEvent, rowIndex: number, node: StrataNodeData) => {
      const cur = stateRef.current;
      const hasChildren = node.children.length > 0;
      const isExpanded = cur.expandedIds.has(node.positionId);

      switch (ev.key) {
        case "ArrowDown": {
          const next = cur.visibleRows[rowIndex + 1];
          if (!next) return;
          ev.preventDefault();
          scrollAndFocusRow(next.node.positionId);
          return;
        }
        case "ArrowUp": {
          const prev = cur.visibleRows[rowIndex - 1];
          if (!prev) return;
          ev.preventDefault();
          scrollAndFocusRow(prev.node.positionId);
          return;
        }
        case "ArrowRight": {
          if (!hasChildren) return;
          ev.preventDefault();
          if (!isExpanded) {
            const next = new Set(cur.expandedIds);
            next.add(node.positionId);
            changeExpansion(next);
          } else {
            const firstChild = cur.visibleRows[rowIndex + 1];
            if (firstChild) scrollAndFocusRow(firstChild.node.positionId);
          }
          return;
        }
        case "ArrowLeft": {
          if (hasChildren && isExpanded) {
            ev.preventDefault();
            const next = new Set(cur.expandedIds);
            next.delete(node.positionId);
            changeExpansion(next);
            return;
          }
          const parentId = cur.treeIndex.parentById.get(node.positionId);
          if (parentId) {
            ev.preventDefault();
            scrollAndFocusRow(parentId);
          }
          return;
        }
        case "Home": {
          const first = cur.visibleRows[0];
          if (!first) return;
          ev.preventDefault();
          scrollAndFocusRow(first.node.positionId);
          return;
        }
        case "End": {
          const last = cur.visibleRows[cur.visibleRows.length - 1];
          if (!last) return;
          ev.preventDefault();
          scrollAndFocusRow(last.node.positionId);
          return;
        }
        default:
          return;
      }
    },
    [changeExpansion, scrollAndFocusRow, stateRef],
  );

  return {
    refresh, treeControlId, changeExpansion, handleSelectRow, handleToggleExpand, focusInspector,
    followClaimPath, onTreeKeyDown,
  };
};

export function StrataView({ initialResult }: StrataViewProps) {
  const { locale, t } = usePreferences();
  const model = useStrataModel(initialResult);
  const {
    result, tree, treeIndex, expandedIds, visibleRows, selectedNode, shouldVirtualize,
    scrollParentRef, rowVirtualizer, virtualItems, isDemo, baseCurrency,
    canShowAllRows, showAllRows, setShowAllRows,
  } = model;
  const {
    refresh, treeControlId, changeExpansion, handleSelectRow, handleToggleExpand, focusInspector,
    followClaimPath, onTreeKeyDown,
  } = useStrataControls(model);

  const selectedOwnsMaturity = selectedNode
    ? (treeIndex.ownsMaturityById.get(selectedNode.positionId) ?? false)
    : false;

  // Inherited maturity flags stay on the layer that actually matures (e.g. the Pendle PT).
  const selectedLayerFlags = selectedNode
    ? selectedNode.riskFlags.filter(
        (flag) => !flag.toLowerCase().includes("maturity") || selectedOwnsMaturity,
      )
    : [];

  const { ownedTotals } = treeIndex;

  if (!result) {
    return (
      <div
        key="strata-loading"
        className="workbench-content workbench-route-content"
        aria-busy="true"
      />
    );
  }

  if (!result.ok) {
    return (
      <div key="strata-offline" className="workbench-content workbench-route-content space-y-6">
        <OfflineStateCard
          onRetry={refresh}
          status={result.status}
          title={result.title}
          detail={result.detail}
        />
      </div>
    );
  }

  if (tree.length === 0 || !selectedNode) {
    return (
      <div key="strata-empty" className="workbench-content workbench-route-content space-y-6">
        {isDemo && <DemoModeBanner />}
        <EmptyStateCard
          title={t("strata.emptyTitle")}
          detail={t("strata.emptyDetail")}
          testId="strata-empty-state"
        />
      </div>
    );
  }

  const { valuation } = result.data;
  const formatHealth = (bps: number): string =>
    formatDecimalString((bps / 10000).toFixed(2), {
      locale,
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    });

  // Honest owned PnL: NAV_end − NAV_start − net contributions (NAV_start = 0 since open, and the
  // backend principal is the cumulative net contribution). Look-through layers are not owned.
  const isOwned = !selectedNode.isLookThroughOnly;
  const claimPath = findLineageFromIndex(treeIndex, selectedNode.positionId);
  const selectedMark = selectedNode.markOutcome === "valued" ? selectedNode.markBase : null;
  const selectedExit = selectedNode.unwindOutcome === "valued" ? selectedNode.exitBase : null;
  const navEnd = selectedMark === null ? null : Number(selectedMark);
  const netContributions = Number(selectedNode.principalBase);
  const ownedPnl =
    isOwned && navEnd !== null && Number.isFinite(navEnd) && Number.isFinite(netContributions)
      ? navEnd - netContributions
      : null;
  const backendPnl =
    selectedNode.realizedPnlBase != null && selectedNode.unrealizedPnlBase != null
      ? Number(selectedNode.realizedPnlBase) + Number(selectedNode.unrealizedPnlBase)
      : null;
  const pnlReconciled =
    ownedPnl !== null && backendPnl !== null ? Math.abs(ownedPnl - backendPnl) < 0.005 : null;

  const selectedSignedFees =
    Math.abs(Number(selectedNode.feesBase)) > 0
      ? (-Math.abs(Number(selectedNode.feesBase))).toFixed(2)
      : "0.00";
  const selectedCompositionAria = `${t("strata.colStrata")}: ${t("strata.colPrincipal")} ${formatDecimalString(selectedNode.principalBase, { locale })}, ${t("strata.colYield")} ${formatDecimalString(selectedNode.yieldBase, { locale })}, ${t("strata.colIncentives")} ${formatDecimalString(selectedNode.incentivesBase, { locale })}, ${t("strata.colFees")} ${formatDecimalString(selectedSignedFees, { locale, signed: true })}`;

  const attributionRows: HairlineRow[] = [
    {
      id: "mark",
      term: t("strata.colMark"),
      detail: <Amount value={selectedMark} outcome={selectedNode.markOutcome} denom={selectedNode.baseCurrency} className="type-body-sm" />,
    },
    {
      id: "exit",
      term: t("strata.colExit"),
      detail: <Amount value={selectedExit} outcome={selectedNode.unwindOutcome} denom={selectedNode.baseCurrency} className="type-body-sm" />,
    },
    {
      id: "gap",
      term: t("strata.colGap"),
      detail: (
        <span data-ui-number="true" className="type-body-sm text-ink-2">
          {selectedNode.gapBps !== null &&
          selectedMark !== null &&
          selectedExit !== null
            ? formatBps(selectedNode.gapBps, locale, { decimals: 0 })
            : "—"}
        </span>
      ),
    },
    {
      id: "health",
      term: t("strata.colHealth"),
      detail:
        selectedNode.healthFactorBps !== null ? (
          <StatusBadge
            state={
              selectedNode.healthFactorBps < RISK_THRESHOLDS.healthCriticalBps
                ? "critical"
                : selectedNode.healthFactorBps < RISK_THRESHOLDS.healthCautionBps
                  ? "caution"
                  : "succeeded"
            }
            label={formatHealth(selectedNode.healthFactorBps)}
            tone={
              selectedNode.healthFactorBps < RISK_THRESHOLDS.healthCriticalBps
                ? "garnet"
                : selectedNode.healthFactorBps < RISK_THRESHOLDS.healthCautionBps
                  ? "saffron"
                  : "lagoon"
            }
          />
        ) : (
          <span className="text-ink-3">—</span>
        ),
    },
    {
      id: "composition",
      term: t("strata.colStrata"),
      detail: (
        <InlineStrataBar
          principal={Number(selectedNode.principalBase)}
          yieldVal={Number(selectedNode.yieldBase)}
          incentives={Number(selectedNode.incentivesBase)}
          fees={Number(selectedNode.feesBase)}
          debt={Number(selectedNode.debtBase)}
          ariaLabel={selectedCompositionAria}
        />
      ),
    },
    {
      id: "receipt",
      term: t("strata.receiptAsset"),
      detail: (
        <span className="type-code">
          {selectedNode.receiptQty} {selectedNode.receiptAsset}
        </span>
      ),
    },
    {
      id: "principal",
      term: t("strata.colPrincipal"),
      detail: <Amount value={selectedNode.principalBase} denom={selectedNode.baseCurrency} className="type-body-sm" />,
    },
    {
      id: "yield",
      term: t("strata.colYield"),
      detail: <Amount value={selectedNode.yieldBase} denom={selectedNode.baseCurrency} signed className="type-body-sm" />,
    },
    {
      id: "incentives",
      term: t("strata.colIncentives"),
      detail: (
        <Amount value={selectedNode.incentivesBase} denom={selectedNode.baseCurrency} signed className="type-body-sm" />
      ),
    },
    {
      id: "fees",
      term: t("strata.colFees"),
      detail: (
        <Amount
          value={
            Math.abs(Number(selectedNode.feesBase)) > 0
              ? (-Math.abs(Number(selectedNode.feesBase))).toFixed(2)
              : "0.00"
          }
          denom={selectedNode.baseCurrency}
          signed
          className="type-body-sm"
        />
      ),
    },
  ];

  const pnlRows: HairlineRow[] = isOwned
    ? [
        {
          id: "nav-end",
          term: t("strata.navEnd"),
          detail: (
            <Amount
              value={selectedMark}
              outcome={selectedNode.markOutcome}
              denom={selectedNode.baseCurrency}
              className="type-body-sm"
              provenance={{
                source: `Onchain ${humanizeIdentifier(selectedNode.protocol)} ${t("strata.provSourceTail")}`,
                block: selectedNode.provenance.block,
                method: t("strata.provMethod"),
                freshness: t("strata.provFreshness"),
              }}
            />
          ),
        },
        {
          id: "contrib",
          term: t("strata.netContributions"),
          detail: (
            <Amount
              value={(-netContributions).toFixed(2)}
              denom={selectedNode.baseCurrency}
              signed
              className="type-body-sm"
            />
          ),
        },
        ...(backendPnl !== null
          ? [
              {
                id: "backend",
                term: t("strata.pnlBackendCheck"),
                detail: (
                  <span className="inline-flex max-w-full flex-wrap items-baseline justify-end gap-x-1.5 gap-y-0.5">
                    <Amount
                      value={backendPnl.toFixed(2)}
                      denom={selectedNode.baseCurrency}
                      signed
                      className="type-body-sm"
                    />
                    {pnlReconciled !== null && (
                      <span
                        className={`inline-flex items-center gap-1 type-caption ${
                          pnlReconciled ? "text-lagoon-ink" : "text-saffron-ink"
                        }`}
                      >
                        <StatusGlyph state={pnlReconciled ? "succeeded" : "caution"} size={14} decorative />
                        {pnlReconciled ? t("strata.pnlReconciled") : t("strata.pnlMismatch")}
                      </span>
                    )}
                  </span>
                ),
              } satisfies HairlineRow,
            ]
          : []),
      ]
    : [];

  const provenanceRows: HairlineRow[] = [
    {
      id: "source",
      term: t("fin.source"),
      detail: `Onchain ${humanizeIdentifier(selectedNode.protocol)} ${t("strata.provSourceTail")}`,
    },
    { id: "block", term: t("fin.block"), detail: selectedNode.provenance.block, mono: true },
    { id: "method", term: t("fin.method"), detail: t("strata.provMethod") },
    { id: "freshness", term: t("fin.freshness"), detail: t("strata.provFreshness") },
  ];

  const renderDataRow = (row: VisibleRow, rowIndex: number, useMeasure: boolean) => {
    const { node, posInSet, setSize, guides, isLast } = row;
    const isExpanded = expandedIds.has(node.positionId);
    const warnings = treeIndex.subtreeWarningsById.get(node.positionId);
    return (
      <StrataRow
        key={node.positionId}
        node={node}
        rowIndex={rowIndex}
        posInSet={posInSet}
        setSize={setSize}
        guides={guides}
        isLast={isLast}
        isExpanded={isExpanded}
        isSelected={selectedNode.positionId === node.positionId}
        hasSubtreeCaution={!isExpanded && Boolean(warnings?.hasCaution)}
        hasSubtreeDebt={!isExpanded && Boolean(warnings?.hasDebt)}
        ownsMaturity={treeIndex.ownsMaturityById.get(node.positionId) ?? false}
        baseCurrency={baseCurrency}
        locale={locale}
        t={t}
        controlId={treeControlId(node.positionId)}
        onSelect={handleSelectRow}
        onToggleExpand={handleToggleExpand}
        onTreeKeyDown={onTreeKeyDown}
        onFocusInspector={focusInspector}
        measureRef={useMeasure ? rowVirtualizer.measureElement : undefined}
      />
    );
  };

  const renderVirtualizedBody = () => {
    const totalSize = rowVirtualizer.getTotalSize();
    const nodes: React.ReactNode[] = [];
    let prevEnd = 0;

    for (const vItem of virtualItems) {
      const row = visibleRows[vItem.index];
      if (!row) continue;
      const gap = vItem.start - prevEnd;
      if (gap > 0) {
        nodes.push(
          <tr
            key={`sp-before-${vItem.index}`}
            aria-hidden="true"
            className="strata-virtual-spacer"
            style={{ border: 0 }}
          >
            <td colSpan={7} style={{ height: `${gap}px`, padding: 0, border: 0 }} />
          </tr>,
        );
      }
      nodes.push(renderDataRow(row, vItem.index, true));
      prevEnd = vItem.end;
    }

    const trailingGap = totalSize - prevEnd;
    if (trailingGap > 0) {
      nodes.push(
        <tr
          key="sp-after"
          aria-hidden="true"
          className="strata-virtual-spacer"
          style={{ border: 0 }}
        >
          <td colSpan={7} style={{ height: `${trailingGap}px`, padding: 0, border: 0 }} />
        </tr>,
      );
    }

    return nodes;
  };

  return (
    <div key="strata-live" className="strata-workbench">
      {/* Single shared SVG pattern <defs> referenced by all Strata bars, inspector & legend (10 patterns total). */}
      <svg width="0" height="0" aria-hidden="true" className="absolute pointer-events-none">
        <SvgPatternsDefs idPrefix={SHARED_STRATA_PATTERN_PREFIX} />
      </svg>

      <header className="operate-hero-band strata-overview">
        <div className="workbench-content operate-hero-inner strata-overview-inner">
          <div className="min-w-0">
            <h1 className="type-page-title">{t("strata.titleLead")}</h1>
            <p className="operate-hero-subtitle">{t("strata.overviewDescription")}</p>
          </div>
          <div data-testid="strata-owned-summary">
            <FigureStrip ariaLabel={t("fin.ownedClaimsOnly")} items={[
              { id: "exit", label: t("strata.colExit"), value: <Amount value={valuation.exitBase} denom={baseCurrency} /> },
              { id: "mark", label: t("strata.colMark"), value: <Amount value={valuation.markBase} denom={baseCurrency} /> },
              { id: "gap", label: t("strata.colGap"),
                value: valuation.gapBps === null ? "—" : formatBps(valuation.gapBps, locale, { decimals: 0 }) },
              { id: "owned", label: t("fin.ownedClaimsOnly"), value: formatInteger(ownedTotals.count, locale) },
            ]} />
          </div>
        </div>
      </header>

      <div className="workbench-content workbench-route-content space-y-5">
        {isDemo && <DemoModeBanner />}
        {valuation.unvaluedCount > 0 && (
          <p className="flex items-start gap-2 type-body-sm text-ink-2" data-testid="strata-unvalued">
            <StatusGlyph state="incomplete" size={16} decorative />
            <span>{t("fleet.fig.unvalued")} · {formatInteger(valuation.unvaluedCount, locale)}</span>
          </p>
        )}

        <div className="strata-analysis">
          <section aria-labelledby="strata-claims-heading" className="strata-claim-field min-w-0">
            <div className="strata-claim-head">
              <h2 id="strata-claims-heading" className="strata-plate-heading">{t("strata.claimsTitle")}</h2>
              <nav aria-label={t("strata.claimPath")} className="strata-branch">
                <ol>
                  {claimPath.map((node) => {
                    const current = node.positionId === selectedNode.positionId;
                    return (
                      <li key={node.positionId} data-owned={!node.isLookThroughOnly}>
                        <button
                          type="button"
                          title={node.label}
                          aria-label={node.label}
                          aria-pressed={current}
                          data-testid={`strata-branch-${node.positionId}`}
                          onClick={() => followClaimPath(node.positionId)}
                        >
                          {node.layerKind === "funding_root" ? t("strata.pathFunding") : humanizeIdentifier(node.protocol)}
                        </button>
                      </li>
                    );
                  })}
                </ol>
                <p className="strata-branch-ownership">
                  {isOwned ? t("strata.custodyOwned") : t("strata.custodyLookThrough")}
                </p>
              </nav>
            </div>
            <div
              ref={scrollParentRef}
              tabIndex={0}
              role="region"
              aria-label={t("strata.treeLabel")}
              data-print-all={canShowAllRows || undefined}
              className="strata-claim-scroll firn-scroll-y-cue overflow-x-auto max-h-144"
            >
              <table
                role="treegrid"
                aria-label={t("strata.treeLabel")}
                aria-rowcount={visibleRows.length + 1}
                data-testid="strata-treegrid"
                className="portfolio-claims w-full md:min-w-176 table-fixed border-collapse text-start"
              >
                <colgroup>
                  {/* Label column: minmax(20rem, 36%) intent — roomy columns with clear numeric gutters. */}
                  <col style={{ width: "max(20rem, 36%)" }} />
                  <col style={{ width: "12%" }} />
                  <col style={{ width: "14%" }} />
                  <col style={{ width: "7%" }} />
                  <col style={{ width: "10%" }} />
                  <col style={{ width: "9%" }} />
                  <col style={{ width: "12%" }} />
                </colgroup>
                <thead className="strata-table-head sticky top-0 z-20">
                  <tr className="border-b border-rule">
                    <th className="py-2.5 ps-3 pe-2 type-th text-start">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="truncate">{t("strata.colPosition")}</span>
                        <span className="flex shrink-0 items-center gap-3">
                          <button
                            type="button"
                            data-testid="strata-expand-all"
                            onClick={() => changeExpansion(new Set(treeIndex.expandableIds))}
                            className="portfolio-claims-action type-caption font-medium text-glacier hover:underline underline-offset-4 whitespace-nowrap"
                          >
                            {t("strata.expandShort")}
                          </button>
                          <button
                            type="button"
                            data-testid="strata-collapse-all"
                            onClick={() => changeExpansion(new Set())}
                            className="portfolio-claims-action type-caption font-medium text-glacier hover:underline underline-offset-4 whitespace-nowrap"
                          >
                            {t("strata.collapseShort")}
                          </button>
                        </span>
                      </div>
                    </th>
                    <th className="py-2.5 pe-3 type-th text-end whitespace-nowrap">
                      {t("strata.colMark")} ({baseCurrency})
                    </th>
                    <th className="py-2.5 pe-3 type-th text-end whitespace-nowrap">
                      {t("strata.colExit")} ({baseCurrency})
                    </th>
                    <th className="py-2.5 pe-3 type-th text-end">{t("strata.colGap")}</th>
                    <th className="py-2.5 pe-3 type-th text-end whitespace-nowrap">
                      {t("strata.colYield")} ({baseCurrency})
                    </th>
                    <th className="py-2.5 pe-3 type-th text-end">{t("strata.colHealth")}</th>
                    <th className="py-2.5 pe-3 type-th text-end">{t("strata.colStrata")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-rule">
                  {shouldVirtualize
                    ? renderVirtualizedBody()
                    : visibleRows.map((row, rowIndex) => renderDataRow(row, rowIndex, false))}
                </tbody>

                {/* Sticky Anti-Double-Counting Footer */}
                <tfoot className="strata-table-foot sticky bottom-0 z-20">
                  <tr className="border-t border-line-control">
                    <td className="py-3 ps-3 pe-2">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <StatusGlyph state="final-sealed" size={16} decorative />
                        <span className="type-caption font-medium text-ink">
                          {t("fin.ownedClaimsOnly")} ({ownedTotals.count}) ·{" "}
                          <span className="font-normal text-ink-2">{t("fin.lookThroughNotSummed")}</span>
                        </span>
                      </div>
                    </td>
                    <td className="portfolio-claims-valuation py-3 pe-3 text-end">
                      <span className="portfolio-claims-value-label">{t("strata.colMark")} ({baseCurrency})</span>
                      <Amount
                        value={valuation.markBase}
                        data-testid="strata-total-mark"
                        className="type-caption font-medium"
                      />
                    </td>
                    <td className="portfolio-claims-valuation py-3 pe-3 text-end">
                      <span className="portfolio-claims-value-label">{t("strata.colExit")} ({baseCurrency})</span>
                      <Amount
                        value={valuation.exitBase}
                        data-testid="strata-total-exit"
                        className="type-caption font-medium"
                      />
                    </td>
                    <td
                      className="py-3 pe-3 text-end type-caption font-medium text-ink whitespace-nowrap"
                      data-ui-number="true"
                    >
                      {valuation.gapBps === null ? "—" : formatBps(valuation.gapBps, locale, { decimals: 0 })}
                    </td>
                    <td className="py-3 pe-3 text-end whitespace-nowrap">
                      <Amount value={ownedTotals.yieldSum.toFixed(2)} signed className="type-caption font-medium" />
                    </td>
                    <td className="py-3 pe-3 text-end type-caption text-ink-2 whitespace-nowrap" data-ui-number="true">
                      {ownedTotals.minHf !== null
                        ? `${t("strata.minHealth")} ${formatHealth(ownedTotals.minHf)}`
                        : "—"}
                    </td>
                    <td className="py-3 pe-3 text-end type-caption text-ink-3 whitespace-nowrap">
                      {t("strata.zeroDoubleCounted")}
                    </td>
                  </tr>
                </tfoot>
              </table>
            </div>
            {canShowAllRows && (
              <label className="inline-flex min-h-11 items-center gap-2 type-caption text-ink-2 print:hidden">
                <input
                  type="checkbox"
                  data-testid="strata-find-all"
                  checked={showAllRows}
                  onChange={(event) => setShowAllRows(event.currentTarget.checked)}
                />
                {t("strata.findAllRows")}
              </label>
            )}

            {/* Inline composition legend (same fills as the bars; hidden < 48rem when bar column is hidden) */}
            <ul
              aria-label={t("strata.legendLabel")}
              className="strata-composition-legend flex flex-wrap items-center gap-x-5 gap-y-1.5 type-caption text-ink-2"
            >
              {(
                [
                  ["principal", "strata.colPrincipal"],
                  ["yield", "strata.colYield"],
                  ["incentives", "strata.colIncentives"],
                  ["costs", "strata.colFees"],
                  ["debt", "strata.debt"],
                ] as const
              ).map(([pattern, key]) => (
                <li key={pattern} className="inline-flex items-center gap-1.5">
                  <LegendSwatch patternId={`${SHARED_STRATA_PATTERN_PREFIX}-${pattern}`} />
                  <span>{t(key)}</span>
                </li>
              ))}
            </ul>
          </section>

          <aside id="strata-layer-inspector" tabIndex={-1} aria-labelledby="strata-layer-heading" className="strata-detail scroll-mt-16">
            <header className="strata-detail-header">
              <div className="strata-detail-eyebrow">
                <h2 id="strata-layer-heading" className="strata-plate-heading">{t("strata.inspectorTitle")}</h2>
                <span className="strata-ownership-label" data-owned={isOwned}>
                  {isOwned ? t("strata.custodyOwned") : t("strata.custodyLookThrough")} ·{" "}
                  {t("strata.layerLabel")} {formatInteger(selectedNode.layerDepth, locale)}
                </span>
              </div>
              <p className="strata-selected-label">{selectedNode.label}</p>
              <div className="strata-detail-exit">
                <span className="type-caption">{t("strata.colExit")}</span>
                <div className="strata-detail-exit-value">
                  <Amount
                    value={selectedExit}
                    outcome={selectedNode.unwindOutcome}
                    denom={selectedNode.baseCurrency}
                  />
                </div>
              </div>
            </header>

            <div className="strata-detail-body space-y-4">
              <HairlineRows rows={attributionRows} className="portfolio-claims-pnl" />

              <section aria-labelledby="strata-pnl-heading" className="space-y-1.5 border-t border-line-control pt-3">
                <div className="flex items-baseline justify-between gap-3">
                  <h3 id="strata-pnl-heading" className="type-body-sm font-medium text-ink">
                    {t("strata.pnlTitle")}
                  </h3>
                  {isOwned ? (
                    ownedPnl !== null ? (
                      <Amount
                        value={ownedPnl.toFixed(2)}
                        denom={selectedNode.baseCurrency}
                        signed
                        className="type-body-medium"
                      />
                    ) : (
                      <span className="type-body-sm text-ink-3">—</span>
                    )
                  ) : (
                    <span className="type-body-sm text-ink-2 text-end">{t("strata.pnlLookThrough")}</span>
                  )}
                </div>
                {isOwned ? (
                  <>
                    <HairlineRows rows={pnlRows} className="portfolio-claims-pnl" />
                    <p className="type-caption text-ink-3">{t("strata.pnlSinceOpen")}</p>
                  </>
                ) : (
                  <p className="type-caption text-ink-3">{t("strata.pnlLookThroughNote")}</p>
                )}
              </section>

              {selectedLayerFlags.length > 0 && (
                <section
                  aria-labelledby="strata-flags-heading"
                  className="space-y-1 border-t-2 border-saffron-mark pt-3"
                >
                  <h3
                    id="strata-flags-heading"
                    className="flex items-center gap-1.5 type-caption font-medium text-saffron-ink"
                  >
                    <StatusGlyph state="caution" size={14} decorative />
                    <span>{t("strata.riskFlagsTitle")}</span>
                  </h3>
                  <ul className="divide-y divide-rule">
                    {selectedLayerFlags.map((flag) => (
                      <li key={flag} className="py-1.5 type-body-sm text-ink">
                        {humanizeStrataFlag(flag, t, locale)}
                      </li>
                    ))}
                  </ul>
                </section>
              )}

              <section aria-labelledby="strata-prov-heading" className="space-y-1 border-t border-rule pt-3">
                <h3 id="strata-prov-heading" className="type-caption font-medium text-ink-2">
                  {t("fin.provenanceTitle")}
                </h3>
                <HairlineRows rows={provenanceRows} layout="stack" />
              </section>
            </div>
          </aside>
        </div>
      </div>
    </div>
  );
}
