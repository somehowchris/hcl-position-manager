"use client";

/**
 * Route 4 (`/fleet`): The Ledger Wall — Virtualized Fleet Console (ADR-026 / SPEC-10 §6.4.1).
 *
 * - Strictly live positions fetched from `GET /api/hpm/v1/positions` (honest 503 offline & empty states).
 * - Paired NAV opens the route, followed by the gap map, selected position and exception queue.
 *   The ledger supports direct lookup and keyboard inspection.
 * - Exception queue counts EVERY exception before showing the top 4 by severity; "View all"
 *   applies the `needs:review` filter to the ledger.
 * - Gap Map plots EVERY position (log size × exit gap, honest data-derived axes), switching dense
 *   fleets (> 150 points) onto a DPR-scaled HTML5 canvas under a lightweight SVG axis/outlier
 *   overlay, completely memo-isolated from search, sort, and row clicks.
 * - Accessible single `role="grid"` directly owning sticky header `role="rowgroup"` and
 *   virtualized body `role="rowgroup"` (`@tanstack/react-virtual`).
 */

import React, { useCallback, useEffect, useId, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { defaultRangeExtractor, useVirtualizer } from "@tanstack/react-virtual";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import {
  DemoModeBanner,
  EmptyStateCard,
  OfflineStateCard,
} from "@/components/glacier/BrandArt";
import {
  EditorialSheet,
  FigureStrip,
} from "@/components/glacier/Surfaces";
import { Amount } from "@/components/glacier/FinancialPrimitives";
import { onWorkbenchEvent } from "@/lib/api/sse-store";
import { useStableLedger } from "./useStableLedger";
import { fetchPortfolioPositions } from "@/lib/api/client";
import type { ApiResult, FleetPositionRow, PortfolioData } from "@/lib/api/types";
import {
  formatBps,
  formatDecimalString,
  formatInteger,
} from "@/lib/format/amount";
import { humanizeIdentifier } from "@/lib/format/evm";
import type { MessageKey } from "@/lib/i18n/messages";
import { FleetGapMap } from "./FleetGapMap";
import { FleetLedgerRow } from "./FleetLedgerRow";
import "./ledger-wall.css";

type SortKey = "markBase" | "exitBase" | "gapBps" | "accruedYieldBps" | "label";
type RiskBand = FleetPositionRow["riskBand"];

/** Query token that selects exactly the exception queue population. */
const EXCEPTION_TOKEN = "needs:review";
const SSE_COALESCE_WINDOW_MS = 600;
const SSE_TRAILING_DEBOUNCE_MS = 220;

const WIDE_LEDGER_QUERY = "(min-width: 80rem)";
const COARSE_POINTER_QUERY = "(pointer: coarse)";

function subscribeWideLedger(listener: () => void) {
  const media = window.matchMedia(WIDE_LEDGER_QUERY);
  media.addEventListener("change", listener);
  return () => media.removeEventListener("change", listener);
}

function wideLedgerSnapshot() {
  return window.matchMedia(WIDE_LEDGER_QUERY).matches;
}

function serverWideLedgerSnapshot() {
  return true;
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

const SEVERITY_RANK: Record<RiskBand, number> = {
  critical: 0,
  elevated: 1,
  caution: 2,
  nominal: 3,
  unassessed: 4,
};

const BAND_KEYS: Record<RiskBand, MessageKey> = {
  nominal: "fleet.band.nominal",
  caution: "fleet.band.caution",
  elevated: "fleet.band.elevated",
  critical: "fleet.band.critical",
  unassessed: "fleet.band.unassessed",
};

const REASON_KEYS: Record<string, MessageKey> = {
  high_exit_friction: "fleet.reason.high_exit_friction",
  elevated_spread: "fleet.reason.elevated_spread",
  health_factor_watch: "fleet.reason.health_factor_watch",
  exit_friction_band: "fleet.reason.exit_friction_band",
  health_factor_low: "fleet.reason.health_factor_low",
};

/** Ledger grid template (style-driven so Chain / protocol never clips; no arbitrary classes). */
const GRID_TEMPLATE =
  "minmax(13rem, 3fr) minmax(10.5rem, 2fr) minmax(7rem, 1.5fr) minmax(7.5rem, 1.6fr) minmax(4.5rem, 0.8fr) minmax(6.5rem, 1fr) minmax(6rem, 0.9fr)";

function rowReasons(row: FleetPositionRow): readonly string[] {
  return row.reasonCodes ?? [];
}

function isException(row: FleetPositionRow): boolean {
  return rowReasons(row).length > 0 || row.exceptionNote !== null;
}

interface IndexedFleetRow {
  readonly row: FleetPositionRow;
  readonly hay: string;
  readonly labelLower: string;
  readonly protocolLower: string;
  readonly chainSlug: string;
  readonly isExc: boolean;
}

const NON_ASCII_RE = /[^\x20-\x7e]/;

type QueryTokenMatcher =
  | { readonly kind: "exception" }
  | { readonly kind: "protocol"; readonly target: string }
  | { readonly kind: "chain"; readonly target: string }
  | { readonly kind: "gapGt"; readonly bps: number }
  | { readonly kind: "risk"; readonly target: string }
  | { readonly kind: "text"; readonly target: string };

/** Parse the search command string ONCE per query instead of per row. */
function parseCommandQuery(rawQuery: string): readonly QueryTokenMatcher[] {
  const q = rawQuery.trim().toLowerCase();
  if (!q) return [];
  const rawTokens = q.split(/\s+/);
  const matchers: QueryTokenMatcher[] = [];
  for (let i = 0; i < rawTokens.length; i += 1) {
    const tok = rawTokens[i]!;
    if (tok === EXCEPTION_TOKEN) {
      matchers.push({ kind: "exception" });
    } else if (tok.startsWith("protocol:")) {
      matchers.push({ kind: "protocol", target: tok.slice("protocol:".length) });
    } else if (tok.startsWith("chain:")) {
      matchers.push({ kind: "chain", target: tok.slice("chain:".length) });
    } else if (tok.startsWith("gap>")) {
      const rawThreshold = tok.slice("gap>".length);
      const isPct = rawThreshold.endsWith("%");
      const num = parseFloat(rawThreshold.replace("%", ""));
      const bps = Number.isFinite(num) ? (isPct ? num * 100 : num) : 0;
      matchers.push({ kind: "gapGt", bps });
    } else if (tok.startsWith("risk:")) {
      matchers.push({ kind: "risk", target: tok.slice("risk:".length) });
    } else {
      matchers.push({ kind: "text", target: tok });
    }
  }
  return matchers;
}

function matchesIndexedRow(entry: IndexedFleetRow, matchers: readonly QueryTokenMatcher[]): boolean {
  for (let i = 0; i < matchers.length; i += 1) {
    const m = matchers[i]!;
    switch (m.kind) {
      case "exception":
        if (!entry.isExc) return false;
        break;
      case "protocol":
        if (!entry.protocolLower.includes(m.target)) return false;
        break;
      case "chain":
        if (!entry.chainSlug.includes(m.target)) return false;
        break;
      case "gapGt":
        if (entry.row.gapBps === null || entry.row.gapBps <= m.bps) return false;
        break;
      case "risk":
        if (entry.row.riskBand !== m.target) return false;
        break;
      case "text":
        if (!entry.hay.includes(m.target)) return false;
        break;
    }
  }
  return true;
}

export interface LedgerWallViewProps {
  readonly initialResult: ApiResult<PortfolioData>;
}

export function LedgerWallView({ initialResult }: LedgerWallViewProps) {
  const { locale, t } = usePreferences();
  const [result, setResult] = useState<ApiResult<PortfolioData>>(initialResult);
  const [search, setSearch] = useState("");
  const [chainFilter, setChainFilter] = useState("all");
  const [protocolFilter, setProtocolFilter] = useState("all");
  const [riskFilter, setRiskFilter] = useState("all");
  const [sortKey, setSortKey] = useState<SortKey>("exitBase");
  const [sortDir, setSortDir] = useState<"desc" | "asc">("desc");
  const [selectedPositionId, setSelectedPositionId] = useState<string | null>(null);
  const [pendingFocusId, setPendingFocusId] = useState<string | null>(null);
  const gridId = useId();

  const scrollParentRef = useRef<HTMLDivElement | null>(null);
  const ledgerRef = useRef<HTMLSpanElement | null>(null);

  const requestId = useRef(0);
  const mountedRef = useRef(true);
  const inFlightRef = useRef(false);
  const pendingSseRef = useRef(false);
  const lastSseStartRef = useRef<number | null>(null);
  const sseTimerRef = useRef<number | null>(null);

  const refresh = useCallback(async () => {
    const id = ++requestId.current;
    const fresh = await fetchPortfolioPositions();
    if (mountedRef.current && id === requestId.current) {
      setResult(fresh);
    }
  }, []);

  /**
   * Coalesces rapid `portfolio.updated` SSE bursts using leading-edge single-flight + trailing
   * debounce: a single event refreshes immediately (0ms delay), while a 10-event burst collapses
   * into at most 1–2 refreshes (leading + final trailing snapshot).
   */
  const runSseRefresh = useCallback(async () => {
    if (inFlightRef.current) {
      pendingSseRef.current = true;
      return;
    }
    if (sseTimerRef.current !== null) {
      window.clearTimeout(sseTimerRef.current);
      sseTimerRef.current = null;
    }
    inFlightRef.current = true;
    pendingSseRef.current = false;
    lastSseStartRef.current = performance.now();
    const id = ++requestId.current;
    try {
      const fresh = await fetchPortfolioPositions();
      if (mountedRef.current && id === requestId.current) {
        setResult(fresh);
      }
    } finally {
      inFlightRef.current = false;
      if (mountedRef.current && pendingSseRef.current && sseTimerRef.current === null) {
        sseTimerRef.current = window.setTimeout(() => {
          sseTimerRef.current = null;
          if (mountedRef.current && pendingSseRef.current) {
            void runSseRefresh();
          }
        }, SSE_TRAILING_DEBOUNCE_MS);
      }
    }
  }, []);

  const scheduleSseRefresh = useCallback(() => {
    if (inFlightRef.current) {
      pendingSseRef.current = true;
      return;
    }
    // If a trailing burst debounce is already armed, reset it so rapid bursts stay coalesced
    // into a single trailing refresh rather than firing mid-burst.
    if (sseTimerRef.current !== null) {
      pendingSseRef.current = true;
      window.clearTimeout(sseTimerRef.current);
      sseTimerRef.current = window.setTimeout(() => {
        sseTimerRef.current = null;
        if (mountedRef.current && pendingSseRef.current) {
          void runSseRefresh();
        }
      }, SSE_TRAILING_DEBOUNCE_MS);
      return;
    }
    const now = performance.now();
    const lastStart = lastSseStartRef.current;
    if (lastStart === null || now - lastStart >= SSE_COALESCE_WINDOW_MS) {
      void runSseRefresh();
      return;
    }
    pendingSseRef.current = true;
    sseTimerRef.current = window.setTimeout(() => {
      sseTimerRef.current = null;
      if (mountedRef.current && pendingSseRef.current) {
        void runSseRefresh();
      }
    }, SSE_TRAILING_DEBOUNCE_MS);
  }, [runSseRefresh]);

  useEffect(() => {
    mountedRef.current = true;
    // Skip redundant mount refetch when SSR already delivered a live snapshot (matches ScoreEditorView).
    if (!(initialResult.ok && initialResult.source === "live")) {
      void refresh();
    }
    const unsubscribe = onWorkbenchEvent("portfolio.updated", scheduleSseRefresh);
    return () => {
      mountedRef.current = false;
      requestId.current++;
      if (sseTimerRef.current !== null) {
        window.clearTimeout(sseTimerRef.current);
        sseTimerRef.current = null;
      }
      unsubscribe();
    };
  }, [initialResult, refresh, scheduleSseRefresh]);

  const isDemo = result.ok && result.source === "demo";
  const allRows = useMemo(() => (result.ok ? result.data.fleetRows : []), [result]);
  const baseCurrency = result.ok ? result.data.baseCurrency : "USDC";

  // Precompute lowercase search haystacks, chain slugs, and exception flags ONCE per snapshot.
  const { indexedRows, hasNonAsciiLabels } = useMemo(() => {
    let nonAscii = false;
    const rows: IndexedFleetRow[] = allRows.map((row) => {
      if (!nonAscii && NON_ASCII_RE.test(row.label)) nonAscii = true;
      return {
        row,
        hay: `${row.positionId} ${row.label} ${row.protocol} ${row.chain} ${row.strategy}`.toLowerCase(),
        labelLower: row.label.toLowerCase(),
        protocolLower: row.protocol.toLowerCase(),
        chainSlug: row.chain.toLowerCase().replace(/\s+/g, "-"),
        isExc: isException(row),
      };
    });
    return { indexedRows: rows, hasNonAsciiLabels: nonAscii };
  }, [allRows]);

  const uniqueChains = useMemo(
    () => Array.from(new Set(allRows.map((p) => p.chain))),
    [allRows],
  );
  const uniqueProtocols = useMemo(
    () => Array.from(new Set(allRows.map((p) => p.protocol))).sort(),
    [allRows],
  );

  // Count EVERY exception first; the queue only previews the most severe four.
  const allExceptions = useMemo(
    () =>
      allRows
        .filter(isException)
        .sort(
          (a, b) =>
            SEVERITY_RANK[a.riskBand] - SEVERITY_RANK[b.riskBand] ||
            (b.gapBps ?? -1) - (a.gapBps ?? -1) ||
            (b.exitBase ?? -1) - (a.exitBase ?? -1),
        ),
    [allRows],
  );
  const queuePreview = allExceptions.slice(0, 4);

  const parsedSearch = useMemo(() => parseCommandQuery(search), [search]);
  const labelCollator = useMemo(
    () => new Intl.Collator(locale === "de-CH" ? "de-CH" : "en-US"),
    [locale],
  );

  const sortedRows = useMemo(() => {
    const matched: IndexedFleetRow[] = [];
    for (let i = 0; i < indexedRows.length; i += 1) {
      const entry = indexedRows[i]!;
      const row = entry.row;
      if (chainFilter !== "all" && row.chain !== chainFilter) continue;
      if (protocolFilter !== "all" && row.protocol !== protocolFilter) continue;
      if (riskFilter !== "all" && row.riskBand !== riskFilter) continue;
      if (parsedSearch.length > 0 && !matchesIndexedRow(entry, parsedSearch)) continue;
      matched.push(entry);
    }

    const dir = sortDir === "desc" ? -1 : 1;
    if (sortKey === "label") {
      if (hasNonAsciiLabels) {
        matched.sort((a, b) => dir * labelCollator.compare(a.row.label, b.row.label));
      } else {
        matched.sort((a, b) => {
          if (a.labelLower !== b.labelLower) return a.labelLower < b.labelLower ? -dir : dir;
          if (a.row.label !== b.row.label) return a.row.label < b.row.label ? -dir : dir;
          return 0;
        });
      }
    } else {
      matched.sort((a, b) => {
        const aValue = a.row[sortKey];
        const bValue = b.row[sortKey];
        if (aValue == null || bValue == null) {
          return Number(aValue == null) - Number(bValue == null);
        }
        return dir * (aValue - bValue);
      });
    }
    return matched.map((m) => m.row);
  }, [
    indexedRows,
    hasNonAsciiLabels,
    chainFilter,
    protocolFilter,
    riskFilter,
    parsedSearch,
    sortKey,
    sortDir,
    labelCollator,
  ]);

  const { rows: filteredRows, pending, setOver, setFocused } = useStableLedger(
    sortedRows,
    `${search}\0${chainFilter}\0${protocolFilter}\0${riskFilter}\0${locale}\0${sortKey}\0${sortDir}`,
  );

  const rowIndexById = useMemo(() => {
    const map = new Map<string, number>();
    for (let i = 0; i < filteredRows.length; i += 1) {
      map.set(filteredRows[i]!.positionId, i);
    }
    return map;
  }, [filteredRows]);

  const rowIndexByIdRef = useRef(rowIndexById);
  rowIndexByIdRef.current = rowIndexById;

  const minHf = useMemo(
    () =>
      allRows.reduce<number | null>((min, row) => {
        if (row.healthFactorBps === null) return min;
        return min === null ? row.healthFactorBps : Math.min(min, row.healthFactorBps);
      }, null),
    [allRows],
  );

  // A filter can temporarily hide the chosen ID. The visible grid starts at its first row and
  // restores the remembered position when it is shown again, until the operator picks another.
  const isWideLedger = useSyncExternalStore(
    subscribeWideLedger,
    wideLedgerSnapshot,
    serverWideLedgerSnapshot,
  );
  const isCoarsePointer = useSyncExternalStore(
    subscribeCoarsePointer,
    coarsePointerSnapshot,
    serverCoarsePointerSnapshot,
  );
  const selectedIndex =
    selectedPositionId !== null ? (rowIndexById.get(selectedPositionId) ?? -1) : -1;
  const activeRowIndex = selectedIndex < 0 && filteredRows.length > 0 ? 0 : selectedIndex;
  const activeRow = filteredRows[activeRowIndex];
  const rowId = useCallback(
    (positionId: string) => `${gridId}-${encodeURIComponent(positionId)}`,
    [gridId],
  );
  const rowVirtualizer = useVirtualizer({
    count: filteredRows.length,
    getScrollElement: () => scrollParentRef.current,
    getItemKey: (index) => filteredRows[index]?.positionId ?? index,
    estimateSize: () => (isWideLedger ? (isCoarsePointer ? 48 : 40) : 134),
    rangeExtractor: (range) => {
      const indexes = defaultRangeExtractor(range);
      if (activeRowIndex < 0 || indexes.includes(activeRowIndex)) return indexes;
      return [...indexes, activeRowIndex].sort((a, b) => a - b);
    },
    scrollPaddingStart: 42,
    overscan: 10,
  });
  const virtualRows = rowVirtualizer.getVirtualItems();
  const activeRowMounted = virtualRows.some((row) => row.index === activeRowIndex);

  useEffect(() => {
    rowVirtualizer.measure();
  }, [isWideLedger, isCoarsePointer, rowVirtualizer]);

  useEffect(() => {
    if (activeRowIndex >= 0) rowVirtualizer.scrollToIndex(activeRowIndex, { align: "auto" });
  }, [activeRowIndex, rowVirtualizer]);

  const handleSort = (key: SortKey) => {
    if (selectedPositionId === null && activeRow) setSelectedPositionId(activeRow.positionId);
    if (sortKey === key) {
      setSortDir((prev) => (prev === "desc" ? "asc" : "desc"));
    } else {
      setSortKey(key);
      setSortDir("desc");
    }
  };

  const handleTableKeyDown = (ev: React.KeyboardEvent<HTMLDivElement>) => {
    if (ev.target !== ev.currentTarget || activeRowIndex < 0) return;
    let index = activeRowIndex;
    switch (ev.key) {
      case "ArrowDown": index = Math.min(filteredRows.length - 1, index + 1); break;
      case "ArrowUp": index = Math.max(0, index - 1); break;
      case "Home": index = 0; break;
      case "End": index = filteredRows.length - 1; break;
      default: return;
    }
    const row = filteredRows[index];
    if (!row) return;
    ev.preventDefault();
    setSelectedPositionId(row.positionId);
    rowVirtualizer.scrollToIndex(index, { align: "auto" });
  };

  const applyExceptionFilter = () => {
    setSearch(EXCEPTION_TOKEN);
    setChainFilter("all");
    setProtocolFilter("all");
    setRiskFilter("all");
    ledgerRef.current?.scrollIntoView({ block: "start" });
  };

  const selectPosition = useCallback((positionId: string) => {
    if (!rowIndexByIdRef.current.has(positionId)) {
      setSearch("");
      setChainFilter("all");
      setProtocolFilter("all");
      setRiskFilter("all");
    }
    setSelectedPositionId(positionId);
  }, []);

  const locatePosition = useCallback(
    (positionId: string) => {
      selectPosition(positionId);
      setPendingFocusId(positionId);
    },
    [selectPosition],
  );

  const handleSelectLedgerRow = useCallback((positionId: string) => {
    setSelectedPositionId(positionId);
    scrollParentRef.current?.focus({ preventScroll: true });
  }, []);

  useEffect(() => {
    if (!pendingFocusId) return;
    if (!allRows.some((row) => row.positionId === pendingFocusId)) {
      setPendingFocusId(null);
      return;
    }
    if (activeRow?.positionId !== pendingFocusId || !activeRowMounted) return;
    const grid = scrollParentRef.current;
    rowVirtualizer.scrollToIndex(activeRowIndex, { align: "center" });
    grid?.scrollIntoView({ block: "start" });
    grid?.focus({ preventScroll: true });
    setPendingFocusId(null);
  }, [activeRow, activeRowIndex, activeRowMounted, allRows, pendingFocusId, rowVirtualizer]);

  const reasonText = (code: string): string => {
    const key = REASON_KEYS[code];
    return key ? t(key) : humanizeIdentifier(code);
  };

  if (!result.ok) {
    return (
      <div key="fleet-offline" className="workbench-content workbench-route-content space-y-6">
        <OfflineStateCard
          onRetry={refresh}
          status={result.status}
          title={result.title}
          detail={result.detail}
        />
      </div>
    );
  }

  if (allRows.length === 0) {
    return (
      <div key="fleet-empty" className="workbench-content workbench-route-content space-y-6">
        {isDemo && <DemoModeBanner />}
        <EmptyStateCard
          title={t("strata.emptyTitle")}
          detail={t("strata.emptyDetail")}
          testId="fleet-empty-state"
        />
      </div>
    );
  }

  const { valuation } = result.data;
  const gapDetail =
    valuation.markBase !== null && valuation.exitBase !== null
      ? `${formatDecimalString(Number((Number(valuation.exitBase) - Number(valuation.markBase)).toFixed(6)).toString(), { locale, signed: true })} ${baseCurrency}`
      : t("fleet.fig.gapUnassessed");
  const exceptionTotal = allExceptions.length;
  const isExceptionFilter = search.trim().toLowerCase() === EXCEPTION_TOKEN;

  const sortIndicator = (key: SortKey) =>
    sortKey === key ? <span aria-hidden="true">{sortDir === "desc" ? " ↓" : " ↑"}</span> : null;
  const ariaSort = (key: SortKey): "ascending" | "descending" | "none" =>
    sortKey === key ? (sortDir === "desc" ? "descending" : "ascending") : "none";

  const bandInkClass = (band: RiskBand) =>
    band === "critical"
      ? "text-garnet-ink"
      : band === "elevated"
        ? "text-ember-ink"
        : band === "caution"
          ? "text-saffron-ink"
          : "text-lagoon-ink";

  return (
    <div key="fleet-live" className="fleet-workbench">
      <header className="operate-hero-band fleet-overview">
        <div className="workbench-content operate-hero-inner fleet-overview-inner">
          <div className="fleet-overview-heading min-w-0">
            <h1 className="type-page-title">{t("fleet.titleLead")}</h1>
            <p className="operate-hero-subtitle">
              {formatInteger(allRows.length, locale)} {t("fleet.subtitlePositions")} {t("fleet.subtitleOn")}{" "}
              {formatInteger(uniqueChains.length, locale)} {t("fleet.subtitleChains")}
            </p>
          </div>
          <FigureStrip ariaLabel={t("fleet.figuresLabel")} items={[
            { id: "realizable", label: t("fleet.fig.realizable"), testId: "fleet-fig-realizable",
              value: <Amount value={valuation.exitBase} denom={baseCurrency} compact /> },
            { id: "mark", label: t("fleet.fig.mark"), value: <Amount value={valuation.markBase} denom={baseCurrency} compact /> },
            { id: "gap", label: t("fleet.fig.gap"), detail: gapDetail,
              value: valuation.gapBps === null ? "—" : formatBps(valuation.gapBps, locale, { decimals: 1 }) },
            { id: "risk", label: t("fleet.kpiRisk"), value: <bdi dir="ltr">
              {minHf === null ? "—" : formatDecimalString((minHf / 10000).toFixed(2), { locale })} / {formatInteger(allExceptions.length, locale)}
            </bdi> },
          ]} />
        </div>
      </header>

      <div className="workbench-content workbench-route-content fleet-body space-y-3.5">
        {isDemo && <DemoModeBanner />}
        {valuation.unvaluedCount > 0 && (
          <p className="flex items-start gap-2 type-body-sm text-ink-2" data-testid="fleet-unvalued">
            <StatusGlyph state="incomplete" size={16} decorative />
            <span>{t("fleet.fig.unvalued")} · {formatInteger(valuation.unvaluedCount, locale)}</span>
          </p>
        )}

        <div className="fleet-analysis">
          {/* Gap Map: fitted x-domain, canvas marks for dense fleets, memo-isolated from search/sort/clicks */}
          <section aria-labelledby="fleet-gap-heading" className="fleet-gap-field min-w-0">
            <div className="fleet-card-head">
              <h2 id="fleet-gap-heading" className="fleet-plate-heading">{t("fleet.gapMap.title")}</h2>
            </div>
            <div className="fleet-card-body">
              <FleetGapMap
                allRows={allRows}
                baseCurrency={baseCurrency}
                locale={locale}
                selectedPositionId={activeRow?.positionId ?? null}
                onSelectPosition={selectPosition}
                onLocatePosition={locatePosition}
                t={t}
              />
              {activeRow && (
                <div className="fleet-selected-point" data-testid="fleet-selected-point">
                  <div className="fleet-selected-pick">
                    <StatusGlyph state={activeRow.status} size={16} decorative />
                    <strong>{activeRow.label}</strong>
                  </div>
                  <dl>
                    <div>
                      <dt>{t("fleet.col.exit")}</dt>
                      <dd>
                        <Amount value={activeRow.exitBase?.toFixed(2) ?? null} outcome={activeRow.unwindOutcome} denom={baseCurrency} />
                      </dd>
                    </div>
                    <div>
                      <dt>{t("fleet.col.gap")}</dt>
                      <dd>{activeRow.gapBps === null ? "—" : formatBps(activeRow.gapBps, locale, { decimals: 1 })}</dd>
                    </div>
                  </dl>
                  <button type="button" onClick={() => locatePosition(activeRow.positionId)}>
                    {t("fleet.gapMap.showSelected")}
                  </button>
                </div>
              )}
            </div>
          </section>

          {/* Exception queue: full count, top 4 compact rows, band label at full ink contrast beside glyph */}
          <EditorialSheet
            as="section"
            aria-labelledby="fleet-queue-title"
            className="fleet-exceptions"
          >
            <div className="fleet-exceptions-head">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <h2 id="fleet-queue-title" className="fleet-plate-heading">
                  {t("fleet.needsYou")} <span className="fleet-exception-count">{formatInteger(exceptionTotal, locale)}</span>
                </h2>
                {exceptionTotal > 0 && (
                  <button
                    type="button"
                    data-testid="fleet-queue-view-all"
                    onClick={applyExceptionFilter}
                    className="inline-flex min-h-7 items-center gap-1 rounded-md px-1.5 py-1 type-caption text-ink-2 hover:text-ink whitespace-nowrap max-lg:min-h-11"
                  >
                    <span data-ui-number="true">
                      {formatInteger(queuePreview.length, locale)} {t("fleet.queueOf")}{" "}
                      {formatInteger(exceptionTotal, locale)}
                    </span>
                    <span aria-hidden="true"> · </span>
                    <span className="font-medium text-glacier underline-offset-4 hover:underline">
                      {t("fleet.queueViewAll")}
                    </span>
                  </button>
                )}
              </div>
              <p className="fleet-health type-caption">
                {t("fleet.fig.minHealth")}{" "}
                {minHf !== null
                  ? formatDecimalString((minHf / 10_000).toFixed(2), { locale })
                  : t("fleet.fig.minHealthNone")}
              </p>
            </div>
            <div className="fleet-exceptions-body">
              {queuePreview.length === 0 ? (
                <p className="type-body-sm text-ink-2 py-2">{t("fleet.queueEmpty")}</p>
              ) : (
                <ul className="divide-y divide-rule" data-testid="fleet-exception-queue">
                  {queuePreview.map((item) => {
                    const primaryReason = rowReasons(item)[0];
                    return (
                      <li key={item.positionId} className="py-2 flex items-start justify-between gap-3">
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <div className="flex items-center gap-2 min-w-0">
                            <StatusGlyph state={item.status} size={14} decorative />
                            <span className={`type-caption font-medium shrink-0 ${bandInkClass(item.riskBand)}`}>
                              {t(BAND_KEYS[item.riskBand])}
                            </span>
                            <button
                              type="button"
                              onClick={() => locatePosition(item.positionId)}
                              className="inline-flex min-h-6 items-center type-body-sm font-medium text-ink hover:underline text-start truncate min-w-0 max-lg:min-h-11"
                            >
                              <span className="truncate">{item.label}</span>
                            </button>
                          </div>
                          <p className="type-caption text-ink-2 truncate">
                            {item.chain} · {humanizeIdentifier(item.protocol)}
                            {primaryReason ? ` · ${reasonText(primaryReason)}` : ""}
                          </p>
                        </div>
                        <div className="text-end shrink-0">
                          <Amount
                            value={item.exitBase?.toFixed(0) ?? null}
                            outcome={item.unwindOutcome}
                            denom={baseCurrency}
                            decimals={0}
                            className="type-caption font-medium"
                          />
                          <div className="type-caption text-ink-2" data-ui-number="true">
                            {item.gapBps === null ? "—" : formatBps(item.gapBps, locale, { decimals: 0 })}
                          </div>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </EditorialSheet>
        </div>

        {/* Filter bar + viewport-filling virtualized dense ledger visible in the first viewport */}
        <EditorialSheet as="section" aria-labelledby="fleet-ledger-title" className="fleet-ledger-section">
          <span ref={ledgerRef} aria-hidden="true" className="block" />
          <div className="fleet-ledger-toolbar space-y-1.5">
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-2">
              <h2 id="fleet-ledger-title" className="fleet-plate-heading me-2">
                {t("fleet.allPositions")}
              </h2>
              <div className="flex-1 min-w-56">
                <label htmlFor="fleet-search-input" className="sr-only">
                  {t("fleet.searchLabel")}
                </label>
                <input
                  id="fleet-search-input"
                  data-testid="fleet-search-input"
                  type="search"
                  value={search}
                  onChange={(ev) => setSearch(ev.target.value)}
                  placeholder={t("fleet.searchPlaceholder2")}
                  className="fleet-control w-full px-3.5 py-1.5 type-body-sm text-ink placeholder:text-ink-3 min-h-10 max-lg:min-h-11"
                />
              </div>

              <select
                aria-label={t("fleet.chainFilter")}
                data-testid="fleet-chain-filter"
                value={chainFilter}
                onChange={(ev) => setChainFilter(ev.target.value)}
                className="fleet-control px-3 py-1.5 type-caption font-medium text-ink min-h-10 max-lg:min-h-11"
              >
                <option value="all">
                  {t("fleet.chainFilter")}: {t("fleet.allOption")}
                </option>
                {uniqueChains.map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </select>

              <select
                aria-label={t("fleet.protocolFilter")}
                data-testid="fleet-protocol-filter"
                value={protocolFilter}
                onChange={(ev) => setProtocolFilter(ev.target.value)}
                className="fleet-control px-3 py-1.5 type-caption font-medium text-ink min-h-10 max-lg:min-h-11"
              >
                <option value="all">
                  {t("fleet.protocolFilter")}: {t("fleet.allOption")}
                </option>
                {uniqueProtocols.map((p) => (
                  <option key={p} value={p}>
                    {humanizeIdentifier(p)}
                  </option>
                ))}
              </select>

              <select
                aria-label={t("fleet.riskFilter")}
                data-testid="fleet-risk-filter"
                value={riskFilter}
                onChange={(ev) => setRiskFilter(ev.target.value)}
                className="fleet-control px-3 py-1.5 type-caption font-medium text-ink min-h-10 max-lg:min-h-11"
              >
                <option value="all">
                  {t("fleet.riskFilter")}: {t("fleet.allOption")}
                </option>
                {(["critical", "elevated", "caution", "nominal", "unassessed"] as const).map((band) => (
                  <option key={band} value={band}>
                    {t(BAND_KEYS[band])}
                  </option>
                ))}
              </select>

              <span
                data-testid="fleet-row-count"
                data-ui-number="true"
                className="type-caption text-ink-2 ms-auto whitespace-nowrap"
              >
                {formatInteger(filteredRows.length, locale)} {t("fleet.rowsShown")}
              </span>
            </div>

            {/* Discoverable quick-filter command tokens */}
            <div
              role="group"
              aria-label={t("fleet.quickFiltersLabel")}
              data-testid="fleet-quick-filters"
              className="flex flex-wrap items-center gap-2"
            >
              {(
                [
                  EXCEPTION_TOKEN,
                  "gap>100",
                  uniqueProtocols[0] ? `protocol:${uniqueProtocols[0]}` : null,
                  uniqueChains[0] ? `chain:${uniqueChains[0].toLowerCase().replace(/\s+/g, "-")}` : null,
                ].filter((tok): tok is string => tok !== null)
              ).map((token) => {
                const active = search.trim().toLowerCase().split(/\s+/).includes(token.toLowerCase());
                return (
                  <button
                    key={token}
                    type="button"
                    aria-pressed={active}
                    onClick={() => {
                      const parts = search.trim().split(/\s+/).filter(Boolean);
                      const next = active
                        ? parts.filter((p) => p.toLowerCase() !== token.toLowerCase()).join(" ")
                        : [...parts, token].join(" ");
                      setSearch(next);
                    }}
                    className="fleet-quick-chip type-hash"
                  >
                    {token}
                  </button>
                );
              })}
              {search.trim().length > 0 && (
                <button
                  type="button"
                  onClick={() => setSearch("")}
                  className="inline-flex min-h-7 items-center px-2 type-caption font-medium text-glacier hover:underline underline-offset-4 max-lg:min-h-11"
                >
                  {t("fleet.filterClear")}
                </button>
              )}
            </div>

            {isExceptionFilter && (
              <div className="flex flex-wrap items-center gap-2 type-caption text-ink-2">
                <StatusGlyph state="caution" size={14} decorative />
                <span>{t("fleet.filterExceptionsActive")}</span>
              </div>
            )}

            <div className="flex flex-wrap items-center gap-3 xl:hidden">
              <label className="inline-flex flex-wrap items-center gap-2 type-caption text-ink-2">
                {t("fleet.sortBy")}
                <select
                  value={sortKey}
                  onChange={(event) => handleSort(event.target.value as SortKey)}
                  className="fleet-control px-3 py-1.5 text-ink min-h-11"
                >
                  <option value="label">{t("fleet.col.position")}</option>
                  <option value="markBase">{t("fleet.col.mark")}</option>
                  <option value="exitBase">{t("fleet.col.exit")}</option>
                  <option value="gapBps">{t("fleet.col.gap")}</option>
                  <option value="accruedYieldBps">{t("fleet.col.yield")}</option>
                </select>
              </label>
              <button
                type="button"
                data-testid="fleet-mobile-sort-dir"
                aria-pressed={sortDir === "asc"}
                className="fleet-control inline-flex min-h-11 items-center gap-1.5 px-3.5 py-1.5 type-caption font-medium text-ink hover:bg-well"
                onClick={() => handleSort(sortKey)}
              >
                {sortDir === "asc" ? t("fleet.sortAscDir") : t("fleet.sortDesc")}
              </button>
            </div>
          </div>

          {pending > 0 && (
            <p role="status" className="type-caption text-ink-2" data-testid="fleet-pending-moves">
              {formatInteger(pending, locale)} {t("fleet.movesPending")}
            </p>
          )}
          {/* The selected row stays mounted as the grid's virtual focus target. */}
          <div
            ref={scrollParentRef}
            tabIndex={0}
            role="grid"
            aria-label={t("fleet.gridLabel")}
            aria-rowcount={filteredRows.length + 1}
            aria-colcount={7}
            aria-activedescendant={activeRowMounted && activeRow ? rowId(activeRow.positionId) : undefined}
            data-testid="fleet-virtual-list"
            onPointerEnter={() => setOver(true)}
            onPointerLeave={() => setOver(false)}
            onFocus={() => setFocused(true)}
            onBlur={event => { if (!event.currentTarget.contains(event.relatedTarget)) setFocused(false); }}
            onKeyDown={handleTableKeyDown}
            className="portfolio-ledger overflow-auto scroll-mt-16 border-t border-rule focus-visible:outline-signal-ink"
            style={{ height: "max(24rem, calc(100dvh - 18rem))", "--ledger-columns": GRID_TEMPLATE } as React.CSSProperties}
          >
            <div role="rowgroup" className="portfolio-ledger-head sticky top-0 z-10 border-b border-rule">
              <div
                role="row"
                aria-rowindex={1}
                className="portfolio-ledger-columns grid items-center px-4 py-2 type-th"
              >
                <div role="columnheader" aria-label={t("fleet.col.position")} aria-sort={ariaSort("label")}>
                  <button type="button" onClick={() => handleSort("label")} className="portfolio-ledger-sort-btn hover:text-ink">
                    {t("fleet.col.position")}
                    {sortIndicator("label")}
                  </button>
                </div>
                <div role="columnheader">{t("fleet.col.chainProtocol")}</div>
                <div role="columnheader" aria-label={`${t("fleet.col.mark")} (${baseCurrency})`} aria-sort={ariaSort("markBase")} className="text-end">
                  <button type="button" onClick={() => handleSort("markBase")} className="portfolio-ledger-sort-btn hover:text-ink">
                    {t("fleet.col.mark")} ({baseCurrency})
                    {sortIndicator("markBase")}
                  </button>
                </div>
                <div role="columnheader" aria-label={`${t("fleet.col.exit")} (${baseCurrency})`} aria-sort={ariaSort("exitBase")} className="text-end">
                  <button type="button" onClick={() => handleSort("exitBase")} className="portfolio-ledger-sort-btn hover:text-ink">
                    {t("fleet.col.exit")}
                    {sortIndicator("exitBase")}
                  </button>
                </div>
                <div role="columnheader" aria-label={t("fleet.col.gap")} aria-sort={ariaSort("gapBps")} className="text-end">
                  <button type="button" onClick={() => handleSort("gapBps")} className="portfolio-ledger-sort-btn hover:text-ink">
                    {t("fleet.col.gap")}
                    {sortIndicator("gapBps")}
                  </button>
                </div>
                <div role="columnheader" aria-label={t("fleet.col.yield")} aria-sort={ariaSort("accruedYieldBps")} className="text-end">
                  <button
                    type="button"
                    title={t("fleet.col.yieldHint")}
                    onClick={() => handleSort("accruedYieldBps")}
                    className="portfolio-ledger-sort-btn hover:text-ink"
                  >
                    {t("fleet.col.yield")}
                    {sortIndicator("accruedYieldBps")}
                  </button>
                </div>
                <div role="columnheader" className="text-end">
                  {t("fleet.col.risk")}
                </div>
              </div>
            </div>

            <div
              role="rowgroup"
              style={{ height: `${rowVirtualizer.getTotalSize()}px`, position: "relative" }}
              className="min-w-0"
            >
              {virtualRows.map((vRow) => {
                const row = filteredRows[vRow.index];
                if (!row) return null;
                return (
                  <FleetLedgerRow
                    key={row.positionId}
                    row={row}
                    rowDomId={rowId(row.positionId)}
                    virtualIndex={vRow.index}
                    startY={vRow.start}
                    isActive={vRow.index === activeRowIndex}
                    baseCurrency={baseCurrency}
                    locale={locale}
                    t={t}
                    measureRef={isWideLedger ? undefined : rowVirtualizer.measureElement}
                    onSelectRow={handleSelectLedgerRow}
                  />
                );
              })}
            </div>
          </div>
        </EditorialSheet>
      </div>
    </div>
  );
}
