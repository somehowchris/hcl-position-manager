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

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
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
import {
  fetchPortfolioCached,
  reconcileInitialPortfolio,
  subscribePortfolioInvalidation,
} from "@/lib/api/workbenchCache";
import { createFleetOrder, type IndexedFleetRow } from "./fleetOrder";
import { useStableLedger } from "./useStableLedger";
import { VirtualizedFleetGrid, type LedgerSortKey } from "./VirtualizedFleetGrid";
import { fetchPortfolioPositions } from "@/lib/api/client";
import {
  isWorkbenchSseConnected,
  isWorkbenchSseReleased,
  onWorkbenchDisconnect,
} from "@/lib/api/sse-store";
import type { ApiResult, FleetPositionRow, PortfolioData } from "@/lib/api/types";
import {
  formatBps,
  formatDecimalString,
  formatInteger,
} from "@/lib/format/amount";
import { humanizeIdentifier } from "@/lib/format/evm";
import type { MessageKey } from "@/lib/i18n/messages";
import { FleetGapMap } from "./FleetGapMap";
import "./ledger-wall.css";

type SortKey = LedgerSortKey;
type RiskBand = FleetPositionRow["riskBand"];

/** Query token that selects exactly the exception queue population. */
const EXCEPTION_TOKEN = "needs:review";
const SSE_COALESCE_WINDOW_MS = 600;
const SSE_TRAILING_DEBOUNCE_MS = 220;
/** A stream opens in a few ms, or 0.6 s on 3G. Waiting for it saves a second download. */
const RETURN_STREAM_WAIT_MS = 1_000;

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

function rowReasons(row: FleetPositionRow): readonly string[] {
  return row.reasonCodes ?? [];
}

function isException(row: FleetPositionRow): boolean {
  return rowReasons(row).length > 0 || row.exceptionNote !== null;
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
  readonly initialResult: ApiResult<PortfolioData> | null;
}

export function LedgerWallView({ initialResult }: LedgerWallViewProps) {
  const { locale, t } = usePreferences();
  const [initialResolved] = useState(() => reconcileInitialPortfolio(initialResult));
  const [result, setResult] = useState<ApiResult<PortfolioData> | null>(initialResolved.result);
  const [search, setSearch] = useState("");
  const [chainFilter, setChainFilter] = useState("all");
  const [protocolFilter, setProtocolFilter] = useState("all");
  const [riskFilter, setRiskFilter] = useState("all");
  const [sort, setSort] = useState<{ readonly key: SortKey; readonly dir: "desc" | "asc" }>({
    key: "exitBase",
    dir: "desc",
  });
  const sortKey = sort.key;
  const sortDir = sort.dir;
  const [selectedPositionId, setSelectedPositionId] = useState<string | null>(null);
  const [pendingFocusId, setPendingFocusId] = useState<string | null>(null);

  const ledgerRef = useRef<HTMLSpanElement | null>(null);

  const requestId = useRef(0);
  const mountedRef = useRef(true);
  const inFlightRef = useRef(false);
  const pendingSseRef = useRef(false);
  const lastSseStartRef = useRef<number | null>(null);
  const sseTimerRef = useRef<number | null>(null);

  const downloadRef = useRef<AbortController | null>(null);
  const download = useCallback(
    () =>
      fetchPortfolioCached(() => {
        downloadRef.current = new AbortController();
        return fetchPortfolioPositions(downloadRef.current.signal);
      }),
    [],
  );

  const refresh = useCallback(async () => {
    const id = ++requestId.current;
    const fresh = await download();
    if (mountedRef.current && id === requestId.current) {
      setResult(fresh);
    }
  }, [download]);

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
      const fresh = await download();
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
  }, [download]);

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
    // A large book takes seconds to download. In hidden tabs, a few of these use up the browser's
    // connections: start none there, and cancel a running one once the tab gives up its stream.
    // Showing the tab makes its stream reconnect, which reads the book. `readIfOutdated` is for a
    // stream that fails or takes too long.
    let outdated = document.hidden && !isWorkbenchSseConnected();
    if (initialResolved.shouldFetch && !outdated) {
      void refresh();
    }
    const unsubscribe = subscribePortfolioInvalidation(() => {
      outdated = false;
      scheduleSseRefresh();
    });
    const readIfOutdated = () => {
      if (!outdated || document.hidden) return;
      outdated = false;
      scheduleSseRefresh();
    };
    let returnTimer: number | undefined;
    const onVisibilityChange = () => {
      window.clearTimeout(returnTimer);
      if (!document.hidden) returnTimer = window.setTimeout(readIfOutdated, RETURN_STREAM_WAIT_MS);
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    const unsubscribeDisconnect = onWorkbenchDisconnect(() => {
      // Not only in a hidden tab: a stream kept for too long is given up on return.
      if (isWorkbenchSseReleased()) {
        outdated = true;
        requestId.current++;
        pendingSseRef.current = false;
        if (sseTimerRef.current !== null) window.clearTimeout(sseTimerRef.current);
        sseTimerRef.current = null;
        downloadRef.current?.abort();
      } else {
        readIfOutdated();
      }
    });
    return () => {
      window.clearTimeout(returnTimer);
      document.removeEventListener("visibilitychange", onVisibilityChange);
      unsubscribeDisconnect();
      mountedRef.current = false;
      requestId.current++;
      if (sseTimerRef.current !== null) {
        window.clearTimeout(sseTimerRef.current);
        sseTimerRef.current = null;
      }
      unsubscribe();
    };
  }, [initialResolved.shouldFetch, refresh, scheduleSseRefresh]);

  const isDemo = Boolean(result?.ok && result.source === "demo");
  const allRows = useMemo(() => (result?.ok ? result.data.fleetRows : []), [result]);
  const baseCurrency = result?.ok ? result.data.baseCurrency : "USDC";

  // Precompute lowercase search haystacks, chain slugs, and exception flags ONCE per snapshot.
  const { indexedRows, hasNonAsciiLabels } = useMemo(() => {
    let nonAscii = false;
    const rows: IndexedFleetRow[] = allRows.map((row, sourceIndex) => {
      if (!nonAscii && NON_ASCII_RE.test(row.label)) nonAscii = true;
      return {
        sourceIndex,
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

  const selectRows = useMemo(
    () => createFleetOrder(indexedRows, sortKey, sortDir, hasNonAsciiLabels ? labelCollator : null),
    [indexedRows, sortKey, sortDir, hasNonAsciiLabels, labelCollator],
  );
  const sortedRows = useMemo(
    () =>
      selectRows(
        (entry) =>
          (chainFilter === "all" || entry.row.chain === chainFilter) &&
          (protocolFilter === "all" || entry.row.protocol === protocolFilter) &&
          (riskFilter === "all" || entry.row.riskBand === riskFilter) &&
          (parsedSearch.length === 0 || matchesIndexedRow(entry, parsedSearch)),
      ),
    [selectRows, chainFilter, protocolFilter, riskFilter, parsedSearch],
  );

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
  const selectedIndex =
    selectedPositionId !== null ? (rowIndexById.get(selectedPositionId) ?? -1) : -1;
  const activeRowIndex = selectedIndex < 0 && filteredRows.length > 0 ? 0 : selectedIndex;
  const activeRow = filteredRows[activeRowIndex];
  const activeRowIdRef = useRef<string | undefined>(activeRow?.positionId);
  activeRowIdRef.current = activeRow?.positionId;

  const handleSort = useCallback((key: SortKey) => {
    setSelectedPositionId((prev) => prev ?? activeRowIdRef.current ?? null);
    setSort((prev) =>
      prev.key === key
        ? { key, dir: prev.dir === "desc" ? "asc" : "desc" }
        : { key, dir: "desc" },
    );
  }, []);

  const clearPendingFocus = useCallback(() => {
    setPendingFocusId(null);
  }, []);

  const hasPendingFocusTarget = useMemo(
    () => (pendingFocusId ? allRows.some((row) => row.positionId === pendingFocusId) : false),
    [allRows, pendingFocusId],
  );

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

  const reasonText = (code: string): string => {
    const key = REASON_KEYS[code];
    return key ? t(key) : humanizeIdentifier(code);
  };

  if (!result) {
    return (
      <div
        key="fleet-loading"
        className="workbench-content workbench-route-content"
        aria-busy="true"
      />
    );
  }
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
          <VirtualizedFleetGrid
            filteredRows={filteredRows}
            activeRowIndex={activeRowIndex}
            activeRow={activeRow}
            baseCurrency={baseCurrency}
            locale={locale}
            t={t}
            sortKey={sortKey}
            sortDir={sortDir}
            onSort={handleSort}
            onSelectPositionId={setSelectedPositionId}
            onOverChange={setOver}
            onFocusedChange={setFocused}
            pendingFocusId={pendingFocusId}
            hasPendingFocusTarget={hasPendingFocusTarget}
            onClearPendingFocus={clearPendingFocus}
          />
        </EditorialSheet>
      </div>
    </div>
  );
}
