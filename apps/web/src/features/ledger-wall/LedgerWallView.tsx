"use client";

/**
 * Route 4 (`/fleet`): The Ledger Wall — Virtualized Fleet Console (ADR-026 / SPEC-10 §6.4.1).
 *
 * - Strictly live positions fetched from `GET /api/hpm/v1/positions` (honest 503 offline & empty states).
 * - Paired NAV opens the route, followed by the gap map, selected position and exception queue.
 *   The ledger supports direct lookup and keyboard inspection.
 * - Exception queue counts EVERY exception before showing the top 4 by severity; "View all"
 *   applies the `needs:review` filter to the ledger.
 * - Gap Map plots EVERY position (log size × exit gap, honest data-derived axes), with a distinct
 *   glyph per risk band and the two largest outliers above the 250 bps cap labeled at their marks.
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
  MuseumLabel,
} from "@/components/glacier/Surfaces";
import { Amount, ExitGap } from "@/components/glacier/FinancialPrimitives";
import { onWorkbenchEvent } from "@/lib/api/sse-store";
import { useStableLedger } from "./useStableLedger";
import { fetchPortfolioPositions } from "@/lib/api/client";
import type { ApiResult, FleetPositionRow, PortfolioData } from "@/lib/api/types";
import { RISK_THRESHOLDS } from "@/lib/domain/riskThresholds";
import {
  formatBps,
  formatDecimalString,
  formatInteger,
  formatPercentFromBps,
} from "@/lib/format/amount";
import { humanizeIdentifier } from "@/lib/format/evm";
import type { MessageKey } from "@/lib/i18n/messages";
import { usePlotWidth } from "@/lib/usePlotWidth";
import "./ledger-wall.css";

type SortKey = "markBase" | "exitBase" | "gapBps" | "accruedYieldBps" | "label";
type RiskBand = FleetPositionRow["riskBand"];

/** Query token that selects exactly the exception queue population. */
const EXCEPTION_TOKEN = "needs:review";

const WIDE_LEDGER_QUERY = "(min-width: 80rem)";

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

function matchesCommandQuery(row: FleetPositionRow, rawQuery: string): boolean {
  const q = rawQuery.trim().toLowerCase();
  if (!q) return true;
  const tokens = q.split(/\s+/);
  for (const tok of tokens) {
    if (tok === EXCEPTION_TOKEN) {
      if (!isException(row)) return false;
    } else if (tok.startsWith("protocol:")) {
      const target = tok.slice("protocol:".length);
      if (!row.protocol.toLowerCase().includes(target)) return false;
    } else if (tok.startsWith("chain:")) {
      const target = tok.slice("chain:".length);
      if (!row.chain.toLowerCase().replace(/\s+/g, "-").includes(target)) return false;
    } else if (tok.startsWith("gap>")) {
      const rawThreshold = tok.slice("gap>".length);
      const isPct = rawThreshold.endsWith("%");
      const num = parseFloat(rawThreshold.replace("%", ""));
      const bpsThreshold = Number.isFinite(num) ? (isPct ? num * 100 : num) : 0;
      if (row.gapBps === null || row.gapBps <= bpsThreshold) return false;
    } else if (tok.startsWith("risk:")) {
      const target = tok.slice("risk:".length);
      if (row.riskBand !== target) return false;
    } else {
      const hay = `${row.positionId} ${row.label} ${row.protocol} ${row.chain} ${row.strategy}`.toLowerCase();
      if (!hay.includes(tok)) return false;
    }
  }
  return true;
}

function formatSizeTick(value: number): string {
  if (value >= 1_000_000_000) {
    const n = value / 1_000_000_000;
    return `${Number.isInteger(n) ? n : n.toFixed(1)}B`;
  }
  if (value >= 1_000_000) {
    const n = value / 1_000_000;
    return `${Number.isInteger(n) ? n : n.toFixed(1)}M`;
  }
  if (value >= 1_000) {
    const n = value / 1_000;
    return `${Number.isInteger(n) ? n : n.toFixed(1)}k`;
  }
  return String(value);
}

/** Band glyph used by the Gap Map and its legend (shape carries the band, not colour alone). */
function BandMark({
  band,
  cx,
  cy,
}: {
  readonly band: RiskBand;
  readonly cx: number;
  readonly cy: number;
}) {
  switch (band) {
    case "critical":
      return (
        <polygon
          points={`${cx},${cy - 5} ${cx + 5},${cy} ${cx},${cy + 5} ${cx - 5},${cy}`}
          fill="var(--garnet-mark)"
          stroke="var(--garnet-ink)"
          strokeWidth="1.25"
        />
      );
    case "elevated":
      return (
        <polygon
          points={`${cx},${cy - 4.75} ${cx + 4.75},${cy + 3.75} ${cx - 4.75},${cy + 3.75}`}
          fill="var(--ember-mark)"
          stroke="var(--ember-ink)"
          strokeWidth="1.25"
        />
      );
    case "caution":
      return (
        <polygon
          points={`${cx},${cy - 4.5} ${cx + 4.5},${cy + 3.5} ${cx - 4.5},${cy + 3.5}`}
          fill="var(--saffron-wash)"
          stroke="var(--saffron-ink)"
          strokeWidth="1.25"
        />
      );
    default:
      return (
        <circle
          cx={cx}
          cy={cy}
          r="3"
          fill="var(--lagoon-mark)"
          stroke="var(--lagoon-ink)"
          strokeWidth="0.75"
        />
      );
  }
}

export interface LedgerWallViewProps {
  readonly initialResult: ApiResult<PortfolioData>;
}

export function LedgerWallView({ initialResult }: LedgerWallViewProps) {
  const { locale, t } = usePreferences();
  const [result, setResult] = useState<ApiResult<PortfolioData>>(initialResult);
  const plot = usePlotWidth(560);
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
  const refresh = useCallback(async () => {
    const id = ++requestId.current;
    const fresh = await fetchPortfolioPositions();
    if (id === requestId.current) setResult(fresh);
  }, []);

  useEffect(() => {
    void refresh();
    const unsubscribe = onWorkbenchEvent("portfolio.updated", refresh);
    return () => {
      requestId.current++;
      unsubscribe();
    };
  }, [refresh]);

  const isDemo = result.ok && result.source === "demo";
  const allRows = useMemo(() => (result.ok ? result.data.fleetRows : []), [result]);
  const baseCurrency = result.ok ? result.data.baseCurrency : "USDC";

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
  const sortedRows = useMemo(() => {
    const out = allRows.filter((row) => {
      if (chainFilter !== "all" && row.chain !== chainFilter) return false;
      if (protocolFilter !== "all" && row.protocol !== protocolFilter) return false;
      if (riskFilter !== "all" && row.riskBand !== riskFilter) return false;
      return matchesCommandQuery(row, search);
    });
    out.sort((a, b) => {
      const aValue = a[sortKey];
      const bValue = b[sortKey];
      if (aValue == null || bValue == null) {
        return Number(aValue == null) - Number(bValue == null);
      }
      const cmp = typeof aValue === "string" && typeof bValue === "string"
        ? aValue.localeCompare(bValue, locale === "de-CH" ? "de-CH" : "en-US")
        : Number(aValue) - Number(bValue);
      return sortDir === "desc" ? -cmp : cmp;
    });
    return out;
  }, [allRows, chainFilter, locale, protocolFilter, riskFilter, search, sortKey, sortDir]);

  const { rows: filteredRows, pending, setOver, setFocused } = useStableLedger(
    sortedRows, JSON.stringify([search, chainFilter, protocolFilter, riskFilter, locale, sortKey, sortDir]),
  );

  const minHf = useMemo(() => allRows.reduce<number | null>((min, row) => {
    if (row.healthFactorBps === null) return min;
    return min === null ? row.healthFactorBps : Math.min(min, row.healthFactorBps);
  }, null), [allRows]);
  // A filter can temporarily hide the chosen ID. The visible grid starts at its first row and
  // restores the remembered position when it is shown again, until the operator picks another.
  const isWideLedger = useSyncExternalStore(
    subscribeWideLedger,
    wideLedgerSnapshot,
    serverWideLedgerSnapshot,
  );
  const selectedIndex = filteredRows.findIndex((row) => row.positionId === selectedPositionId);
  const activeRowIndex = selectedIndex < 0 && filteredRows.length > 0 ? 0 : selectedIndex;
  const activeRow = filteredRows[activeRowIndex];
  const rowId = (positionId: string) => `${gridId}-${encodeURIComponent(positionId)}`;
  const rowVirtualizer = useVirtualizer({
    count: filteredRows.length,
    getScrollElement: () => scrollParentRef.current,
    getItemKey: (index) => filteredRows[index]?.positionId ?? index,
    estimateSize: () => (isWideLedger ? 40 : 134),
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
  }, [isWideLedger, rowVirtualizer]);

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

  const selectPosition = (positionId: string) => {
    if (!filteredRows.some((row) => row.positionId === positionId)) {
      setSearch("");
      setChainFilter("all");
      setProtocolFilter("all");
      setRiskFilter("all");
    }
    setSelectedPositionId(positionId);
  };

  const locatePosition = (positionId: string) => {
    selectPosition(positionId);
    setPendingFocusId(positionId);
  };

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

  // Gap Map geometry: fit x-domain tightly to actual plotted positions (no empty decade wings),
  // generous top clearance (`top = 48`) so staggered outlier callouts never collide with diamonds.
  const gapMap = useMemo(() => {
    const W = plot.width;
    const padL = 44;
    const padR = 16;
    const top = 48;
    const base = W > 640 ? 184 : 212;
    const plotted = allRows.filter((row): row is FleetPositionRow & { exitBase: number; gapBps: number } =>
      row.exitBase !== null && row.exitBase > 0 && row.gapBps !== null,
    );
    const unplotted = allRows.length - plotted.length;
    const sizes = plotted.map((r) => r.exitBase);
    const minSize = sizes.length > 0 ? Math.min(...sizes) : 1_000;
    const maxSize = sizes.length > 0 ? Math.max(...sizes) : 100_000;
    const loLog = Math.log10(Math.max(Number.MIN_VALUE, minSize * 0.85));
    const hiLog = Math.max(loLog + 0.25, Math.log10(maxSize) + Math.log10(1.15));
    const maxGap = plotted.reduce((acc, r) => Math.max(acc, r.gapBps), 0);
    const yMax = Math.max(300, Math.ceil((maxGap * 1.1) / 50) * 50);
    // Rounded to 0.01 SVG units: Node and browser Math.log10 differ in the last ULP.
    const round2 = (v: number) => Math.round(v * 100) / 100;
    const xFor = (size: number) =>
      round2(padL + ((Math.log10(size) - loLog) / (hiLog - loLog)) * (W - padL - padR));
    const yFor = (bps: number) =>
      round2(base - (Math.max(0, Math.min(yMax, bps)) / yMax) * (base - top));

    // Data-fitted nice log ticks spaced >= 52 SVG units apart
    const xTicks: number[] = [];
    let lastTickX = -Infinity;
    for (let decade = Math.floor(loLog); decade <= Math.ceil(hiLog); decade += 1) {
      for (const mantissa of [1, 2.5, 5]) {
        const val = Number((mantissa * 10 ** decade).toPrecision(3));
        const log = Math.log10(val);
        if (!Number.isFinite(log) || log < loLog || log > hiLog) continue;
        const tx = xFor(val);
        if (tx - lastTickX < 52) continue;
        xTicks.push(val);
        lastTickX = tx;
      }
    }
    if (xTicks.length < 2) {
      xTicks.splice(0, xTicks.length, 10 ** (loLog + .1 * (hiLog - loLog)), 10 ** (hiLog - .1 * (hiLog - loLog)));
    }
    const yTicks = Array.from(
      new Set([0, RISK_THRESHOLDS.spreadCautionBps, RISK_THRESHOLDS.spreadCapBps, yMax]),
    ).filter((v) => v <= yMax);

    const bandCounts: Record<RiskBand, number> = {
      nominal: 0,
      caution: 0,
      elevated: 0,
      critical: 0,
      unassessed: 0,
    };
    for (const r of plotted) bandCounts[r.riskBand] += 1;
    const visibleBands = (["nominal", "caution", "elevated", "critical"] as const).filter(
      (b) => bandCounts[b] > 0,
    );

    const ordered = [...plotted].sort(
      (a, b) => SEVERITY_RANK[b.riskBand] - SEVERITY_RANK[a.riskBand],
    );

    // Keep single top outlier callout on narrow mobile widths (<480px) so labels never collide.
    const outliers = plotted
      .filter((r) => r.gapBps > RISK_THRESHOLDS.spreadCapBps)
      .sort((a, b) => b.gapBps - a.gapBps || b.exitBase - a.exitBase)
      .slice(0, W < 480 ? 1 : 2)
      .map((r) => ({ row: r, cx: xFor(r.exitBase), cy: yFor(r.gapBps) }));
    const placed: { cx: number; ly: number }[] = [];
    const labels = outliers.map((o) => {
      const anchor: "start" | "end" = o.cx > W - 210 ? "end" : "start";
      let ly = Math.max(14, o.cy - 16);
      for (const p of placed) {
        if (Math.abs(p.cx - o.cx) < 240 && Math.abs(p.ly - ly) < 16) {
          ly = Math.max(14, Math.min(ly, p.ly) - 16);
        }
      }
      placed.push({ cx: o.cx, ly });
      return { ...o, anchor, below: false, lx: anchor === "end" ? o.cx + 3 : o.cx - 3, ly };
    });
    const outlierIds = new Set(outliers.map((o) => o.row.positionId));

    return {
      W,
      padL,
      padR,
      top,
      base,
      yMax,
      xFor,
      yFor,
      xTicks,
      yTicks,
      ordered,
      labels,
      outlierIds,
      bandCounts,
      visibleBands,
      plottedCount: plotted.length,
      unplotted,
    };
  }, [allRows, plot.width]);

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
  const gapDetail = valuation.markBase !== null && valuation.exitBase !== null
    ? `${formatDecimalString(Number((Number(valuation.exitBase) - Number(valuation.markBase)).toFixed(6)).toString(), { locale, signed: true })} ${baseCurrency}`
    : t("fleet.fig.gapUnassessed");
  const selectedPlotPoint = gapMap.ordered.find((point) => point.positionId === activeRow?.positionId);
  const pickPlotPoint = (event: React.MouseEvent<SVGSVGElement>) => {
    if ((event.target as Element).closest('[role="button"]')) return;
    const transform = event.currentTarget.getScreenCTM();
    if (!transform) return;
    const pointer = new DOMPoint(event.clientX, event.clientY).matrixTransform(transform.inverse());
    let nearest: (typeof gapMap.ordered)[number] | undefined;
    let nearestDistance = 14 ** 2;
    for (const point of gapMap.ordered) {
      const distance = (gapMap.xFor(point.exitBase) - pointer.x) ** 2 +
        (gapMap.yFor(point.gapBps) - pointer.y) ** 2;
      if (distance > nearestDistance) continue;
      nearest = point;
      nearestDistance = distance;
    }
    if (nearest) selectPosition(nearest.positionId);
  };
  const exceptionTotal = allExceptions.length;
  const isExceptionFilter = search.trim().toLowerCase() === EXCEPTION_TOKEN;

  const sortIndicator = (key: SortKey) =>
    sortKey === key ? <span aria-hidden="true">{sortDir === "desc" ? " ↓" : " ↑"}</span> : null;
  const ariaSort = (key: SortKey): "ascending" | "descending" | "none" =>
    sortKey === key ? (sortDir === "desc" ? "descending" : "ascending") : "none";

  const bandPillClass = (band: RiskBand) =>
    band === "critical"
      ? "bg-garnet-wash text-garnet-ink"
      : band === "elevated"
        ? "bg-ember-wash text-ember-ink"
        : band === "caution"
          ? "bg-saffron-wash text-saffron-ink"
          : band === "unassessed"
            ? "bg-well text-ink-2"
            : "bg-lagoon-wash text-lagoon-ink";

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
          {/* Gap Map: fitted x-domain, outliers labeled by position name, zero-count legend bands hidden */}
          <section aria-labelledby="fleet-gap-heading" className="fleet-gap-field min-w-0">
            <div className="fleet-card-head">
              <h2 id="fleet-gap-heading" className="fleet-plate-heading">{t("fleet.gapMap.title")}</h2>
            </div>
            <div className="fleet-card-body">
            <figure ref={plot.ref} className="m-0">
            {gapMap.plottedCount === 0 ? (
              <p data-testid="fleet-plot-empty" className="fleet-plot-empty px-4 py-8 type-body-sm text-ink-2">
                {t("fleet.gapMap.empty")}
              </p>
            ) : (
              <>
                <svg
                  viewBox={`0 0 ${gapMap.W} ${gapMap.base + 36}`}
                  className="fleet-gap-plot w-full h-auto block"
                  onClick={pickPlotPoint}
                  role="group"
                  aria-label={t("fleet.gapMap.aria")}
                >
                  {/* Y grid, 100 bps guide and 250 bps mandate cap */}
                  {gapMap.yTicks.map((tick) => (
                    <g key={`y-${tick}`}>
                      <line
                        x1={gapMap.padL}
                        y1={gapMap.yFor(tick)}
                        x2={gapMap.W - gapMap.padR}
                        y2={gapMap.yFor(tick)}
                        stroke={tick === RISK_THRESHOLDS.spreadCapBps ? "var(--saffron-ink)" : "var(--rule)"}
                        strokeDasharray={tick === 0 ? undefined : tick === RISK_THRESHOLDS.spreadCapBps ? "4 3" : "3 3"}
                      />
                      <text
                        x={gapMap.padL - 8}
                        y={gapMap.yFor(tick) + 4}
                        textAnchor="end"
                        fill="var(--ink-3)"
                        fontSize="11"
                        fontFamily="var(--font-mono)"
                      >
                        {tick}
                      </text>
                    </g>
                  ))}
                  <text
                    x={gapMap.padL + 6}
                    y={gapMap.yFor(RISK_THRESHOLDS.spreadCapBps) - 5}
                    textAnchor="start"
                    fill="var(--saffron-ink)"
                    stroke="var(--paper)"
                    strokeWidth="4"
                    strokeLinejoin="round"
                    paintOrder="stroke"
                    fontSize="11"
                    fontFamily="var(--font-mono)"
                  >
                    {t("fleet.gapMap.cap")}
                  </text>

                  {/* Axes */}
                  <line x1={gapMap.padL} y1={gapMap.base} x2={gapMap.W - gapMap.padR} y2={gapMap.base} stroke="var(--line-control)" />
                  <line x1={gapMap.padL} y1={gapMap.top} x2={gapMap.padL} y2={gapMap.base} stroke="var(--line-control)" />

                  {/* Data-fitted log x ticks */}
                  {gapMap.xTicks.map((val) => {
                    const tx = gapMap.xFor(val);
                    return (
                      <g key={`x-${val}`}>
                        <line x1={tx} y1={gapMap.base} x2={tx} y2={gapMap.base + 5} stroke="var(--line-control)" />
                        <text x={tx} y={gapMap.base + 17} textAnchor="middle" fill="var(--ink-3)" fontSize="11" fontFamily="var(--font-mono)">
                          {formatSizeTick(val)}
                        </text>
                      </g>
                    );
                  })}
                  <text x={(gapMap.W + gapMap.padL) / 2} y={gapMap.base + 32} textAnchor="middle" fill="var(--ink-3)" fontSize="11">
                    {`${t("fleet.gapMap.axisX")} (${baseCurrency}, ${t("fleet.gapMap.logScale")}) · ${t("fleet.gapMap.axisY")}`}
                  </text>

                  {/* Every position — nominal first so severe marks draw on top */}
                  <g>
                    {gapMap.ordered
                      .filter((pt) => !gapMap.outlierIds.has(pt.positionId))
                      .map((pt) => (
                        <g key={pt.positionId} data-position-id={pt.positionId}>
                          <BandMark
                            band={pt.riskBand}
                            cx={gapMap.xFor(pt.exitBase)}
                            cy={gapMap.yFor(pt.gapBps)}
                          />
                        </g>
                      ))}
                  </g>

                  {/* Outliers at full strength with position name anchored at mark */}
                  {gapMap.labels.map((o) => {
                    const fullLabel = `${o.row.label} · ${formatBps(o.row.gapBps, locale, { decimals: 0 })}`;
                    const labelLimit = Math.floor((o.anchor === "end" ? o.lx - 6 : gapMap.W - o.lx - 6) / 6.5);
                    const visibleLabel = fullLabel.length <= labelLimit
                      ? fullLabel
                      : `${fullLabel.slice(0, Math.max(1, labelLimit - 1))}…`;
                    return (
                      <g
                        key={`out-${o.row.positionId}`}
                        className="viz-scatter-outlier"
                        role="button"
                        tabIndex={0}
                        aria-label={`${o.row.label} · ${t("fleet.gapMap.locate")}`}
                        onClick={() => locatePosition(o.row.positionId)}
                        onKeyDown={(event) => {
                          if (event.key === "Enter" || event.key === " ") {
                            event.preventDefault();
                            locatePosition(o.row.positionId);
                          }
                        }}
                      >
                        <title>{fullLabel}</title>
                        <circle className="viz-scatter-halo" cx={o.cx} cy={o.cy} r="10" fill="transparent" />
                        <BandMark band={o.row.riskBand} cx={o.cx} cy={o.cy} />
                        <line
                          x1={o.cx}
                          y1={o.below ? o.cy + 6 : o.cy - 6}
                          x2={o.cx}
                          y2={o.below ? o.ly - 10 : o.ly + 3}
                          stroke="var(--ink-2)"
                          strokeWidth="1"
                        />
                        <text
                          x={o.lx}
                          y={o.ly}
                          textAnchor={o.anchor}
                          fill="var(--ink)"
                          stroke="var(--paper)"
                          strokeWidth="4"
                          strokeLinejoin="round"
                          paintOrder="stroke"
                          fontSize="11"
                          fontWeight="500"
                        >
                          {visibleLabel}
                        </text>
                      </g>
                    );
                  })}
                  {selectedPlotPoint && (
                    <g className="fleet-plot-selection" aria-hidden="true" pointerEvents="none">
                      <line
                        x1={gapMap.xFor(selectedPlotPoint.exitBase)}
                        x2={gapMap.xFor(selectedPlotPoint.exitBase)}
                        y1={gapMap.yFor(selectedPlotPoint.gapBps)}
                        y2={gapMap.base}
                      />
                      <circle
                        cx={gapMap.xFor(selectedPlotPoint.exitBase)}
                        cy={gapMap.yFor(selectedPlotPoint.gapBps)}
                        r="9"
                      />
                    </g>
                  )}
                </svg>

                {/* Shape legend: only non-zero risk bands shown with counts */}
                <ul
                  data-testid="fleet-gapmap-legend"
                  className="mt-1.5 flex flex-wrap items-center gap-x-5 gap-y-1 type-caption text-ink-2"
                >
                  {gapMap.visibleBands.map((band) => (
                    <li key={band} className="inline-flex items-center gap-1.5">
                      <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true">
                        <BandMark band={band} cx={6} cy={6.5} />
                      </svg>
                      <span data-ui-number="true">
                        {t(BAND_KEYS[band])} ({formatInteger(gapMap.bandCounts[band], locale)})
                      </span>
                    </li>
                  ))}
                </ul>
              </>
            )}

            <MuseumLabel
              className="fleet-chart-note mt-1"
              finding={`${t("fleet.gapMap.plotted")} · ${formatInteger(gapMap.plottedCount, locale)}`}
              detail={
                gapMap.unplotted > 0
                  ? `${t("fleet.gapMap.detail")} ${t("fleet.gapMap.unplotted")} · ${formatInteger(gapMap.unplotted, locale)}`
                  : t("fleet.gapMap.detail")
              }
            />
          </figure>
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
              const isActive = vRow.index === activeRowIndex;
              return (
                <div
                  key={row.positionId}
                  id={rowId(row.positionId)}
                  ref={rowVirtualizer.measureElement}
                  data-index={vRow.index}
                  role="row"
                  aria-rowindex={vRow.index + 2}
                  aria-selected={isActive}
                  onClick={() => {
                    setSelectedPositionId(row.positionId);
                    scrollParentRef.current?.focus({ preventScroll: true });
                  }}
                  style={{
                    position: "absolute",
                    top: 0,
                    left: 0,
                    width: "100%",
                    transform: `translateY(${vRow.start}px)`,
                  }}
                  className="portfolio-ledger-columns portfolio-ledger-row grid items-center border-b border-rule px-4 type-body-sm cursor-pointer transition-colors transition-quick aria-[selected=false]:hover:bg-paper/70"
                >
                  <div role="gridcell" className="portfolio-ledger-name flex items-center gap-2 min-w-0 pe-3">
                    <StatusGlyph state={row.status} size={16} decorative />
                    <span title={row.label} className="font-medium text-ink truncate">
                      {row.label}
                    </span>
                  </div>
                  <div role="gridcell" className="portfolio-ledger-chain flex flex-col min-w-0 pe-3 leading-tight">
                    <span className="type-caption text-ink-2">{row.chain}</span>
                    <span className="type-caption text-ink-3 whitespace-nowrap">
                      {humanizeIdentifier(row.protocol)}
                    </span>
                  </div>
                  <div role="gridcell" className="portfolio-ledger-value text-end">
                    <span className="portfolio-ledger-label">{t("fleet.col.mark")} ({baseCurrency})</span>
                    <Amount value={row.markBase?.toFixed(2) ?? null} outcome={row.markOutcome} className="type-body-sm" />
                  </div>
                  <div role="gridcell" className="portfolio-ledger-value text-end">
                    <span className="portfolio-ledger-label">{t("fleet.col.exit")} ({baseCurrency})</span>
                    <Amount value={row.exitBase?.toFixed(2) ?? null} outcome={row.unwindOutcome} className="type-body-sm font-medium" />
                  </div>
                  <div role="gridcell" className="portfolio-ledger-value text-end type-caption text-ink-2">
                    <span className="portfolio-ledger-label">{t("fleet.col.gap")}</span>
                    <ExitGap bps={row.gapBps} />
                  </div>
                  <div role="gridcell" className="portfolio-ledger-value text-end type-caption text-ink">
                    <span className="portfolio-ledger-label">{t("fleet.col.yield")}</span>
                    <span data-ui-number="true">
                      {row.accruedYieldBps == null ? "—" : formatPercentFromBps(row.accruedYieldBps, locale)}
                    </span>
                  </div>
                  <div role="gridcell" className="portfolio-ledger-risk text-end">
                    <span
                      data-risk={row.riskBand} className={`inline-block rounded-control border border-current px-2 py-0.5 type-caption font-medium ${bandPillClass(row.riskBand)}`}
                    >
                      {t(BAND_KEYS[row.riskBand])}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </EditorialSheet>
      </div>
    </div>
  );
}
