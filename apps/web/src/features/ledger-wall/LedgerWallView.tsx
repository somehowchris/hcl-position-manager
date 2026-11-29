"use client";

/**
 * Route 4 (`/fleet`): The Ledger Wall — Virtualized Fleet Console (ADR-026 / SPEC-10 §6.4.1).
 *
 * - Strictly live positions fetched from `GET /api/hpm/v1/positions` (honest 503 offline & empty states).
 * - Open editorial paper: one figure strip, exception queue, gap map and the ledger sit on hairline
 *   sections (no boxed KPI cards, no elevated card in this view).
 * - Exception queue counts EVERY exception before showing the top 4 by severity; "View all"
 *   applies the `needs:review` filter to the ledger.
 * - Gap Map plots EVERY position (log size × exit gap, honest data-derived axes), with a distinct
 *   glyph per risk band and the two largest outliers above the 250 bps cap labeled at their marks.
 * - Accessible single `role="grid"` directly owning sticky header `role="rowgroup"` and
 *   virtualized body `role="rowgroup"` (`@tanstack/react-virtual`).
 */

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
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
  PageHeader,
} from "@/components/glacier/Surfaces";
import { Amount } from "@/components/glacier/FinancialPrimitives";
import { fetchPortfolioPositions } from "@/lib/api/client";
import type { ApiResult, FleetPositionRow, PortfolioData } from "@/lib/api/types";
import {
  formatBps,
  formatDecimalString,
  formatInteger,
  formatPercentFromBps,
} from "@/lib/format/amount";
import { humanizeIdentifier } from "@/lib/format/evm";
import type { MessageKey } from "@/lib/i18n/messages";

type SortKey = "markBase" | "exitBase" | "gapBps" | "accruedYieldBps" | "label";
type RiskBand = FleetPositionRow["riskBand"];

/** Query token that selects exactly the exception queue population. */
const EXCEPTION_TOKEN = "needs:review";

const SEVERITY_RANK: Record<RiskBand, number> = {
  critical: 0,
  elevated: 1,
  caution: 2,
  nominal: 3,
};

const BAND_KEYS: Record<RiskBand, MessageKey> = {
  nominal: "fleet.band.nominal",
  caution: "fleet.band.caution",
  elevated: "fleet.band.elevated",
  critical: "fleet.band.critical",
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
      if (!row.chain.toLowerCase().includes(target)) return false;
    } else if (tok.startsWith("gap>")) {
      const rawThreshold = tok.slice("gap>".length);
      const isPct = rawThreshold.endsWith("%");
      const num = parseFloat(rawThreshold.replace("%", ""));
      const bpsThreshold = Number.isFinite(num) ? (isPct ? num * 100 : num) : 0;
      if (row.gapBps <= bpsThreshold) return false;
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
  if (value >= 1_000_000_000) return `${value / 1_000_000_000}B`;
  if (value >= 1_000_000) return `${value / 1_000_000}M`;
  if (value >= 1_000) return `${value / 1_000}k`;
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

/** `fleet_0517_base_curve_ng` → `pos-517`: tells adjacent outliers of one protocol apart. */
function shortPositionId(positionId: string): string {
  const digits = positionId.match(/\d{2,}/)?.[0];
  return digits ? `pos-${Number(digits)}` : positionId.slice(-8);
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
  const [activeRowIndex, setActiveRowIndex] = useState(0);

  const scrollParentRef = useRef<HTMLDivElement | null>(null);
  const ledgerRef = useRef<HTMLSpanElement | null>(null);

  const refresh = useCallback(async () => {
    const fresh = await fetchPortfolioPositions();
    setResult(fresh);
  }, []);

  useEffect(() => {
    let active = true;
    void fetchPortfolioPositions().then((fresh) => {
      if (active) setResult(fresh);
    });
    return () => {
      active = false;
    };
  }, []);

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
            b.gapBps - a.gapBps ||
            b.exitBase - a.exitBase,
        ),
    [allRows],
  );
  const queuePreview = allExceptions.slice(0, 4);
  const exceptionCounts = useMemo(() => {
    const counts: Record<RiskBand, number> = { critical: 0, elevated: 0, caution: 0, nominal: 0 };
    for (const r of allExceptions) counts[r.riskBand] += 1;
    return counts;
  }, [allExceptions]);

  const filteredRows = useMemo(() => {
    const out = allRows.filter((row) => {
      if (chainFilter !== "all" && row.chain !== chainFilter) return false;
      if (protocolFilter !== "all" && row.protocol !== protocolFilter) return false;
      if (riskFilter !== "all" && row.riskBand !== riskFilter) return false;
      return matchesCommandQuery(row, search);
    });
    out.sort((a, b) => {
      const cmp =
        sortKey === "label"
          ? a.label.localeCompare(b.label)
          : (a[sortKey] ?? -Infinity) - (b[sortKey] ?? -Infinity);
      return sortDir === "desc" ? -cmp : cmp;
    });
    return out;
  }, [allRows, chainFilter, protocolFilter, riskFilter, search, sortKey, sortDir]);

  const totals = useMemo(() => {
    let mark = 0;
    let exit = 0;
    let minHf: number | null = null;
    for (const r of allRows) {
      mark += r.markBase;
      exit += r.exitBase;
      if (r.healthFactorBps !== null) {
        minHf = minHf === null ? r.healthFactorBps : Math.min(minHf, r.healthFactorBps);
      }
    }
    const gapBps = mark > 0 ? ((mark - exit) / mark) * 10000 : 0;
    return { mark, exit, gapBps, minHf };
  }, [allRows]);

  const rowVirtualizer = useVirtualizer({
    count: filteredRows.length,
    getScrollElement: () => scrollParentRef.current,
    estimateSize: () => 44,
    scrollPaddingStart: 40,
    overscan: 10,
  });

  const handleSort = (key: SortKey) => {
    if (sortKey === key) {
      setSortDir((prev) => (prev === "desc" ? "asc" : "desc"));
    } else {
      setSortKey(key);
      setSortDir("desc");
    }
  };

  const handleTableKeyDown = (ev: React.KeyboardEvent<HTMLDivElement>) => {
    if (filteredRows.length === 0) return;
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      const next = Math.min(filteredRows.length - 1, activeRowIndex + 1);
      setActiveRowIndex(next);
      rowVirtualizer.scrollToIndex(next);
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      const prev = Math.max(0, activeRowIndex - 1);
      setActiveRowIndex(prev);
      rowVirtualizer.scrollToIndex(prev);
    }
  };

  const applyExceptionFilter = () => {
    setSearch(EXCEPTION_TOKEN);
    setChainFilter("all");
    setProtocolFilter("all");
    setRiskFilter("all");
    setActiveRowIndex(0);
    ledgerRef.current?.scrollIntoView({ block: "start" });
  };

  const reasonText = (code: string): string => {
    const key = REASON_KEYS[code];
    return key ? t(key) : humanizeIdentifier(code);
  };

  // Gap Map geometry: honest, data-derived log-x and linear-y domains over ALL positions.
  const gapMap = useMemo(() => {
    const W = 560;
    const padL = 48;
    const padR = 16;
    const top = 18;
    const base = 182;
    const plotted = allRows.filter((r) => r.exitBase > 0);
    const unplotted = allRows.length - plotted.length;
    const sizes = plotted.map((r) => r.exitBase);
    const minSize = sizes.length > 0 ? Math.min(...sizes) : 1_000;
    const maxSize = sizes.length > 0 ? Math.max(...sizes) : 1_000_000;
    const loExp = Math.floor(Math.log10(Math.max(1, minSize)));
    const hiExp = Math.max(loExp + 1, Math.ceil(Math.log10(Math.max(1, maxSize))));
    const maxGap = plotted.reduce((acc, r) => Math.max(acc, r.gapBps), 0);
    const yMax = Math.max(300, Math.ceil((maxGap * 1.1) / 50) * 50);
    // Rounded to 0.01 SVG units: Node and browser Math.log10 differ in the last ULP, which would
    // otherwise cause SSR hydration mismatches on 520 plotted points.
    const round2 = (v: number) => Math.round(v * 100) / 100;
    const xFor = (size: number) =>
      round2(padL + ((Math.log10(Math.max(1, size)) - loExp) / (hiExp - loExp)) * (W - padL - padR));
    const yFor = (bps: number) =>
      round2(base - (Math.max(0, Math.min(yMax, bps)) / yMax) * (base - top));
    const xTicks: number[] = [];
    for (let e = loExp; e <= hiExp; e += 1) xTicks.push(10 ** e);
    const yTicks = Array.from(new Set([0, 100, 250, yMax])).filter((v) => v <= yMax);

    const ordered = [...plotted].sort(
      (a, b) => SEVERITY_RANK[b.riskBand] - SEVERITY_RANK[a.riskBand],
    );

    // Two largest outliers above the cap, labeled AT their marks (stacked if they would collide).
    const outliers = plotted
      .filter((r) => r.gapBps > 250)
      .sort((a, b) => b.gapBps - a.gapBps || b.exitBase - a.exitBase)
      .slice(0, 2)
      .map((r) => ({ row: r, cx: xFor(r.exitBase), cy: yFor(r.gapBps) }));
    const placed: { cx: number; ly: number }[] = [];
    const labels = outliers.map((o) => {
      const anchor: "start" | "end" = o.cx > W - 170 ? "end" : "start";
      let ly = o.cy - 15;
      let below = ly < top + 10;
      if (below) ly = o.cy + 24;
      const clash = placed.some((p) => Math.abs(p.cx - o.cx) < 160 && Math.abs(p.ly - ly) < 14);
      if (clash) {
        below = !below;
        ly = below ? o.cy + 24 : o.cy - 15;
      }
      placed.push({ cx: o.cx, ly });
      return { ...o, anchor, below, lx: anchor === "end" ? o.cx + 3 : o.cx - 3, ly };
    });
    const outlierIds = new Set(outliers.map((o) => o.row.positionId));

    return { W, padL, padR, top, base, yMax, xFor, yFor, xTicks, yTicks, ordered, labels, outlierIds, plottedCount: plotted.length, unplotted };
  }, [allRows]);

  if (!result.ok) {
    return (
      <div key="fleet-offline" className="space-y-6">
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
      <div key="fleet-empty" className="space-y-6">
        {isDemo && <DemoModeBanner />}
        <EmptyStateCard
          title={t("strata.emptyTitle")}
          detail={t("strata.emptyDetail")}
          testId="fleet-empty-state"
        />
      </div>
    );
  }

  const compact = (n: number) => formatDecimalString(n.toFixed(2), { locale, compact: true });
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
          : "bg-lagoon-wash text-lagoon-ink";

  return (
    <div key="fleet-live" className="space-y-8">
      {isDemo && <DemoModeBanner />}

      <PageHeader
        title={`${compact(totals.exit)} ${baseCurrency} ${t("fleet.headlineRealizable")}`}
        subtitle={`${formatInteger(allRows.length, locale)} ${t("fleet.subtitlePositions")} ${t("fleet.subtitleOn")} ${formatInteger(uniqueChains.length, locale)} ${t("fleet.subtitleChains")}, ${t("fleet.subtitleRanked")}.`}
      />

      <FigureStrip
        ariaLabel={t("fleet.figuresLabel")}
        items={[
          {
            // The headline already states realizable NAV: the strip leads with the accounting mark.
            id: "mark",
            label: t("fleet.fig.mark"),
            value: (
              <Amount value={totals.mark.toFixed(2)} denom={baseCurrency} compact className="type-figure" />
            ),
            detail: t("fleet.fig.markDetail"),
          },
          {
            id: "gap",
            label: t("fleet.fig.gap"),
            value: formatBps(totals.gapBps, locale, { decimals: 1 }),
            detail: `${formatDecimalString((totals.exit - totals.mark).toFixed(0), { locale, signed: true })} ${baseCurrency}`,
          },
          {
            id: "min-health",
            label: t("fleet.fig.minHealth"),
            value:
              totals.minHf !== null
                ? formatDecimalString((totals.minHf / 10000).toFixed(2), { locale })
                : "—",
            detail:
              totals.minHf !== null ? t("fleet.fig.minHealthDetail") : t("fleet.fig.minHealthNone"),
          },
          {
            id: "exceptions",
            label: t("fleet.fig.exceptions"),
            value: formatInteger(exceptionTotal, locale),
            detail: `${formatInteger(exceptionCounts.critical, locale)} ${t("fleet.fig.critical")} · ${formatInteger(exceptionCounts.elevated, locale)} ${t("fleet.fig.elevated")} · ${formatInteger(exceptionCounts.caution, locale)} ${t("fleet.fig.caution")}`,
          },
        ]}
      />

      <div className="grid grid-cols-1 gap-x-10 gap-y-8 xl:grid-cols-12 items-start">
        {/* Exception queue: full count, top four by severity, View all applies the filter */}
        <EditorialSheet
          as="section"
          aria-labelledby="fleet-queue-title"
          className="xl:col-span-5 space-y-2"
        >
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h2 id="fleet-queue-title" className="type-title text-ink">
              {t("fleet.needsYou")}
            </h2>
            {exceptionTotal > 0 && (
              <button
                type="button"
                data-testid="fleet-queue-view-all"
                onClick={applyExceptionFilter}
                className="type-caption text-ink-2 hover:text-ink whitespace-nowrap"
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
          {queuePreview.length === 0 ? (
            <p className="type-body-sm text-ink-2 py-3">{t("fleet.queueEmpty")}</p>
          ) : (
            <ul className="divide-y divide-rule border-t border-rule">
              {queuePreview.map((item) => (
                <li key={item.positionId} className="py-3 flex items-start justify-between gap-4">
                  <div className="flex items-start gap-2.5 min-w-0">
                    <StatusGlyph state={item.status} size={16} className="mt-0.5" />
                    <div className="min-w-0 space-y-0.5">
                      <button
                        type="button"
                        onClick={() => {
                          setSearch(item.positionId);
                          setActiveRowIndex(0);
                        }}
                        className="type-body-sm font-medium text-ink hover:underline text-start truncate block max-w-full"
                      >
                        {item.label}
                      </button>
                      <p className="type-caption text-ink-2">
                        {item.chain} · {humanizeIdentifier(item.protocol)}
                      </p>
                      <ul className="type-caption text-ink-2">
                        {rowReasons(item).map((code) => (
                          <li key={code}>{reasonText(code)}</li>
                        ))}
                      </ul>
                    </div>
                  </div>
                  <div className="text-end shrink-0 space-y-0.5">
                    <Amount
                      value={item.exitBase.toFixed(0)}
                      denom={baseCurrency}
                      decimals={0}
                      className="type-caption font-medium"
                    />
                    <div className="type-caption text-ink-2" data-ui-number="true">
                      {formatBps(item.gapBps, locale, { decimals: 0 })}
                    </div>
                    <div className="type-caption text-ink-3">{t(BAND_KEYS[item.riskBand])}</div>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </EditorialSheet>

        {/* Gap Map: ALL positions, glyph per band, outliers labeled at their marks */}
        <EditorialSheet as="section" aria-label={t("fleet.gapMap.aria")} className="xl:col-span-7">
          <figure className="m-0">
            <svg
              viewBox={`0 0 ${gapMap.W} 222`}
              className="w-full h-auto block"
              role="img"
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
                    stroke={tick === 250 ? "var(--saffron-ink)" : "var(--rule)"}
                    strokeDasharray={tick === 0 ? undefined : tick === 250 ? "4 3" : "3 3"}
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
                x={gapMap.W - gapMap.padR}
                y={gapMap.yFor(250) + 14}
                textAnchor="end"
                fill="var(--saffron-ink)"
                fontSize="11"
                fontFamily="var(--font-mono)"
              >
                {t("fleet.gapMap.cap")}
              </text>

              {/* Axes */}
              <line x1={gapMap.padL} y1={gapMap.base} x2={gapMap.W - gapMap.padR} y2={gapMap.base} stroke="var(--line-control)" />
              <line x1={gapMap.padL} y1={gapMap.top} x2={gapMap.padL} y2={gapMap.base} stroke="var(--line-control)" />

              {/* Log x ticks (one per decade, derived from the data) */}
              {gapMap.xTicks.map((val) => {
                const tx = gapMap.xFor(val);
                return (
                  <g key={`x-${val}`}>
                    <line x1={tx} y1={gapMap.base} x2={tx} y2={gapMap.base + 5} stroke="var(--line-control)" />
                    <text x={tx} y={gapMap.base + 18} textAnchor="middle" fill="var(--ink-3)" fontSize="11" fontFamily="var(--font-mono)">
                      {formatSizeTick(val)}
                    </text>
                  </g>
                );
              })}
              <text x={(gapMap.W + gapMap.padL) / 2} y="218" textAnchor="middle" fill="var(--ink-3)" fontSize="11">
                {`${t("fleet.gapMap.axisX")} (${baseCurrency}, ${t("fleet.gapMap.logScale")}) · ${t("fleet.gapMap.axisY")}`}
              </text>

              {/* Every position — nominal first so the more severe marks draw on top */}
              <g opacity="0.65">
                {gapMap.ordered
                  .filter((pt) => !gapMap.outlierIds.has(pt.positionId))
                  .map((pt) => (
                    <BandMark
                      key={pt.positionId}
                      band={pt.riskBand}
                      cx={gapMap.xFor(pt.exitBase)}
                      cy={gapMap.yFor(pt.gapBps)}
                    />
                  ))}
              </g>

              {/* Outliers at full strength with labels anchored at the mark */}
              {gapMap.labels.map((o) => (
                <g key={`out-${o.row.positionId}`}>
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
                    fontSize="11"
                    fontWeight="500"
                  >
                    {`${humanizeIdentifier(o.row.protocol)} · ${shortPositionId(o.row.positionId)} · ${formatBps(o.row.gapBps, locale, { decimals: 0 })}`}
                  </text>
                </g>
              ))}
            </svg>

            {/* Shape legend (band is carried by shape, not colour alone) */}
            <ul className="mt-2 flex flex-wrap items-center gap-x-5 gap-y-1 type-caption text-ink-2">
              {(["nominal", "caution", "elevated", "critical"] as const).map((band) => (
                <li key={band} className="inline-flex items-center gap-1.5">
                  <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true">
                    <BandMark band={band} cx={6} cy={6.5} />
                  </svg>
                  <span>{t(BAND_KEYS[band])}</span>
                </li>
              ))}
            </ul>

            <MuseumLabel
              finding={`${formatInteger(gapMap.plottedCount, locale)} ${t("fleet.gapMap.plotted")}`}
              detail={
                gapMap.unplotted > 0
                  ? `${t("fleet.gapMap.detail")} ${formatInteger(gapMap.unplotted, locale)} ${t("fleet.gapMap.unplotted")}`
                  : t("fleet.gapMap.detail")
              }
            />
          </figure>
        </EditorialSheet>
      </div>

      {/* Filter bar + accessible virtualized dense ledger */}
      <EditorialSheet as="section" aria-labelledby="fleet-ledger-title" className="space-y-3">
        <span ref={ledgerRef} aria-hidden="true" className="block" />
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2.5">
          <h2 id="fleet-ledger-title" className="type-title text-ink me-2">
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
              onChange={(ev) => {
                setSearch(ev.target.value);
                setActiveRowIndex(0);
              }}
              placeholder={t("fleet.searchPlaceholder2")}
              className="w-full rounded-full border border-line-control bg-sheet px-4 py-1.5 type-body-sm text-ink placeholder:text-ink-3 min-h-9"
            />
          </div>

          <select
            aria-label={t("fleet.chainFilter")}
            data-testid="fleet-chain-filter"
            value={chainFilter}
            onChange={(ev) => setChainFilter(ev.target.value)}
            className="rounded-full border border-line-control bg-sheet px-3 py-1.5 type-caption font-medium text-ink min-h-9"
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
            className="rounded-full border border-line-control bg-sheet px-3 py-1.5 type-caption font-medium text-ink min-h-9"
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
            className="rounded-full border border-line-control bg-sheet px-3 py-1.5 type-caption font-medium text-ink min-h-9"
          >
            <option value="all">
              {t("fleet.riskFilter")}: {t("fleet.allOption")}
            </option>
            {(["critical", "elevated", "caution", "nominal"] as const).map((band) => (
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

        {isExceptionFilter && (
          <div className="flex flex-wrap items-center gap-2 type-caption text-ink-2">
            <StatusGlyph state="caution" size={14} decorative />
            <span>{t("fleet.filterExceptionsActive")}</span>
            <button
              type="button"
              onClick={() => setSearch("")}
              className="font-medium text-glacier hover:underline underline-offset-4"
            >
              {t("fleet.filterClear")}
            </button>
          </div>
        )}

        {/* Single accessible role="grid" owning sticky header + virtualized body role="rowgroup" */}
        <div
          ref={scrollParentRef}
          tabIndex={0}
          role="grid"
          aria-label={t("fleet.gridLabel")}
          aria-rowcount={filteredRows.length + 1}
          data-testid="fleet-virtual-list"
          onKeyDown={handleTableKeyDown}
          className="h-120 overflow-auto border-y border-rule focus-visible:outline-signal-ink"
        >
          <div role="rowgroup" className="sticky top-0 z-10 min-w-240 border-b border-rule bg-paper">
            <div
              role="row"
              aria-rowindex={1}
              className="grid items-center px-4 py-2.5 type-th"
              style={{ gridTemplateColumns: GRID_TEMPLATE }}
            >
              <div role="columnheader" aria-sort={ariaSort("label")}>
                <button type="button" onClick={() => handleSort("label")} className="hover:text-ink">
                  {t("fleet.col.position")}
                  {sortIndicator("label")}
                </button>
              </div>
              <div role="columnheader">{t("fleet.col.chainProtocol")}</div>
              <div role="columnheader" aria-sort={ariaSort("markBase")} className="text-end">
                <button type="button" onClick={() => handleSort("markBase")} className="hover:text-ink">
                  {t("fleet.col.mark")} ({baseCurrency})
                  {sortIndicator("markBase")}
                </button>
              </div>
              <div role="columnheader" aria-sort={ariaSort("exitBase")} className="text-end">
                <button type="button" onClick={() => handleSort("exitBase")} className="hover:text-ink">
                  {t("fleet.col.exit")}
                  {sortIndicator("exitBase")}
                </button>
              </div>
              <div role="columnheader" aria-sort={ariaSort("gapBps")} className="text-end">
                <button type="button" onClick={() => handleSort("gapBps")} className="hover:text-ink">
                  {t("fleet.col.gap")}
                  {sortIndicator("gapBps")}
                </button>
              </div>
              <div role="columnheader" aria-sort={ariaSort("accruedYieldBps")} className="text-end">
                <button
                  type="button"
                  title={t("fleet.col.yieldHint")}
                  onClick={() => handleSort("accruedYieldBps")}
                  className="hover:text-ink"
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
            className="min-w-240"
          >
            {rowVirtualizer.getVirtualItems().map((vRow) => {
              const row = filteredRows[vRow.index];
              if (!row) return null;
              const isActive = vRow.index === activeRowIndex;
              return (
                <div
                  key={row.positionId}
                  role="row"
                  aria-rowindex={vRow.index + 2}
                  aria-selected={isActive}
                  onClick={() => setActiveRowIndex(vRow.index)}
                  style={{
                    position: "absolute",
                    top: 0,
                    left: 0,
                    width: "100%",
                    height: `${vRow.size}px`,
                    transform: `translateY(${vRow.start}px)`,
                    gridTemplateColumns: GRID_TEMPLATE,
                  }}
                  className={`grid items-center border-b border-rule px-4 type-body-sm cursor-pointer transition-colors transition-quick ${
                    isActive ? "bg-signal-wash" : "hover:bg-paper/70"
                  }`}
                >
                  <div role="gridcell" className="flex items-center gap-2 min-w-0 pe-3">
                    <StatusGlyph state={row.status} size={16} decorative />
                    <span title={row.label} className="font-medium text-ink truncate">
                      {row.label}
                    </span>
                  </div>
                  <div role="gridcell" className="flex flex-col min-w-0 pe-3 leading-tight">
                    <span className="type-caption text-ink-2 whitespace-nowrap">{row.chain}</span>
                    <span className="type-caption text-ink-3 whitespace-nowrap">
                      {humanizeIdentifier(row.protocol)}
                    </span>
                  </div>
                  <div role="gridcell" className="text-end">
                    <Amount value={row.markBase.toFixed(2)} className="type-body-sm" />
                  </div>
                  <div role="gridcell" className="text-end">
                    <Amount value={row.exitBase.toFixed(2)} className="type-body-sm font-medium" />
                  </div>
                  <div role="gridcell" className="text-end type-caption text-ink-2" data-ui-number="true">
                    {formatBps(row.gapBps, locale, { decimals: 0 })}
                  </div>
                  <div role="gridcell" className="text-end type-caption text-ink" data-ui-number="true">
                    {row.accruedYieldBps !== null && row.accruedYieldBps !== undefined
                      ? formatPercentFromBps(row.accruedYieldBps, locale)
                      : "—"}
                  </div>
                  <div role="gridcell" className="text-end">
                    <span
                      className={`inline-block rounded-full px-2.5 py-0.5 type-caption font-medium ${bandPillClass(row.riskBand)}`}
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
  );
}
