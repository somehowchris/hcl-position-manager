"use client";

import React, { useCallback, useEffect, useId, useRef, useSyncExternalStore } from "react";
import { defaultRangeExtractor, useVirtualizer } from "@tanstack/react-virtual";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { Amount, ExitGap } from "@/components/glacier/FinancialPrimitives";
import type { FleetPositionRow } from "@/lib/api/types";
import { formatPercentFromBps, type AppLocale } from "@/lib/format/amount";
import { humanizeIdentifier } from "@/lib/format/evm";
import type { MessageKey } from "@/lib/i18n/messages";

export type LedgerSortKey = "markBase" | "exitBase" | "gapBps" | "accruedYieldBps" | "label";
type RiskBand = FleetPositionRow["riskBand"];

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

const BAND_KEYS: Record<RiskBand, MessageKey> = {
  nominal: "fleet.band.nominal",
  caution: "fleet.band.caution",
  elevated: "fleet.band.elevated",
  critical: "fleet.band.critical",
  unassessed: "fleet.band.unassessed",
};

/** Ledger grid template (style-driven so Chain / protocol never clips; no arbitrary classes). */
const GRID_TEMPLATE =
  "minmax(13rem, 3fr) minmax(10.5rem, 2fr) minmax(7rem, 1.5fr) minmax(7.5rem, 1.6fr) minmax(4.5rem, 0.8fr) minmax(6.5rem, 1fr) minmax(6rem, 0.9fr)";

function bandPillClass(band: RiskBand): string {
  return band === "critical"
    ? "bg-garnet-wash text-garnet-ink"
    : band === "elevated"
      ? "bg-ember-wash text-ember-ink"
      : band === "caution"
        ? "bg-saffron-wash text-saffron-ink"
        : band === "unassessed"
          ? "bg-well text-ink-2"
          : "bg-lagoon-wash text-lagoon-ink";
}

interface FleetGridRowProps {
  readonly row: FleetPositionRow;
  readonly index: number;
  readonly start: number;
  readonly isActive: boolean;
  readonly id: string;
  readonly baseCurrency: string;
  readonly locale: AppLocale;
  readonly t: (key: MessageKey) => string;
  readonly measureElement?: (node: Element | null) => void;
  readonly onSelect: (positionId: string) => void;
}

const FleetGridRow = React.memo(function FleetGridRow({
  row,
  index,
  start,
  isActive,
  id,
  baseCurrency,
  locale,
  t,
  measureElement,
  onSelect,
}: FleetGridRowProps) {
  return (
    <div
      id={id}
      ref={measureElement}
      data-index={index}
      role="row"
      aria-rowindex={index + 2}
      aria-selected={isActive}
      onClick={() => onSelect(row.positionId)}
      style={{
        position: "absolute",
        top: 0,
        left: 0,
        width: "100%",
        transform: `translateY(${start}px)`,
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
        <span className="portfolio-ledger-label">
          {t("fleet.col.mark")} ({baseCurrency})
        </span>
        <Amount value={row.markBase?.toFixed(2) ?? null} outcome={row.markOutcome} className="type-body-sm" />
      </div>
      <div role="gridcell" className="portfolio-ledger-value text-end">
        <span className="portfolio-ledger-label">
          {t("fleet.col.exit")} ({baseCurrency})
        </span>
        <Amount
          value={row.exitBase?.toFixed(2) ?? null}
          outcome={row.unwindOutcome}
          className="type-body-sm font-medium"
        />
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
          data-risk={row.riskBand}
          className={`inline-block rounded-control border border-current px-2 py-0.5 type-caption font-medium ${bandPillClass(row.riskBand)}`}
        >
          {t(BAND_KEYS[row.riskBand])}
        </span>
      </div>
    </div>
  );
});

export interface VirtualizedFleetGridProps {
  readonly filteredRows: readonly FleetPositionRow[];
  readonly activeRowIndex: number;
  readonly activeRow: FleetPositionRow | undefined;
  readonly baseCurrency: string;
  readonly locale: AppLocale;
  readonly t: (key: MessageKey) => string;
  readonly sortKey: LedgerSortKey;
  readonly sortDir: "desc" | "asc";
  readonly onSort: (key: LedgerSortKey) => void;
  readonly onSelectPositionId: (positionId: string) => void;
  readonly onOverChange: (over: boolean) => void;
  readonly onFocusedChange: (focused: boolean) => void;
  readonly pendingFocusId: string | null;
  readonly hasPendingFocusTarget: boolean;
  readonly onClearPendingFocus: () => void;
}

// Keep the first options retained by the virtualizer independent of portfolio data.
const useGridWindow = function useGridWindow(
  filteredRows: readonly FleetPositionRow[],
  activeRowIndex: number,
  onSelectPositionId: (id: string) => void,
  scrollParentRef: React.RefObject<HTMLDivElement | null>,
  isWideLedger: boolean,
) {
  // TanStack rebuilds measurements for every row when this callback changes.
  const rows = useRef(filteredRows);
  rows.current = filteredRows;
  const getItemKey = useCallback(
    (index: number) => rows.current[index]?.positionId ?? index,
    [filteredRows],
  );
  const rowVirtualizer = useVirtualizer({
    count: filteredRows.length,
    getScrollElement: () => scrollParentRef.current,
    getItemKey,
    estimateSize: () => (isWideLedger ? 40 : 134),
    rangeExtractor: (range) => {
      const indexes = defaultRangeExtractor(range);
      if (activeRowIndex < 0 || indexes.includes(activeRowIndex)) return indexes;
      return [...indexes, activeRowIndex].sort((a, b) => a - b);
    },
    scrollPaddingStart: 42,
    overscan: 10,
  });
  const handleRowSelect = useCallback(
    (positionId: string) => {
      onSelectPositionId(positionId);
      scrollParentRef.current?.focus({ preventScroll: true });
    },
    [onSelectPositionId, scrollParentRef],
  );

  return { rowVirtualizer, handleRowSelect };
};

/**
 * Isolated `React.memo`'d virtualized grid component owning `useVirtualizer`.
 * Scroll ticks re-render ONLY the visible virtualized rows here — never the 1,200-line
 * `LedgerWallView` root (`FigureStrip`, 5,000-point `GapMap`, `ExceptionsQueue`, toolbar).
 */
export const VirtualizedFleetGrid = React.memo(function VirtualizedFleetGrid({
  filteredRows,
  activeRowIndex,
  activeRow,
  baseCurrency,
  locale,
  t,
  sortKey,
  sortDir,
  onSort,
  onSelectPositionId,
  onOverChange,
  onFocusedChange,
  pendingFocusId,
  hasPendingFocusTarget,
  onClearPendingFocus,
}: VirtualizedFleetGridProps) {
  const gridId = useId();
  const scrollParentRef = useRef<HTMLDivElement | null>(null);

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
  const fixedDesktopRowHeight = isWideLedger && !isCoarsePointer;

  const rowId = (positionId: string) => `${gridId}-${encodeURIComponent(positionId)}`;
  const { rowVirtualizer, handleRowSelect } = useGridWindow(
    filteredRows, activeRowIndex, onSelectPositionId, scrollParentRef, isWideLedger,
  );
  const virtualRows = rowVirtualizer.getVirtualItems();
  const activeRowMounted = virtualRows.some((row) => row.index === activeRowIndex);

  useEffect(() => {
    rowVirtualizer.measure();
  }, [isWideLedger, isCoarsePointer, rowVirtualizer]);

  useEffect(() => {
    if (activeRowIndex >= 0) rowVirtualizer.scrollToIndex(activeRowIndex, { align: "auto" });
  }, [activeRowIndex, rowVirtualizer]);

  useEffect(() => {
    if (!pendingFocusId) return;
    if (!hasPendingFocusTarget) {
      onClearPendingFocus();
      return;
    }
    if (activeRow?.positionId !== pendingFocusId || !activeRowMounted) return;
    const grid = scrollParentRef.current;
    rowVirtualizer.scrollToIndex(activeRowIndex, { align: "center" });
    grid?.scrollIntoView({ block: "start" });
    grid?.focus({ preventScroll: true });
    onClearPendingFocus();
  }, [
    activeRow,
    activeRowIndex,
    activeRowMounted,
    hasPendingFocusTarget,
    onClearPendingFocus,
    pendingFocusId,
    rowVirtualizer,
  ]);

  const handleTableKeyDown = (ev: React.KeyboardEvent<HTMLDivElement>) => {
    if (ev.target !== ev.currentTarget || activeRowIndex < 0) return;
    let index = activeRowIndex;
    switch (ev.key) {
      case "ArrowDown":
        index = Math.min(filteredRows.length - 1, index + 1);
        break;
      case "ArrowUp":
        index = Math.max(0, index - 1);
        break;
      case "Home":
        index = 0;
        break;
      case "End":
        index = filteredRows.length - 1;
        break;
      default:
        return;
    }
    const row = filteredRows[index];
    if (!row) return;
    ev.preventDefault();
    onSelectPositionId(row.positionId);
    rowVirtualizer.scrollToIndex(index, { align: "auto" });
  };

  const sortIndicator = (key: LedgerSortKey) =>
    sortKey === key ? <span aria-hidden="true">{sortDir === "desc" ? " ↓" : " ↑"}</span> : null;
  const ariaSort = (key: LedgerSortKey): "ascending" | "descending" | "none" =>
    sortKey === key ? (sortDir === "desc" ? "descending" : "ascending") : "none";

  return (
    <div
      ref={scrollParentRef}
      tabIndex={0}
      role="grid"
      aria-label={t("fleet.gridLabel")}
      aria-rowcount={filteredRows.length + 1}
      aria-colcount={7}
      aria-activedescendant={activeRowMounted && activeRow ? rowId(activeRow.positionId) : undefined}
      data-testid="fleet-virtual-list"
      onPointerEnter={() => onOverChange(true)}
      onPointerLeave={() => onOverChange(false)}
      onFocus={() => onFocusedChange(true)}
      onBlur={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget)) onFocusedChange(false);
      }}
      onKeyDown={handleTableKeyDown}
      className="portfolio-ledger overflow-auto scroll-mt-16 border-t border-rule focus-visible:outline-signal-ink"
      style={
        {
          height: "max(24rem, calc(100dvh - 18rem))",
          "--ledger-columns": GRID_TEMPLATE,
        } as React.CSSProperties
      }
    >
      <div role="rowgroup" className="portfolio-ledger-head sticky top-0 z-10 border-b border-rule">
        <div
          role="row"
          aria-rowindex={1}
          className="portfolio-ledger-columns grid items-center px-4 py-2 type-th"
        >
          <div role="columnheader" aria-label={t("fleet.col.position")} aria-sort={ariaSort("label")}>
            <button
              type="button"
              onClick={() => onSort("label")}
              className="portfolio-ledger-sort-btn hover:text-ink"
            >
              {t("fleet.col.position")}
              {sortIndicator("label")}
            </button>
          </div>
          <div role="columnheader">{t("fleet.col.chainProtocol")}</div>
          <div
            role="columnheader"
            aria-label={`${t("fleet.col.mark")} (${baseCurrency})`}
            aria-sort={ariaSort("markBase")}
            className="text-end"
          >
            <button
              type="button"
              onClick={() => onSort("markBase")}
              className="portfolio-ledger-sort-btn hover:text-ink"
            >
              {t("fleet.col.mark")} ({baseCurrency})
              {sortIndicator("markBase")}
            </button>
          </div>
          <div
            role="columnheader"
            aria-label={`${t("fleet.col.exit")} (${baseCurrency})`}
            aria-sort={ariaSort("exitBase")}
            className="text-end"
          >
            <button
              type="button"
              onClick={() => onSort("exitBase")}
              className="portfolio-ledger-sort-btn hover:text-ink"
            >
              {t("fleet.col.exit")}
              {sortIndicator("exitBase")}
            </button>
          </div>
          <div role="columnheader" aria-label={t("fleet.col.gap")} aria-sort={ariaSort("gapBps")} className="text-end">
            <button
              type="button"
              onClick={() => onSort("gapBps")}
              className="portfolio-ledger-sort-btn hover:text-ink"
            >
              {t("fleet.col.gap")}
              {sortIndicator("gapBps")}
            </button>
          </div>
          <div
            role="columnheader"
            aria-label={t("fleet.col.yield")}
            aria-sort={ariaSort("accruedYieldBps")}
            className="text-end"
          >
            <button
              type="button"
              title={t("fleet.col.yieldHint")}
              onClick={() => onSort("accruedYieldBps")}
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
          const needsDynamicMeasure =
            !fixedDesktopRowHeight ||
            row.markBase === null ||
            row.exitBase === null ||
            row.markOutcome !== "valued" ||
            row.unwindOutcome !== "valued";
          return (
            <FleetGridRow
              key={row.positionId}
              id={rowId(row.positionId)}
              row={row}
              index={vRow.index}
              start={vRow.start}
              isActive={vRow.index === activeRowIndex}
              baseCurrency={baseCurrency}
              locale={locale}
              t={t}
              measureElement={needsDynamicMeasure ? rowVirtualizer.measureElement : undefined}
              onSelect={handleRowSelect}
            />
          );
        })}
      </div>
    </div>
  );
});
