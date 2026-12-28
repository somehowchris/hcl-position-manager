"use client";

/**
 * Memoized Tax Lot Ledger table for `/analytics/history`.
 *
 * Preserves exact static `<table>` DOM for small lot lists (`<= 60` rows) and virtualizes
 * large lot ledgers (`> 60` rows) with `@tanstack/react-virtual` dynamic `measureElement` +
 * `ResizeObserver` so both wide desktop tables and narrow `@container` stacked layouts work
 * seamlessly with bounded DOM size.
 */

import React, { useEffect, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { Amount } from "@/components/glacier/FinancialPrimitives";
import type { CostBasisLotRow } from "@/lib/api/types";

export const HISTORY_VIRTUALIZE_THRESHOLD = 60;
/** Matches `@container history (max-width: 42rem)` in `history.css`. */
const COMPACT_LOTS_REM = 42;
const DESKTOP_LOT_ROW_ESTIMATE_PX = 44;
const COMPACT_LOT_ROW_ESTIMATE_PX = 184;

function LotNotReported() {
  const { t } = usePreferences();
  return (
    <span className="type-body-sm text-ink-3">
      <span aria-hidden="true">—</span>
      <span className="sr-only">{t("history.lots.notReported")}</span>
    </span>
  );
}

interface LotLabels {
  readonly lot: string;
  readonly asset: string;
  readonly acquired: string;
  readonly qty: string;
  readonly cost: string;
  readonly realized: string;
  readonly unrealized: string;
}

const LotRowCells = React.memo(function LotRowCells({
  lot,
  ccy,
  labels,
}: {
  readonly lot: CostBasisLotRow;
  readonly ccy: string;
  readonly labels: LotLabels;
}) {
  return (
    <>
      <td className="py-3 pe-3 type-hash text-ink whitespace-nowrap">
        <span className="history-lot-label">{labels.lot}</span>
        <span>{lot.lotId}</span>
      </td>
      <td className="py-3 pe-3 type-body-sm">
        <span className="history-lot-label">{labels.asset}</span>
        <span>
          <span className="font-medium text-ink">{lot.asset}</span>
          {lot.protocol && (
            <span className="type-caption text-ink-3"> · {lot.protocol}</span>
          )}
        </span>
      </td>
      <td className="py-3 pe-3 type-caption text-ink-2" data-ui-number="true">
        <span className="history-lot-label">{labels.acquired}</span>
        <span>{lot.acquiredUtc}</span>
      </td>
      <td className="py-3 pe-3 text-end type-body-sm text-ink" data-ui-number="true">
        <span className="history-lot-label">{labels.qty}</span>
        <bdi dir="ltr">{lot.qty}</bdi>
      </td>
      <td className="py-3 pe-3 text-end">
        <span className="history-lot-label">{labels.cost}</span>
        <Amount value={lot.costBasisBase.toFixed(2)} denom={ccy} className="type-body-sm" />
      </td>
      <td className="py-3 pe-3 text-end">
        <span className="history-lot-label">{labels.realized}</span>
        {lot.realizedPnlBase === null || lot.realizedPnlBase === undefined ? (
          <LotNotReported />
        ) : (
          <Amount value={lot.realizedPnlBase.toFixed(2)} signed className="type-body-sm" />
        )}
      </td>
      <td className="py-3 text-end">
        <span className="history-lot-label">{labels.unrealized}</span>
        {lot.unrealizedPnlBase === null || lot.unrealizedPnlBase === undefined ? (
          <LotNotReported />
        ) : (
          <Amount value={lot.unrealizedPnlBase.toFixed(2)} signed className="type-body-sm" />
        )}
      </td>
    </>
  );
});

const VirtualizedLotsTable = React.memo(function VirtualizedLotsTable({
  lots,
  ccy,
  labels,
  ariaLabel,
}: {
  readonly lots: readonly CostBasisLotRow[];
  readonly ccy: string;
  readonly labels: LotLabels;
  readonly ariaLabel: string;
}) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const [compactState, setCompactState] = useState<{
    readonly isCompact: boolean;
    readonly compactWidthBucket: number;
  }>({ isCompact: false, compactWidthBucket: 0 });
  const prevCompactStateRef = useRef(compactState);

  useEffect(() => {
    const scrollEl = scrollRef.current;
    if (!scrollEl || typeof ResizeObserver === "undefined") return;
    const containerEl = scrollEl.closest<HTMLElement>(".history-body") ?? scrollEl;
    let cachedRootFontPx = 0;

    const updateWidth = (rawWidth: number) => {
      const width = Math.round(rawWidth);
      if (width <= 0) return;
      if (cachedRootFontPx <= 0) {
        cachedRootFontPx = parseFloat(getComputedStyle(document.documentElement).fontSize) || 16;
      }
      const isCompact = width <= COMPACT_LOTS_REM * cachedRootFontPx;
      // On desktop (!isCompact), table rows have uniform non-wrapping layout so width jitter
      // needs 0 React re-renders and 0 redundant re-measurements. In stacked compact cards,
      // quantize width to 8px buckets so wrapping card height updates stay crisp.
      const compactWidthBucket = isCompact ? Math.round(width / 8) : 0;
      setCompactState((prev) =>
        prev.isCompact === isCompact && prev.compactWidthBucket === compactWidthBucket
          ? prev
          : { isCompact, compactWidthBucket },
      );
    };

    const ro = new ResizeObserver((entries) => {
      const last = entries[entries.length - 1];
      if (last) updateWidth(last.contentRect.width);
    });
    ro.observe(containerEl);
    return () => ro.disconnect();
  }, []);

  const virtualizer = useVirtualizer({
    count: lots.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () =>
      compactState.isCompact ? COMPACT_LOT_ROW_ESTIMATE_PX : DESKTOP_LOT_ROW_ESTIMATE_PX,
    overscan: 10,
  });

  useEffect(() => {
    const prev = prevCompactStateRef.current;
    prevCompactStateRef.current = compactState;
    if (
      prev.isCompact === compactState.isCompact &&
      prev.compactWidthBucket === compactState.compactWidthBucket
    ) {
      return;
    }
    virtualizer.measure();
    if (!compactState.isCompact) return;
    const scrollEl = scrollRef.current;
    if (!scrollEl) return;
    for (const rowEl of scrollEl.querySelectorAll<HTMLElement>("tbody tr[data-index]")) {
      virtualizer.measureElement(rowEl);
    }
  }, [compactState, virtualizer]);

  const virtualItems = virtualizer.getVirtualItems();
  const totalSize = virtualizer.getTotalSize();
  const paddingTop = virtualItems.length > 0 ? (virtualItems[0]?.start ?? 0) : 0;
  const lastItem = virtualItems[virtualItems.length - 1];
  const paddingBottom = lastItem ? Math.max(0, totalSize - lastItem.end) : totalSize;

  return (
    <div
      ref={scrollRef}
      id="history-panel-lots"
      role="tabpanel"
      aria-labelledby="history-tab-lots"
      tabIndex={0}
      data-testid="history-lots-virtual-scroll"
      className="relative max-h-128 overflow-auto firn-scroll-x-cue"
    >
      <table
        className="history-lots-table w-full border-collapse text-start md:min-w-160"
        aria-label={ariaLabel}
        aria-rowcount={lots.length + 1}
      >
        <thead className="sticky top-0 z-10">
          <tr className="border-b border-rule" aria-rowindex={1}>
            <th className="py-2.5 pe-3 type-th text-start">{labels.lot}</th>
            <th className="py-2.5 pe-3 type-th text-start">{labels.asset}</th>
            <th className="py-2.5 pe-3 type-th text-start">{labels.acquired}</th>
            <th className="py-2.5 pe-3 type-th text-end">{labels.qty}</th>
            <th className="py-2.5 pe-3 type-th text-end">{labels.cost}</th>
            <th className="py-2.5 pe-3 type-th text-end">{labels.realized}</th>
            <th className="py-2.5 type-th text-end">{labels.unrealized}</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-rule">
          {paddingTop > 0 && (
            <tr
              aria-hidden="true"
              data-virtual-spacer="true"
              style={{ height: `${paddingTop}px`, padding: 0, border: 0, gap: 0 }}
            >
              <td colSpan={7} style={{ height: `${paddingTop}px`, padding: 0, border: 0 }} />
            </tr>
          )}
          {virtualItems.map((vItem) => {
            const lot = lots[vItem.index];
            if (!lot) return null;
            return (
              <tr
                key={`${lot.lotId}-${vItem.index}`}
                data-index={vItem.index}
                aria-rowindex={vItem.index + 2}
                ref={compactState.isCompact ? virtualizer.measureElement : undefined}
              >
                <LotRowCells lot={lot} ccy={ccy} labels={labels} />
              </tr>
            );
          })}
          {paddingBottom > 0 && (
            <tr
              aria-hidden="true"
              data-virtual-spacer="true"
              style={{ height: `${paddingBottom}px`, padding: 0, border: 0, gap: 0 }}
            >
              <td colSpan={7} style={{ height: `${paddingBottom}px`, padding: 0, border: 0 }} />
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
});

export interface HistoryLotsPanelProps {
  readonly lots: readonly CostBasisLotRow[];
  readonly ccy: string;
}

export const HistoryLotsPanel = React.memo(function HistoryLotsPanel({
  lots,
  ccy,
}: HistoryLotsPanelProps) {
  const { t } = usePreferences();
  const labels: LotLabels = {
    lot: t("history.lots.col.lot"),
    asset: t("history.lots.col.asset"),
    acquired: t("history.lots.col.acquired"),
    qty: t("history.lots.col.qty"),
    cost: t("history.lots.col.cost"),
    realized: t("history.lots.col.realized"),
    unrealized: t("history.lots.col.unrealized"),
  };

  if (lots.length > HISTORY_VIRTUALIZE_THRESHOLD) {
    return (
      <VirtualizedLotsTable
        lots={lots}
        ccy={ccy}
        labels={labels}
        ariaLabel={t("history.lots.aria")}
      />
    );
  }

  return (
    <div
      id="history-panel-lots"
      role="tabpanel"
      aria-labelledby="history-tab-lots"
      tabIndex={0}
      className="relative overflow-x-auto firn-scroll-x-cue"
    >
      <table className="history-lots-table w-full border-collapse text-start md:min-w-160" aria-label={t("history.lots.aria")}>
        <thead>
          <tr className="border-b border-rule">
            <th className="py-2.5 pe-3 type-th text-start">{labels.lot}</th>
            <th className="py-2.5 pe-3 type-th text-start">{labels.asset}</th>
            <th className="py-2.5 pe-3 type-th text-start">{labels.acquired}</th>
            <th className="py-2.5 pe-3 type-th text-end">{labels.qty}</th>
            <th className="py-2.5 pe-3 type-th text-end">{labels.cost}</th>
            <th className="py-2.5 pe-3 type-th text-end">{labels.realized}</th>
            <th className="py-2.5 type-th text-end">{labels.unrealized}</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-rule">
          {lots.length === 0 ? (
            <tr>
              <td colSpan={7} className="py-6 text-center type-body-sm text-ink-2">
                {t("history.lots.empty")}
              </td>
            </tr>
          ) : (
            lots.map((lot, idx) => (
              <tr key={`${lot.lotId}-${idx}`}>
                <LotRowCells lot={lot} ccy={ccy} labels={labels} />
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  );
});
