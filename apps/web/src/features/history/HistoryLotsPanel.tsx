"use client";

/**
 * Memoized Tax Lot Ledger table for `/analytics/history`.
 *
 * Preserves exact static `<table>` DOM for small lot lists (`<= 60` rows) and virtualizes
 * large lot ledgers (`> 60` rows) with `@tanstack/react-virtual` dynamic `measureElement` +
 * `ResizeObserver` so both wide desktop tables and narrow `@container` stacked layouts work
 * seamlessly with bounded DOM size.
 */

import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { Amount } from "@/components/glacier/FinancialPrimitives";
import type { CostBasisLotRow } from "@/lib/api/types";

const useIsomorphicLayoutEffect =
  typeof window !== "undefined" ? useLayoutEffect : useEffect;

export const HISTORY_VIRTUALIZE_THRESHOLD = 60;
/** Matches `@container history (max-width: 42rem)` in `history.css`. */
const COMPACT_LOTS_REM = 42;
const BASE_ROOT_FONT_PX = 16;
const WIDTH_BUCKET_PX = 8;
// Single-line desktop cells have a 1.5rem line box and .75rem padding
// on each side. The collapsed row divider stays one CSS pixel at any font size.
// A mismatch rebuilds the remaining offsets as each new row is measured.
const DESKTOP_LOT_ROW_REM = 3;
const COMPACT_LOT_ROW_ESTIMATE_PX = 184;

export function isCompactLotsWidth(widthPx: number, rootFontPx: number): boolean {
  const safeRootFont =
    Number.isFinite(rootFontPx) && rootFontPx > 0 ? rootFontPx : BASE_ROOT_FONT_PX;
  return widthPx <= COMPACT_LOTS_REM * safeRootFont;
}

export function estimateLotRowHeightPx(isCompact: boolean, rootFontPx: number): number {
  const safeRootFont =
    Number.isFinite(rootFontPx) && rootFontPx > 0 ? rootFontPx : BASE_ROOT_FONT_PX;
  const estimate = isCompact
    ? COMPACT_LOT_ROW_ESTIMATE_PX * (safeRootFont / BASE_ROOT_FONT_PX)
    : DESKTOP_LOT_ROW_REM * safeRootFont + 1;
  return Math.max(24, Math.round(estimate));
}

function readRootFontSizePx(): number {
  if (typeof document === "undefined" || typeof getComputedStyle !== "function") {
    return BASE_ROOT_FONT_PX;
  }
  const parsed = parseFloat(getComputedStyle(document.documentElement).fontSize);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : BASE_ROOT_FONT_PX;
}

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

// The observer and virtualizer outlive individual reports. Give their
// callbacks a scope containing only measurements and the row count.
const useLotLayout = function useLotLayout(count: number) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const lastWidthBucketRef = useRef<number | null>(null);
  const batchMeasuredRef = useRef<Map<Element, number> | null>(null);
  const [layoutMetrics, setLayoutMetrics] = useState<{
    readonly isCompact: boolean;
    readonly rootFontPx: number;
    readonly resizeGen: number;
  }>({ isCompact: false, rootFontPx: BASE_ROOT_FONT_PX, resizeGen: 0 });

  useIsomorphicLayoutEffect(() => {
    const scrollEl = scrollRef.current;
    if (!scrollEl) return;
    const containerEl = scrollEl.closest<HTMLElement>(".history-body") ?? scrollEl;

    const updateMetrics = (rawWidth: number) => {
      const width = Math.round(rawWidth);
      if (width <= 0) return;
      const rootFontPx = readRootFontSizePx();
      const isCompact = isCompactLotsWidth(width, rootFontPx);
      // Quantize width to 8px buckets across BOTH desktop and compact modes so wrapping
      // cells (asset/protocol or acquired date) and root font-size changes re-measure cleanly
      // without triggering re-renders on sub-8px scrollbar jitter or initial standard desktop mount.
      const widthBucket = Math.round(width / WIDTH_BUCKET_PX);
      const prevBucket = lastWidthBucketRef.current;
      lastWidthBucketRef.current = widthBucket;
      const widthChanged = prevBucket !== null && prevBucket !== widthBucket;
      setLayoutMetrics((prev) => {
        if (
          !widthChanged &&
          prev.isCompact === isCompact &&
          Math.abs(prev.rootFontPx - rootFontPx) < 0.25
        ) {
          return prev;
        }
        return {
          isCompact,
          rootFontPx,
          resizeGen: prev.resizeGen + 1,
        };
      });
    };

    if (typeof ResizeObserver === "undefined") {
      updateMetrics(containerEl.getBoundingClientRect().width);
      return;
    }

    const ro = new ResizeObserver((entries) => {
      const last = entries[entries.length - 1];
      if (last) updateMetrics(last.contentRect.width);
    });
    ro.observe(containerEl);
    return () => {
      ro.disconnect();
      lastWidthBucketRef.current = null;
    };
  }, []);

  const virtualizer = useVirtualizer({
    count,
    getScrollElement: () => scrollRef.current,
    estimateSize: () =>
      estimateLotRowHeightPx(layoutMetrics.isCompact, layoutMetrics.rootFontPx),
    measureElement: (element, entry, instance) => {
      const batched = batchMeasuredRef.current?.get(element);
      if (batched !== undefined) return batched;
      const box = entry?.borderBoxSize?.[0];
      if (box && box.blockSize > 0) {
        return Math.round(box.blockSize);
      }
      if (!entry) {
        const index = instance.indexFromElement(element);
        const cachedSize = instance.itemSizeCache.get(instance.options.getItemKey(index));
        if (cachedSize !== undefined) return cachedSize;
      }
      const rectHeight =
        typeof element.getBoundingClientRect === "function"
          ? Math.round(element.getBoundingClientRect().height)
          : 0;
      if (rectHeight > 0) return rectHeight;
      const offsetHeight = (element as HTMLElement).offsetHeight;
      return offsetHeight > 0
        ? offsetHeight
        : instance.options.estimateSize(instance.indexFromElement(element));
    },
    overscan: 10,
  });

  return { scrollRef, batchMeasuredRef, layoutMetrics, virtualizer };
};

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
  const { scrollRef, batchMeasuredRef, layoutMetrics, virtualizer } = useLotLayout(lots.length);
  const prevLayoutMetricsRef = useRef(layoutMetrics);
  const prevLotsRef = useRef(lots);
  const pendingRemeasureAfterScrollRef = useRef(false);

  useIsomorphicLayoutEffect(() => {
    const prevMetrics = prevLayoutMetricsRef.current;
    const prevLots = prevLotsRef.current;
    prevLayoutMetricsRef.current = layoutMetrics;
    prevLotsRef.current = lots;
    const layoutOrLotsChanged =
      prevLots !== lots ||
      prevMetrics.isCompact !== layoutMetrics.isCompact ||
      prevMetrics.rootFontPx !== layoutMetrics.rootFontPx ||
      prevMetrics.resizeGen !== layoutMetrics.resizeGen;

    if (!layoutOrLotsChanged && !(pendingRemeasureAfterScrollRef.current && !virtualizer.isScrolling)) {
      return;
    }

    if (virtualizer.isScrolling) {
      if (layoutOrLotsChanged) {
        virtualizer.measure();
      }
      // Virtualizer skips synchronous measureElement while scrolling; complete re-measure
      // as soon as scrolling settles so no row keeps a stale pre-resize measurement.
      pendingRemeasureAfterScrollRef.current = true;
      return;
    }

    const scrollEl = scrollRef.current;
    if (!scrollEl) {
      if (layoutOrLotsChanged) virtualizer.measure();
      return;
    }

    // Batch all DOM height reads before clearing and re-applying measurements to avoid
    // interleaved read-write layout thrashing across rows.
    const rowEls = scrollEl.querySelectorAll<HTMLElement>("tbody tr[data-index]");
    const batch = new Map<Element, number>();
    for (const rowEl of rowEls) {
      const rectH = Math.round(rowEl.getBoundingClientRect().height);
      const h = rectH > 0 ? rectH : rowEl.offsetHeight;
      if (h > 0) batch.set(rowEl, h);
    }

    if (layoutOrLotsChanged) {
      virtualizer.measure();
    }

    pendingRemeasureAfterScrollRef.current = false;
    batchMeasuredRef.current = batch;
    try {
      for (const rowEl of rowEls) {
        virtualizer.measureElement(rowEl);
      }
    } finally {
      batchMeasuredRef.current = null;
    }
  }, [layoutMetrics, lots, virtualizer, virtualizer.isScrolling]);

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
                ref={virtualizer.measureElement}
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
