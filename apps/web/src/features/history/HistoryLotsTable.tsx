"use client";

import React, { memo, useEffect, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { Amount } from "@/components/glacier/FinancialPrimitives";
import type { CostBasisLotRow } from "@/lib/api/types";
import type { MessageKey } from "@/lib/i18n/messages";

const VIRTUALIZE_LOTS_THRESHOLD = 80;
/** Matches `@container history (max-width: 42rem)` in `history.css`. */
const COMPACT_LOTS_REM = 42;
const DESKTOP_LOT_ROW_ESTIMATE_PX = 44;
const COMPACT_LOT_ROW_ESTIMATE_PX = 184;

const LotRow = memo(function LotRow({
  lot,
  ccy,
  t,
  rowIndex,
  measureRef,
}: {
  readonly lot: CostBasisLotRow;
  readonly ccy: string;
  readonly t: (key: MessageKey) => string;
  readonly rowIndex?: number;
  readonly measureRef?: (el: HTMLTableRowElement | null) => void;
}) {
  return (
    <tr ref={measureRef} data-index={rowIndex}>
      <td className="py-3 pe-3 type-hash text-ink whitespace-nowrap">
        <span className="history-lot-label">{t("history.lots.col.lot")}</span>
        <span>{lot.lotId}</span>
      </td>
      <td className="py-3 pe-3 type-body-sm">
        <span className="history-lot-label">{t("history.lots.col.asset")}</span>
        <span>
          <span className="font-medium text-ink">{lot.asset}</span>
          {lot.protocol && <span className="type-caption text-ink-3"> · {lot.protocol}</span>}
        </span>
      </td>
      <td className="py-3 pe-3 type-caption text-ink-2" data-ui-number="true">
        <span className="history-lot-label">{t("history.lots.col.acquired")}</span>
        <span>{lot.acquiredUtc}</span>
      </td>
      <td className="py-3 pe-3 text-end type-body-sm text-ink" data-ui-number="true">
        <span className="history-lot-label">{t("history.lots.col.qty")}</span>
        <bdi dir="ltr">{lot.qty}</bdi>
      </td>
      <td className="py-3 pe-3 text-end">
        <span className="history-lot-label">{t("history.lots.col.cost")}</span>
        <Amount value={lot.costBasisBase.toFixed(2)} denom={ccy} className="type-body-sm" />
      </td>
      <td className="py-3 pe-3 text-end">
        <span className="history-lot-label">{t("history.lots.col.realized")}</span>
        {lot.realizedPnlBase === null || lot.realizedPnlBase === undefined ? (
          <span className="type-body-sm text-ink-3">
            <span aria-hidden="true">—</span>
            <span className="sr-only">{t("history.lots.notReported")}</span>
          </span>
        ) : (
          <Amount value={lot.realizedPnlBase.toFixed(2)} signed className="type-body-sm" />
        )}
      </td>
      <td className="py-3 text-end">
        <span className="history-lot-label">{t("history.lots.col.unrealized")}</span>
        {lot.unrealizedPnlBase === null || lot.unrealizedPnlBase === undefined ? (
          <span className="type-body-sm text-ink-3">
            <span aria-hidden="true">—</span>
            <span className="sr-only">{t("history.lots.notReported")}</span>
          </span>
        ) : (
          <Amount value={lot.unrealizedPnlBase.toFixed(2)} signed className="type-body-sm" />
        )}
      </td>
    </tr>
  );
});

export const HistoryLotsTable = memo(function HistoryLotsTable({
  lots,
  ccy,
  t,
}: {
  readonly lots: readonly CostBasisLotRow[];
  readonly ccy: string;
  readonly t: (key: MessageKey) => string;
}) {
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const shouldVirtualize = lots.length > VIRTUALIZE_LOTS_THRESHOLD;
  const [containerLayout, setContainerLayout] = useState<{
    readonly width: number;
    readonly isCompact: boolean;
  }>({ width: 0, isCompact: false });

  useEffect(() => {
    if (!shouldVirtualize) return;
    const scrollEl = scrollRef.current;
    if (!scrollEl) return;
    const containerEl = scrollEl.closest<HTMLElement>(".history-body") ?? scrollEl;
    const updateWidth = (rawWidth: number) => {
      const width = Math.round(rawWidth);
      if (width <= 0) return;
      const rootFontPx = parseFloat(getComputedStyle(document.documentElement).fontSize) || 16;
      const isCompact = width <= COMPACT_LOTS_REM * rootFontPx;
      setContainerLayout((prev) =>
        prev.width === width && prev.isCompact === isCompact ? prev : { width, isCompact },
      );
    };
    updateWidth(containerEl.getBoundingClientRect().width);
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver((entries) => {
      for (const entry of entries) {
        updateWidth(entry.contentRect.width);
      }
    });
    observer.observe(containerEl);
    return () => observer.disconnect();
  }, [shouldVirtualize]);

  const virtualizer = useVirtualizer({
    count: shouldVirtualize ? lots.length : 0,
    getScrollElement: () => scrollRef.current,
    getItemKey: (i) => `${lots[i]?.lotId ?? "lot"}-${i}`,
    estimateSize: () =>
      containerLayout.isCompact ? COMPACT_LOT_ROW_ESTIMATE_PX : DESKTOP_LOT_ROW_ESTIMATE_PX,
    overscan: 8,
  });

  useEffect(() => {
    if (!shouldVirtualize || containerLayout.width <= 0) return;
    virtualizer.measure();
    const scrollEl = scrollRef.current;
    if (!scrollEl) return;
    for (const rowEl of scrollEl.querySelectorAll<HTMLElement>("tbody tr[data-index]")) {
      virtualizer.measureElement(rowEl);
    }
  }, [containerLayout, shouldVirtualize, virtualizer]);

  const virtualItems = shouldVirtualize ? virtualizer.getVirtualItems() : [];
  const topPad = shouldVirtualize && virtualItems.length > 0 ? virtualItems[0]!.start : 0;
  const bottomPad =
    shouldVirtualize && virtualItems.length > 0
      ? Math.max(0, virtualizer.getTotalSize() - virtualItems[virtualItems.length - 1]!.end)
      : 0;

  return (
    <div
      id="history-panel-lots"
      role="tabpanel"
      aria-labelledby="history-tab-lots"
      ref={scrollRef}
      tabIndex={0}
      className={`relative overflow-x-auto firn-scroll-x-cue ${shouldVirtualize ? "max-h-144 overflow-y-auto" : ""}`}
    >
      <table
        className="history-lots-table w-full border-collapse text-start md:min-w-160"
        aria-label={t("history.lots.aria")}
        aria-rowcount={lots.length + 1}
      >
        <thead className={shouldVirtualize ? "sticky top-0 z-10" : undefined}>
          <tr className="border-b border-rule">
            <th className="py-2.5 pe-3 type-th text-start">{t("history.lots.col.lot")}</th>
            <th className="py-2.5 pe-3 type-th text-start">{t("history.lots.col.asset")}</th>
            <th className="py-2.5 pe-3 type-th text-start">{t("history.lots.col.acquired")}</th>
            <th className="py-2.5 pe-3 type-th text-end">{t("history.lots.col.qty")}</th>
            <th className="py-2.5 pe-3 type-th text-end">{t("history.lots.col.cost")}</th>
            <th className="py-2.5 pe-3 type-th text-end">{t("history.lots.col.realized")}</th>
            <th className="py-2.5 type-th text-end">{t("history.lots.col.unrealized")}</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-rule">
          {lots.length === 0 ? (
            <tr>
              <td colSpan={7} className="py-6 text-center type-body-sm text-ink-2">
                {t("history.lots.empty")}
              </td>
            </tr>
          ) : shouldVirtualize ? (
            <>
              {topPad > 0 && (
                <tr
                  aria-hidden="true"
                  data-virtual-spacer="true"
                  style={{ height: `${topPad}px`, padding: 0, border: 0, gap: 0 }}
                >
                  <td colSpan={7} style={{ height: `${topPad}px`, padding: 0, border: 0 }} />
                </tr>
              )}
              {virtualItems.map((vRow) => {
                const lot = lots[vRow.index];
                if (!lot) return null;
                return (
                  <LotRow
                    key={`${lot.lotId}-${vRow.index}`}
                    lot={lot}
                    ccy={ccy}
                    t={t}
                    rowIndex={vRow.index}
                    measureRef={virtualizer.measureElement}
                  />
                );
              })}
              {bottomPad > 0 && (
                <tr
                  aria-hidden="true"
                  data-virtual-spacer="true"
                  style={{ height: `${bottomPad}px`, padding: 0, border: 0, gap: 0 }}
                >
                  <td colSpan={7} style={{ height: `${bottomPad}px`, padding: 0, border: 0 }} />
                </tr>
              )}
            </>
          ) : (
            lots.map((lot, idx) => <LotRow key={`${lot.lotId}-${idx}`} lot={lot} ccy={ccy} t={t} />)
          )}
        </tbody>
      </table>
    </div>
  );
});
