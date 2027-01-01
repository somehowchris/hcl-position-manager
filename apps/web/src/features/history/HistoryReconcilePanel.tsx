"use client";

/**
 * Isolated, memoized Browser-Local CSV Reconcile panel for `/analytics/history`.
 *
 * - Keeps `externalCsvText` and `toleranceBps` state local so typing NEVER re-renders the
 *   parent `HistoricalAnalyticsView`, SVG timeline, or Tax Lots ledger.
 * - Pre-indexes checkpoints by date once per loaded payload (`useMemo`).
 * - Reuses parsed rows and delta counts across tolerance edits.
 * - Reconciles immediately on paste / bulk replace / small CSVs, and debounces single-character
 *   keystrokes on large CSVs (`> 256` chars) with `startTransition` for `< 16ms` typing latency.
 * - Virtualizes large reconciliation result tables and skipped-row lists (`> 60` rows) via
 *   `@tanstack/react-virtual`.
 */

import React, { startTransition, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { Amount } from "@/components/glacier/FinancialPrimitives";
import type { HistoricalCheckpoint } from "@/lib/api/types";
import { formatBps, formatInteger, type AppLocale } from "@/lib/format/amount";
import {
  buildCheckpointExitByDate,
  isInBand,
  MAX_TOLERANCE_BPS,
  reconcileExternalCsv,
  type ReconcileRow,
  type SkippedRow,
} from "./historyMath";
import { HISTORY_VIRTUALIZE_THRESHOLD } from "./HistoryLotsPanel";

const LARGE_CSV_DEBOUNCE_THRESHOLD = 256;
const TYPING_DEBOUNCE_MS = 150;

export interface HistoryReconcileDraft {
  csvText: string;
  toleranceBps: number;
}

const ReconcileRowCells = React.memo(function ReconcileRowCells({
  row,
  inBand,
  locale,
  inBandLabel,
  outBandLabel,
}: {
  readonly row: ReconcileRow;
  readonly inBand: boolean;
  readonly locale: AppLocale;
  readonly inBandLabel: string;
  readonly outBandLabel: string;
}) {
  return (
    <>
      <td className="py-2.5 pe-2 type-caption text-ink" data-ui-number="true">
        {row.dateLabel}
      </td>
      <td className="py-2.5 pe-2 text-end">
        <Amount value={row.hpmExit.toFixed(2)} className="type-caption" />
      </td>
      <td className="py-2.5 pe-2 text-end">
        <Amount value={row.externalVal.toFixed(2)} className="type-caption" />
      </td>
      <td className="py-2.5 pe-2 text-end type-caption text-ink" data-ui-number="true">
        {formatBps(row.deltaBps, locale, { signed: true, decimals: 0 })}
      </td>
      <td className="py-2.5 text-end">
        <StatusGlyph state={inBand ? "succeeded" : "caution"} decorative />
        <span className="sr-only">{inBand ? inBandLabel : outBandLabel}</span>
      </td>
    </>
  );
});

const VirtualizedReconcileTable = React.memo(function VirtualizedReconcileTable({
  rows,
  toleranceBps,
  locale,
  ariaLabel,
  colDate,
  colHpm,
  colExternal,
  colDelta,
  colBand,
  inBandLabel,
  outBandLabel,
}: {
  readonly rows: readonly ReconcileRow[];
  readonly toleranceBps: number;
  readonly locale: AppLocale;
  readonly ariaLabel: string;
  readonly colDate: string;
  readonly colHpm: string;
  readonly colExternal: string;
  readonly colDelta: string;
  readonly colBand: string;
  readonly inBandLabel: string;
  readonly outBandLabel: string;
}) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => 40,
    overscan: 8,
  });

  useEffect(() => {
    const el = scrollRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    let lastWidth = el.clientWidth;
    const ro = new ResizeObserver(() => {
      if (Math.abs(el.clientWidth - lastWidth) >= 16) {
        lastWidth = el.clientWidth;
        virtualizer.measure();
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [virtualizer]);

  const virtualItems = virtualizer.getVirtualItems();
  const totalSize = virtualizer.getTotalSize();
  const paddingTop = virtualItems.length > 0 ? (virtualItems[0]?.start ?? 0) : 0;
  const lastItem = virtualItems[virtualItems.length - 1];
  const paddingBottom = lastItem ? Math.max(0, totalSize - lastItem.end) : totalSize;

  return (
    <div
      ref={scrollRef}
      tabIndex={0}
      role="region"
      aria-label={ariaLabel}
      data-testid="history-reconcile-virtual-scroll"
      className="relative max-h-96 overflow-auto firn-scroll-x-cue"
    >
      <table className="w-full border-collapse text-start" aria-rowcount={rows.length + 1}>
        <thead className="sticky top-0 z-10">
          <tr className="border-b border-rule" aria-rowindex={1}>
            <th className="py-2 pe-2 type-th text-start">{colDate}</th>
            <th className="py-2 pe-2 type-th text-end">{colHpm}</th>
            <th className="py-2 pe-2 type-th text-end">{colExternal}</th>
            <th className="py-2 pe-2 type-th text-end">{colDelta}</th>
            <th className="py-2 type-th text-end">{colBand}</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-rule">
          {paddingTop > 0 && (
            <tr aria-hidden="true" data-virtual-spacer="true">
              <td colSpan={5} style={{ height: `${paddingTop}px`, padding: 0, border: 0 }} />
            </tr>
          )}
          {virtualItems.map((vItem) => {
            const row = rows[vItem.index];
            if (!row) return null;
            return (
              <tr
                key={`${row.dateLabel}-${vItem.index}`}
                data-index={vItem.index}
                aria-rowindex={vItem.index + 2}
                ref={virtualizer.measureElement}
              >
                <ReconcileRowCells
                  row={row}
                  inBand={isInBand(row, toleranceBps)}
                  locale={locale}
                  inBandLabel={inBandLabel}
                  outBandLabel={outBandLabel}
                />
              </tr>
            );
          })}
          {paddingBottom > 0 && (
            <tr aria-hidden="true" data-virtual-spacer="true">
              <td colSpan={5} style={{ height: `${paddingBottom}px`, padding: 0, border: 0 }} />
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
});

const VirtualizedSkippedList = React.memo(function VirtualizedSkippedList({
  skipped,
  noCheckpointLabel,
  invalidValueLabel,
}: {
  readonly skipped: readonly SkippedRow[];
  readonly noCheckpointLabel: string;
  readonly invalidValueLabel: string;
}) {
  const scrollRef = useRef<HTMLDivElement>(null);
  // In large imports a correction on every new row rebuilds the remaining
  // measurements on each scroll. Estimate one caption line, leaving wrapped
  // rows to measureElement and its ResizeObserver as before.
  const largeList = skipped.length >= 4096;
  const estimatePx = useRef(22);
  const virtualizer = useVirtualizer({
    count: skipped.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => estimatePx.current,
    overscan: 8,
  });

  const remeasure = useCallback(() => {
    const el = scrollRef.current;
    const line = largeList && el ? Number.parseFloat(getComputedStyle(el).lineHeight) : 0;
    estimatePx.current = Number.isFinite(line) && line >= 1 ? Math.round(line) : 22;
    virtualizer.measure();
  }, [virtualizer, largeList]);

  useEffect(() => {
    const el = scrollRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    let lastWidth = el.clientWidth;
    const ro = new ResizeObserver(() => {
      if (Math.abs(el.clientWidth - lastWidth) >= 16) {
        lastWidth = el.clientWidth;
        remeasure();
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [remeasure]);

  useEffect(() => {
    remeasure();
  }, [remeasure, noCheckpointLabel, invalidValueLabel]);

  const items = virtualizer.getVirtualItems();
  const totalSize = virtualizer.getTotalSize();
  const paddingTop = items.length > 0 ? (items[0]?.start ?? 0) : 0;
  const lastItem = items[items.length - 1];
  const paddingBottom = lastItem ? Math.max(0, totalSize - lastItem.end) : totalSize;

  return (
    <div
      ref={scrollRef}
      tabIndex={0}
      data-testid="history-reconcile-skipped-virtual"
      className="max-h-36 overflow-y-auto"
    >
      <ul
        style={{
          paddingTop: `${paddingTop}px`,
          paddingBottom: `${paddingBottom}px`,
        }}
      >
        {items.map((vItem) => {
          const s = skipped[vItem.index];
          if (!s) return null;
          return (
            <li
              key={`${s.dateLabel}-${vItem.index}`}
              data-index={vItem.index}
              ref={virtualizer.measureElement}
              aria-setsize={skipped.length}
              aria-posinset={vItem.index + 1}
              data-ui-number="true"
              className="break-words"
            >
              {s.dateLabel}{" "}
              {s.reason === "noCheckpoint" ? noCheckpointLabel : invalidValueLabel}
            </li>
          );
        })}
      </ul>
    </div>
  );
});

export interface HistoryReconcilePanelProps {
  readonly checkpoints: readonly HistoricalCheckpoint[];
  readonly draftRef: React.MutableRefObject<HistoryReconcileDraft>;
}

export const HistoryReconcilePanel = React.memo(function HistoryReconcilePanel({
  checkpoints,
  draftRef,
}: HistoryReconcilePanelProps) {
  const { locale, t } = usePreferences();
  const [toleranceBps, setToleranceBps] = useState<number>(() => draftRef.current.toleranceBps);
  const [committedCsvText, setCommittedCsvText] = useState<string>(() => draftRef.current.csvText);
  const lastPasteRef = useRef(false);
  const debounceTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (debounceTimerRef.current !== null) {
        window.clearTimeout(debounceTimerRef.current);
      }
    };
  }, []);

  const commitImmediately = useCallback((nextText: string) => {
    if (debounceTimerRef.current !== null) {
      window.clearTimeout(debounceTimerRef.current);
      debounceTimerRef.current = null;
    }
    setCommittedCsvText(nextText);
  }, []);

  const handleCsvChange = useCallback(
    (ev: React.ChangeEvent<HTMLTextAreaElement>) => {
      const next = ev.target.value;
      const prev = draftRef.current.csvText;
      draftRef.current.csvText = next;

      const wasPaste = lastPasteRef.current;
      lastPasteRef.current = false;
      const deltaLen = Math.abs(next.length - prev.length);
      const isBulkOrSmall =
        wasPaste || deltaLen > 1 || next.length <= LARGE_CSV_DEBOUNCE_THRESHOLD;

      if (isBulkOrSmall) {
        commitImmediately(next);
        return;
      }

      if (debounceTimerRef.current !== null) {
        window.clearTimeout(debounceTimerRef.current);
      }
      debounceTimerRef.current = window.setTimeout(() => {
        debounceTimerRef.current = null;
        startTransition(() => {
          setCommittedCsvText(draftRef.current.csvText);
        });
      }, TYPING_DEBOUNCE_MS);
    },
    [commitImmediately, draftRef],
  );

  const handleToleranceChange = useCallback(
    (ev: React.ChangeEvent<HTMLInputElement>) => {
      const next = Number(ev.target.value) || 25;
      draftRef.current.toleranceBps = next;
      setToleranceBps(next);
    },
    [draftRef],
  );

  // Avoid rewriting a potentially multi-megabyte textarea defaultValue on tolerance edits.
  const csvInput = useMemo(
    () => (
      <textarea
        id="reconcile-csv"
        rows={6}
        defaultValue={draftRef.current.csvText}
        spellCheck={false}
        autoComplete="off"
        autoCorrect="off"
        autoCapitalize="off"
        wrap="off"
        style={{ contain: "layout style" }}
        onPaste={() => {
          lastPasteRef.current = true;
        }}
        onChange={handleCsvChange}
        onBlur={(ev) => {
          if (committedCsvText !== ev.target.value) {
            commitImmediately(ev.target.value);
          }
        }}
        placeholder={"date,nav_usdc\n2026-11-28,69510.00"}
        className="w-full rounded-xl border border-line-control bg-sheet p-3 type-code text-ink"
      />
    ),
    [commitImmediately, committedCsvText, draftRef, handleCsvChange],
  );

  const checkpointExitByDate = useMemo(
    () => buildCheckpointExitByDate(checkpoints),
    [checkpoints],
  );

  const reconcile = useMemo(
    () => reconcileExternalCsv(committedCsvText, checkpointExitByDate),
    [committedCsvText, checkpointExitByDate],
  );
  const inBandCount = reconcile.countInBand(toleranceBps);
  const outBandCount = reconcile.rows.length - inBandCount;

  const colDate = t("history.reconcile.col.date");
  const colHpm = t("history.reconcile.col.hpm");
  const colExternal = t("history.reconcile.col.external");
  const colDelta = t("history.reconcile.col.delta");
  const colBand = t("history.reconcile.col.band");
  const inBandLabel = t("history.reconcile.inBand");
  const outBandLabel = t("history.reconcile.outBand");
  const noCheckpointLabel = t("history.reconcile.noCheckpoint");
  const invalidValueLabel = t("history.reconcile.invalidValue");

  return (
    <div
      id="history-panel-reconcile"
      role="tabpanel"
      aria-labelledby="history-tab-reconcile"
      className="space-y-4"
    >
      <p className="type-body-sm text-ink-2 max-w-prose">{t("history.reconcileHint")}</p>
      <div className="grid grid-cols-1 gap-x-8 gap-y-4 md:grid-cols-12">
        <div className="md:col-span-5 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label htmlFor="reconcile-csv" className="type-caption font-medium text-ink">
              {t("history.reconcile.csvLabel")}
            </label>
            <label className="type-caption text-ink-2 flex items-center gap-1.5">
              <span>{t("history.reconcile.tolerance")}</span>
              <input
                type="number"
                min={1}
                max={MAX_TOLERANCE_BPS}
                value={toleranceBps}
                onChange={handleToleranceChange}
                className="w-16 rounded-lg border border-line-control bg-sheet px-2 py-0.5 type-hash text-ink"
              />
              <span>bps</span>
            </label>
          </div>
          {csvInput}
        </div>

        <div className="md:col-span-7 space-y-2.5">
          <div
            data-testid="history-reconcile-summary"
            className="type-body-sm font-medium text-ink"
            data-ui-number="true"
            role="status"
          >
            {formatInteger(inBandCount, locale)} {t("history.reconcile.withinShort")} ·{" "}
            {formatInteger(outBandCount, locale)} {t("history.reconcile.outsideShort")} ·{" "}
            {formatInteger(reconcile.skipped.length, locale)}{" "}
            {t("history.reconcile.skippedShort")} (±{toleranceBps} bps)
          </div>
          {reconcile.skipped.length > 0 && (
            <div
              data-testid="history-reconcile-skipped"
              className="flex items-start gap-1.5 type-caption text-saffron-ink"
            >
              <StatusGlyph state="caution" size={14} decorative className="mt-0.5" />
              <div className="min-w-0 flex-1">
                <span className="font-medium">
                  {t("history.reconcile.skipped")}: {formatInteger(reconcile.skipped.length, locale)}
                </span>
                {reconcile.skipped.length <= HISTORY_VIRTUALIZE_THRESHOLD ? (
                  <ul>
                    {reconcile.skipped.map((s, idx) => (
                      <li key={`${s.dateLabel}-${idx}`} data-ui-number="true">
                        {s.dateLabel}{" "}
                        {s.reason === "noCheckpoint" ? noCheckpointLabel : invalidValueLabel}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <VirtualizedSkippedList
                    skipped={reconcile.skipped}
                    noCheckpointLabel={noCheckpointLabel}
                    invalidValueLabel={invalidValueLabel}
                  />
                )}
              </div>
            </div>
          )}
          {reconcile.rows.length > HISTORY_VIRTUALIZE_THRESHOLD ? (
            <VirtualizedReconcileTable
              rows={reconcile.rows}
              toleranceBps={toleranceBps}
              locale={locale}
              ariaLabel={t("history.reconcile.aria")}
              colDate={colDate}
              colHpm={colHpm}
              colExternal={colExternal}
              colDelta={colDelta}
              colBand={colBand}
              inBandLabel={inBandLabel}
              outBandLabel={outBandLabel}
            />
          ) : (
            <div tabIndex={0} role="region" aria-label={t("history.reconcile.aria")} className="relative overflow-x-auto firn-scroll-x-cue">
              <table className="w-full border-collapse text-start">
                <thead>
                  <tr className="border-b border-rule">
                    <th className="py-2 pe-2 type-th text-start">{colDate}</th>
                    <th className="py-2 pe-2 type-th text-end">{colHpm}</th>
                    <th className="py-2 pe-2 type-th text-end">{colExternal}</th>
                    <th className="py-2 pe-2 type-th text-end">{colDelta}</th>
                    <th className="py-2 type-th text-end">{colBand}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-rule">
                  {reconcile.rows.map((r, idx) => (
                    <tr key={`${r.dateLabel}-${idx}`}>
                      <ReconcileRowCells
                        row={r}
                        inBand={isInBand(r, toleranceBps)}
                        locale={locale}
                        inBandLabel={inBandLabel}
                        outBandLabel={outBandLabel}
                      />
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
});
