"use client";

/**
 * Route 5 (`/analytics/history`): Historical Wallet Analytics (ADR-026 / SPEC-10 §6.4.2).
 *
 * - Strictly general RPC-only wallet reconstruction via `POST /api/hpm/v1/analyze`: the address
 *   input starts EMPTY (zero default / held-out addresses per `ADR-010`).
 * - Results retain the query that produced them. Exports require matching wallet, chain,
 *   cost-basis method, and exact UTC endpoints, with no newer query pending or failed.
 * - Attribution reads the FINAL cumulative series values (never sums cumulative checkpoints) and
 *   closes on a hairline waterfall with a residual price/market row and a NAV mismatch check.
 * - Unknown lot PnL / borrow interest render "—" (never a fabricated 0.00).
 * - Browser-local reconcile reports every skipped CSV row and why.
 */

import React, { useCallback, useId, useMemo, useRef, useState } from "react";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { DemoModeBanner } from "@/components/glacier/BrandArt";
import {
  EditorialSheet,
  HairlineWaterfall,
  QuietToggleGroup,
  type WaterfallStep,
} from "@/components/glacier/Surfaces";
import { AddressChip, Amount, SvgPatternsDefs } from "@/components/glacier/FinancialPrimitives";
import type { HistoryResponse } from "@/lib/api/adapters";
import { analyzeWalletHistory, historyDateUnix, type HistoryQuery } from "@/lib/api/client";
import type {
  ApiResult,
  CostBasisMethod,
  HistoricalAnalyticsPayload,
  HistoricalCheckpoint,
} from "@/lib/api/types";
import {
  formatBps,
  formatDecimalString,
  formatInteger,
  formatPercentFromBps,
  truncateAddress,
  UNICODE_MINUS,
} from "@/lib/format/amount";
import type { MessageKey } from "@/lib/i18n/messages";
import { usePlotWidth } from "@/lib/usePlotWidth";
import "./history.css";

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

const COST_BASIS_OPTIONS: readonly CostBasisMethod[] = ["fifo", "weighted_average", "specific_id"];
const COST_BASIS_KEYS: Record<CostBasisMethod, MessageKey> = {
  fifo: "history.costBasis.fifo",
  weighted_average: "history.costBasis.weighted_average",
  specific_id: "history.costBasis.specific_id",
};

type HistoryResult = ApiResult<HistoryResponse>;

function formatHistoryWindow(from: number | null, to: number | null): string {
  const stamp = (value: number | null) =>
    value === null ? "—" : new Date(value * 1000).toISOString().replace(".000Z", "Z");
  return `${stamp(from)} → ${stamp(to)}`;
}

function buildCsv(payload: HistoricalAnalyticsPayload): string {
  if (payload.reconciliationCsv) return payload.reconciliationCsv;
  const header = [
    "timestamp_utc",
    "chain",
    "block_number",
    "block_hash",
    "base_currency",
    "onchain_mark_base",
    "swap_realizable_base",
    "spread_bps",
    "external_cashflow_base",
    "native_yield_base",
    "swap_fees_base",
    "incentives_base",
    "protocol_fees_base",
    "gas_fees_base",
    "borrow_interest_base",
    "twr_index",
    "mwr_bps",
    "completeness",
  ].join(",");

  const rows = payload.checkpoints.map((c) =>
    [
      new Date(c.timestampUnixSecs * 1000).toISOString(),
      c.chain,
      c.blockNumber,
      c.blockHash,
      payload.baseCurrency,
      c.onchainMarkBase ?? "",
      c.swapRealizableBase ?? "",
      c.exitGapBps ?? "",
      c.externalCashflowBase,
      c.nativeYieldBase,
      c.swapFeesBase,
      c.incentivesBase,
      c.protocolFeesBase,
      c.gasFeesBase,
      c.borrowInterestBase ?? "",
      c.twrIndex ?? "",
      c.mwrBps ?? "",
      c.completeness,
    ].join(","),
  );
  return [header, ...rows].join("\r\n");
}

interface ReconcileRow {
  readonly dateLabel: string;
  readonly hpmExit: number;
  readonly externalVal: number;
  readonly deltaBps: number;
  readonly inBand: boolean;
}

interface SkippedRow {
  readonly dateLabel: string;
  readonly reason: "noCheckpoint" | "invalidValue";
}

/** Plain "—" for values the backend did not report (never an "unpriced" pill, never 0.00). */
function NotReported() {
  const { t } = usePreferences();
  return (
    <span className="type-body-sm text-ink-3">
      <span aria-hidden="true">—</span>
      <span className="sr-only">{t("history.lots.notReported")}</span>
    </span>
  );
}

export function HistoricalAnalyticsView({
  initialRange,
}: {
  readonly initialRange: { readonly fromDate: string; readonly toDate: string };
}) {
  const { locale, t } = usePreferences();
  const formId = useId();
  const plot = usePlotWidth(720);
  const addressErrorId = `${formId}-address-error`;
  const dateHintId = `${formId}-date-hint`;
  const fromErrorId = `${formId}-from-error`;
  const toErrorId = `${formId}-to-error`;
  const specificIdHintId = `${formId}-specific-id-hint`;
  const staleNoticeId = `${formId}-stale-notice`;
  const pendingNoticeId = `${formId}-pending-notice`;
  const responseMismatchId = `${formId}-response-mismatch`;

  const [address, setAddress] = useState("");
  const [chain, setChain] = useState("Base");
  const [fromDate, setFromDate] = useState(initialRange.fromDate);
  const [toDate, setToDate] = useState(initialRange.toDate);
  const [costBasis, setCostBasis] = useState<CostBasisMethod>("fifo");
  const [addressTouched, setAddressTouched] = useState(false);
  const focusEditedQuery = useRef(false);
  const [windowTouched, setWindowTouched] = useState(false);

  const requestGeneration = useRef(0);
  const [pending, setPending] = useState<HistoryQuery | null>(null);
  const [completed, setCompleted] = useState<{
    query: HistoryQuery;
    response: Extract<HistoryResult, { ok: true }>;
  } | null>(null);
  const [failure, setFailure] = useState<{
    query: HistoryQuery;
    response: Extract<HistoryResult, { ok: false }>;
  } | null>(null);
  const [editingQuery, setEditingQuery] = useState(true);

  const [curveMode, setCurveMode] = useState<"value" | "twr">("value");
  const [attributionMode, setAttributionMode] = useState<"bridge" | "periods">("bridge");
  const [bottomTab, setBottomTab] = useState<"lots" | "reconcile">("lots");
  const [pointerIdx, setPointerIdx] = useState<number | null>(null);
  const [keyboardIdx, setKeyboardIdx] = useState<number | null>(null);
  const [pinnedIdx, setPinnedIdx] = useState<number>(0);
  const pinnedCardRef = useRef<HTMLElement>(null);

  const [toleranceBps, setToleranceBps] = useState(25);
  const [externalCsvText, setExternalCsvText] = useState("date,nav_usdc\n");
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  const trimmedAddress = address.trim();
  const addressValid = ADDRESS_RE.test(trimmedAddress);
  const showAddressError = addressTouched && !addressValid;
  const fromUnix = historyDateUnix(fromDate, "start");
  const toUnix = historyDateUnix(toDate, "end");
  const reversedWindow = fromUnix !== null && toUnix !== null && fromUnix > toUnix;
  const fromError = windowTouched && fromUnix === null;
  const toError = windowTouched && (toUnix === null || reversedWindow);
  const loading = pending !== null;

  const pinCheckpoint = useCallback((index: number) => {
    setPinnedIdx(index);
    setPointerIdx(null);
    setKeyboardIdx(null);
  }, []);

  const runQuery = useCallback(async (params: HistoryQuery) => {
    const generation = ++requestGeneration.current;
    setPending(params);
    setFailure(null);
    setExportNotice(null);
    const res = await analyzeWalletHistory(params);
    if (requestGeneration.current !== generation) return;

    setPending(null);
    if (res.ok) {
      setCompleted({ query: params, response: res });
      setEditingQuery(false);
      pinCheckpoint(Math.max(0, res.data.payload.checkpoints.length - 1));
    } else {
      setFailure({ query: params, response: res });
    }
  }, [pinCheckpoint]);

  // Query fires strictly on form submission so a live mount has 0 unprompted network errors.
  const handleRunAnalysis = useCallback(
    async (ev: React.FormEvent) => {
      ev.preventDefault();
      setAddressTouched(true);
      setWindowTouched(true);
      if (!ADDRESS_RE.test(address.trim())) {
        document.getElementById("history-address")?.focus();
        return;
      }
      if (fromUnix === null || toUnix === null || reversedWindow) {
        document.getElementById(fromUnix === null ? "history-from" : "history-to")?.focus();
        return;
      }
      await runQuery({
        address: address.trim(),
        chain,
        fromDate,
        toDate,
        costBasisMethod: costBasis,
      });
    },
    [address, chain, fromDate, toDate, fromUnix, toUnix, reversedWindow, costBasis, runQuery],
  );

  const payload = completed?.response.data.payload ?? null;
  const scope = completed?.response.data.scope;
  const submitted = completed?.query;
  const isDemo = completed?.response.source === "demo";

  // Form drift vs the query that produced the loaded results → stale, downloads locked.
  const isStale = Boolean(
    submitted &&
      (trimmedAddress.toLowerCase() !== submitted.address.toLowerCase() ||
        chain !== submitted.chain ||
        fromDate !== submitted.fromDate ||
        toDate !== submitted.toDate ||
        costBasis !== submitted.costBasisMethod),
  );
  const addressMismatch = Boolean(scope && submitted &&
    (scope.walletAddress.toLowerCase() !== submitted.address.toLowerCase() ||
      scope.exportAddress.toLowerCase() !== submitted.address.toLowerCase()));
  const chainMismatch = Boolean(scope && submitted && scope.chain !== submitted.chain);
  const methodMismatch = Boolean(
    scope && submitted && scope.costBasisMethod !== submitted.costBasisMethod,
  );
  const requestedFrom = submitted ? historyDateUnix(submitted.fromDate, "start") : null;
  const requestedTo = submitted ? historyDateUnix(submitted.toDate, "end") : null;
  const windowMismatch = Boolean(
    scope && (scope.fromUnixSecs !== requestedFrom || scope.toUnixSecs !== requestedTo ||
      scope.fromUnixSecs === null || scope.toUnixSecs === null),
  );
  const responseMismatch = addressMismatch || chainMismatch || methodMismatch || windowMismatch;
  const exportDisabled = loading || Boolean(failure) || isStale || responseMismatch;
  const exportDescription = loading || failure ? pendingNoticeId
    : responseMismatch ? responseMismatchId : isStale ? staleNoticeId : undefined;
  const returnedMethod = COST_BASIS_OPTIONS.find((option) => option === scope?.costBasisMethod);
  const methodLabel = returnedMethod ? t(COST_BASIS_KEYS[returnedMethod]) : "—";

  const handleDownloadCsv = useCallback(() => {
    if (!payload || exportDisabled) return;
    const csv = buildCsv(payload);
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `hpm-reconcile-${(payload.address || "wallet").slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    setExportNotice(t("history.exportedCsv"));
  }, [payload, exportDisabled, t]);

  const handleDownloadJson = useCallback(() => {
    if (!payload || exportDisabled) return;
    const json = payload.reconciliationJson ?? JSON.stringify(payload, null, 2);
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `hpm-reconcile-${(payload.address || "wallet").slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    setExportNotice(t("history.exportedJson"));
  }, [payload, exportDisabled, t]);

  // Segmented SVG paths that strictly break across unpriced checkpoints — ZERO interpolation.
  const chartGeometry = useMemo(() => {
    const pts = payload?.checkpoints ?? [];
    const width = plot.width;
    const height = Math.round(Math.max(244, Math.min(324, width * 0.36)));
    const chartTop = 26;
    const chartBottom = height - 48;
    const padL = 56;
    const padR = 20;
    const plotW = width - padL - padR;
    const barInset = 10;
    const innerW = Math.max(1, plotW - barInset * 2);

    const valuedNums: number[] = [];
    for (const c of pts) {
      if (curveMode === "value") {
        if (c.onchainMarkBase !== null) valuedNums.push(c.onchainMarkBase);
        if (c.swapRealizableBase !== null) valuedNums.push(c.swapRealizableBase);
      } else if (c.twrIndex !== null) {
        valuedNums.push(c.twrIndex);
      }
    }
    // Clean rounded Y ticks (e.g. 50k / 65k / 80k or 40k / 60k / 80k) that strictly bound the data.
    const rawMin = valuedNums.length > 0 ? Math.min(...valuedNums) : 0;
    const rawMax = valuedNums.length > 0 ? Math.max(...valuedNums) : 100;
    let minVal = rawMin * 0.985;
    let maxVal = rawMax * 1.015;
    if (curveMode === "value" && valuedNums.length > 0) {
      const unit = rawMax >= 10_000 ? 5_000 : rawMax >= 1_000 ? 500 : 50;
      const snappedLo = Math.floor(rawMin / unit) * unit;
      let snappedHi = Math.ceil(rawMax / unit) * unit;
      if (snappedHi <= snappedLo) snappedHi = snappedLo + unit * 2;
      // Ensure midpoint (snappedLo + snappedHi) / 2 lands cleanly on `unit` so all 3 ticks are exact integers.
      if (((snappedHi - snappedLo) / unit) % 2 !== 0) {
        snappedHi += unit;
      }
      minVal = snappedLo;
      maxVal = snappedHi;
    }
    const span = Math.max(1, maxVal - minVal);
    const yTicks = [minVal, (minVal + maxVal) / 2, maxVal];

    // x is proportional to each checkpoint's real timestamp (never its array index), so uneven
    // checkpoint spacing and the unpriced gap land on their true dates.
    const firstTs = pts[0]?.timestampUnixSecs ?? 0;
    const lastTs = pts[pts.length - 1]?.timestampUnixSecs ?? firstTs;
    const tsSpan = lastTs - firstTs;
    const xFor = (i: number) => {
      if (pts.length <= 1) return padL + plotW / 2;
      const ts = pts[i]?.timestampUnixSecs;
      if (tsSpan > 0 && ts !== undefined && ts > 0) {
        return padL + barInset + ((ts - firstTs) / tsSpan) * innerW;
      }
      return padL + barInset + (i / (pts.length - 1)) * innerW;
    };
    /** Bar width that never overlaps a neighbour on the timestamp axis (1.5 units of air). */
    const barWidthAt = (i: number, maxW: number) => {
      const x = xFor(i);
      const prevGap = i > 0 ? x - xFor(i - 1) : Number.POSITIVE_INFINITY;
      const nextGap = i < pts.length - 1 ? xFor(i + 1) - x : Number.POSITIVE_INFINITY;
      const room = Math.min(prevGap, nextGap) - 1.5;
      return Math.max(2.5, Math.min(maxW, Number.isFinite(room) ? room : maxW));
    };
    const yForVal = (v: number) => chartBottom - ((v - minVal) / span) * (chartBottom - chartTop);
    const maxBps = Math.max(80, ...pts.map((c) => c.exitGapBps ?? 0));
    const yForBps = (bps: number) => 64 - (Math.min(maxBps, bps) / maxBps) * 46;

    const buildSegments = (selector: (c: HistoricalCheckpoint) => number | null) => {
      const segments: { line: string; area: string }[] = [];
      let points: { x: number; y: number }[] = [];
      const finishSegment = () => {
        const first = points[0];
        const last = points.at(-1);
        if (points.length > 1 && first && last) {
          const line = points.map(({ x, y }, index) => `${index === 0 ? "M" : "L"} ${x} ${y}`).join(" ");
          segments.push({ line, area: `${line} L ${last.x} ${chartBottom} L ${first.x} ${chartBottom} Z` });
        }
        points = [];
      };

      pts.forEach((checkpoint, index) => {
        const value = selector(checkpoint);
        if (value === null) {
          finishSegment();
        } else {
          points.push({ x: xFor(index), y: yForVal(value) });
        }
      });
      finishSegment();
      return segments;
    };

    const markSegments = curveMode === "value" ? buildSegments((c) => c.onchainMarkBase) : [];
    const exitSegments =
      curveMode === "value"
        ? buildSegments((c) => c.swapRealizableBase)
        : buildSegments((c) => c.twrIndex);

    // Widen unpriced-label collision guard (95 SVG units) so dated break labels NEVER overlap x-axis ticks.
    const unpricedXs = pts.flatMap((c, i) => (c.completeness === "unpriced" ? [xFor(i)] : []));
    const xTicks: { idx: number; label: string }[] = [];
    if (pts.length === 1) {
      xTicks.push({ idx: 0, label: pts[0]!.dateLabel });
    } else if (pts.length > 1) {
      const midTs = firstTs + tsSpan / 2;
      let mid: number | null = null;
      if (tsSpan > 0) {
        let best = Number.POSITIVE_INFINITY;
        pts.forEach((c, i) => {
          if (i === 0 || i === pts.length - 1) return;
          const d = Math.abs(c.timestampUnixSecs - midTs);
          const nearUnpriced = unpricedXs.some((ux) => Math.abs(ux - xFor(i)) < 95);
          const nearEnds = Math.abs(xFor(i) - xFor(0)) < 75 || Math.abs(xFor(pts.length - 1) - xFor(i)) < 75;
          if (d < best && c.completeness !== "unpriced" && !nearUnpriced && !nearEnds) {
            best = d;
            mid = i;
          }
        });
      }
      const indices = Array.from(
        new Set(mid !== null ? [0, mid, pts.length - 1] : [0, pts.length - 1]),
      );
      for (const i of indices) {
        xTicks.push({ idx: i, label: pts[i]!.dateLabel });
      }
    }

    // External deposit / withdrawal markers on the Value chart
    const cashflowMarkers =
      curveMode === "value"
        ? pts.flatMap((c, idx) => {
            if (Math.abs(c.externalCashflowBase) < 0.01) return [];
            const val = c.swapRealizableBase ?? c.onchainMarkBase;
            if (val === null) return [];
            const cx = xFor(idx);
            const cy = yForVal(val);
            const isDeposit = c.externalCashflowBase > 0;
            const absVal = Math.abs(c.externalCashflowBase);
            const compactAmt =
              absVal >= 1_000
                ? `${Number.isInteger(absVal / 1_000) ? absVal / 1_000 : (absVal / 1_000).toFixed(1)}k`
                : absVal.toFixed(0);
            const label = `${isDeposit ? "+" : UNICODE_MINUS}${compactAmt}`;
            return [{ idx, cx, cy, isDeposit, label, dateLabel: c.dateLabel }];
          })
        : [];

    // Checkpoints before the requested From date are shaded and labeled (never silently mixed in).
    const firstInWindow = requestedFrom !== null
      ? pts.findIndex((c) => c.timestampUnixSecs >= requestedFrom)
      : 0;
    const outsideUntilX =
      firstInWindow > 0 ? (xFor(firstInWindow - 1) + xFor(firstInWindow)) / 2 : null;

    return {
      width,
      height,
      chartTop,
      chartBottom,
      padL,
      padR,
      minVal,
      maxVal,
      yTicks,
      maxBps,
      xFor,
      barWidthAt,
      yForVal,
      yForBps,
      markSegments,
      exitSegments,
      xTicks,
      cashflowMarkers,
      outsideUntilX,
    };
  }, [payload, curveMode, requestedFrom, plot.width]);

  // FINAL cumulative attribution (series fields are cumulative to each checkpoint — never summed).
  const attribution = useMemo(() => {
    if (!payload) return null;
    const pts = payload.checkpoints;
    const finalCp =
      [...pts].reverse().find((c) => c.completeness !== "unpriced") ?? pts[pts.length - 1] ?? null;
    const nativeYield = finalCp?.nativeYieldBase ?? 0;
    const swapFees = finalCp?.swapFeesBase ?? 0;
    const incentives = finalCp?.incentivesBase ?? 0;
    const protocolFees = finalCp?.protocolFeesBase ?? 0;
    const gasFees = finalCp?.gasFeesBase ?? 0;
    const borrowInterest = finalCp?.borrowInterestBase ?? null;
    const itemized =
      nativeYield + swapFees + incentives + protocolFees + gasFees + (borrowInterest ?? 0);
    // Unknown summary figures stay unknown: no residual or close check is fabricated from 0.
    const { totalPnlBase: pnl, endNavBase, startNavBase, netContributionsBase } = payload.summary;
    const residual = pnl !== null ? pnl - itemized : null;
    const navMath =
      endNavBase !== null && startNavBase !== null && netContributionsBase !== null
        ? endNavBase - startNavBase - netContributionsBase
        : null;
    const closes = pnl !== null && navMath !== null && Math.abs(navMath - pnl) <= 0.01;
    return {
      asOf: finalCp?.dateLabel ?? "—",
      nativeYield,
      swapFees,
      incentives,
      protocolFees,
      gasFees,
      borrowInterest,
      residual,
      pnl,
      navMath,
      closes,
    };
  }, [payload]);

  // Per-period increments derived from consecutive cumulative checkpoints.
  const periodBars = useMemo(() => {
    const pts = payload?.checkpoints ?? [];
    const rows = pts.map((c, idx) => {
      const prev = idx > 0 ? pts[idx - 1] : undefined;
      if (!prev) return null;
      const dYield = c.nativeYieldBase - prev.nativeYieldBase;
      const dSwap = c.swapFeesBase - prev.swapFeesBase;
      const dInc = c.incentivesBase - prev.incentivesBase;
      const dCost =
        c.protocolFeesBase -
        prev.protocolFeesBase +
        (c.gasFeesBase - prev.gasFeesBase) +
        ((c.borrowInterestBase ?? 0) - (prev.borrowInterestBase ?? 0));
      return { idx, unpriced: c.completeness === "unpriced", dYield, dSwap, dInc, dCost };
    });
    const valid = rows.filter((r): r is NonNullable<typeof r> => r !== null);
    const scale = Math.max(
      1,
      ...valid.map((r) => Math.max(0, r.dYield) + Math.max(0, r.dSwap) + Math.max(0, r.dInc)),
      ...valid.map((r) => Math.abs(Math.min(0, r.dCost))),
    );
    return { rows: valid, scale };
  }, [payload]);

  const reconcile = useMemo(() => {
    const rows: ReconcileRow[] = [];
    const skipped: SkippedRow[] = [];
    if (!payload) return { rows, skipped };
    const byDate = new Map<string, number>();
    for (const c of payload.checkpoints) {
      if (c.swapRealizableBase !== null) byDate.set(c.dateLabel, c.swapRealizableBase);
    }
    const lines = externalCsvText.trim().split(/\r?\n/).slice(1);
    for (const line of lines) {
      if (!line.trim()) continue;
      const [rawDate = "", rawVal = ""] = line.split(",");
      const dateLabel = rawDate.trim();
      if (!dateLabel) continue;
      const ext = Number(rawVal.trim());
      if (!rawVal.trim() || !Number.isFinite(ext)) {
        skipped.push({ dateLabel, reason: "invalidValue" });
        continue;
      }
      const hpm = byDate.get(dateLabel);
      if (hpm === undefined) {
        skipped.push({ dateLabel, reason: "noCheckpoint" });
        continue;
      }
      const deltaBps = Math.round(((hpm - ext) / Math.max(1, ext)) * 10000);
      rows.push({
        dateLabel,
        hpmExit: hpm,
        externalVal: ext,
        deltaBps,
        inBand: Math.abs(deltaBps) <= toleranceBps,
      });
    }
    return { rows, skipped };
  }, [externalCsvText, payload, toleranceBps]);

  const inBandCount = reconcile.rows.filter((r) => r.inBand).length;
  const outBandCount = reconcile.rows.length - inBandCount;
  const cursorIdx = keyboardIdx ?? pointerIdx ?? pinnedIdx;
  const activeCheckpoint = payload
    ? (payload.checkpoints[cursorIdx] ?? payload.checkpoints[0] ?? null)
    : null;
  const pinnedCheckpoint = payload
    ? (payload.checkpoints[pinnedIdx] ?? payload.checkpoints[payload.checkpoints.length - 1] ?? null)
    : null;

  const activeSeriesValue = curveMode === "value" ? activeCheckpoint?.swapRealizableBase : activeCheckpoint?.twrIndex;
  const ccy = payload?.baseCurrency ?? "USDC";
  const pnlNeedsFloor = payload?.summary.hasIncompleteCheckpoints === true && !(
    payload.checkpoints[0]?.swapRealizableBase != null &&
    payload.checkpoints.at(-1)?.swapRealizableBase != null
  );
  const money = (n: number, signed = false) =>
    formatDecimalString(n.toFixed(2), { locale, signed });
  const activeSeriesLabel = activeSeriesValue == null
    ? t(activeCheckpoint?.completeness === "unpriced" ? "fin.unpriced" : "history.attr.notReported")
    : curveMode === "value"
      ? `${money(activeSeriesValue)} ${ccy}`
      : `${t("history.twrIndex")} ${money(activeSeriesValue)}`;

  const handleScrubberKeyDown = useCallback(
    (ev: React.KeyboardEvent<HTMLDivElement>) => {
      if (!payload || payload.checkpoints.length === 0) return;
      const last = payload.checkpoints.length - 1;
      const cur = keyboardIdx ?? pinnedIdx;
      if (ev.key === "ArrowLeft" || ev.key === "ArrowDown") {
        ev.preventDefault();
        setKeyboardIdx(Math.max(0, cur - 1));
      } else if (ev.key === "ArrowRight" || ev.key === "ArrowUp") {
        ev.preventDefault();
        setKeyboardIdx(Math.min(last, cur + 1));
      } else if (ev.key === "Home") {
        ev.preventDefault();
        setKeyboardIdx(0);
      } else if (ev.key === "End") {
        ev.preventDefault();
        setKeyboardIdx(last);
      } else if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        pinCheckpoint(cur);
      }
    },
    [payload, keyboardIdx, pinnedIdx, pinCheckpoint],
  );

  const fieldClass = "history-field";

  const attributionSteps: readonly WaterfallStep[] = attribution
    ? [
        {
          id: "yield",
          label: t("history.attr.yield"),
          delta: attribution.nativeYield,
          tone: "gain",
          value: <Amount value={attribution.nativeYield.toFixed(2)} signed className="type-body-sm" />,
        },
        {
          id: "swap-fees",
          label: t("history.attr.swapFees"),
          delta: attribution.swapFees,
          tone: "gain",
          value: <Amount value={attribution.swapFees.toFixed(2)} signed className="type-body-sm" />,
        },
        {
          id: "incentives",
          label: t("history.attr.incentives"),
          delta: attribution.incentives,
          tone: "incentives",
          value: <Amount value={attribution.incentives.toFixed(2)} signed className="type-body-sm" />,
        },
        {
          id: "protocol-fees",
          label: t("history.attr.protocolFees"),
          delta: attribution.protocolFees,
          tone: "cost",
          value: <Amount value={attribution.protocolFees.toFixed(2)} signed className="type-body-sm" />,
        },
        {
          id: "gas",
          label: t("history.attr.gas"),
          delta: attribution.gasFees,
          tone: "cost",
          value: <Amount value={attribution.gasFees.toFixed(2)} signed className="type-body-sm" />,
        },
        {
          id: "borrow",
          label: t("history.attr.borrow"),
          delta: attribution.borrowInterest ?? 0,
          tone: "cost",
          note: attribution.borrowInterest === null ? t("history.attr.notReported") : undefined,
          value:
            attribution.borrowInterest === null ? (
              <NotReported />
            ) : (
              <Amount value={attribution.borrowInterest.toFixed(2)} signed className="type-body-sm" />
            ),
        },
        ...(attribution.residual !== null
          ? [
              {
                id: "residual",
                label: t("history.attr.residual"),
                delta: attribution.residual,
                tone: "residual" as const,
                note: t("history.attr.residualNote"),
                testId: "history-attr-residual",
                value: <Amount value={attribution.residual.toFixed(2)} signed className="type-body-sm" />,
              },
            ]
          : []),
      ]
    : [];

  const loadedScope = payload && (
    <p className="history-loaded-scope type-body-sm text-ink-2" data-ui-number="true">
      <bdi dir="ltr" className="type-hash text-ink" title={payload.address}>
        {payload.address ? truncateAddress(payload.address) : "—"}
      </bdi>
      <span>{payload.chain}</span>
      <bdi dir="ltr" className="history-window-dates" title={
        scope ? formatHistoryWindow(scope.fromUnixSecs, scope.toUnixSecs) : undefined
      }>
        {payload.fromDate} → {payload.toDate}
      </bdi>
      <span>{methodLabel}</span>
    </p>
  );
  const exports = (inHero: boolean) =>
    payload && (
      <div className="history-exports">
        <button
          type="button"
          data-testid="history-export-csv"
          onClick={handleDownloadCsv}
          disabled={exportDisabled}
          aria-describedby={exportDescription}
          className={inHero ? "operate-glass-btn" : "history-quiet-action"}
        >
          {t("history.exportCsv2")}
        </button>
        <button
          type="button"
          data-testid="history-export-json"
          onClick={handleDownloadJson}
          disabled={exportDisabled}
          aria-describedby={exportDescription}
          className={inHero ? "operate-glass-btn" : "history-quiet-action"}
        >
          {t("history.exportJson")}
        </button>
      </div>
    );

  return (
    <div className="history-workbench">
      <header className="operate-hero-band history-header">
        <div className="workbench-content operate-hero-inner history-header-inner">
          <div className="min-w-0">
            <h1 className="type-page-title">{t("history.heading")}</h1>
            {!payload && (
              <p
                className="operate-hero-subtitle type-body"
                data-testid={!failure && !loading ? "history-ready-state" : undefined}
              >
                {t("history.description")}
              </p>
            )}
            {payload && !editingQuery && (
              <div className="mt-2">{loadedScope}</div>
            )}
          </div>
          {payload && !editingQuery && (
            <div
              data-testid="history-query-summary"
              className="operate-glass-tray history-header-tray"
            >
              <button
                type="button"
                data-testid="history-edit-query-btn"
                onClick={() => {
                  focusEditedQuery.current = true;
                  setEditingQuery(true);
                }}
                className="operate-poppy-btn"
              >
                {t("history.editQuery")}
              </button>
              <span aria-hidden="true" className="operate-glass-divider hidden sm:block" />
              {exports(true)}
            </div>
          )}
        </div>
      </header>

      <div className="workbench-content workbench-route-content history-body">
        {isDemo && <DemoModeBanner />}

        {(!payload || editingQuery) && (
          <section className="history-query-editor" aria-label={t("history.runAnalysis")}>
            <form
              id="history-query"
              onSubmit={handleRunAnalysis}
              noValidate
              aria-busy={loading}
              data-testid="history-query-form"
              className="history-query-form"
            >
              <div className="history-query-address history-query-field">
                <label htmlFor="history-address" className="block type-caption font-medium text-ink-2">
                  {t("history.addressLabel")}
                </label>
                <input
                  id="history-address"
                  ref={(element) => {
                    if (element && focusEditedQuery.current) {
                      focusEditedQuery.current = false;
                      element.focus({ preventScroll: true });
                    }
                  }}
                  data-testid="history-address-input"
                  type="text"
                  inputMode="text"
                  autoComplete="off"
                  spellCheck={false}
                  aria-required="true"
                  aria-invalid={showAddressError}
                  aria-describedby={showAddressError ? addressErrorId : undefined}
                  disabled={loading}
                  value={address}
                  onChange={(ev) => setAddress(ev.target.value)}
                  onBlur={() => {
                    if (address.trim()) setAddressTouched(true);
                  }}
                  placeholder={t("history.addressPlaceholder")}
                  className={`${fieldClass} type-hash ${showAddressError ? "border-garnet-ink" : ""}`}
                />
                {showAddressError && (
                  <p id={addressErrorId} className="type-caption text-garnet-ink">
                    {t("history.addressRequired")}
                  </p>
                )}
              </div>

              <div className="history-query-chain history-query-field">
                <label htmlFor="history-chain" className="block type-caption font-medium text-ink-2">
                  {t("history.chainLabel")}
                </label>
                <select
                  id="history-chain"
                  disabled={loading}
                  value={chain}
                  onChange={(ev) => setChain(ev.target.value)}
                  className={`${fieldClass} type-caption font-medium`}
                >
                  <option value="Base">Base</option>
                  <option value="Ethereum Mainnet">Ethereum Mainnet</option>
                  <option value="Optimism">Optimism</option>
                  <option value="Arbitrum One">Arbitrum One</option>
                </select>
              </div>

              <div className="history-query-basis history-query-field">
                <label htmlFor="history-cost-basis" className="block type-caption font-medium text-ink-2">
                  {t("history.costBasisLabel")}
                </label>
                <select
                  id="history-cost-basis"
                  data-testid="history-cost-basis-select"
                  aria-describedby={specificIdHintId}
                  disabled={loading}
                  value={costBasis}
                  onChange={(ev) => setCostBasis(ev.target.value as CostBasisMethod)}
                  className={`${fieldClass} px-2 type-caption font-medium`}
                >
                  {COST_BASIS_OPTIONS.map((m) => (
                    <option key={m} value={m} disabled={m === "specific_id"}>
                      {t(m === "specific_id" ? "history.specificIdUnavailable" : COST_BASIS_KEYS[m])}
                    </option>
                  ))}
                </select>
                <p id={specificIdHintId} className="sr-only">
                  {t("history.specificIdHint")}
                </p>
              </div>

              <div className="history-query-from history-query-field">
                <label htmlFor="history-from" className="block type-caption font-medium text-ink-2">
                  {t("history.fromLabel")}
                </label>
                <input
                  id="history-from"
                  type="date"
                  min="1970-01-01"
                  max="9999-12-31"
                  required
                  disabled={loading}
                  aria-invalid={fromError}
                  aria-describedby={fromError ? `${dateHintId} ${fromErrorId}` : dateHintId}
                  value={fromDate}
                  onChange={(ev) => setFromDate(ev.target.value)}
                  className={`${fieldClass} type-hash`}
                />
                {fromError && (
                  <p id={fromErrorId} className="type-caption text-garnet-ink">
                    {t("history.invalidDate")}
                  </p>
                )}
              </div>

              <div className="history-query-to history-query-field">
                <label htmlFor="history-to" className="block type-caption font-medium text-ink-2">
                  {t("history.toLabel")}
                </label>
                <input
                  id="history-to"
                  type="date"
                  min="1970-01-01"
                  max="9999-12-31"
                  required
                  disabled={loading}
                  aria-invalid={toError}
                  aria-describedby={toError ? `${dateHintId} ${toErrorId}` : dateHintId}
                  value={toDate}
                  onChange={(ev) => setToDate(ev.target.value)}
                  className={`${fieldClass} type-hash`}
                />
                {toError && (
                  <p id={toErrorId} className="type-caption text-garnet-ink">
                    {t(toUnix === null ? "history.invalidDate" : "history.reversedWindow")}
                  </p>
                )}
              </div>

              <div className="history-query-footer">
                <p id={dateHintId} className="type-caption text-ink-2">{t("history.dateHint")}</p>
                <div className="ms-auto flex items-center gap-2">
                  {payload && !isStale && !loading && (
                    <button
                      type="button"
                      onClick={() => setEditingQuery(false)}
                      className="history-quiet-action"
                    >
                      {t("history.collapseQuery")}
                    </button>
                  )}
                  <button
                    type="submit"
                    data-testid="history-run-btn"
                    data-variant="primary"
                    disabled={loading}
                    className="history-submit"
                  >
                    {loading ? t("history.reconstructing") : t("history.runAnalysis")}
                  </button>
                </div>
              </div>
            </form>
          </section>
        )}

      {failure && (
        <section className="history-query-failure" data-testid="backend-offline-state">
          <div role="status" className="min-w-0">
            <h2 className="type-body-medium">
              {failure.response.offline ? t("history.offlineTitle") : failure.response.title}
            </h2>
            <p className="type-body-sm text-ink-2 [overflow-wrap:anywhere]">
              {failure.response.offline ? t("history.offlineDetail") : failure.response.detail}
            </p>
          </div>
          <button
            type="button"
            data-testid="retry-backend-btn"
            className="history-quiet-action history-edit-action"
            onClick={() => {
              setAddress(failure.query.address);
              setChain(failure.query.chain);
              setFromDate(failure.query.fromDate);
              setToDate(failure.query.toDate);
              setCostBasis(failure.query.costBasisMethod);
              setEditingQuery(true);
              void runQuery(failure.query);
            }}
          >
            {t("history.retryQuery")}
          </button>
        </section>
      )}

      {exportNotice && (
        <p role="status" className="type-caption text-lagoon-ink">
          {exportNotice}
        </p>
      )}

      {payload && attribution && (
        <>
          {/* Honesty & drift notices (provenance already lives in the compact summary bar when collapsed) */}
          {(editingQuery || exportDisabled) && (
            <div className="space-y-2" data-testid="history-provenance">
              {editingQuery && <div className="history-query-scope">{loadedScope}{exports(false)}</div>}

              {(loading || failure) && (
                <p
                  id={pendingNoticeId}
                  role="status"
                  className="type-caption text-ink-2"
                  data-testid="history-retained-result"
                >
                  {t(loading ? "history.pendingShowingPrevious" : "history.failedShowingPrevious")}
                </p>
              )}

              {isStale && (
                <p
                  id={staleNoticeId}
                  role="status"
                  data-testid="history-stale-notice"
                  className="flex flex-wrap items-center gap-2 rounded-lg border border-saffron-ink bg-saffron-wash px-3 py-2 type-caption text-ink"
                >
                  <StatusGlyph state="caution" size={14} decorative />
                  <span className="font-medium">{t("history.staleNotice")}</span>
                  <span className="text-ink-2">{t("history.staleDownloads")}</span>
                </p>
              )}

              {responseMismatch && submitted && scope && (
                <ul
                  id={responseMismatchId}
                  className="space-y-1 type-caption text-saffron-ink"
                  data-testid="history-response-mismatch"
                >
                  <li className="font-medium">{t("history.mismatchDownloads")}</li>
                  {addressMismatch && (
                    <li className="flex items-start gap-1.5">
                      <StatusGlyph state="caution" size={14} decorative className="mt-0.5" />
                      <span>{t("history.addressMismatch")}</span>
                    </li>
                  )}
                  {chainMismatch && (
                    <li className="flex items-start gap-1.5">
                      <StatusGlyph state="caution" size={14} decorative className="mt-0.5" />
                      <span>{t("history.chainMismatch")} {payload.chain} ≠ {submitted.chain}</span>
                    </li>
                  )}
                  {methodMismatch && (
                    <li className="flex items-start gap-1.5">
                      <StatusGlyph state="caution" size={14} decorative className="mt-0.5" />
                      <span>
                        {t("history.methodMismatch")} {methodLabel} ≠{" "}
                        {t(COST_BASIS_KEYS[submitted.costBasisMethod])}
                      </span>
                    </li>
                  )}
                  {windowMismatch && (
                    <li className="flex items-start gap-1.5">
                      <StatusGlyph state="caution" size={14} decorative className="mt-0.5" />
                      <div className="min-w-0">
                        <p>{t("history.windowMismatch")}</p>
                        <p className="break-words">
                          {t("history.windowReturned")}{" "}
                          <bdi dir="ltr" className="type-hash">{formatHistoryWindow(scope.fromUnixSecs, scope.toUnixSecs)}</bdi>
                        </p>
                        <p className="break-words">
                          {t("history.windowRequested")}{" "}
                          <bdi dir="ltr" className="type-hash">{formatHistoryWindow(requestedFrom, requestedTo)}</bdi>
                        </p>
                      </div>
                    </li>
                  )}
                </ul>
              )}
            </div>
          )}

          {/* The timestamp scale stays common to the equity curve and the exit gap strip. */}
          {payload.checkpoints.length > 0 && activeCheckpoint && pinnedCheckpoint && (
            <section aria-labelledby="history-chart-title" className="history-timeline">
              <figure className="history-timeline-figure">
                <div className="history-timeline-heading">
                  <div>
                    <h2 id="history-chart-title" className="history-section-title">
                      {t("history.timelineHeading")}
                    </h2>
                    <p className="type-caption text-ink-2" data-ui-number="true">
                      {formatInteger(payload.backfillCompleted, locale)} / {formatInteger(payload.backfillTotal, locale)} {t("history.checkpointsLabel")}
                    </p>
                  </div>

                  <QuietToggleGroup
                    label={t("history.chartModeLabel")}
                    value={curveMode}
                    onChange={setCurveMode}
                    options={[
                      { value: "value", label: `${t("history.valueMode")} (${ccy})`, testId: "history-mode-value" },
                      { value: "twr", label: t("history.modeTwr"), testId: "history-mode-twr" },
                    ]}
                  />
                </div>

                <div className="history-chart-legend type-caption text-ink-2">
                  {curveMode === "value" && (
                    <span className="inline-flex items-center gap-1.5">
                      <span aria-hidden="true" className="inline-block w-4 border-t-2 border-dashed border-ink-2" />
                      <span>{t("review.accountingMark")}</span>
                    </span>
                  )}
                  <span className="inline-flex items-center gap-1.5">
                    <span aria-hidden="true" className="inline-block w-4 border-t-2 border-lagoon-ink" />
                    <span>{t(curveMode === "value" ? "review.realizableExit" : "history.modeTwr")}</span>
                  </span>
                  {curveMode === "value" && chartGeometry.cashflowMarkers.length > 0 && (
                    <span className="inline-flex items-center gap-1.5">
                      <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
                        <polygon points="5,1 9,8 1,8" fill="var(--glacier)" />
                      </svg>
                      <span>{t("history.cashflowLegend")}</span>
                    </span>
                  )}
                </div>

                <div className="history-plot-stack">
                  <div ref={plot.ref} className="min-w-0">
                  <svg
                    viewBox={`0 0 ${chartGeometry.width} ${chartGeometry.height}`}
                    className="history-equity-plot w-full h-auto block"
                    data-testid="history-nav-svg"
                    role="img"
                    aria-label={t(curveMode === "twr" ? "history.chartTwrAria" : "history.chartAria")}
                  >
                  {/* Checkpoints before the requested window: shaded + labeled */}
                  {chartGeometry.outsideUntilX !== null && (
                    <g aria-hidden="true">
                      <rect
                        x={chartGeometry.padL}
                        y="18"
                        width={Math.max(0, chartGeometry.outsideUntilX - chartGeometry.padL)}
                        height={chartGeometry.chartBottom - 18}
                        fill="var(--well)"
                        fillOpacity="0.8"
                      />
                      <text
                        x={chartGeometry.padL + 4}
                        y="30"
                        fill="var(--ink-2)"
                        fontSize="11"
                      >
                        {t("history.outsideWindow")}
                      </text>
                    </g>
                  )}

                  {/* Clean rounded Y ticks */}
                  {chartGeometry.yTicks.map((val, tIdx) => {
                    const y = chartGeometry.yForVal(val);
                    return (
                      <g key={`${tIdx}-${val}`}>
                        <line
                          x1={chartGeometry.padL}
                          y1={y}
                          x2={chartGeometry.width - chartGeometry.padR}
                          y2={y}
                          stroke="var(--rule)"
                        />
                        <text
                          x={chartGeometry.padL - 8}
                          y={y + 4}
                          textAnchor="end"
                          fill="var(--ink-3)"
                          fontSize="11"
                          fontFamily="var(--font-mono)"
                        >
                          {curveMode === "value"
                            ? val >= 1000
                              ? `${Math.round(val / 1000)}k`
                              : val.toFixed(0)
                            : val.toFixed(1)}
                        </text>
                      </g>
                    );
                  })}

                  {chartGeometry.xTicks.map((tick) => {
                    const tx = chartGeometry.xFor(tick.idx);
                    return (
                      <text
                        key={tick.idx}
                        x={tx}
                        y={chartGeometry.height - 8}
                        textAnchor={
                          tick.idx === 0
                            ? "start"
                            : tick.idx === payload.checkpoints.length - 1
                              ? "end"
                              : "middle"
                        }
                        fill="var(--ink-3)"
                        fontSize="11"
                        fontFamily="var(--font-mono)"
                      >
                        {tick.label}
                      </text>
                    );
                  })}

                  {/* External deposit / withdrawal event markers offset cleanly from vertical dashed guide lines */}
                  {chartGeometry.cashflowMarkers.map((m) => {
                    const labelY = m.isDeposit
                      ? Math.max(14, m.cy - 10)
                      : Math.min(chartGeometry.chartBottom - 8, m.cy + 16);
                    const triY = m.isDeposit ? Math.max(20, m.cy - 6) : Math.min(chartGeometry.chartBottom - 16, m.cy + 8);
                    const nearRightEdge = m.cx > chartGeometry.width - chartGeometry.padR - 54;
                    const labelX = nearRightEdge ? m.cx - 8 : m.cx + 8;
                    const labelAnchor = nearRightEdge ? "end" : "start";
                    return (
                      <g key={`cf-${m.idx}`} data-testid={`history-cashflow-marker-${m.idx}`}>
                        <line
                          x1={m.cx}
                          y1="20"
                          x2={m.cx}
                          y2="168"
                          stroke={m.isDeposit ? "var(--glacier)" : "var(--ember-ink)"}
                          strokeWidth="1"
                          strokeDasharray="2 3"
                          strokeOpacity="0.65"
                        />
                        <polygon
                          points={
                            m.isDeposit
                              ? `${m.cx},${triY - 4} ${m.cx + 4},${triY + 3} ${m.cx - 4},${triY + 3}`
                              : `${m.cx},${triY + 4} ${m.cx + 4},${triY - 3} ${m.cx - 4},${triY - 3}`
                          }
                          fill={m.isDeposit ? "var(--glacier)" : "var(--ember-ink)"}
                        />
                        <text
                          x={labelX}
                          y={labelY}
                          textAnchor={labelAnchor}
                          fill={m.isDeposit ? "var(--glacier)" : "var(--ember-ink)"}
                          stroke="var(--paper)"
                          strokeWidth="4"
                          strokeLinejoin="round"
                          paintOrder="stroke"
                          fontSize="10.5"
                          fontWeight="500"
                          fontFamily="var(--font-mono)"
                        >
                          {m.label}
                        </text>
                      </g>
                    );
                  })}

                  {chartGeometry.exitSegments.map(({ area }, idx) => (
                    <path key={`area-${idx}`} d={area} className="viz-timeline-area" />
                  ))}
                  {chartGeometry.markSegments.map(({ line }, idx) => (
                    <path
                      key={`m-${idx}`}
                      d={line}
                      fill="none"
                      className="viz-timeline-mark"
                      strokeWidth="1.5"
                      strokeDasharray="4 4"
                      vectorEffect="non-scaling-stroke"
                    />
                  ))}
                  {chartGeometry.exitSegments.map(({ line }, idx) => (
                    <path
                      key={`e-${idx}`}
                      d={line}
                      fill="none"
                      className="viz-timeline-line"
                      vectorEffect="non-scaling-stroke"
                    />
                  ))}

                  {payload.checkpoints.map((c, idx) => {
                    const cx = chartGeometry.xFor(idx);
                    const val = curveMode === "value" ? c.swapRealizableBase : c.twrIndex;
                    const isPinned = idx === pinnedIdx;
                    const isCursor = idx === cursorIdx;
                    const hitStart = idx === 0 ? chartGeometry.padL - 8 : (chartGeometry.xFor(idx - 1) + cx) / 2;
                    const hitEnd = idx === payload.checkpoints.length - 1
                      ? chartGeometry.width - chartGeometry.padR + 8
                      : (cx + chartGeometry.xFor(idx + 1)) / 2;
                    const clampedLabelX = Math.max(
                      chartGeometry.padL + 68,
                      Math.min(chartGeometry.width - chartGeometry.padR - 68, cx),
                    );
                    return (
                      <g
                        key={`${c.timestampUnixSecs}-${idx}`}
                        className="viz-timeline-hit"
                        onMouseEnter={() => setPointerIdx(idx)}
                        onMouseLeave={() => setPointerIdx(null)}
                        onClick={() => pinCheckpoint(idx)}
                      >
                        <rect x={hitStart} y="16" width={Math.max(0, hitEnd - hitStart)} height={chartGeometry.chartBottom - 4} fill="transparent" />
                        {(isPinned || isCursor) && (
                          <line
                            x1={cx}
                            y1={chartGeometry.chartTop - 10}
                            x2={cx}
                            y2={chartGeometry.chartBottom}
                            stroke="var(--glacier)"
                            strokeWidth={isPinned ? "1.25" : "1"}
                            strokeDasharray={isPinned ? undefined : "3 3"}
                            pointerEvents="none"
                          />
                        )}
                        {val === null ? (
                          <g pointerEvents="none">
                            <rect x={cx - 8} y={chartGeometry.chartTop - 10} width="16" height={chartGeometry.chartBottom - chartGeometry.chartTop + 10} fill="var(--well)" fillOpacity="0.5" />
                            <circle cx={cx} cy={chartGeometry.chartBottom} r="4.5" fill="var(--paper)" stroke={isCursor || isPinned ? "var(--glacier)" : "var(--ink-2)"} strokeWidth="1.5" />
                            <text x={clampedLabelX} y={chartGeometry.chartBottom + 22} textAnchor="middle" fill="var(--ink-2)" fontSize="11">
                              <tspan fontFamily="var(--font-mono)">{c.dateLabel}</tspan>
                              {` · ${t(c.completeness === "unpriced" ? "fin.unpriced" : "history.unavailablePoint")}`}
                            </text>
                          </g>
                        ) : (
                            <circle
                              cx={cx}
                              cy={chartGeometry.yForVal(val)}
                              r={isPinned ? 4.5 : isCursor ? 3.5 : 2.25}
                              fill={isPinned || isCursor ? "var(--glacier)" : "var(--lagoon-ink)"}
                              stroke={isPinned ? "var(--paper)" : "none"}
                              strokeWidth={isPinned ? 1.5 : 0}
                              pointerEvents="none"
                            />
                        )}
                      </g>
                    );
                  })}
                </svg>

                {/* Aligned exit gap strip (bps) */}
                <div className="history-gap-plot">
                  <p className="type-caption font-medium text-ink-2">{t("history.exitGapStrip")}</p>
                  <svg
                    viewBox={`0 0 ${chartGeometry.width} 76`}
                    className="w-full h-auto block"
                    data-testid="history-gap-strip-svg"
                    role="img"
                    aria-label={t("history.gapStripAria")}
                  >
                    <SvgPatternsDefs idPrefix="eg" />
                    <line
                      x1={chartGeometry.padL}
                      y1="64"
                      x2={chartGeometry.width - chartGeometry.padR}
                      y2="64"
                      stroke="var(--line-control)"
                    />
                    <text x={chartGeometry.padL - 8} y="67" textAnchor="end" fill="var(--ink-3)" fontSize="11" fontFamily="var(--font-mono)">
                      0
                    </text>
                    <text x={chartGeometry.padL - 8} y="22" textAnchor="end" fill="var(--ink-3)" fontSize="11" fontFamily="var(--font-mono)">
                      {chartGeometry.maxBps} bps
                    </text>
                    <line
                      x1={chartGeometry.xFor(pinnedIdx)}
                      x2={chartGeometry.xFor(pinnedIdx)}
                      y1="8"
                      y2="64"
                      stroke="var(--glacier)"
                      opacity=".7"
                      pointerEvents="none"
                    />
                    {payload.checkpoints.map((c, idx) => {
                      const cx = chartGeometry.xFor(idx);
                      if (c.exitGapBps === null) return null;
                      const topY = chartGeometry.yForBps(c.exitGapBps);
                      const h = Math.max(2, 64 - topY);
                      const gapW = chartGeometry.barWidthAt(idx, 10);
                      return (
                        <rect
                          key={`gap-${c.timestampUnixSecs}-${idx}`}
                          x={cx - gapW / 2}
                          y={topY}
                          width={gapW}
                          height={h}
                          rx="1.5"
                          fill={idx === pinnedIdx ? "var(--glacier)" : "url(#eg-gap)"}
                          stroke="var(--ink-2)"
                          strokeWidth="0.75"
                          onClick={() => pinCheckpoint(idx)}
                          className="cursor-pointer"
                        />
                      );
                    })}
                  </svg>
                </div>
                </div>
                </div>
                {/* Keyboard-focusable checkpoint selector (Left/Right arrows + Enter updates inspector) */}
                <div className="history-checkpoint-control">
                  <div
                    role="slider"
                    tabIndex={0}
                    data-testid="history-checkpoint-selector"
                    aria-label={t("history.checkpointSelector")}
                    aria-valuemin={1}
                    aria-valuemax={payload.checkpoints.length}
                    aria-valuenow={cursorIdx + 1}
                    aria-valuetext={`${activeCheckpoint.dateLabel} · ${activeSeriesLabel}`}
                    aria-describedby="history-scrubber-instructions"
                    onFocus={() => {
                      setPointerIdx(null);
                      setKeyboardIdx(pinnedIdx);
                    }}
                    onBlur={() => setKeyboardIdx(null)}
                    onKeyDown={handleScrubberKeyDown}
                    className="history-scrubber"
                  >
                    <span className="history-cursor-date type-hash" data-ui-number="true">{activeCheckpoint.dateLabel}</span>
                    <span className="history-cursor-value">{activeSeriesLabel}</span>
                    <span className="history-cursor-index type-hash" data-ui-number="true">
                      {cursorIdx + 1} / {payload.checkpoints.length}
                    </span>
                    {cursorIdx !== pinnedIdx && <span className="history-cursor-preview">{t("history.preview")}</span>}
                  </div>
                  <div className="history-checkpoint-arrows">
                    <button
                      type="button"
                      data-testid="history-checkpoint-prev"
                      aria-label={t("history.checkpointPrev")}
                      disabled={pinnedIdx <= 0}
                      onClick={() => pinCheckpoint(Math.max(0, pinnedIdx - 1))}
                      className="history-arrow"
                    >
                      <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">
                        <path d="m14 5-7 7 7 7" fill="none" stroke="currentColor" strokeWidth="1.5" />
                      </svg>
                    </button>
                    <button
                      type="button"
                      data-testid="history-checkpoint-next"
                      aria-label={t("history.checkpointNext")}
                      disabled={pinnedIdx >= payload.checkpoints.length - 1}
                      onClick={() => pinCheckpoint(Math.min(payload.checkpoints.length - 1, pinnedIdx + 1))}
                      className="history-arrow"
                    >
                      <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">
                        <path d="m10 5 7 7-7 7" fill="none" stroke="currentColor" strokeWidth="1.5" />
                      </svg>
                    </button>
                  </div>
                </div>
                <button
                  type="button"
                  className="history-quiet-action history-pin-details"
                  onClick={() => pinnedCardRef.current?.focus()}
                >
                  {t("history.pinDetails")}
                </button>
                <figcaption className="sr-only" id="history-scrubber-instructions">
                  {t("history.checkpointHint")}
                </figcaption>
              </figure>

              <aside
                ref={pinnedCardRef}
                tabIndex={-1}
                className="history-pinned-record"
                aria-labelledby="history-pinned-title"
                data-testid="history-pinned-card"
              >
                <div className="history-pin-identity">
                  <h3 id="history-pinned-title" className="type-caption">{t("history.pinnedCheckpoint")}</h3>
                  <p className="history-pin-date" data-testid="history-pin-summary">
                    <time dateTime={pinnedCheckpoint.dateLabel === "—" ? undefined : pinnedCheckpoint.dateLabel}>
                      {pinnedCheckpoint.dateLabel}
                    </time>
                  </p>
                  <p className="history-pin-block type-caption" data-ui-number="true">
                    {pinnedCheckpoint.chain} · #{formatInteger(pinnedCheckpoint.blockNumber, locale)}
                  </p>
                  {pinnedCheckpoint.blockHash && <AddressChip address={pinnedCheckpoint.blockHash} />}
                </div>
                <dl className="history-pin-values">
                  <div className="history-pin-exit">
                    <dt>{t("review.realizableExit")}</dt>
                    <dd>
                      <Amount
                        value={pinnedCheckpoint.swapRealizableBase?.toFixed(2) ?? null}
                        denom={ccy}
                        outcome={pinnedCheckpoint.completeness === "unpriced" ? "unpriced" : "valued"}
                      />
                    </dd>
                  </div>
                  <div>
                    <dt>{t("review.accountingMark")}</dt>
                    <dd>
                      <Amount
                        value={pinnedCheckpoint.onchainMarkBase?.toFixed(2) ?? null}
                        denom={ccy}
                        outcome={pinnedCheckpoint.completeness === "unpriced" ? "unpriced" : "valued"}
                      />
                    </dd>
                  </div>
                  <div>
                    <dt>{t("review.inefficiencyGap")}</dt>
                    <dd data-ui-number="true">
                      {pinnedCheckpoint.exitGapBps !== null
                        ? formatBps(pinnedCheckpoint.exitGapBps, locale, { decimals: 0 })
                        : <NotReported />}
                    </dd>
                  </div>
                  <div>
                    <dt>{t("history.pin.externalCashflow")}</dt>
                    <dd>
                      <Amount value={pinnedCheckpoint.externalCashflowBase.toFixed(2)} denom={ccy} signed />
                    </dd>
                  </div>
                </dl>
              </aside>
            </section>
          )}

          {payload.checkpoints.length === 0 && (
            <p role="status" className="history-ready type-body-sm text-ink-2">{t("history.emptyCheckpoints")}</p>
          )}

          <section className="history-window-performance" aria-labelledby="history-window-heading">
            <h2 id="history-window-heading" className="history-section-title">{t("history.figuresLabel")}</h2>
            <dl className="history-window-values">
              <div>
                <dt>{t("history.kpiTwr")}</dt>
                <dd>{payload.summary.windowTwrBps !== null
                  ? formatPercentFromBps(payload.summary.windowTwrBps, locale)
                  : <NotReported />}</dd>
              </div>
              <div>
                <dt>{t("history.kpiMwr")}</dt>
                <dd>{payload.summary.windowMwrBps !== null
                  ? formatPercentFromBps(payload.summary.windowMwrBps, locale)
                  : <NotReported />}</dd>
              </div>
              <div>
                <dt>{t("history.fig.pnl")}</dt>
                <dd>
                  {payload.summary.totalPnlBase !== null ? (
                    <Amount
                      value={payload.summary.totalPnlBase.toFixed(2)}
                      denom={ccy}
                      signed
                      prefixAtLeast={pnlNeedsFloor}
                    />
                  ) : <NotReported />}
                </dd>
              </div>
              <div>
                <dt>{t("history.kpiGap")}</dt>
                <dd>{payload.summary.currentGapBps !== null
                  ? formatBps(payload.summary.currentGapBps, locale, { decimals: 0 })
                  : <NotReported />}</dd>
                <dd className="history-window-note">{t("history.fig.gapLatestPriced")}</dd>
              </div>
            </dl>
          </section>

          {/* PnL attribution: hairline waterfall from final cumulative values, closing to Window PnL */}
          <EditorialSheet as="section" aria-labelledby="history-attr-title" className="history-card history-attribution space-y-4">
            <div className="flex flex-wrap items-end justify-between gap-3">
              <h2 id="history-attr-title" className="history-section-title">
                {t("history.attrTitle")}
              </h2>
              <QuietToggleGroup
                label={t("history.attrModeLabel")}
                value={attributionMode}
                onChange={setAttributionMode}
                options={[
                  { value: "bridge", label: t("history.attrBridge"), testId: "history-attr-bridge" },
                  { value: "periods", label: t("history.attrPeriods"), testId: "history-attr-periods" },
                ]}
              />
            </div>

            {attributionMode === "bridge" ? (
              <div className="space-y-2.5">
                <HairlineWaterfall
                  testId="history-attribution-waterfall"
                  ariaLabel={t("history.attrTitle")}
                  openLabel={t("history.attr.open")}
                  openValue={
                    payload.summary.netContributionsBase !== null ? (
                      <Amount
                        value={payload.summary.netContributionsBase.toFixed(2)}
                        denom={ccy}
                        signed
                        className="type-body-sm"
                      />
                    ) : (
                      <NotReported />
                    )
                  }
                  steps={attributionSteps}
                  closeLabel={t("history.attr.close")}
                  closeValue={
                    attribution.pnl !== null ? (
                      <Amount
                        value={attribution.pnl.toFixed(2)}
                        denom={ccy}
                        signed
                        prefixAtLeast={pnlNeedsFloor}
                        className="type-body-medium"
                      />
                    ) : (
                      <NotReported />
                    )
                  }
                  closeSlot={
                    attribution.pnl === null || attribution.navMath === null ? (
                      <span className="type-caption text-ink-3">{t("history.attr.notReported")}</span>
                    ) : attribution.closes ? (
                      <span className="inline-flex items-center gap-1 type-caption text-lagoon-ink">
                        <StatusGlyph state="succeeded" size={14} decorative />
                        {t("history.attr.closes")}
                      </span>
                    ) : (
                      <span
                        data-testid="history-attr-mismatch"
                        className="inline-flex items-center gap-1 type-caption font-medium text-garnet-ink"
                      >
                        <StatusGlyph state="failed" size={14} decorative />
                        {t("history.attr.mismatch")} {money(attribution.navMath ?? 0, true)} {ccy}
                      </span>
                    )
                  }
                />
                <p className="type-caption text-ink-3" data-ui-number="true">
                  {t("history.attr.cumulativeNote")} {attribution.asOf} · {t("history.attr.formula")}
                  {payload.summary.incentivesSharePct !== null &&
                    ` · ${t("history.attr.incentivesShare")} ${formatInteger(payload.summary.incentivesSharePct, locale)}%`}
                </p>
              </div>
            ) : (
              <figure className="m-0 space-y-2">
                <svg
                  viewBox={`0 0 ${chartGeometry.width} 172`}
                  style={{ maxWidth: chartGeometry.width }}
                  className="history-period-plot w-full h-auto block"
                  data-testid="history-period-svg"
                  role="img"
                  aria-label={t("history.periods.aria")}
                >
                  <SvgPatternsDefs idPrefix="pb" />
                  <line
                    x1={chartGeometry.padL}
                    y1="100"
                    x2={chartGeometry.width - chartGeometry.padR}
                    y2="100"
                    stroke="var(--line-control)"
                  />
                  <text x={chartGeometry.padL - 8} y="104" textAnchor="end" fill="var(--ink-3)" fontSize="11" fontFamily="var(--font-mono)">
                    0
                  </text>
                  <text x={chartGeometry.padL - 8} y="40" textAnchor="end" fill="var(--ink-3)" fontSize="11" fontFamily="var(--font-mono)">
                    {formatDecimalString(periodBars.scale.toFixed(0), { locale, compact: true })}
                  </text>
                  {periodBars.rows.map((r) => {
                    const cx = chartGeometry.xFor(r.idx);
                    const barW = chartGeometry.barWidthAt(r.idx, 14);
                    const unit = 64 / periodBars.scale;
                    const yH = Math.max(0, r.dYield) * unit;
                    const sH = Math.max(0, r.dSwap) * unit;
                    const iH = Math.max(0, r.dInc) * unit;
                    const costH = Math.abs(Math.min(0, r.dCost)) * unit;
                    if (r.unpriced) {
                      return (
                        <circle
                          key={`pb-${r.idx}`}
                          cx={cx}
                          cy="100"
                          r="3.5"
                          fill="var(--paper)"
                          stroke="var(--ink-2)"
                          strokeWidth="1.25"
                        />
                      );
                    }
                    return (
                      <g key={`pb-${r.idx}`}>
                        <rect x={cx - barW / 2} y={100 - yH} width={barW} height={yH} fill="url(#pb-yield)" />
                        <rect x={cx - barW / 2} y={100 - yH - sH} width={barW} height={sH} fill="url(#pb-principal)" />
                        <rect x={cx - barW / 2} y={100 - yH - sH - iH} width={barW} height={iH} fill="url(#pb-incentives)" />
                        {costH > 0 && (
                          <rect x={cx - barW / 2} y={101} width={barW} height={Math.max(1, costH)} fill="url(#pb-costs)" />
                        )}
                      </g>
                    );
                  })}
                </svg>
                <ul className="flex flex-wrap items-center gap-x-5 gap-y-1 type-caption text-ink-2">
                  <li className="inline-flex items-center gap-1.5">
                    <span aria-hidden="true" className="inline-block h-2.5 w-4 rounded-sm firn-fill-gain" />
                    {t("history.attr.yield")}
                  </li>
                  <li className="inline-flex items-center gap-1.5">
                    <span aria-hidden="true" className="inline-block h-2.5 w-4 rounded-sm firn-fill-principal" />
                    {t("history.attr.swapFees")}
                  </li>
                  <li className="inline-flex items-center gap-1.5">
                    <span aria-hidden="true" className="inline-block h-2.5 w-4 rounded-sm firn-fill-incentives" />
                    {t("history.attr.incentives")}
                  </li>
                  <li className="inline-flex items-center gap-1.5">
                    <span aria-hidden="true" className="inline-block h-2.5 w-4 rounded-sm firn-fill-cost" />
                    {t("history.periods.costs")}
                  </li>
                  <li className="text-ink-3" data-ui-number="true">
                    {formatDecimalString(periodBars.scale.toFixed(0), { locale, compact: true })} {ccy}{" "}
                    {t("history.periods.scaleMax")}
                  </li>
                </ul>
              </figure>
            )}
          </EditorialSheet>

          {/* Bottom tabs: Lot ledger | browser-local CSV reconcile */}
          <EditorialSheet as="section" aria-label={t("history.ledgerViews")} className="history-card space-y-4">
            <div
              role="tablist"
              aria-label={t("history.ledgerViews")}
              className="flex gap-5 border-b border-rule w-full"
            >
              <button
                type="button"
                role="tab"
                id="history-tab-lots"
                aria-controls="history-panel-lots"
                aria-selected={bottomTab === "lots"}
                onClick={() => setBottomTab("lots")}
                className="firn-tab type-body-sm"
              >
                {t("history.tabLots")} · {methodLabel}
              </button>
              <button
                type="button"
                role="tab"
                id="history-tab-reconcile"
                aria-controls="history-panel-reconcile"
                data-testid="history-tab-reconcile"
                aria-selected={bottomTab === "reconcile"}
                onClick={() => setBottomTab("reconcile")}
                className="firn-tab type-body-sm"
              >
                {t("history.tabReconcile")}
              </button>
            </div>

            {bottomTab === "lots" ? (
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
                    {payload.lots.length === 0 ? (
                      <tr>
                        <td colSpan={7} className="py-6 text-center type-body-sm text-ink-2">
                          {t("history.lots.empty")}
                        </td>
                      </tr>
                    ) : (
                      payload.lots.map((lot) => (
                        <tr key={lot.lotId}>
                          <td className="py-3 pe-3 type-hash text-ink whitespace-nowrap">
                            <span className="history-lot-label">{t("history.lots.col.lot")}</span>
                            <span>{lot.lotId}</span>
                          </td>
                          <td className="py-3 pe-3 type-body-sm">
                            <span className="history-lot-label">{t("history.lots.col.asset")}</span>
                            <span>
                              <span className="font-medium text-ink">{lot.asset}</span>
                              {lot.protocol && (
                                <span className="type-caption text-ink-3"> · {lot.protocol}</span>
                              )}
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
                              <NotReported />
                            ) : (
                              <Amount value={lot.realizedPnlBase.toFixed(2)} signed className="type-body-sm" />
                            )}
                          </td>
                          <td className="py-3 text-end">
                            <span className="history-lot-label">{t("history.lots.col.unrealized")}</span>
                            {lot.unrealizedPnlBase === null || lot.unrealizedPnlBase === undefined ? (
                              <NotReported />
                            ) : (
                              <Amount value={lot.unrealizedPnlBase.toFixed(2)} signed className="type-body-sm" />
                            )}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            ) : (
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
                          max={500}
                          value={toleranceBps}
                          onChange={(ev) => setToleranceBps(Number(ev.target.value) || 25)}
                          className="w-16 rounded-lg border border-line-control bg-sheet px-2 py-0.5 type-hash text-ink"
                        />
                        <span>bps</span>
                      </label>
                    </div>
                    <textarea
                      id="reconcile-csv"
                      rows={6}
                      value={externalCsvText}
                      onChange={(ev) => setExternalCsvText(ev.target.value)}
                      placeholder={"date,nav_usdc\n2026-11-28,69510.00"}
                      className="w-full rounded-xl border border-line-control bg-sheet p-3 type-code text-ink"
                    />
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
                        <div>
                          <span className="font-medium">
                            {t("history.reconcile.skipped")}: {formatInteger(reconcile.skipped.length, locale)}
                          </span>
                          <ul>
                            {reconcile.skipped.map((s, idx) => (
                              <li key={`${s.dateLabel}-${idx}`} data-ui-number="true">
                                {s.dateLabel}{" "}
                                {s.reason === "noCheckpoint"
                                  ? t("history.reconcile.noCheckpoint")
                                  : t("history.reconcile.invalidValue")}
                              </li>
                            ))}
                          </ul>
                        </div>
                      </div>
                    )}
                    <div tabIndex={0} role="region" aria-label={t("history.reconcile.aria")} className="relative overflow-x-auto firn-scroll-x-cue">
                      <table className="w-full border-collapse text-start">
                        <thead>
                          <tr className="border-b border-rule">
                            <th className="py-2 pe-2 type-th text-start">{t("history.reconcile.col.date")}</th>
                            <th className="py-2 pe-2 type-th text-end">{t("history.reconcile.col.hpm")}</th>
                            <th className="py-2 pe-2 type-th text-end">{t("history.reconcile.col.external")}</th>
                            <th className="py-2 pe-2 type-th text-end">{t("history.reconcile.col.delta")}</th>
                            <th className="py-2 type-th text-end">{t("history.reconcile.col.band")}</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-rule">
                          {reconcile.rows.map((r) => (
                            <tr key={r.dateLabel}>
                              <td className="py-2.5 pe-2 type-caption text-ink" data-ui-number="true">
                                {r.dateLabel}
                              </td>
                              <td className="py-2.5 pe-2 text-end">
                                <Amount value={r.hpmExit.toFixed(2)} className="type-caption" />
                              </td>
                              <td className="py-2.5 pe-2 text-end">
                                <Amount value={r.externalVal.toFixed(2)} className="type-caption" />
                              </td>
                              <td className="py-2.5 pe-2 text-end type-caption text-ink" data-ui-number="true">
                                {formatBps(r.deltaBps, locale, { signed: true, decimals: 0 })}
                              </td>
                              <td className="py-2.5 text-end">
                                <StatusGlyph state={r.inBand ? "succeeded" : "caution"} decorative />
                                <span className="sr-only">
                                  {r.inBand ? t("history.reconcile.inBand") : t("history.reconcile.outBand")}
                                </span>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>
              </div>
            )}
          </EditorialSheet>
        </>
      )}
      </div>
    </div>
  );
}
