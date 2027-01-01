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

import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { DemoModeBanner } from "@/components/glacier/BrandArt";
import {
  EditorialSheet,
  FigureStrip,
  HairlineWaterfall,
  QuietToggleGroup,
  type WaterfallStep,
} from "@/components/glacier/Surfaces";
import { AddressChip, Amount } from "@/components/glacier/FinancialPrimitives";
import type { HistoryResponse } from "@/lib/api/adapters";
import { analyzeWalletHistory, historyDateUnix, type HistoryQuery } from "@/lib/api/client";
import type {
  ApiResult,
  CostBasisMethod,
  HistoricalAnalyticsPayload,
} from "@/lib/api/types";
import {
  formatBps,
  formatDecimalString,
  formatInteger,
  formatPercentFromBps,
  truncateAddress,
} from "@/lib/format/amount";
import type { MessageKey } from "@/lib/i18n/messages";
import { usePlotWidth } from "@/lib/usePlotWidth";
import { computePeriodBars } from "./historyMath";
import { HistoryLotsPanel } from "./HistoryLotsPanel";
import { HistoryReconcilePanel, type HistoryReconcileDraft } from "./HistoryReconcilePanel";
import {
  HistoryPeriodChart,
  HistoryTimelineInteractive,
  computeHistoryChartGeometry,
} from "./HistoryTimelineCharts";
import "./history.css";

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

const COST_BASIS_OPTIONS: readonly CostBasisMethod[] = ["fifo", "weighted_average", "specific_id"];
const COST_BASIS_KEYS: Record<CostBasisMethod, MessageKey> = {
  fifo: "history.costBasis.fifo",
  weighted_average: "history.costBasis.weighted_average",
  specific_id: "history.costBasis.specific_id",
};

type HistoryResult = ApiResult<HistoryResponse>;

// The browser keeps layout objects per textarea line. Bound both short-line and
// long-line drafts, falling back to remounting the saved text for larger inputs.
function keepReconcileEditor(csv: string): boolean {
  if (csv.length > 512 * 1024) return false;
  let lines = 1;
  for (let i = csv.indexOf("\n"); i !== -1; i = csv.indexOf("\n", i + 1)) {
    if (++lines > 16_384) return false;
  }
  return true;
}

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

  const activeQuery = useRef<AbortController | null>(null);
  useEffect(() => () => {
    activeQuery.current?.abort();
    activeQuery.current = null;
  }, []);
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
  // Mount the CSV editor on first use and keep its draft, selection and parsed rows
  // across tab switches within this report.
  const [bottomTab, setBottomTab] = useState<"lots" | "lotsWithEditor" | "reconcile">("lots");
  const showReconcile = bottomTab === "reconcile";
  useEffect(() => {
    if (bottomTab !== "lotsWithEditor") return;
    // Only retain the inactive editor for brief comparisons. The draft survives eviction.
    const release = () => setBottomTab((tab) => tab === "lotsWithEditor" ? "lots" : tab);
    const timer = window.setTimeout(release, 5_000);
    const onVisibilityChange = () => {
      if (document.hidden) release();
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    onVisibilityChange();
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisibilityChange);
    };
  }, [bottomTab]);

  const [pinnedIdx, setPinnedIdx] = useState<number>(0);
  const pinnedCardRef = useRef<HTMLElement>(null);
  const focusPinnedCard = useCallback(() => {
    pinnedCardRef.current?.focus();
  }, []);

  const reconcileDraftRef = useRef<HistoryReconcileDraft>({
    csvText: "date,nav_usdc\n",
    toleranceBps: 25,
  });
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
  }, []);

  const runQuery = useCallback(async (params: HistoryQuery) => {
    // History results are local to this view. A discarded query has no other readers.
    activeQuery.current?.abort();
    const controller = new AbortController();
    activeQuery.current = controller;
    setPending(params);
    setFailure(null);
    setExportNotice(null);
    const res = await analyzeWalletHistory(params, controller.signal);
    if (activeQuery.current !== controller) return;
    activeQuery.current = null;

    setPending(null);
    if (res.ok) {
      setCompleted({ query: params, response: res });
      // Drop hidden results. Reconcile the saved draft with the new checkpoints on demand.
      setBottomTab((tab) => tab === "lotsWithEditor" ? "lots" : tab);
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
  const chartGeometry = useMemo(
    () => computeHistoryChartGeometry(payload?.checkpoints ?? [], curveMode, requestedFrom, plot.width),
    [payload, curveMode, requestedFrom, plot.width],
  );

  // FINAL cumulative attribution (series fields are cumulative to each checkpoint — never summed).
  const attribution = useMemo(() => {
    if (!payload) return null;
    const pts = payload.checkpoints;
    let finalCp = pts[pts.length - 1] ?? null;
    for (let i = pts.length - 1; i >= 0; i -= 1) {
      const candidate = pts[i]!;
      if (candidate.completeness !== "unpriced") {
        finalCp = candidate;
        break;
      }
    }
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

  // Per-period increments derived lazily only when the "periods" view is active.
  const periodBars = useMemo(
    () =>
      attributionMode === "periods" && payload
        ? computePeriodBars(payload.checkpoints)
        : { rows: [], scale: 1 },
    [attributionMode, payload],
  );

  const pinnedCheckpoint = payload
    ? (payload.checkpoints[pinnedIdx] ?? payload.checkpoints[payload.checkpoints.length - 1] ?? null)
    : null;

  const ccy = payload?.baseCurrency ?? "USDC";
  const pnlNeedsFloor = payload?.summary.hasIncompleteCheckpoints === true && !(
    payload.checkpoints[0]?.swapRealizableBase != null &&
    payload.checkpoints.at(-1)?.swapRealizableBase != null
  );
  const money = (n: number, signed = false) =>
    formatDecimalString(n.toFixed(2), { locale, signed });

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
                    if (!element) return;
                    // The server renders the input before React can capture controlled edits.
                    element.dataset.hydrated ??= "true";
                    if (focusEditedQuery.current) {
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

          <FigureStrip ariaLabel={t("history.figuresLabel")} items={[
            { id: "twr", label: t("history.kpiTwr"), value: payload.summary.windowTwrBps === null
              ? <NotReported /> : formatPercentFromBps(payload.summary.windowTwrBps, locale) },
            { id: "mwr", label: t("history.kpiMwr"), value: payload.summary.windowMwrBps === null
              ? <NotReported /> : formatPercentFromBps(payload.summary.windowMwrBps, locale) },
            { id: "pnl", label: t("history.fig.pnl"), value: payload.summary.totalPnlBase === null
              ? <NotReported /> : <Amount value={String(payload.summary.totalPnlBase)} denom={ccy} signed prefixAtLeast={pnlNeedsFloor} /> },
            { id: "gap", label: t("history.kpiGap"), detail: t("history.fig.gapLatestPriced"),
              value: payload.summary.currentGapBps === null ? <NotReported /> : formatBps(payload.summary.currentGapBps, locale, { decimals: 0 }) },
          ]} />

          {/* The timestamp scale stays common to the equity curve and the exit gap strip. */}
          {payload.checkpoints.length > 0 && pinnedCheckpoint && (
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

                <HistoryTimelineInteractive
                  checkpoints={payload.checkpoints}
                  geometry={chartGeometry}
                  curveMode={curveMode}
                  ccy={ccy}
                  locale={locale}
                  pinnedIdx={pinnedIdx}
                  onPinIdx={pinCheckpoint}
                  onFocusPinnedCard={focusPinnedCard}
                  plotRef={plot.ref}
                  t={t}
                />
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
              <HistoryPeriodChart
                rows={periodBars.rows}
                scale={periodBars.scale}
                geometry={chartGeometry}
                ccy={ccy}
                locale={locale}
                t={t}
              />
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
                aria-selected={!showReconcile}
                onClick={() => {
                  if (showReconcile) {
                    setBottomTab(keepReconcileEditor(reconcileDraftRef.current.csvText) ? "lotsWithEditor" : "lots");
                  }
                }}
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
                aria-selected={showReconcile}
                onClick={() => setBottomTab("reconcile")}
                className="firn-tab type-body-sm"
              >
                {t("history.tabReconcile")}
              </button>
            </div>

            <div>
              {!showReconcile && <HistoryLotsPanel lots={payload.lots} ccy={ccy} />}
              {bottomTab !== "lots" && (
                <div className="history-reconcile" aria-hidden={!showReconcile}>
                  <HistoryReconcilePanel
                    checkpoints={payload.checkpoints}
                    draftRef={reconcileDraftRef}
                  />
                </div>
              )}
            </div>
          </EditorialSheet>
        </>
      )}
      </div>
    </div>
  );
}
