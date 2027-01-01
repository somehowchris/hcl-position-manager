"use client";

/**
 * Memoized & virtualized heavy evidence sections for Review Desk (`/`):
 * - EIP-55 Keccak address checksum caching + O(N) single-pass alert checksum map
 * - HazardSlab with memoized decoded call / evidence and virtualized state diffs (> 60 rows)
 * - Dual Valuation / Gap Lens / Proceeds Bridge / Sankey with isolated hover/focus state
 * - Net Asset Flows table virtualized with `@tanstack/react-virtual` when > 60 rows
 * - Safety & Invariant Guards (with virtualized Post-Condition Pins when > 60 pins) + Gas Breakdown
 */

import React, { useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { useVirtualizer } from "@tanstack/react-virtual";
import { SegmentedControl } from "@/components/affectui/segmented-control-clean";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { StatusBadge, StatusGlyph } from "@/components/glacier/StatusGlyph";
import {
  DimensionLine,
  EditorialSheet,
  HairlineRows,
  HairlineWaterfall,
  HazardSlab,
  MuseumLabel,
  QuietToggleGroup,
  ToggleDivider,
  type HairlineRow,
  type WaterfallStep,
} from "@/components/glacier/Surfaces";
import { AddressChip, Amount, SvgPatternsDefs } from "@/components/glacier/FinancialPrimitives";
import type {
  NetAssetFlowRow,
  ProceedsBridgeStep,
  ReviewDeskData,
  RiskAlertItem,
  SafetyGuardCheck,
} from "@/lib/api/types";

type PostConditionPinItem = ReviewDeskData["postConditionPins"][number];
type GasBreakdownItem = ReviewDeskData["gasBreakdown"];
import { RISK_THRESHOLDS } from "@/lib/domain/riskThresholds";
import {
  formatBps,
  formatDecimalString,
  formatInteger,
  type ValuationOutcomeKind,
} from "@/lib/format/amount";
import {
  humanizeIdentifier,
  humanizeUint256Max,
  isUint256Max,
  splitDecodedCall,
} from "@/lib/format/evm";
import type { MessageKey } from "@/lib/i18n/messages";
import {
  REVIEW_VIRTUALIZE_THRESHOLD,
  buildAlertChecksumMap,
  buildTargetedAlertChecksumMap,
  collectAlertAddresses,
  normalizeAddressesEip55,
  normalizeAddressesEip55WithMap,
  parseStateDiffLines,
  toChecksumAddressCached,
  type ParsedStateDiffLine,
} from "./reviewDeskLogic";

export {
  REVIEW_VIRTUALIZE_THRESHOLD,
  buildAlertChecksumMap,
  buildTargetedAlertChecksumMap,
  collectAlertAddresses,
  normalizeAddressesEip55,
  normalizeAddressesEip55WithMap,
  toChecksumAddressCached,
};

/** State-diff keys such as `0x8b4e…48a2[allowance][0x9c1f…]` soft-wrap only after each `]`. */
function wrapAtBrackets(key: string): React.ReactNode {
  const parts = key.split("]");
  return parts.map((part, idx) => (
    <React.Fragment key={`${idx}-${part}`}>
      {part}
      {idx < parts.length - 1 && (
        <>
          ]<wbr />
        </>
      )}
    </React.Fragment>
  ));
}

function formatEvidenceText(
  raw: string,
  checksumMap: ReadonlyMap<string, string>,
  unlimitedLabel: string,
  yesLabel: string,
  noLabel: string,
): string {
  if (isUint256Max(raw)) return unlimitedLabel;
  if (raw === "true") return yesLabel;
  if (raw === "false") return noLabel;
  return normalizeAddressesEip55WithMap(
    humanizeUint256Max(raw, unlimitedLabel).replace(/\s->\s/g, " → "),
    checksumMap,
  );
}

const VirtualizedStateDiffRows = React.memo(function VirtualizedStateDiffRows({
  lines,
  checksumMap,
  unlimitedLabel,
  yesLabel,
  noLabel,
}: {
  readonly lines: readonly ParsedStateDiffLine[];
  readonly checksumMap: ReadonlyMap<string, string>;
  readonly unlimitedLabel: string;
  readonly yesLabel: string;
  readonly noLabel: string;
}) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const virtualizer = useVirtualizer({
    count: lines.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => 44,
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

  const items = virtualizer.getVirtualItems();
  const totalSize = virtualizer.getTotalSize();
  const paddingTop = items.length > 0 ? (items[0]?.start ?? 0) : 0;
  const lastItem = items[items.length - 1];
  const paddingBottom = lastItem ? Math.max(0, totalSize - lastItem.end) : totalSize;

  return (
    <div
      ref={scrollRef}
      tabIndex={0}
      className="mt-1.5 max-h-96 overflow-y-auto"
      data-testid="hazard-state-diff-virtual"
    >
      <dl
        className="firn-rows-container divide-y divide-rule"
        style={{
          paddingTop: `${paddingTop}px`,
          paddingBottom: `${paddingBottom}px`,
        }}
      >
        {items.map((vItem) => {
          const entry = lines[vItem.index];
          if (!entry) return null;
          const term = normalizeAddressesEip55WithMap(entry.rawTerm, checksumMap);
          const detail = formatEvidenceText(
            entry.rawDetail,
            checksumMap,
            unlimitedLabel,
            yesLabel,
            noLabel,
          );
          return (
            <div
              key={entry.id}
              data-index={vItem.index}
              ref={virtualizer.measureElement}
              className="firn-row-stack"
            >
              <dt className="type-caption text-ink-2 min-w-0 break-words">
                <span className="type-hash" title={term}>
                  {wrapAtBrackets(term)}
                </span>
              </dt>
              <dd className="type-body-sm break-words text-garnet-ink min-w-0">{detail}</dd>
            </div>
          );
        })}
      </dl>
    </div>
  );
});

export interface ReviewHazardOpeningProps {
  readonly blockingAlerts: readonly RiskAlertItem[];
  readonly scoreStepHref: string;
}

export const ReviewHazardOpening = React.memo(function ReviewHazardOpening({
  blockingAlerts,
  scoreStepHref,
}: ReviewHazardOpeningProps) {
  const { t } = usePreferences();
  const blockingAlert = blockingAlerts[0];
  const unlimitedLabel = t("review.hazard.unlimited");
  const yesLabel = t("review.hazard.yes");
  const noLabel = t("review.hazard.no");
  const fnLabel = t("review.hazard.function");
  const argLabel = t("review.hazard.argument");
  const stateDiffLabel = t("review.hazard.stateDiff");
  const fallbackCounterfactual = t("review.hazard.fallbackCounterfactual");

  const derived = useMemo(() => {
    if (!blockingAlert) return null;
    const checksumMap = buildTargetedAlertChecksumMap(blockingAlert);
    const summaryText = normalizeAddressesEip55WithMap(blockingAlert.summary, checksumMap);
    const counterfactualText = normalizeAddressesEip55WithMap(
      blockingAlert.counterfactual ?? fallbackCounterfactual,
      checksumMap,
    );

    const callRows: HairlineRow[] = (() => {
      if (!blockingAlert.decodedCall) return [];
      const parts = splitDecodedCall(blockingAlert.decodedCall);
      if (!parts) {
        return [
          {
            id: "call",
            term: fnLabel,
            detail: formatEvidenceText(blockingAlert.decodedCall, checksumMap, unlimitedLabel, yesLabel, noLabel),
            mono: true,
          },
        ];
      }
      return [
        { id: "fn", term: fnLabel, detail: parts.fn, mono: true },
        ...parts.args.map((arg, idx) => ({
          id: `arg-${idx}`,
          term: arg.key ?? `${argLabel} ${idx + 1}`,
          detail: formatEvidenceText(arg.value, checksumMap, unlimitedLabel, yesLabel, noLabel),
          mono: !isUint256Max(arg.value),
          tone: isUint256Max(arg.value) ? ("garnet" as const) : ("default" as const),
        })),
      ];
    })();

    const diffLines = blockingAlert.stateDiff
      ? parseStateDiffLines(blockingAlert.stateDiff, stateDiffLabel)
      : [];

    const smallDiffRows: HairlineRow[] =
      diffLines.length > 0 && diffLines.length <= REVIEW_VIRTUALIZE_THRESHOLD
        ? diffLines.map((entry) => {
            const term = normalizeAddressesEip55WithMap(entry.rawTerm, checksumMap);
            return {
              id: entry.id,
              term: (
                <span className="type-hash" title={term}>
                  {wrapAtBrackets(term)}
                </span>
              ),
              detail: formatEvidenceText(entry.rawDetail, checksumMap, unlimitedLabel, yesLabel, noLabel),
              tone: "garnet" as const,
            };
          })
        : [];

    const fallbackRows: HairlineRow[] =
      callRows.length === 0 && diffLines.length === 0
        ? blockingAlert.evidence.map((row) => ({
            id: row.key,
            term: humanizeIdentifier(row.key),
            detail: formatEvidenceText(row.value, checksumMap, unlimitedLabel, yesLabel, noLabel),
            mono: !isUint256Max(row.value) && /^0x|^\d{6,}|:/.test(row.value),
            tone: isUint256Max(row.value) ? ("garnet" as const) : ("default" as const),
          }))
        : [];

    return {
      checksumMap,
      summaryText,
      counterfactualText,
      callRows,
      diffLines,
      smallDiffRows,
      fallbackRows,
    };
  }, [blockingAlert, fallbackCounterfactual, fnLabel, argLabel, stateDiffLabel, unlimitedLabel, yesLabel, noLabel]);

  if (!blockingAlert || !derived) return null;

  const hasDetailSections =
    derived.callRows.length > 0 || derived.diffLines.length > 0 || derived.fallbackRows.length > 0;

  return (
    <HazardSlab
      title={t("review.verdict.critical")}
      summary={derived.summaryText}
      counterfactualLabel={t("review.hazardCounterfactual")}
      counterfactualDetail={derived.counterfactualText}
    >
      {hasDetailSections && (
        <div className="grid gap-x-10 gap-y-5 md:grid-cols-2 border-t border-garnet-ink/30 pt-4">
          {derived.callRows.length > 0 && (
            <section aria-labelledby="hazard-decoded-call" className="min-w-0">
              <h2 id="hazard-decoded-call" className="type-body-medium text-ink">
                {t("review.hazard.decodedCall")}
              </h2>
              <HairlineRows layout="stack" rows={derived.callRows} className="mt-1.5" />
            </section>
          )}
          {derived.diffLines.length > 0 && (
            <section aria-labelledby="hazard-state-diff" className="min-w-0">
              <h2 id="hazard-state-diff" className="type-body-medium text-ink">
                {t("review.hazard.stateDiff")}
              </h2>
              {derived.diffLines.length <= REVIEW_VIRTUALIZE_THRESHOLD ? (
                <HairlineRows layout="stack" rows={derived.smallDiffRows} className="mt-1.5" />
              ) : (
                <VirtualizedStateDiffRows
                  lines={derived.diffLines}
                  checksumMap={derived.checksumMap}
                  unlimitedLabel={unlimitedLabel}
                  yesLabel={yesLabel}
                  noLabel={noLabel}
                />
              )}
            </section>
          )}
          {derived.fallbackRows.length > 0 && (
            <section aria-labelledby="hazard-evidence" className="min-w-0 md:col-span-2">
              <h2 id="hazard-evidence" className="type-body-medium text-ink">
                {t("review.hazard.evidence")}
              </h2>
              <HairlineRows layout="stack" rows={derived.fallbackRows} className="mt-1.5" />
            </section>
          )}
        </div>
      )}

      {blockingAlerts.length > 1 && (
        <div className="border-t border-garnet-ink/30 pt-4">
          <h2 className="type-body-medium text-ink">{t("review.hazard.alsoBlocking")}</h2>
          <ul className="mt-1.5 divide-y divide-garnet-ink/20">
            {blockingAlerts.slice(1).map((alert) => (
              <li key={alert.alert_id} className="flex items-start gap-2.5 py-2.5">
                <StatusGlyph state="critical" size={14} decorative className="mt-1" />
                <span className="type-body-sm text-ink">{alert.summary}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="flex flex-col gap-3 border-t border-garnet-ink/30 pt-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex flex-wrap items-center gap-2.5" data-ui-actions="hazard-actions">
          <Link
            href={scoreStepHref}
            prefetch={true}
            data-testid="hazard-open-step-link"
            className="firn-pill-cta px-5 py-2.5 type-body-sm min-h-11"
          >
            {t("review.hazard.openStep")}
          </Link>
        </div>
        <p className="type-caption text-ink-2 max-w-sm">{t("review.hazard.nonOverridable")}</p>
      </div>
    </HazardSlab>
  );
});

interface LensGeometry {
  readonly useLens: boolean;
  readonly markPct: number;
  readonly exitPct: number | null;
  readonly breakPct: number;
  readonly windowLo: number;
  readonly cautionTickPct: number | null;
  readonly capTickPct: number | null;
}

function computeLens(mark: number, exit: number | null, capBps: number): LensGeometry {
  if (exit === null || !(mark > 0)) {
    return {
      useLens: false,
      markPct: mark > 0 ? 100 : 0,
      exitPct: null,
      breakPct: 0,
      windowLo: 0,
      cautionTickPct: null,
      capTickPct: null,
    };
  }
  const gap = mark - exit;
  const ratio = gap / mark;
  if (gap > 0 && ratio < 0.15) {
    const spreadBps = ratio * 10_000;
    const windowBps = Math.max(capBps + 100, spreadBps <= 400 ? 500 : Math.ceil(spreadBps * 1.25));
    const lo = Math.max(0, mark * (1 - windowBps / 10_000));
    const breakPct = 6;
    const toPct = (v: number) => breakPct + ((v - lo) / (mark - lo)) * (100 - breakPct);
    const cautionVal = mark * (1 - RISK_THRESHOLDS.spreadCautionBps / 10_000);
    const capVal = mark * (1 - capBps / 10_000);
    const cautionTickPct = cautionVal > lo ? toPct(cautionVal) : null;
    const capTickPct = capVal > lo ? toPct(capVal) : null;
    return {
      useLens: true,
      markPct: 100,
      exitPct: toPct(exit),
      breakPct,
      windowLo: lo,
      cautionTickPct,
      capTickPct,
    };
  }
  const max = Math.max(mark, exit, 1);
  return {
    useLens: false,
    markPct: (mark / max) * 100,
    exitPct: (Math.max(0, exit) / max) * 100,
    breakPct: 0,
    windowLo: 0,
    cautionTickPct: null,
    capTickPct: null,
  };
}

function AxisBreak({ atPct }: { readonly atPct: number }) {
  return (
    <span
      aria-hidden="true"
      className="absolute inset-y-0 flex w-3 items-center justify-center bg-paper"
      style={{ insetInlineStart: `calc(${atPct}% - 6px)` }}
    >
      <svg width="12" height="28" viewBox="0 0 12 28" fill="none">
        <path d="M2 24L7 4M6 24L11 4" stroke="var(--ink-3)" strokeWidth="1.25" />
      </svg>
    </span>
  );
}

function preciseStr(n: number): string {
  return Number(n.toFixed(6)).toString();
}

export interface ReviewComparatorSectionProps {
  readonly review: ReviewDeskData;
  readonly unwindMode: "solo" | "joint";
  readonly onUnwindModeChange: (next: "solo" | "joint") => void;
  readonly comparatorTab: "bridge" | "sankey";
  readonly onComparatorTabChange: (next: "bridge" | "sankey") => void;
  readonly pinnedBlocksDisplay: string;
  readonly activeRealizableBase: string | null;
  readonly activeBasisLabel: string;
  readonly jointUnavailable: boolean;
  readonly markNum: number;
  readonly exitNum: number | null;
  readonly jointDelta: number;
  readonly activeGapBase: string | null;
  readonly activeGapBps: number | null;
}

export const ReviewComparatorSection = React.memo(function ReviewComparatorSection({
  review,
  unwindMode,
  onUnwindModeChange,
  comparatorTab,
  onComparatorTabChange,
  pinnedBlocksDisplay,
  activeRealizableBase,
  activeBasisLabel,
  jointUnavailable,
  markNum,
  exitNum,
  jointDelta,
  activeGapBase,
  activeGapBps,
}: ReviewComparatorSectionProps) {
  const { locale, t } = usePreferences();
  const [hoveredSankeyNode, setHoveredSankeyNode] = useState<string | null>(null);
  const [focusedSankeyNode, setFocusedSankeyNode] = useState<string | null>(null);
  const highlightedSankeyNode = focusedSankeyNode ?? hoveredSankeyNode;

  const ccy = review.baseCurrency;
  const effectiveCapBps = review.mandateCapBps ?? RISK_THRESHOLDS.spreadCapBps;
  const effectiveCapLabel =
    review.mandateCapBps != null
      ? `${formatInteger(effectiveCapBps, locale)} ${t("review.gapPolicyMandateCap")}`
      : t("review.gapPolicyCap");
  const lens = useMemo(
    () => computeLens(markNum, exitNum, effectiveCapBps),
    [markNum, exitNum, effectiveCapBps],
  );

  const waterfallSteps = useMemo(() => {
    const bridgeLabelFor = (step: ProceedsBridgeStep): string => {
      switch (step.kind) {
        case "gross":
          return t("review.bridge.gross");
        case "slippage":
          return t("review.bridge.slippage");
        case "protocol_fees":
          return t("review.bridge.protocolFees");
        case "bridge_fee":
          return t("review.bridge.bridgeFee");
        case "gas":
          return t("review.bridge.gas");
        case "net":
          return t("review.bridge.net");
        case "leak":
          return t("review.bridge.leak");
      }
    };
    const costSteps = review.bridgeSteps.filter(
      (s) => s.kind !== "gross" && s.kind !== "net" && Math.abs(s.deltaBase) > 0,
    );
    const steps: WaterfallStep[] = costSteps.map((step) => ({
      id: step.id,
      label: bridgeLabelFor(step),
      delta: step.deltaBase,
      tone: "cost",
      value: <Amount value={preciseStr(step.deltaBase)} signed className="type-body-sm" />,
    }));
    if (review.onchainMarkBase !== null && review.swapRealizableBase !== null) {
      const attributed = markNum + costSteps.reduce((acc, s) => acc + s.deltaBase, 0);
      const residual = Number(review.swapRealizableBase) - attributed;
      if (Math.abs(residual) >= 1e-6) {
        steps.push({
          id: "residual",
          label: t("review.bridge.residual"),
          delta: residual,
          tone: "residual",
          value: <Amount value={preciseStr(residual)} signed className="type-body-sm" />,
        });
      }
    }
    if (unwindMode === "joint" && Math.abs(jointDelta) >= 1e-6) {
      steps.push({
        id: "joint-netting",
        label: t("review.bridge.jointNetting"),
        note: `${t("review.bridge.jointNettingNote")} ${formatDecimalString(preciseStr(jointDelta), { locale, signed: true })} ${ccy}`,
        delta: jointDelta,
        tone: jointDelta > 0 ? "gain" : "cost",
        testId: "bridge-joint-netting-row",
        value: <Amount value={preciseStr(jointDelta)} signed className="type-body-sm" />,
      });
    }
    return steps;
  }, [review, markNum, unwindMode, jointDelta, locale, ccy, t]);

  const { activeSankeyNodes, activeSankeyLinks } = useMemo(() => {
    const activeFriction = exitNum !== null ? Math.max(0, markNum - exitNum) : 0;
    const nodes = review.sankeyNodes.map((n) => {
      if (n.kind === "leakage") {
        return { ...n, markValue: activeFriction, exitValue: activeFriction };
      }
      if (n.kind === "intermediate" || n.kind === "output") {
        return { ...n, exitValue: exitNum !== null ? Math.max(0, exitNum) : n.exitValue };
      }
      return n;
    });
    const links = review.sankeyLinks.map((link) => {
      if (link.isLeakage) {
        return { ...link, markValue: activeFriction, exitValue: activeFriction };
      }
      if (link.target === "sk-out") {
        return { ...link, exitValue: exitNum !== null ? Math.max(0, exitNum) : link.exitValue };
      }
      return link;
    });
    return { activeSankeyNodes: nodes, activeSankeyLinks: links };
  }, [review.sankeyNodes, review.sankeyLinks, markNum, exitNum]);

  return (
    <figure className="m-0">
      <EditorialSheet as="section" aria-labelledby="review-zone2" className="space-y-6">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
          <h2 id="review-zone2" className="type-title text-ink review-anchor" tabIndex={-1}>
            {t("review.zone2")}
          </h2>
          <div className="flex flex-wrap items-center gap-4">
            <QuietToggleGroup
              label={t("review.unwindBasis")}
              value={unwindMode}
              onChange={onUnwindModeChange}
              options={[
                { value: "solo", label: t("review.viewModeMark"), testId: "unwind-solo-btn" },
                { value: "joint", label: t("review.viewModeJoint"), testId: "unwind-joint-btn" },
              ]}
            />
            <ToggleDivider />
            <SegmentedControl<"bridge" | "sankey">
              aria-label={t("review.viewLabel")}
              kind="tabs"
              variant="underline"
              size="sm"
              value={comparatorTab}
              onChange={onComparatorTabChange}
              options={[
                { value: "bridge", label: t("review.tab.comparator"), controls: "review-evidence-bridge" },
                { value: "sankey", label: t("review.tab.sankey"), controls: "review-evidence-sankey" },
              ]}
            />
          </div>
        </div>

        {comparatorTab === "bridge" ? (
          <div id="review-evidence-sankey" role="tabpanel" aria-label={t("review.tab.sankey")} hidden />
        ) : (
          <div id="review-evidence-bridge" role="tabpanel" aria-label={t("review.tab.comparator")} hidden />
        )}
        {comparatorTab === "bridge" ? (
          <div id="review-evidence-bridge" role="tabpanel" aria-label={t("review.tab.comparator")} tabIndex={0} className="space-y-8">
            <div className="space-y-4" data-testid="ghost-solid-comparator">
              {lens.useLens && (
                <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 type-caption text-ink-2">
                  <span>{t("review.gapLensNote")}</span>
                  <span data-ui-number="true" className="text-ink-3">
                    {t("review.gapLensWindow")}{" "}
                    {formatDecimalString(lens.windowLo.toFixed(2), { locale })} –{" "}
                    {formatDecimalString(review.onchainMarkBase ?? "0", { locale })} {ccy}
                  </span>
                </div>
              )}

              {/* Firn row: accounting mark (stippled) */}
              <div className="space-y-1.5" data-slot="dual-val-row">
                <div className="flex items-baseline justify-between gap-2">
                  <span className="type-body-sm font-medium text-ink-2">{t("review.firnMarkLabel")}</span>
                  <Amount
                    value={review.onchainMarkBase}
                    denom={ccy}
                    outcome={review.markOutcome}
                    data-testid="mark-amount-figure"
                    className="type-body-medium"
                    provenance={{
                      source: t("review.markProvSource"),
                      block: pinnedBlocksDisplay,
                      method: t("review.markProvMethod"),
                      freshness: t("review.provFreshness"),
                    }}
                  />
                </div>
                <div
                  className="relative h-7"
                  role="img"
                  aria-label={`${t("review.accountingMark")}: ${review.onchainMarkBase ?? t("fin.unpriced")} ${ccy}`}
                >
                  <span
                    className="absolute inset-y-0.5 start-0 rounded-md border border-dashed border-ink-2 firn-fill-firn"
                    style={{ width: `${lens.markPct}%`, minWidth: "4px" }}
                  />
                  {lens.useLens && <AxisBreak atPct={lens.breakPct} />}
                </div>
              </div>

              {/* Ice row: realizable unwind + hatched exit gap + policy reference ticks (same coordinates) */}
              <div className="space-y-1.5" data-slot="dual-val-row">
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <span className="inline-flex items-baseline gap-2">
                    <span className="type-body-sm font-medium text-ink">
                      {t("review.iceExitLabel")}
                    </span>
                    <span
                      data-testid="active-basis-badge"
                      className="rounded bg-well px-1.5 py-0.5 type-caption text-ink-2"
                    >
                      {activeBasisLabel}
                    </span>
                  </span>
                  <Amount
                    value={activeRealizableBase}
                    denom={ccy}
                    outcome={review.unwindOutcome}
                    data-testid="net-exit-figure"
                    className="type-body-medium"
                    provenance={{
                      source: t("review.exitProvSource"),
                      block: pinnedBlocksDisplay,
                      method: t("review.exitProvMethod"),
                      freshness: t("review.provFreshness"),
                    }}
                  />
                </div>
                <div
                  className="relative h-7"
                  role="img"
                  aria-label={`${t("review.realizableExit")} (${activeBasisLabel}): ${activeRealizableBase ?? t("fin.exitUnavailable")}`}
                >
                  {lens.exitPct !== null ? (
                    <>
                      <span
                        className="absolute inset-y-0.5 start-0 rounded-md border border-lagoon-ink firn-fill-ice"
                        style={{ width: `${lens.exitPct}%`, minWidth: "4px" }}
                      />
                      {lens.markPct > lens.exitPct && (
                        <span
                          className="absolute inset-y-0.5 rounded-sm border border-ink-3 firn-fill-gap"
                          style={{
                            insetInlineStart: `${lens.exitPct}%`,
                            width: `${lens.markPct - lens.exitPct}%`,
                            minWidth: "2px",
                          }}
                        />
                      )}
                      {lens.capTickPct !== null && (
                        <span
                          aria-hidden="true"
                          title={effectiveCapLabel}
                          className="absolute inset-y-0 w-px border-s border-dashed border-garnet-ink pointer-events-none"
                          style={{ insetInlineStart: `${lens.capTickPct}%` }}
                        />
                      )}
                      {lens.cautionTickPct !== null && (
                        <span
                          aria-hidden="true"
                          title={t("review.gapPolicyCaution")}
                          className="absolute inset-y-0 w-px border-s border-dashed border-saffron-ink pointer-events-none"
                          style={{ insetInlineStart: `${lens.cautionTickPct}%` }}
                        />
                      )}
                      {lens.useLens && <AxisBreak atPct={lens.breakPct} />}
                    </>
                  ) : (
                    <span className="absolute inset-y-0.5 inset-x-0 flex items-center justify-center rounded-md border border-line-control firn-fill-gap">
                      <span className="rounded bg-paper px-2 type-caption font-medium text-ink">
                        {t("fin.exitUnavailable")}
                      </span>
                    </span>
                  )}
                </div>
                {lens.useLens && (lens.cautionTickPct !== null || lens.capTickPct !== null) && (
                  <div
                    data-testid="gap-policy-ticks"
                    className="flex flex-wrap justify-end gap-x-4 gap-y-1 type-caption"
                  >
                    {lens.capTickPct !== null && (
                      <span className="inline-flex items-center gap-1.5 text-garnet-ink">
                        <span aria-hidden="true" className="h-3 border-s border-dashed border-current" />
                        {effectiveCapLabel}
                      </span>
                    )}
                    {lens.cautionTickPct !== null && (
                      <span className="inline-flex items-center gap-1.5 text-saffron-ink">
                        <span aria-hidden="true" className="h-3 border-s border-dashed border-current" />
                        {t("review.gapPolicyCaution")}
                      </span>
                    )}
                  </div>
                )}
                {jointUnavailable && (
                  <p className="type-caption text-ink-2" data-testid="joint-unavailable-note">
                    {t("review.jointUnavailableNote")}
                  </p>
                )}
              </div>

              <DimensionLine
                startPct={lens.exitPct ?? 0}
                endPct={lens.markPct}
                label={
                  activeGapBase && activeGapBps !== null
                    ? `${t("review.inefficiencyGap")} (${activeBasisLabel}): ${formatDecimalString(activeGapBase, { locale, signed: true })} ${ccy} (${formatBps(activeGapBps, locale, { decimals: 0 })})`
                    : `${t("review.inefficiencyGap")}: ${t("fin.exitUnavailable")}`
                }
              />
            </div>

            {/* Proceeds Bridge: signed floating waterfall on hairline rows, always closing to active exit */}
            <section aria-labelledby="review-bridge" className="space-y-3">
              <div className="flex items-baseline justify-between gap-2">
                <h3 id="review-bridge" className="type-body-medium text-ink">
                  {t("review.proceedsBridge")}
                </h3>
                <span className="type-caption text-ink-3">
                  {ccy} · {activeBasisLabel} · {t("review.localRevm")}
                </span>
              </div>
              <HairlineWaterfall
                testId="proceeds-bridge"
                openLabel={t("review.bridge.gross")}
                openValue={
                  <Amount
                    value={review.onchainMarkBase}
                    denom={ccy}
                    outcome={review.markOutcome}
                    className="type-body-sm font-medium"
                  />
                }
                steps={waterfallSteps}
                closeLabel={`${t("review.bridge.net")} (${activeBasisLabel})`}
                closeValue={
                  <Amount
                    value={activeRealizableBase}
                    denom={ccy}
                    outcome={review.unwindOutcome}
                    data-testid="bridge-close-amount"
                    className="type-body-medium"
                  />
                }
              />
            </section>
          </div>
        ) : (
          <div
            id="review-evidence-sankey"
            className="viz-stage viz-series-stage viz-flow-scroll"
            role="tabpanel"
            aria-label={t("review.tab.sankey")}
            tabIndex={0}
            data-testid="dual-band-sankey"
          >
            <svg
              viewBox="0 0 760 264"
              className="w-full h-auto block"
              role="group"
              aria-label={t("review.sankey.aria")}
            >
              <SvgPatternsDefs idPrefix="sk" />
              <text x="24" y="24" fill="var(--ink-2)" fontSize="14" fontWeight="500">
                {t("review.sankey.inbound")}
              </text>
              <text x="292" y="24" fill="var(--ink-2)" fontSize="14" fontWeight="500">
                {t("review.sankey.routing")}
              </text>
              <text x="556" y="24" fill="var(--ink-2)" fontSize="14" fontWeight="500">
                {t("review.sankey.outputs")}
              </text>
              {(() => {
                const colX = { 0: 24, 1: 290, 2: 556 } as const;
                const nodeRects = new Map<string, { x: number; y: number; w: number; h: number }>();
                const byCol: Record<0 | 1 | 2, (typeof activeSankeyNodes)[number][]> = {
                  0: [],
                  1: [],
                  2: [],
                };
                for (const n of activeSankeyNodes) byCol[n.column].push(n);
                ([0, 1, 2] as const).forEach((col) => {
                  let cursorY = 44;
                  byCol[col].forEach((n) => {
                    const h =
                      n.kind === "leakage"
                        ? 62
                        : Math.max(66, Math.min(92, (n.markValue / Math.max(markNum, 1)) * 100));
                    nodeRects.set(n.id, { x: colX[col], y: cursorY, w: 184, h });
                    cursorY += h + 18;
                  });
                });
                const nodeLabel = (id: string, fallback: string): string =>
                  id === "sk-route"
                    ? `${review.gasBreakdown.chain} · ${t("review.localRevm")}`
                    : id === "sk-leak"
                      ? t("review.sankey.friction")
                      : fallback;
                return (
                  <>
                    {activeSankeyLinks.map((link) => {
                      const src = nodeRects.get(link.source);
                      const dst = nodeRects.get(link.target);
                      if (!src || !dst) return null;
                      const x1 = src.x + src.w;
                      const y1 = src.y + src.h / 2;
                      const x2 = dst.x;
                      const y2 = dst.y + dst.h / 2;
                      const midX = (x1 + x2) / 2;
                      const isDimmed =
                        highlightedSankeyNode !== null &&
                        highlightedSankeyNode !== link.source &&
                        highlightedSankeyNode !== link.target;
                      const outerStrokeW = Math.max(
                        8,
                        Math.min(24, (link.markValue / Math.max(markNum, 1)) * 24),
                      );
                      const innerStrokeW = Math.max(
                        4,
                        outerStrokeW * (link.exitValue / Math.max(link.markValue, 1)),
                      );
                      const d = `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`;
                      return (
                        <g key={link.id} opacity={isDimmed ? 0.25 : 1} className="transition-opacity transition-quick">
                          <path d={d} fill="none" stroke={link.isLeakage ? "var(--ember-wash)" : "var(--well)"} strokeWidth={outerStrokeW} />
                          <path
                            d={d}
                            fill="none"
                            stroke={link.isLeakage ? "var(--ember-mark)" : "var(--lagoon-mark)"}
                            strokeWidth={innerStrokeW}
                            strokeDasharray={link.isLeakage ? "6 4" : undefined}
                          />
                        </g>
                      );
                    })}
                    {activeSankeyNodes.map((n) => {
                      const r = nodeRects.get(n.id);
                      if (!r) return null;
                      const midY = r.y + r.h / 2;
                      const isLeakage = n.kind === "leakage";
                      const isOutput = n.kind === "output";
                      const textOffsetX = isOutput ? 18 : 14;
                      return (
                        <g
                          key={n.id}
                          onMouseEnter={() => setHoveredSankeyNode(n.id)}
                          onMouseLeave={() => setHoveredSankeyNode(null)}
                          onFocus={() => setFocusedSankeyNode(n.id)}
                          onBlur={() => setFocusedSankeyNode(null)}
                          className="viz-flow-node"
                          role="img"
                          aria-label={`${nodeLabel(n.id, n.label)} · ${formatDecimalString(preciseStr(n.exitValue), { locale })} ${ccy}`}
                          tabIndex={0}
                        >
                          <title>{nodeLabel(n.id, n.label)}</title>
                          <rect
                            x={r.x}
                            y={r.y}
                            width={r.w}
                            height={r.h}
                            rx="10"
                            fill={isLeakage ? "var(--ember-wash)" : "var(--sheet)"}
                            stroke={
                              isLeakage
                                ? "var(--ember-ink)"
                                : highlightedSankeyNode === n.id
                                  ? "var(--glacier)"
                                  : isOutput
                                    ? "var(--lagoon-ink)"
                                    : "var(--line-control)"
                            }
                            strokeWidth="1.25"
                          />
                          {isLeakage && (
                            <rect
                              x={r.x + 1}
                              y={r.y + 1}
                              width={r.w - 2}
                              height={6}
                              rx="4"
                              fill="url(#sk-costs)"
                            />
                          )}
                          {isOutput && (
                            <rect
                              x={r.x + 2}
                              y={r.y + 8}
                              width={4}
                              height={r.h - 16}
                              rx="2"
                              fill="var(--lagoon-mark)"
                            />
                          )}
                          <text
                            x={r.x + textOffsetX}
                            y={isLeakage ? midY - 1 : midY - 4}
                            fill="var(--ink)"
                            fontSize="13"
                            fontWeight="500"
                          >
                            {nodeLabel(n.id, n.label).slice(0, 22)}
                          </text>
                          <text
                            x={r.x + textOffsetX}
                            y={isLeakage ? midY + 18 : midY + 16}
                            fill={isLeakage ? "var(--ember-ink)" : "var(--ink-2)"}
                            fontSize="13"
                            fontWeight={isLeakage ? "500" : "400"}
                          >
                            {formatDecimalString(preciseStr(n.exitValue), { locale })} {ccy}
                          </text>
                        </g>
                      );
                    })}
                  </>
                );
              })()}
            </svg>
          </div>
        )}
      </EditorialSheet>
      <MuseumLabel
        finding={
          comparatorTab === "sankey"
            ? t("review.sankeyCaptionLead")
            : `${t("review.firnCaptionLead")} (${activeBasisLabel}${activeGapBase && activeGapBps !== null ? ` · ${formatDecimalString(activeGapBase, { locale, signed: true })} ${ccy} / ${formatBps(activeGapBps, locale, { decimals: 0 })}` : ""})`
        }
        detail={comparatorTab === "sankey" ? t("review.sankeyCaptionBody") : t("review.firnCaptionBody")}
      />
    </figure>
  );
});

const FlowTableRow = React.memo(function FlowTableRow({
  row,
  ccy,
  outLabel,
  inLabel,
  rowIndex,
  virtualIndex,
  measureRef,
}: {
  readonly row: NetAssetFlowRow;
  readonly ccy: string;
  readonly outLabel: string;
  readonly inLabel: string;
  readonly rowIndex?: number;
  readonly virtualIndex?: number;
  readonly measureRef?: (node: HTMLTableRowElement | null) => void;
}) {
  return (
    <tr
      ref={measureRef}
      data-index={virtualIndex}
      aria-rowindex={rowIndex}
      className="hover:bg-well/60 transition-colors transition-quick"
    >
      <td className="py-3 pe-3">
        <StatusBadge
          state={row.direction === "out" ? "queued" : "succeeded"}
          label={row.direction === "out" ? outLabel : inLabel}
          tone={row.direction === "out" ? "neutral" : "lagoon"}
        />
      </td>
      <td className="py-3 pe-3 type-body-sm text-ink-2 whitespace-nowrap">{row.chain}</td>
      <td className="py-3 pe-3 type-body-sm font-medium text-ink">{row.asset}</td>
      <td className="py-3 pe-3 text-end type-body-sm text-ink whitespace-nowrap" data-ui-number="true">
        <bdi dir="ltr">{row.formattedQty}</bdi>
      </td>
      <td className="py-3 pe-3 text-end whitespace-nowrap">
        <Amount
          value={row.markBase}
          denom={ccy}
          signed={row.direction === "out"}
          outcome={row.markOutcome}
          className="type-body-sm"
        />
      </td>
      <td className="py-3 text-end whitespace-nowrap">
        <Amount
          value={row.exitBase}
          denom={ccy}
          signed={row.direction === "out"}
          outcome={row.unwindOutcome}
          className="type-body-sm"
        />
      </td>
    </tr>
  );
});

const VirtualizedFlowsTable = React.memo(function VirtualizedFlowsTable({
  flows,
  ccy,
}: {
  readonly flows: readonly NetAssetFlowRow[];
  readonly ccy: string;
}) {
  const { t } = usePreferences();
  const scrollRef = useRef<HTMLDivElement>(null);
  const virtualizer = useVirtualizer({
    count: flows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => 48,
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
  const outLabel = t("review.flowOut");
  const inLabel = t("review.flowIn");

  return (
    <div
      ref={scrollRef}
      tabIndex={0}
      role="region"
      aria-label={t("review.zone1")}
      data-testid="review-flows-virtual-scroll"
      className="max-h-128 overflow-auto"
    >
      <table className="w-full border-collapse text-start" aria-rowcount={flows.length + 1}>
        <thead className="sticky top-0 z-10 bg-paper">
          <tr className="border-b border-rule" aria-rowindex={1}>
            <th className="py-2.5 pe-3 type-th text-start">{t("review.colDirection")}</th>
            <th className="py-2.5 pe-3 type-th text-start">{t("review.colChain")}</th>
            <th className="py-2.5 pe-3 type-th text-start">{t("review.colAsset")}</th>
            <th className="py-2.5 pe-3 type-th text-end">{t("review.colQty")}</th>
            <th className="py-2.5 pe-3 type-th text-end">{t("review.accountingMark")}</th>
            <th className="py-2.5 type-th text-end">{t("review.realizableExit")}</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-rule">
          {paddingTop > 0 && (
            <tr aria-hidden="true" data-virtual-spacer="true">
              <td colSpan={6} style={{ height: `${paddingTop}px`, padding: 0, border: 0 }} />
            </tr>
          )}
          {virtualItems.map((vItem) => {
            const row = flows[vItem.index];
            if (!row) return null;
            return (
              <FlowTableRow
                key={row.id}
                row={row}
                ccy={ccy}
                outLabel={outLabel}
                inLabel={inLabel}
                rowIndex={vItem.index + 2}
                virtualIndex={vItem.index}
                measureRef={virtualizer.measureElement}
              />
            );
          })}
          {paddingBottom > 0 && (
            <tr aria-hidden="true" data-virtual-spacer="true">
              <td colSpan={6} style={{ height: `${paddingBottom}px`, padding: 0, border: 0 }} />
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
});

export interface ReviewFlowsSectionProps {
  readonly flows: readonly NetAssetFlowRow[];
  readonly ccy: string;
}

export const ReviewFlowsSection = React.memo(function ReviewFlowsSection({
  flows,
  ccy,
}: ReviewFlowsSectionProps) {
  const { t } = usePreferences();
  const outLabel = t("review.flowOut");
  const inLabel = t("review.flowIn");

  return (
    <EditorialSheet as="section" aria-labelledby="review-zone1" className="space-y-3">
      <h2 id="review-zone1" className="type-title text-ink review-anchor" tabIndex={-1}>
        {t("review.zone1")}
      </h2>
      {flows.length <= REVIEW_VIRTUALIZE_THRESHOLD ? (
        <div tabIndex={0} role="region" aria-label={t("review.zone1")} className="overflow-x-auto">
          <table className="w-full border-collapse text-start">
            <thead>
              <tr className="border-b border-rule">
                <th className="py-2.5 pe-3 type-th text-start">{t("review.colDirection")}</th>
                <th className="py-2.5 pe-3 type-th text-start">{t("review.colChain")}</th>
                <th className="py-2.5 pe-3 type-th text-start">{t("review.colAsset")}</th>
                <th className="py-2.5 pe-3 type-th text-end">{t("review.colQty")}</th>
                <th className="py-2.5 pe-3 type-th text-end">{t("review.accountingMark")}</th>
                <th className="py-2.5 type-th text-end">{t("review.realizableExit")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-rule">
              {flows.map((row) => (
                <FlowTableRow
                  key={row.id}
                  row={row}
                  ccy={ccy}
                  outLabel={outLabel}
                  inLabel={inLabel}
                />
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <VirtualizedFlowsTable flows={flows} ccy={ccy} />
      )}
    </EditorialSheet>
  );
});

const VirtualizedPinsList = React.memo(function VirtualizedPinsList({
  pins,
}: {
  readonly pins: readonly PostConditionPinItem[];
}) {
  const { locale, t } = usePreferences();
  const scrollRef = useRef<HTMLDivElement>(null);
  const virtualizer = useVirtualizer({
    count: pins.length,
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

  const items = virtualizer.getVirtualItems();
  const totalSize = virtualizer.getTotalSize();
  const paddingTop = items.length > 0 ? (items[0]?.start ?? 0) : 0;
  const lastItem = items[items.length - 1];
  const paddingBottom = lastItem ? Math.max(0, totalSize - lastItem.end) : totalSize;

  return (
    <div
      ref={scrollRef}
      tabIndex={0}
      data-testid="review-pins-virtual-scroll"
      className="mt-2 ms-7 max-h-96 overflow-y-auto border-t border-rule"
    >
      <ul
        className="divide-y divide-rule"
        style={{
          paddingTop: `${paddingTop}px`,
          paddingBottom: `${paddingBottom}px`,
        }}
      >
        {items.map((vItem) => {
          const pin = pins[vItem.index];
          if (!pin) return null;
          return (
            <li
              key={`${pin.index}-${pin.guardAddress}`}
              data-index={vItem.index}
              ref={virtualizer.measureElement}
              aria-setsize={pins.length}
              aria-posinset={vItem.index + 1}
              className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 py-2"
            >
              <span className="type-caption text-ink-2" data-ui-number="true">
                {t("review.guard.pinLabel")} {pin.index} · {formatInteger(pin.minOutChecks, locale)}{" "}
                {t("review.guard.minOut")} · {formatInteger(pin.codehashPins, locale)}{" "}
                {t("review.guard.codehash")}
              </span>
              <AddressChip address={pin.guardAddress} />
            </li>
          );
        })}
      </ul>
    </div>
  );
});

const OUTCOME_KEYS: Record<ValuationOutcomeKind, MessageKey> = {
  valued: "review.outcome.valued",
  locked: "review.outcome.locked",
  unpriced: "fin.unpriced",
  no_executable_route: "review.outcome.noRoute",
  incomplete: "review.outcome.incomplete",
};

export interface ReviewGuardsAndGasSectionProps {
  readonly guards: readonly SafetyGuardCheck[];
  readonly guardsPassed: number;
  readonly postConditionPins: readonly PostConditionPinItem[];
  readonly gasBreakdown: GasBreakdownItem;
  readonly ccy: string;
}

export const ReviewGuardsAndGasSection = React.memo(function ReviewGuardsAndGasSection({
  guards,
  guardsPassed,
  postConditionPins,
  gasBreakdown,
  ccy,
}: ReviewGuardsAndGasSectionProps) {
  const { locale, t } = usePreferences();

  const guardTitle = (g: SafetyGuardCheck): string => {
    switch (g.id) {
      case "g-revm":
        return t("review.guard.revm");
      case "g-approvals":
        return t("review.guard.approvals");
      case "g-postcond":
        return t("review.guard.postcond");
      case "g-friction":
        return t("review.guard.friction");
    }
  };
  const guardDetail = (g: SafetyGuardCheck): string => {
    switch (g.detailKind) {
      case "revm_pass":
        return t("review.guard.revmPass");
      case "revm_fail":
        return t("review.guard.revmFail");
      case "approvals_count":
        return `${t("review.guard.approvalsCount")} ${formatInteger(g.count ?? 0, locale)}`;
      case "approvals_none":
        return t("review.guard.approvalsNone");
      case "approvals_blocked":
        return t("review.guard.approvalsBlocked");
      case "postcond_verified":
        return `${t("review.guard.postcondVerified")} ${formatInteger(g.count ?? 0, locale)}`;
      case "postcond_missing":
        return t("review.guard.postcondMissing");
      case "postcond_failed":
        return t("review.guard.postcondFailed");
      case "friction_spread":
        return `${t("review.guard.frictionSpread")} ${formatBps(g.bps ?? 0, locale, { decimals: 0 })}`;
      case "friction_outcome": {
        const outcome = (g.outcome ?? "valued") as ValuationOutcomeKind;
        return `${t("review.guard.frictionOutcome")}: ${t(OUTCOME_KEYS[outcome] ?? "review.outcome.valued")}`;
      }
    }
  };

  return (
    <div className="grid grid-cols-1 gap-x-10 gap-y-10 md:grid-cols-12">
      <EditorialSheet as="section" aria-labelledby="review-zone3" className="space-y-2 md:col-span-7">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 id="review-zone3" className="type-title text-ink review-anchor" tabIndex={-1}>
            {t("review.zone3")}
          </h2>
          <span className="type-caption text-ink-2" data-ui-number="true" data-testid="guards-summary">
            {guardsPassed}/{guards.length} {t("review.guardsPassed")}
          </span>
        </div>
        <ul className="divide-y divide-rule">
          {guards.map((g) => (
            <li key={g.id} className="py-3">
              <div className="flex items-start gap-2.5 min-w-0">
                <StatusGlyph
                  state={g.status === "critical" ? "critical" : g.status === "warning" ? "caution" : "succeeded"}
                  className="mt-0.5"
                />
                <div className="min-w-0 flex-1">
                  <div className="type-body-sm font-medium text-ink">{guardTitle(g)}</div>
                  <p className="type-caption text-ink-2">{guardDetail(g)}</p>
                </div>
              </div>
              {g.id === "g-postcond" && postConditionPins.length > 0 && (
                postConditionPins.length <= REVIEW_VIRTUALIZE_THRESHOLD ? (
                  <ul className="mt-2 ms-7 divide-y divide-rule border-t border-rule">
                    {postConditionPins.map((pin) => (
                      <li
                        key={`${pin.index}-${pin.guardAddress}`}
                        className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 py-2"
                      >
                        <span className="type-caption text-ink-2" data-ui-number="true">
                          {t("review.guard.pinLabel")} {pin.index} · {formatInteger(pin.minOutChecks, locale)}{" "}
                          {t("review.guard.minOut")} · {formatInteger(pin.codehashPins, locale)}{" "}
                          {t("review.guard.codehash")}
                        </span>
                        <AddressChip address={pin.guardAddress} />
                      </li>
                    ))}
                  </ul>
                ) : (
                  <VirtualizedPinsList pins={postConditionPins} />
                )
              )}
            </li>
          ))}
        </ul>
        <Link
          href="/rails"
          className="inline-flex min-h-6 items-center gap-1 rounded-md px-1 py-0.5 type-caption font-medium text-glacier hover:underline max-lg:min-h-11"
        >
          {t("nav.railMap")} →
        </Link>
      </EditorialSheet>

      <EditorialSheet as="section" aria-labelledby="review-zone5" className="space-y-2 md:col-span-5">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 id="review-zone5" className="type-title text-ink">
            {t("review.zone5")}
          </h2>
          <span className="type-caption text-ink-3">
            {gasBreakdown.label === "simulated" ? t("review.gas.simulated") : t("review.gas.predicted")}
          </span>
        </div>
        <HairlineRows
          rows={[
            {
              id: "used",
              term: t("review.gas.usedLimit"),
              detail: (
                <span data-ui-number="true">
                  {formatInteger(gasBreakdown.txGasUsed, locale)} /{" "}
                  {formatInteger(gasBreakdown.gasLimit, locale)}
                </span>
              ),
            },
            {
              id: "exec",
              term: t("review.gas.execution"),
              detail: <Amount value={gasBreakdown.executionFeeBase} denom={ccy} className="type-body-sm" />,
            },
            {
              id: "l1",
              term: t("review.gas.l1"),
              detail: <Amount value={gasBreakdown.l1DataFeeBase} denom={ccy} className="type-body-sm" />,
            },
            {
              id: "op",
              term: t("review.gas.operator"),
              detail: <Amount value={gasBreakdown.operatorFeeBase} denom={ccy} className="type-body-sm" />,
            },
            {
              id: "blob",
              term: t("review.gas.blob"),
              detail: <Amount value={gasBreakdown.blobFeeBase} denom={ccy} className="type-body-sm" />,
            },
            {
              id: "total",
              term: <span className="font-medium text-ink">{t("review.gas.total")}</span>,
              detail: <Amount value={gasBreakdown.totalFeeBase} denom={ccy} className="type-body-medium" />,
            },
          ]}
        />
      </EditorialSheet>
    </div>
  );
});
