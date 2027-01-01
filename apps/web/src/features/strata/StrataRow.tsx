"use client";

import React, { memo } from "react";
import { StatusBadge, StatusGlyph } from "@/components/glacier/StatusGlyph";
import { Amount, ExitGap } from "@/components/glacier/FinancialPrimitives";
import type { StrataNodeData } from "@/lib/api/types";
import { RISK_THRESHOLDS } from "@/lib/domain/riskThresholds";
import { formatBps, formatDecimalString, type AppLocale } from "@/lib/format/amount";
import { humanizeIdentifier } from "@/lib/format/evm";
import type { MessageKey } from "@/lib/i18n/messages";

/** Horizontal indent per tree level (px); the toggle is 24px so its centre sits at +12px. */
const INDENT = 20;
const TOGGLE_CENTER = 12;

export const SHARED_STRATA_PATTERN_PREFIX = "strata-lg";

/** Plain-language, localized risk flag (`pendle_maturity_27d` → "Matures in 27 days"). */
export function humanizeStrataFlag(
  flag: string,
  t: (key: MessageKey) => string,
  locale: AppLocale,
): string {
  const f = flag.toLowerCase();
  const maturity = f.match(/maturity_(\d+)d$/);
  if (maturity?.[1]) {
    const n = Number(maturity[1]);
    return `${t("strata.flag.maturesIn")} ${n} ${n === 1 ? t("strata.flag.day") : t("strata.flag.days")}`;
  }
  if (f === "clmm_narrow_tick_band") return t("strata.flag.clmmNarrow");
  const borrow = f.match(/^variable_borrow_rate_(\d+)bps$/);
  if (borrow?.[1]) {
    return `${t("strata.flag.borrowRate")} ${formatBps(Number(borrow[1]), locale, { decimals: 0 })}`;
  }
  return humanizeIdentifier(flag);
}

/**
 * Proportional Strata composition bar using ONE common monetary scale across principal, yield,
 * incentives, fees, and debt. References the single shared `<SvgPatternsDefs>` in `StrataView`
 * instead of embedding duplicate `<pattern>` nodes in every row.
 */
export const InlineStrataBar = memo(function InlineStrataBar({
  principal,
  yieldVal,
  incentives,
  fees,
  debt,
  patternPrefix = SHARED_STRATA_PATTERN_PREFIX,
  ariaLabel,
}: {
  readonly principal: number;
  readonly yieldVal: number;
  readonly incentives: number;
  readonly fees: number;
  readonly debt: number;
  readonly patternPrefix?: string;
  readonly ariaLabel: string;
}) {
  const posP = Math.max(0, principal);
  const posY = Math.max(0, yieldVal);
  const posI = Math.max(0, incentives);
  const absF = Math.abs(fees);
  const absD = Math.abs(debt);

  const posTotal = posP + posY + posI;
  const negTotal = absF + absD;
  const totalSpan = Math.max(1, posTotal + negTotal);

  const barW = 112;
  const startX = 4;
  // ONE strictly proportional linear monetary scale across principal, yield, incentives, fees, and debt.
  // Zero artificial 50%/35%/25% component caps; only a tiny 2px sliver floor keeps non-zero fees perceptible.
  const pxPerUnit = barW / totalSpan;
  const rawFW = absF > 0 ? Math.max(2, absF * pxPerUnit) : 0;
  const rawDW = absD > 0 ? Math.max(2, absD * pxPerUnit) : 0;
  const rawYW = posY > 0 ? Math.max(2, posY * pxPerUnit) : 0;
  const rawIW = posI > 0 ? Math.max(2, posI * pxPerUnit) : 0;
  const rawPW = posP > 0 ? posP * pxPerUnit : 0;
  const rawSum = rawFW + rawDW + rawPW + rawYW + rawIW;
  const shrink = rawSum > barW ? barW / rawSum : 1;

  const fW = rawFW * shrink;
  const dW = rawDW * shrink;
  const negW = fW + dW;
  const zeroX = startX + negW;
  const yW = rawYW * shrink;
  const iW = rawIW * shrink;
  const pW = posP > 0 ? Math.max(0, startX + barW - zeroX - 1 - yW - iW) : 0;

  return (
    <svg
      width="96"
      height="16"
      viewBox="0 0 120 16"
      className="inline-block align-middle"
      role="img"
      aria-label={ariaLabel}
    >
      {dW > 0.5 && (
        <rect
          x={zeroX - fW - dW}
          y="3"
          width={dW}
          height="10"
          rx="1.5"
          fill={`url(#${patternPrefix}-debt)`}
          stroke="var(--ember-ink)"
          strokeWidth="0.75"
        />
      )}
      {fW > 0.5 && (
        <rect x={zeroX - fW} y="3" width={fW} height="10" rx="1" fill={`url(#${patternPrefix}-costs)`} />
      )}
      <line x1={zeroX} y1="1" x2={zeroX} y2="15" stroke="var(--ink-2)" strokeWidth="1" />
      {pW > 0.5 && (
        <rect
          x={zeroX + 1}
          y="3"
          width={pW}
          height="10"
          rx="1.5"
          fill={`url(#${patternPrefix}-principal)`}
        />
      )}
      {yW > 0.5 && (
        <rect x={zeroX + 1 + pW} y="3" width={yW} height="10" fill={`url(#${patternPrefix}-yield)`} />
      )}
      {iW > 0.5 && (
        <rect
          x={zeroX + 1 + pW + yW}
          y="3"
          width={iW}
          height="10"
          rx="1.5"
          fill={`url(#${patternPrefix}-incentives)`}
        />
      )}
    </svg>
  );
});

export interface StrataRowProps {
  readonly node: StrataNodeData;
  readonly rowIndex: number;
  readonly posInSet: number;
  readonly setSize: number;
  readonly guides: readonly boolean[];
  readonly isLast: boolean;
  readonly isExpanded: boolean;
  readonly isSelected: boolean;
  readonly hasSubtreeCaution: boolean;
  readonly hasSubtreeDebt: boolean;
  readonly ownsMaturity: boolean;
  readonly baseCurrency: string;
  readonly locale: AppLocale;
  readonly t: (key: MessageKey) => string;
  readonly controlId: string;
  readonly onSelect: (positionId: string) => void;
  readonly onToggleExpand: (positionId: string) => void;
  readonly onTreeKeyDown: (ev: React.KeyboardEvent, node: StrataNodeData) => void;
  readonly onFocusInspector: () => void;
  readonly measureRef?: (el: HTMLTableRowElement | null) => void;
}

// Collapsing a branch shifts every subsequent row's two index attributes.
// Keep both on the <tr> so unchanged labels and amounts stay memoized.
export const StrataRow = memo(function StrataRow({
  rowIndex,
  posInSet,
  setSize,
  measureRef,
  ...cells
}: StrataRowProps) {
  const { node, isExpanded, isSelected, onSelect } = cells;
  return (
    <tr
      ref={measureRef}
      data-index={rowIndex}
      role="row"
      aria-rowindex={rowIndex + 2}
      aria-level={node.layerDepth + 1}
      aria-posinset={posInSet}
      aria-setsize={setSize}
      aria-expanded={node.children.length > 0 ? isExpanded : undefined}
      aria-selected={isSelected}
      data-testid={`strata-row-${node.positionId}`}
      onClick={() => onSelect(node.positionId)}
      className="viz-strata-row cursor-pointer transition-colors transition-quick aria-[selected=false]:hover:bg-paper"
    >
      <StrataCells {...cells} />
    </tr>
  );
});

const StrataCells = memo(function StrataCells({
  node,
  guides,
  isLast,
  isExpanded,
  isSelected,
  hasSubtreeCaution,
  hasSubtreeDebt,
  ownsMaturity,
  baseCurrency,
  locale,
  t,
  controlId,
  onSelect,
  onToggleExpand,
  onTreeKeyDown,
  onFocusInspector,
}: Omit<StrataRowProps, "rowIndex" | "posInSet" | "setSize" | "measureRef">) {
  const hasChildren = node.children.length > 0;
  const depth = node.layerDepth;
  const muted = node.isLookThroughOnly;
  const elbowX = (depth - 1) * INDENT + TOGGLE_CENTER;
  const signedFees =
    Math.abs(Number(node.feesBase)) > 0
      ? (-Math.abs(Number(node.feesBase))).toFixed(2)
      : "0.00";
  const compositionAria = `${t("strata.colStrata")}: ${t("strata.colPrincipal")} ${formatDecimalString(node.principalBase, { locale })}, ${t("strata.colYield")} ${formatDecimalString(node.yieldBase, { locale })}, ${t("strata.colIncentives")} ${formatDecimalString(node.incentivesBase, { locale })}, ${t("strata.colFees")} ${formatDecimalString(signedFees, { locale, signed: true })}`;
  const displayLabel = node.label.replace(/\s*->\s*/g, " → ");
  const formatHealth = (bps: number): string =>
    formatDecimalString((bps / 10000).toFixed(2), {
      locale,
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    });

  return (
    <>
      {/* Tree column: continuous guides + elbow connector + 2-line focusable label button */}
      <td role="gridcell" className="relative ps-3 pe-2 py-2 align-middle">
        {guides.map((continues, level) =>
          continues ? (
            <span
              key={`g-${level}`}
              aria-hidden="true"
              className="absolute w-px bg-line-control"
              style={{
                insetInlineStart: `${12 + level * INDENT + TOGGLE_CENTER}px`,
                top: "-1px",
                bottom: 0,
              }}
            />
          ) : null,
        )}
        {depth > 0 && (
          <>
            <span
              aria-hidden="true"
              className={`absolute border-s ${
                muted ? "border-dashed border-ink-3" : "border-line-control"
              }`}
              style={{
                insetInlineStart: `${12 + elbowX}px`,
                top: "-1px",
                bottom: isLast ? "50%" : 0,
              }}
            />
            <span
              aria-hidden="true"
              className={`absolute border-t ${
                muted ? "border-dashed border-ink-3" : "border-line-control"
              }`}
              style={{
                insetInlineStart: `${12 + elbowX}px`,
                top: "50%",
                width: `${INDENT - TOGGLE_CENTER}px`,
              }}
            />
          </>
        )}
        <div
          className="relative flex min-h-10 items-center gap-1.5 min-w-0"
          style={{ paddingInlineStart: `${depth * INDENT}px` }}
        >
          {hasChildren ? (
            <button
              type="button"
              tabIndex={-1}
              data-testid={`strata-toggle-${node.positionId}`}
              aria-label={`${isExpanded ? t("strata.collapseRow") : t("strata.expandRow")} ${node.label}`}
              aria-expanded={isExpanded}
              onClick={(ev) => {
                ev.stopPropagation();
                onToggleExpand(node.positionId);
              }}
              onKeyDown={(ev) => onTreeKeyDown(ev, node)}
              className="portfolio-claims-action relative z-10 inline-flex h-6 w-6 shrink-0 items-center justify-center rounded text-ink-2 hover:bg-well hover:text-ink"
            >
              <svg width="12" height="12" viewBox="0 0 12 12" fill="none" aria-hidden="true">
                <path
                  d={isExpanded ? "M2.5 4.5L6 8L9.5 4.5" : "M4.5 2.5L8 6L4.5 9.5"}
                  stroke="currentColor"
                  strokeWidth="1.5"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
            </button>
          ) : (
            <span className="inline-block h-6 w-6 shrink-0" aria-hidden="true" />
          )}

          <div className="min-w-0 flex-1 space-y-0.5">
            <div className="flex items-start gap-2 min-w-0">
              <button
                type="button"
                id={controlId}
                tabIndex={isSelected ? 0 : -1}
                data-testid={`strata-select-${node.positionId}`}
                aria-pressed={isSelected}
                title={displayLabel}
                onClick={(ev) => {
                  ev.stopPropagation();
                  onSelect(node.positionId);
                }}
                onKeyDown={(ev) => onTreeKeyDown(ev, node)}
                className={`portfolio-claims-action min-w-0 flex-1 text-start break-words type-body-sm font-medium hover:underline underline-offset-4 ${
                  muted ? "text-ink-3" : "text-ink"
                }`}
              >
                {displayLabel}
              </button>
              {!isExpanded && hasChildren && hasSubtreeCaution && (
                <StatusGlyph state="caution" size={16} />
              )}
              {!isExpanded && hasChildren && hasSubtreeDebt && (
                <span className="shrink-0 type-caption font-medium text-ember-ink">
                  {t("strata.debt")}
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-x-1.5 gap-y-1 min-w-0 type-caption text-ink-3">
              <span
                className="min-w-0 truncate"
                title={`L${depth} · ${humanizeIdentifier(node.protocol)} · ${node.chain}`}
              >
                L{depth} · {humanizeIdentifier(node.protocol)}
              </span>
              <span aria-hidden="true" className="shrink-0">
                ·
              </span>
              <span className="shrink-0">{node.chain}</span>
              {node.maturityDate && ownsMaturity && (
                <span
                  data-testid="strata-maturity-pill"
                  className="shrink-0 whitespace-nowrap rounded bg-saffron-wash px-1.5 py-0.5 font-medium text-saffron-ink"
                  title={humanizeStrataFlag(node.maturityDate, t, locale)}
                >
                  {humanizeStrataFlag(node.maturityDate, t, locale)}
                </span>
              )}
              {muted && (
                <span
                  className="shrink-0 whitespace-nowrap text-ink-2"
                  title={t("fin.lookThroughExposure")}
                >
                  · {t("fin.lookThroughExposure")}
                </span>
              )}
              {(node.healthFactorBps !== null ||
                (node.gapBps !== null &&
                  node.markBase !== null &&
                  node.exitBase !== null &&
                  node.markOutcome === "valued" &&
                  node.unwindOutcome === "valued")) && (
                <span className="strata-mobile-metrics" data-testid={`strata-mobile-metrics-${node.positionId}`}>
                  {node.healthFactorBps !== null && (
                    <StatusBadge
                      state={
                        node.healthFactorBps < RISK_THRESHOLDS.healthCriticalBps
                          ? "critical"
                          : node.healthFactorBps < RISK_THRESHOLDS.healthCautionBps
                            ? "caution"
                            : "succeeded"
                      }
                      label={`HF ${formatHealth(node.healthFactorBps)}`}
                      tone={
                        node.healthFactorBps < RISK_THRESHOLDS.healthCriticalBps
                          ? "garnet"
                          : node.healthFactorBps < RISK_THRESHOLDS.healthCautionBps
                            ? "saffron"
                            : "lagoon"
                      }
                    />
                  )}
                  {node.gapBps !== null &&
                    node.markBase !== null &&
                    node.exitBase !== null &&
                    node.markOutcome === "valued" &&
                    node.unwindOutcome === "valued" && (
                      <span className="type-caption text-ink-2 tabular-nums" data-ui-number="true">
                        <ExitGap bps={node.gapBps} />
                      </span>
                    )}
                </span>
              )}
            </div>
          </div>
        </div>
        {isSelected && (
          <button
            type="button"
            onClick={(event) => {
              event.stopPropagation();
              onFocusInspector();
            }}
            data-testid="strata-open-inspector"
            className="mt-1 inline-flex min-h-11 items-center type-caption font-medium text-glacier hover:underline xl:hidden"
          >
            {t("strata.inspectSelected")}
          </button>
        )}
      </td>

      {/* Mark — look-through amounts prefixed with ↳ so they never read as accounting-negative */}
      <td role="gridcell" className="portfolio-claims-valuation pe-3 text-end">
        <span className="portfolio-claims-value-label">{t("strata.colMark")} ({baseCurrency})</span>
        {muted && node.markOutcome === "valued" && node.markBase !== null ? (
          <span
            data-ui-number="true"
            className="type-caption text-ink-3"
            title={t("fin.lookThroughNotSummed")}
          >
            {`↳ ${formatDecimalString(node.markBase, { locale })}`}
          </span>
        ) : (
          <Amount
            value={node.markOutcome === "valued" ? node.markBase : null}
            outcome={node.markOutcome}
            className={`type-caption ${muted ? "text-ink-3" : ""}`}
          />
        )}
      </td>

      {/* Realizable Exit */}
      <td role="gridcell" className="portfolio-claims-valuation pe-3 text-end">
        <span className="portfolio-claims-value-label">{t("strata.colExit")} ({baseCurrency})</span>
        {muted && node.unwindOutcome === "valued" && node.exitBase !== null ? (
          <span
            data-ui-number="true"
            className="type-caption font-medium text-ink-3"
            title={t("fin.lookThroughNotSummed")}
          >
            {`↳ ${formatDecimalString(node.exitBase, { locale })}`}
          </span>
        ) : (
          <Amount
            value={node.unwindOutcome === "valued" ? node.exitBase : null}
            outcome={node.unwindOutcome}
            className={`type-caption font-medium ${muted ? "text-ink-3" : ""}`}
          />
        )}
      </td>

      {/* Gap */}
      <td
        role="gridcell"
        className="pe-3 text-end whitespace-nowrap type-caption text-ink-2"
        data-ui-number="true"
      >
        {node.gapBps !== null && node.markBase !== null && node.exitBase !== null &&
          node.markOutcome === "valued" && node.unwindOutcome === "valued"
          ? <ExitGap bps={node.gapBps} />
          : <ExitGap bps={null} />}
      </td>

      {/* Yield */}
      <td role="gridcell" className="pe-3 text-end whitespace-nowrap">
        {muted && node.yieldBase !== null ? (
          <span
            data-ui-number="true"
            className="type-caption text-ink-3"
            title={t("fin.lookThroughNotSummed")}
          >
            {`↳ ${formatDecimalString(node.yieldBase, { locale, signed: true })}`}
          </span>
        ) : (
          <Amount
            value={node.yieldBase}
            signed
            className={`type-caption ${muted ? "text-ink-3" : ""}`}
          />
        )}
      </td>

      {/* Health Factor (unified RISK_THRESHOLDS: 1.50 caution / 1.30 critical) */}
      <td
        role="gridcell"
        className="pe-3 text-end whitespace-nowrap type-caption"
        data-ui-number="true"
      >
        {node.healthFactorBps !== null ? (
          <StatusBadge
            state={
              node.healthFactorBps < RISK_THRESHOLDS.healthCriticalBps
                ? "critical"
                : node.healthFactorBps < RISK_THRESHOLDS.healthCautionBps
                  ? "caution"
                  : "succeeded"
            }
            label={formatHealth(node.healthFactorBps)}
            tone={
              node.healthFactorBps < RISK_THRESHOLDS.healthCriticalBps
                ? "garnet"
                : node.healthFactorBps < RISK_THRESHOLDS.healthCautionBps
                  ? "saffron"
                  : "lagoon"
            }
          />
        ) : (
          <span className="text-ink-3">—</span>
        )}
      </td>

      {/* Composition Bar */}
      <td role="gridcell" className="viz-strata-composition pe-3 text-end whitespace-nowrap">
        <InlineStrataBar
          principal={Number(node.principalBase)}
          yieldVal={Number(node.yieldBase)}
          incentives={Number(node.incentivesBase)}
          fees={Number(node.feesBase)}
          debt={Number(node.debtBase)}
          ariaLabel={compositionAria}
        />
      </td>
    </>
  );
});
