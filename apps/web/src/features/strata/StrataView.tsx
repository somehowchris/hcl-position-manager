"use client";

/**
 * Route 3 (`/positions`): Strata — Recursive Claim-Graph Position Tree (ADR-026 / SPEC-10 §6.3).
 *
 * - Strictly live portfolio fetched from `GET /api/hpm/v1/positions` (fail-closed 503 offline & empty states).
 * - 40px standard rows in a fixed-layout table: the label column is wide and every text span
 *   truncates on itself (never mid-glyph on a flex container).
 * - Continuous vertical + elbow tree connectors (dashed for look-through layers).
 * - Expand / collapse controls live in the table header row.
 * - Sticky `<tfoot>`: "Owned total … · look-through not summed" (0 double-counting).
 * - Composition bars (principal / yield / incentives / fees / debt) with an inline legend.
 * - The ownership summary precedes the interactive claim path and inline Layer Attribution.
 *   Owned PnL is computed as
 *   NAV_end − NAV_start − net contributions and reconciled against backend realized + unrealized;
 *   look-through layers show "n/a — look-through (not owned)".
 */

import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { StatusBadge, StatusGlyph } from "@/components/glacier/StatusGlyph";
import {
  DemoModeBanner,
  EmptyStateCard,
  OfflineStateCard,
} from "@/components/glacier/BrandArt";
import {
  FigureStrip,
  HairlineRows,
  type HairlineRow,
} from "@/components/glacier/Surfaces";
import { Amount, ExitGap, SvgPatternsDefs } from "@/components/glacier/FinancialPrimitives";
import { fetchPortfolioPositions } from "@/lib/api/client";
import {
  fetchPortfolioCached,
  getCachedPortfolio,
  hydratePortfolioCache,
  subscribePortfolioInvalidation,
} from "@/lib/api/workbenchCache";
import type { ApiResult, PortfolioData, StrataNodeData } from "@/lib/api/types";
import { RISK_THRESHOLDS } from "@/lib/domain/riskThresholds";
import { formatBps, formatDecimalString, formatInteger, type AppLocale } from "@/lib/format/amount";
import { humanizeIdentifier } from "@/lib/format/evm";
import type { MessageKey } from "@/lib/i18n/messages";
import "./strata.css";

/** Horizontal indent per tree level (px); the toggle is 24px so its centre sits at +12px. */
const INDENT = 20;
const TOGGLE_CENTER = 12;

function collectAllExpandableIds(nodes: readonly StrataNodeData[]): string[] {
  const ids: string[] = [];
  const walk = (list: readonly StrataNodeData[]) => {
    for (const n of list) {
      if (n.children.length > 0) {
        ids.push(n.positionId);
        walk(n.children);
      }
    }
  };
  walk(nodes);
  return ids;
}

function findNodeLineage(nodes: readonly StrataNodeData[], id: string | null): StrataNodeData[] {
  if (id === null) return [];
  for (const node of nodes) {
    if (node.positionId === id) return [node];
    const descendants = findNodeLineage(node.children, id);
    if (descendants.length > 0) return [node, ...descendants];
  }
  return [];
}

function findFirstOwnedId(nodes: readonly StrataNodeData[]): string | null {
  for (const node of nodes) {
    if (!node.isLookThroughOnly) return node.positionId;
    const nested = findFirstOwnedId(node.children);
    if (nested) return nested;
  }
  return nodes[0]?.positionId ?? null;
}

function visibleSelection(
  tree: readonly StrataNodeData[],
  id: string | null,
  expanded: ReadonlySet<string>,
): StrataNodeData | null {
  const lineage = findNodeLineage(tree, id);
  return lineage.find((node) => !expanded.has(node.positionId)) ?? lineage.at(-1) ?? tree[0] ?? null;
}

function gatherSubtreeWarnings(node: StrataNodeData): { hasCaution: boolean; hasDebt: boolean } {
  let hasCaution = node.riskFlags.length > 0;
  let hasDebt = Number(node.debtBase) < 0;
  for (const child of node.children) {
    const sub = gatherSubtreeWarnings(child);
    hasCaution = hasCaution || sub.hasCaution;
    hasDebt = hasDebt || sub.hasDebt;
  }
  return { hasCaution, hasDebt };
}

/**
 * A maturity flag belongs to the layer that actually matures (e.g. the Pendle PT), not to the
 * wrappers / funding root above it that merely inherit the flag from a descendant.
 */
function ownsMaturity(node: StrataNodeData): boolean {
  if (!node.maturityDate) return false;
  return !node.children.some((child) => child.maturityDate === node.maturityDate);
}

/** Plain-language, localized risk flag (`pendle_maturity_27d` → "Matures in 27 days"). */
function humanizeFlag(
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
 * incentives, fees, and debt (Fable P1-7). Tiny fees ($6.20 vs $39,800 principal) stay at their
 * honest proportional sliver instead of an exaggerated fixed negative slot.
 */
function InlineStrataBar({
  principal,
  yieldVal,
  incentives,
  fees,
  debt,
  idSuffix,
  ariaLabel,
}: {
  readonly principal: number;
  readonly yieldVal: number;
  readonly incentives: number;
  readonly fees: number;
  readonly debt: number;
  readonly idSuffix: string;
  readonly ariaLabel: string;
}) {
  const safeId = idSuffix.replace(/[^a-zA-Z0-9_-]/g, "_");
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
      <SvgPatternsDefs idPrefix={`st-${safeId}`} />
      {dW > 0.5 && (
        <rect
          x={zeroX - fW - dW}
          y="3"
          width={dW}
          height="10"
          rx="1.5"
          fill={`url(#st-${safeId}-debt)`}
          stroke="var(--ember-ink)"
          strokeWidth="0.75"
        />
      )}
      {fW > 0.5 && (
        <rect x={zeroX - fW} y="3" width={fW} height="10" rx="1" fill={`url(#st-${safeId}-costs)`} />
      )}
      <line x1={zeroX} y1="1" x2={zeroX} y2="15" stroke="var(--ink-2)" strokeWidth="1" />
      {pW > 0.5 && (
        <rect
          x={zeroX + 1}
          y="3"
          width={pW}
          height="10"
          rx="1.5"
          fill={`url(#st-${safeId}-principal)`}
        />
      )}
      {yW > 0.5 && (
        <rect x={zeroX + 1 + pW} y="3" width={yW} height="10" fill={`url(#st-${safeId}-yield)`} />
      )}
      {iW > 0.5 && (
        <rect
          x={zeroX + 1 + pW + yW}
          y="3"
          width={iW}
          height="10"
          rx="1.5"
          fill={`url(#st-${safeId}-incentives)`}
        />
      )}
    </svg>
  );
}

function LegendSwatch({ patternId }: { readonly patternId: string }) {
  return (
    <svg width="16" height="10" viewBox="0 0 16 10" aria-hidden="true" className="shrink-0">
      <rect x="0.5" y="0.5" width="15" height="9" rx="1.5" fill={`url(#${patternId})`} stroke="var(--line-control)" strokeWidth="0.75" />
    </svg>
  );
}

interface VisibleRow {
  readonly node: StrataNodeData;
  readonly posInSet: number;
  readonly setSize: number;
  /** For each ancestor level L < depth − 1: does the ancestor at depth L + 1 have a next sibling? */
  readonly guides: readonly boolean[];
  readonly isLast: boolean;
}

export interface StrataViewProps {
  readonly initialResult: ApiResult<PortfolioData> | null;
}

export function StrataView({ initialResult }: StrataViewProps) {
  const { locale, t } = usePreferences();
  const [result, setResult] = useState<ApiResult<PortfolioData> | null>(() => {
    if (initialResult) {
      hydratePortfolioCache(initialResult);
      return initialResult;
    }
    return getCachedPortfolio();
  });
  const hasInitializedTreeRef = useRef(Boolean(result?.ok && result.data.strataTree.length > 0));
  const [expandedIds, setExpandedIds] = useState<ReadonlySet<string>>(() =>
    result?.ok ? new Set(collectAllExpandableIds(result.data.strataTree)) : new Set(),
  );
  const [selectedId, setSelectedId] = useState<string | null>(() =>
    result?.ok ? findFirstOwnedId(result.data.strataTree) : null,
  );

  const requestId = useRef(0);
  const refresh = useCallback(async () => {
    const id = ++requestId.current;
    const fresh = await fetchPortfolioCached(fetchPortfolioPositions);
    if (id !== requestId.current) return;
    setResult(fresh);
    if (fresh.ok) {
      if (!hasInitializedTreeRef.current && fresh.data.strataTree.length > 0) {
        hasInitializedTreeRef.current = true;
        setExpandedIds(new Set(collectAllExpandableIds(fresh.data.strataTree)));
      }
      setSelectedId((prev) => prev ?? findFirstOwnedId(fresh.data.strataTree));
    }
  }, []);

  useEffect(() => {
    if (initialResult) {
      hydratePortfolioCache(initialResult);
    }
    const warmLive =
      (initialResult !== null && initialResult.ok && initialResult.source === "live") ||
      (initialResult === null && getCachedPortfolio() !== null);
    if (!warmLive) {
      void refresh();
    }
    const unsubscribe = subscribePortfolioInvalidation(() => {
      void refresh();
    });
    return () => {
      requestId.current++;
      unsubscribe();
    };
  }, [initialResult, refresh]);

  const treeControlPrefix = useId();
  const treeControlId = (id: string) => `${treeControlPrefix}-${encodeURIComponent(id)}`;
  const followClaimPath = (id: string) => {
    setSelectedId(id);
    const control = document.getElementById(treeControlId(id));
    control?.scrollIntoView({ block: "nearest" });
    control?.focus({ preventScroll: true });
  };

  const isDemo = Boolean(result?.ok && result.source === "demo");
  const tree = useMemo(() => (result?.ok ? result.data.strataTree : []), [result]);
  const baseCurrency = result?.ok ? result.data.baseCurrency : "USDC";

  const changeExpansion = (next: ReadonlySet<string>) => {
    setExpandedIds(next);
    setSelectedId(visibleSelection(tree, selectedNode?.positionId ?? null, next)?.positionId ?? null);
  };

  const toggleExpand = (id: string) => {
    const next = new Set(expandedIds);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    changeExpansion(next);
  };

  const focusInspector = () => {
    const inspector = document.getElementById("strata-layer-inspector");
    inspector?.scrollIntoView({ block: "start" });
    inspector?.focus({ preventScroll: true });
  };

  const visibleRows = useMemo(() => {
    const rows: VisibleRow[] = [];
    const walk = (list: readonly StrataNodeData[], guides: readonly boolean[], depth: number) => {
      list.forEach((node, idx) => {
        const isLast = idx === list.length - 1;
        rows.push({ node, posInSet: idx + 1, setSize: list.length, guides, isLast });
        if (node.children.length > 0 && expandedIds.has(node.positionId)) {
          walk(node.children, depth === 0 ? [] : [...guides, !isLast], depth + 1);
        }
      });
    };
    walk(tree, [], 0);
    return rows;
  }, [tree, expandedIds]);

  const parentById = useMemo(() => {
    const parents = new Map<string, string>();
    const walk = (list: readonly StrataNodeData[], parentId: string | null) => {
      for (const n of list) {
        if (parentId !== null) parents.set(n.positionId, parentId);
        walk(n.children, n.positionId);
      }
    };
    walk(tree, null);
    return parents;
  }, [tree]);

  const onTreeKeyDown = (ev: React.KeyboardEvent, rowIndex: number, node: StrataNodeData) => {
    const hasChildren = node.children.length > 0;
    const isExpanded = expandedIds.has(node.positionId);
    const focusRow = (targetId: string) => {
      setSelectedId(targetId);
      window.requestAnimationFrame(() => {
        const el = document.getElementById(treeControlId(targetId));
        el?.scrollIntoView({ block: "nearest" });
        el?.focus({ preventScroll: true });
      });
    };

    switch (ev.key) {
      case "ArrowDown": {
        const next = visibleRows[rowIndex + 1];
        if (!next) return;
        ev.preventDefault();
        focusRow(next.node.positionId);
        return;
      }
      case "ArrowUp": {
        const prev = visibleRows[rowIndex - 1];
        if (!prev) return;
        ev.preventDefault();
        focusRow(prev.node.positionId);
        return;
      }
      case "ArrowRight": {
        if (!hasChildren) return;
        ev.preventDefault();
        if (!isExpanded) {
          const next = new Set(expandedIds);
          next.add(node.positionId);
          changeExpansion(next);
        } else {
          const firstChild = visibleRows[rowIndex + 1];
          if (firstChild) focusRow(firstChild.node.positionId);
        }
        return;
      }
      case "ArrowLeft": {
        if (hasChildren && isExpanded) {
          ev.preventDefault();
          const next = new Set(expandedIds);
          next.delete(node.positionId);
          changeExpansion(next);
          return;
        }
        const parentId = parentById.get(node.positionId);
        if (parentId) {
          ev.preventDefault();
          focusRow(parentId);
        }
        return;
      }
      case "Home": {
        const first = visibleRows[0];
        if (!first) return;
        ev.preventDefault();
        focusRow(first.node.positionId);
        return;
      }
      case "End": {
        const last = visibleRows[visibleRows.length - 1];
        if (!last) return;
        ev.preventDefault();
        focusRow(last.node.positionId);
        return;
      }
      default:
        return;
    }
  };

  const selectedNode = useMemo(
    () => visibleSelection(tree, selectedId, expandedIds),
    [tree, selectedId, expandedIds],
  );

  // Inherited maturity flags stay on the layer that actually matures (e.g. the Pendle PT).
  const selectedLayerFlags = selectedNode
    ? selectedNode.riskFlags.filter(
        (flag) => !flag.toLowerCase().includes("maturity") || ownsMaturity(selectedNode),
      )
    : [];

  const ownedTotals = useMemo(() => {
    let yieldSum = 0;
    let count = 0;
    let minHf: number | null = null;

    const walk = (list: readonly StrataNodeData[]) => {
      for (const n of list) {
        if (!n.isLookThroughOnly) {
          count += 1;
          yieldSum += Number(n.yieldBase);
          if (n.healthFactorBps !== null) {
            minHf = minHf === null ? n.healthFactorBps : Math.min(minHf, n.healthFactorBps);
          }
        }
        walk(n.children);
      }
    };
    walk(tree);
    return { yieldSum, count, minHf };
  }, [tree]);

  if (!result) {
    return (
      <div
        key="strata-loading"
        className="workbench-content workbench-route-content"
        aria-busy="true"
      />
    );
  }

  if (!result.ok) {
    return (
      <div key="strata-offline" className="workbench-content workbench-route-content space-y-6">
        <OfflineStateCard
          onRetry={refresh}
          status={result.status}
          title={result.title}
          detail={result.detail}
        />
      </div>
    );
  }

  if (tree.length === 0 || !selectedNode) {
    return (
      <div key="strata-empty" className="workbench-content workbench-route-content space-y-6">
        {isDemo && <DemoModeBanner />}
        <EmptyStateCard
          title={t("strata.emptyTitle")}
          detail={t("strata.emptyDetail")}
          testId="strata-empty-state"
        />
      </div>
    );
  }

  const { valuation } = result.data;
  const formatHealth = (bps: number): string =>
    formatDecimalString((bps / 10000).toFixed(2), {
      locale,
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    });

  // Honest owned PnL: NAV_end − NAV_start − net contributions (NAV_start = 0 since open, and the
  // backend principal is the cumulative net contribution). Look-through layers are not owned.
  const isOwned = !selectedNode.isLookThroughOnly;
  const claimPath = findNodeLineage(tree, selectedNode.positionId);
  const selectedMark = selectedNode.markOutcome === "valued" ? selectedNode.markBase : null;
  const selectedExit = selectedNode.unwindOutcome === "valued" ? selectedNode.exitBase : null;
  const navEnd = selectedMark === null ? null : Number(selectedMark);
  const netContributions = Number(selectedNode.principalBase);
  const ownedPnl =
    isOwned && navEnd !== null && Number.isFinite(navEnd) && Number.isFinite(netContributions)
      ? navEnd - netContributions
      : null;
  const backendPnl =
    selectedNode.realizedPnlBase != null && selectedNode.unrealizedPnlBase != null
      ? Number(selectedNode.realizedPnlBase) + Number(selectedNode.unrealizedPnlBase)
      : null;
  const pnlReconciled =
    ownedPnl !== null && backendPnl !== null ? Math.abs(ownedPnl - backendPnl) < 0.005 : null;

  const selectedSignedFees =
    Math.abs(Number(selectedNode.feesBase)) > 0
      ? (-Math.abs(Number(selectedNode.feesBase))).toFixed(2)
      : "0.00";
  const selectedCompositionAria = `${t("strata.colStrata")}: ${t("strata.colPrincipal")} ${formatDecimalString(selectedNode.principalBase, { locale })}, ${t("strata.colYield")} ${formatDecimalString(selectedNode.yieldBase, { locale })}, ${t("strata.colIncentives")} ${formatDecimalString(selectedNode.incentivesBase, { locale })}, ${t("strata.colFees")} ${formatDecimalString(selectedSignedFees, { locale, signed: true })}`;

  const attributionRows: HairlineRow[] = [
    {
      id: "mark",
      term: t("strata.colMark"),
      detail: <Amount value={selectedMark} outcome={selectedNode.markOutcome} denom={selectedNode.baseCurrency} className="type-body-sm" />,
    },
    {
      id: "exit",
      term: t("strata.colExit"),
      detail: <Amount value={selectedExit} outcome={selectedNode.unwindOutcome} denom={selectedNode.baseCurrency} className="type-body-sm" />,
    },
    {
      id: "gap",
      term: t("strata.colGap"),
      detail: (
        <span data-ui-number="true" className="type-body-sm text-ink-2">
          {selectedNode.gapBps !== null &&
          selectedMark !== null &&
          selectedExit !== null
            ? formatBps(selectedNode.gapBps, locale, { decimals: 0 })
            : "—"}
        </span>
      ),
    },
    {
      id: "health",
      term: t("strata.colHealth"),
      detail:
        selectedNode.healthFactorBps !== null ? (
          <StatusBadge
            state={
              selectedNode.healthFactorBps < RISK_THRESHOLDS.healthCriticalBps
                ? "critical"
                : selectedNode.healthFactorBps < RISK_THRESHOLDS.healthCautionBps
                  ? "caution"
                  : "succeeded"
            }
            label={formatHealth(selectedNode.healthFactorBps)}
            tone={
              selectedNode.healthFactorBps < RISK_THRESHOLDS.healthCriticalBps
                ? "garnet"
                : selectedNode.healthFactorBps < RISK_THRESHOLDS.healthCautionBps
                  ? "saffron"
                  : "lagoon"
            }
          />
        ) : (
          <span className="text-ink-3">—</span>
        ),
    },
    {
      id: "composition",
      term: t("strata.colStrata"),
      detail: (
        <InlineStrataBar
          principal={Number(selectedNode.principalBase)}
          yieldVal={Number(selectedNode.yieldBase)}
          incentives={Number(selectedNode.incentivesBase)}
          fees={Number(selectedNode.feesBase)}
          debt={Number(selectedNode.debtBase)}
          idSuffix={`insp-${selectedNode.positionId}`}
          ariaLabel={selectedCompositionAria}
        />
      ),
    },
    {
      id: "receipt",
      term: t("strata.receiptAsset"),
      detail: (
        <span className="type-code">
          {selectedNode.receiptQty} {selectedNode.receiptAsset}
        </span>
      ),
    },
    {
      id: "principal",
      term: t("strata.colPrincipal"),
      detail: <Amount value={selectedNode.principalBase} denom={selectedNode.baseCurrency} className="type-body-sm" />,
    },
    {
      id: "yield",
      term: t("strata.colYield"),
      detail: <Amount value={selectedNode.yieldBase} denom={selectedNode.baseCurrency} signed className="type-body-sm" />,
    },
    {
      id: "incentives",
      term: t("strata.colIncentives"),
      detail: (
        <Amount value={selectedNode.incentivesBase} denom={selectedNode.baseCurrency} signed className="type-body-sm" />
      ),
    },
    {
      id: "fees",
      term: t("strata.colFees"),
      detail: (
        <Amount
          value={
            Math.abs(Number(selectedNode.feesBase)) > 0
              ? (-Math.abs(Number(selectedNode.feesBase))).toFixed(2)
              : "0.00"
          }
          denom={selectedNode.baseCurrency}
          signed
          className="type-body-sm"
        />
      ),
    },
  ];

  const pnlRows: HairlineRow[] = isOwned
    ? [
        {
          id: "nav-end",
          term: t("strata.navEnd"),
          detail: (
            <Amount
              value={selectedMark}
              outcome={selectedNode.markOutcome}
              denom={selectedNode.baseCurrency}
              className="type-body-sm"
              provenance={{
                source: `Onchain ${humanizeIdentifier(selectedNode.protocol)} ${t("strata.provSourceTail")}`,
                block: selectedNode.provenance.block,
                method: t("strata.provMethod"),
                freshness: t("strata.provFreshness"),
              }}
            />
          ),
        },
        {
          id: "contrib",
          term: t("strata.netContributions"),
          detail: (
            <Amount
              value={(-netContributions).toFixed(2)}
              denom={selectedNode.baseCurrency}
              signed
              className="type-body-sm"
            />
          ),
        },
        ...(backendPnl !== null
          ? [
              {
                id: "backend",
                term: t("strata.pnlBackendCheck"),
                detail: (
                  <span className="inline-flex max-w-full flex-wrap items-baseline justify-end gap-x-1.5 gap-y-0.5">
                    <Amount
                      value={backendPnl.toFixed(2)}
                      denom={selectedNode.baseCurrency}
                      signed
                      className="type-body-sm"
                    />
                    {pnlReconciled !== null && (
                      <span
                        className={`inline-flex items-center gap-1 type-caption ${
                          pnlReconciled ? "text-lagoon-ink" : "text-saffron-ink"
                        }`}
                      >
                        <StatusGlyph state={pnlReconciled ? "succeeded" : "caution"} size={14} decorative />
                        {pnlReconciled ? t("strata.pnlReconciled") : t("strata.pnlMismatch")}
                      </span>
                    )}
                  </span>
                ),
              } satisfies HairlineRow,
            ]
          : []),
      ]
    : [];

  const provenanceRows: HairlineRow[] = [
    {
      id: "source",
      term: t("fin.source"),
      detail: `Onchain ${humanizeIdentifier(selectedNode.protocol)} ${t("strata.provSourceTail")}`,
    },
    { id: "block", term: t("fin.block"), detail: selectedNode.provenance.block, mono: true },
    { id: "method", term: t("fin.method"), detail: t("strata.provMethod") },
    { id: "freshness", term: t("fin.freshness"), detail: t("strata.provFreshness") },
  ];

  return (
    <div key="strata-live" className="strata-workbench">
      <header className="operate-hero-band strata-overview">
        <div className="workbench-content operate-hero-inner strata-overview-inner">
          <div className="min-w-0">
            <h1 className="type-page-title">{t("strata.titleLead")}</h1>
            <p className="operate-hero-subtitle">{t("strata.overviewDescription")}</p>
          </div>
          <div data-testid="strata-owned-summary">
            <FigureStrip ariaLabel={t("fin.ownedClaimsOnly")} items={[
              { id: "exit", label: t("strata.colExit"), value: <Amount value={valuation.exitBase} denom={baseCurrency} /> },
              { id: "mark", label: t("strata.colMark"), value: <Amount value={valuation.markBase} denom={baseCurrency} /> },
              { id: "gap", label: t("strata.colGap"),
                value: valuation.gapBps === null ? "—" : formatBps(valuation.gapBps, locale, { decimals: 0 }) },
              { id: "owned", label: t("fin.ownedClaimsOnly"), value: formatInteger(ownedTotals.count, locale) },
            ]} />
          </div>
        </div>
      </header>

      <div className="workbench-content workbench-route-content space-y-5">
        {isDemo && <DemoModeBanner />}
        {valuation.unvaluedCount > 0 && (
          <p className="flex items-start gap-2 type-body-sm text-ink-2" data-testid="strata-unvalued">
            <StatusGlyph state="incomplete" size={16} decorative />
            <span>{t("fleet.fig.unvalued")} · {formatInteger(valuation.unvaluedCount, locale)}</span>
          </p>
        )}

        <div className="strata-analysis">
          <section aria-labelledby="strata-claims-heading" className="strata-claim-field min-w-0">
            <div className="strata-claim-head">
              <h2 id="strata-claims-heading" className="strata-plate-heading">{t("strata.claimsTitle")}</h2>
              <nav aria-label={t("strata.claimPath")} className="strata-branch">
                <ol>
                  {claimPath.map((node) => {
                    const current = node.positionId === selectedNode.positionId;
                    return (
                      <li key={node.positionId} data-owned={!node.isLookThroughOnly}>
                        <button
                          type="button"
                          title={node.label}
                          aria-label={node.label}
                          aria-pressed={current}
                          data-testid={`strata-branch-${node.positionId}`}
                          onClick={() => followClaimPath(node.positionId)}
                        >
                          {node.layerKind === "funding_root" ? t("strata.pathFunding") : humanizeIdentifier(node.protocol)}
                        </button>
                      </li>
                    );
                  })}
                </ol>
                <p className="strata-branch-ownership">
                  {isOwned ? t("strata.custodyOwned") : t("strata.custodyLookThrough")}
                </p>
              </nav>
            </div>
            <div
              tabIndex={0}
              role="region"
              aria-label={t("strata.treeLabel")}
              className="strata-claim-scroll firn-scroll-y-cue overflow-x-auto max-h-144"
            >
              <table
                role="treegrid"
                aria-label={t("strata.treeLabel")}
                data-testid="strata-treegrid"
                className="portfolio-claims w-full md:min-w-176 table-fixed border-collapse text-start"
              >
                <colgroup>
                  {/* Label column: minmax(20rem, 36%) intent — roomy columns with clear numeric gutters. */}
                  <col style={{ width: "max(20rem, 36%)" }} />
                  <col style={{ width: "12%" }} />
                  <col style={{ width: "14%" }} />
                  <col style={{ width: "7%" }} />
                  <col style={{ width: "10%" }} />
                  <col style={{ width: "9%" }} />
                  <col style={{ width: "12%" }} />
                </colgroup>
                <thead className="strata-table-head sticky top-0 z-20">
                <tr className="border-b border-rule">
                  <th className="py-2.5 ps-3 pe-2 type-th text-start">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="truncate">{t("strata.colPosition")}</span>
                      <span className="flex shrink-0 items-center gap-3">
                        <button
                          type="button"
                          data-testid="strata-expand-all"
                          onClick={() => changeExpansion(new Set(collectAllExpandableIds(tree)))}
                          className="portfolio-claims-action type-caption font-medium text-glacier hover:underline underline-offset-4 whitespace-nowrap"
                        >
                          {t("strata.expandShort")}
                        </button>
                        <button
                          type="button"
                          data-testid="strata-collapse-all"
                          onClick={() => changeExpansion(new Set())}
                          className="portfolio-claims-action type-caption font-medium text-glacier hover:underline underline-offset-4 whitespace-nowrap"
                        >
                          {t("strata.collapseShort")}
                        </button>
                      </span>
                    </div>
                  </th>
                  <th className="py-2.5 pe-3 type-th text-end whitespace-nowrap">
                    {t("strata.colMark")} ({baseCurrency})
                  </th>
                  <th className="py-2.5 pe-3 type-th text-end whitespace-nowrap">
                    {t("strata.colExit")} ({baseCurrency})
                  </th>
                  <th className="py-2.5 pe-3 type-th text-end">{t("strata.colGap")}</th>
                  <th className="py-2.5 pe-3 type-th text-end whitespace-nowrap">
                    {t("strata.colYield")} ({baseCurrency})
                  </th>
                  <th className="py-2.5 pe-3 type-th text-end">{t("strata.colHealth")}</th>
                  <th className="py-2.5 pe-3 type-th text-end">{t("strata.colStrata")}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-rule">
                {visibleRows.map(({ node, posInSet, setSize, guides, isLast }, rowIndex) => {
                  const hasChildren = node.children.length > 0;
                  const isExpanded = expandedIds.has(node.positionId);
                  const isSelected = selectedNode.positionId === node.positionId;
                  const subtree = gatherSubtreeWarnings(node);
                  const depth = node.layerDepth;
                  const muted = node.isLookThroughOnly;
                  const elbowX = (depth - 1) * INDENT + TOGGLE_CENTER;
                  const signedFees =
                    Math.abs(Number(node.feesBase)) > 0
                      ? (-Math.abs(Number(node.feesBase))).toFixed(2)
                      : "0.00";
                  const compositionAria = `${t("strata.colStrata")}: ${t("strata.colPrincipal")} ${formatDecimalString(node.principalBase, { locale })}, ${t("strata.colYield")} ${formatDecimalString(node.yieldBase, { locale })}, ${t("strata.colIncentives")} ${formatDecimalString(node.incentivesBase, { locale })}, ${t("strata.colFees")} ${formatDecimalString(signedFees, { locale, signed: true })}`;

                  return (
                    <tr
                      key={node.positionId}
                      role="row"
                      aria-level={depth + 1}
                      aria-posinset={posInSet}
                      aria-setsize={setSize}
                      aria-expanded={hasChildren ? isExpanded : undefined}
                      aria-selected={isSelected}
                      data-testid={`strata-row-${node.positionId}`}
                      onClick={() => setSelectedId(node.positionId)}
                      className="viz-strata-row cursor-pointer transition-colors transition-quick aria-[selected=false]:hover:bg-paper"
                    >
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
                                toggleExpand(node.positionId);
                              }}
                              onKeyDown={(ev) => onTreeKeyDown(ev, rowIndex, node)}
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
                                id={treeControlId(node.positionId)}
                                tabIndex={isSelected ? 0 : -1}
                                data-testid={`strata-select-${node.positionId}`}
                                aria-pressed={isSelected}
                                title={node.label.replace(/\s*->\s*/g, " → ")}
                                onClick={(ev) => {
                                  ev.stopPropagation();
                                  setSelectedId(node.positionId);
                                }}
                                onKeyDown={(ev) => onTreeKeyDown(ev, rowIndex, node)}
                                className={`portfolio-claims-action min-w-0 flex-1 text-start break-words type-body-sm font-medium hover:underline underline-offset-4 ${
                                  muted ? "text-ink-3" : "text-ink"
                                }`}
                              >
                                {node.label.replace(/\s*->\s*/g, " → ")}
                              </button>
                              {!isExpanded && hasChildren && subtree.hasCaution && (
                                <StatusGlyph state="caution" size={16} />
                              )}
                              {!isExpanded && hasChildren && subtree.hasDebt && (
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
                              {node.maturityDate && ownsMaturity(node) && (
                                <span
                                  data-testid="strata-maturity-pill"
                                  className="shrink-0 whitespace-nowrap rounded bg-saffron-wash px-1.5 py-0.5 font-medium text-saffron-ink"
                                  title={humanizeFlag(node.maturityDate, t, locale)}
                                >
                                  {humanizeFlag(node.maturityDate, t, locale)}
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
                              focusInspector();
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
                          idSuffix={node.positionId}
                          ariaLabel={compositionAria}
                        />
                      </td>
                    </tr>
                  );
                })}
              </tbody>

              {/* Sticky Anti-Double-Counting Footer */}
              <tfoot className="strata-table-foot sticky bottom-0 z-20">
                <tr className="border-t border-line-control">
                  <td className="py-3 ps-3 pe-2">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <StatusGlyph state="final-sealed" size={16} decorative />
                      <span className="type-caption font-medium text-ink">
                        {t("fin.ownedClaimsOnly")} ({ownedTotals.count}) ·{" "}
                        <span className="font-normal text-ink-2">{t("fin.lookThroughNotSummed")}</span>
                      </span>
                    </div>
                  </td>
                  <td className="portfolio-claims-valuation py-3 pe-3 text-end">
                    <span className="portfolio-claims-value-label">{t("strata.colMark")} ({baseCurrency})</span>
                    <Amount
                      value={valuation.markBase}
                      data-testid="strata-total-mark"
                      className="type-caption font-medium"
                    />
                  </td>
                  <td className="portfolio-claims-valuation py-3 pe-3 text-end">
                    <span className="portfolio-claims-value-label">{t("strata.colExit")} ({baseCurrency})</span>
                    <Amount
                      value={valuation.exitBase}
                      data-testid="strata-total-exit"
                      className="type-caption font-medium"
                    />
                  </td>
                  <td
                    className="py-3 pe-3 text-end type-caption font-medium text-ink whitespace-nowrap"
                    data-ui-number="true"
                  >
                    {valuation.gapBps === null ? "—" : formatBps(valuation.gapBps, locale, { decimals: 0 })}
                  </td>
                  <td className="py-3 pe-3 text-end whitespace-nowrap">
                    <Amount value={ownedTotals.yieldSum.toFixed(2)} signed className="type-caption font-medium" />
                  </td>
                  <td className="py-3 pe-3 text-end type-caption text-ink-2 whitespace-nowrap" data-ui-number="true">
                    {ownedTotals.minHf !== null
                      ? `${t("strata.minHealth")} ${formatHealth(ownedTotals.minHf)}`
                      : "—"}
                  </td>
                  <td className="py-3 pe-3 text-end type-caption text-ink-3 whitespace-nowrap">
                    {t("strata.zeroDoubleCounted")}
                  </td>
                </tr>
              </tfoot>
            </table>
          </div>

          {/* Inline composition legend (same fills as the bars; hidden < 48rem when bar column is hidden) */}
          <svg width="0" height="0" aria-hidden="true" className="absolute">
            <SvgPatternsDefs idPrefix="strata-lg" />
          </svg>
          <ul
            aria-label={t("strata.legendLabel")}
            className="strata-composition-legend flex flex-wrap items-center gap-x-5 gap-y-1.5 type-caption text-ink-2"
          >
            {(
              [
                ["principal", "strata.colPrincipal"],
                ["yield", "strata.colYield"],
                ["incentives", "strata.colIncentives"],
                ["costs", "strata.colFees"],
                ["debt", "strata.debt"],
              ] as const
            ).map(([pattern, key]) => (
              <li key={pattern} className="inline-flex items-center gap-1.5">
                <LegendSwatch patternId={`strata-lg-${pattern}`} />
                <span>{t(key)}</span>
              </li>
            ))}
          </ul>
        </section>

          <aside id="strata-layer-inspector" tabIndex={-1} aria-labelledby="strata-layer-heading" className="strata-detail scroll-mt-16">
            <header className="strata-detail-header">
              <div className="strata-detail-eyebrow">
                <h2 id="strata-layer-heading" className="strata-plate-heading">{t("strata.inspectorTitle")}</h2>
                <span className="strata-ownership-label" data-owned={isOwned}>
                  {isOwned ? t("strata.custodyOwned") : t("strata.custodyLookThrough")} ·{" "}
                  {t("strata.layerLabel")} {formatInteger(selectedNode.layerDepth, locale)}
                </span>
              </div>
              <p className="strata-selected-label">{selectedNode.label}</p>
              <div className="strata-detail-exit">
                <span className="type-caption">{t("strata.colExit")}</span>
                <div className="strata-detail-exit-value">
                  <Amount
                    value={selectedExit}
                    outcome={selectedNode.unwindOutcome}
                    denom={selectedNode.baseCurrency}
                  />
                </div>
              </div>
            </header>

            <div className="strata-detail-body space-y-4">
              <HairlineRows rows={attributionRows} className="portfolio-claims-pnl" />

              <section aria-labelledby="strata-pnl-heading" className="space-y-1.5 border-t border-line-control pt-3">
                <div className="flex items-baseline justify-between gap-3">
                  <h3 id="strata-pnl-heading" className="type-body-sm font-medium text-ink">
                    {t("strata.pnlTitle")}
                  </h3>
                  {isOwned ? (
                    ownedPnl !== null ? (
                      <Amount
                        value={ownedPnl.toFixed(2)}
                        denom={selectedNode.baseCurrency}
                        signed
                        className="type-body-medium"
                      />
                    ) : (
                      <span className="type-body-sm text-ink-3">—</span>
                    )
                  ) : (
                    <span className="type-body-sm text-ink-2 text-end">{t("strata.pnlLookThrough")}</span>
                  )}
                </div>
                {isOwned ? (
                  <>
                    <HairlineRows rows={pnlRows} className="portfolio-claims-pnl" />
                    <p className="type-caption text-ink-3">{t("strata.pnlSinceOpen")}</p>
                  </>
                ) : (
                  <p className="type-caption text-ink-3">{t("strata.pnlLookThroughNote")}</p>
                )}
              </section>

              {selectedLayerFlags.length > 0 && (
                <section
                  aria-labelledby="strata-flags-heading"
                  className="space-y-1 border-t-2 border-saffron-mark pt-3"
                >
                  <h3
                    id="strata-flags-heading"
                    className="flex items-center gap-1.5 type-caption font-medium text-saffron-ink"
                  >
                    <StatusGlyph state="caution" size={14} decorative />
                    <span>{t("strata.riskFlagsTitle")}</span>
                  </h3>
                  <ul className="divide-y divide-rule">
                    {selectedLayerFlags.map((flag) => (
                      <li key={flag} className="py-1.5 type-body-sm text-ink">
                        {humanizeFlag(flag, t, locale)}
                      </li>
                    ))}
                  </ul>
                </section>
              )}

              <section aria-labelledby="strata-prov-heading" className="space-y-1 border-t border-rule pt-3">
                <h3 id="strata-prov-heading" className="type-caption font-medium text-ink-2">
                  {t("fin.provenanceTitle")}
                </h3>
                <HairlineRows rows={provenanceRows} layout="stack" />
              </section>
            </div>
          </aside>
        </div>
      </div>
    </div>
  );
}
