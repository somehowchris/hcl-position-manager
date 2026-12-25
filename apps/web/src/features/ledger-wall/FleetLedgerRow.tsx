"use client";

import React, { memo } from "react";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { Amount, ExitGap } from "@/components/glacier/FinancialPrimitives";
import type { FleetPositionRow } from "@/lib/api/types";
import { formatPercentFromBps, type AppLocale } from "@/lib/format/amount";
import { humanizeIdentifier } from "@/lib/format/evm";
import type { MessageKey } from "@/lib/i18n/messages";

type RiskBand = FleetPositionRow["riskBand"];

const BAND_KEYS: Record<RiskBand, MessageKey> = {
  nominal: "fleet.band.nominal",
  caution: "fleet.band.caution",
  elevated: "fleet.band.elevated",
  critical: "fleet.band.critical",
  unassessed: "fleet.band.unassessed",
};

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

export interface FleetLedgerRowProps {
  readonly row: FleetPositionRow;
  readonly rowDomId: string;
  readonly virtualIndex: number;
  readonly startY: number;
  readonly isActive: boolean;
  readonly baseCurrency: string;
  readonly locale: AppLocale;
  readonly t: (key: MessageKey) => string;
  readonly measureRef?: (el: HTMLDivElement | null) => void;
  readonly onSelectRow: (positionId: string) => void;
}

export const FleetLedgerRow = memo(function FleetLedgerRow({
  row,
  rowDomId,
  virtualIndex,
  startY,
  isActive,
  baseCurrency,
  locale,
  t,
  measureRef,
  onSelectRow,
}: FleetLedgerRowProps) {
  return (
    <div
      id={rowDomId}
      ref={measureRef}
      data-index={virtualIndex}
      role="row"
      aria-rowindex={virtualIndex + 2}
      aria-selected={isActive}
      onClick={() => onSelectRow(row.positionId)}
      style={{
        position: "absolute",
        top: 0,
        left: 0,
        width: "100%",
        transform: `translateY(${startY}px)`,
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
