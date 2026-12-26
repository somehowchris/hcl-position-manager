import type { ReactNode } from "react";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import type { FleetPositionRow, StrataNodeData } from "@/lib/api/types";
import { RISK_THRESHOLDS } from "@/lib/domain/riskThresholds";
import { formatDecimalString } from "@/lib/format/amount";
import { exitGapRuler, strataPortfolio, studioFixtures } from "../../../../stories/studio/shared/studioFixtures";
import { fleetPortfolio } from "../../../../stories/studio/shared/studioFleetFixture";
import "./portfolio.css";

export type Candidate = { option: "A" | "B" | "C" };
export const fleet = fleetPortfolio.fleetRows;
export const claims = strataPortfolio.strataTree;
export const cap = RISK_THRESHOLDS.spreadCapBps;

// A row can be visible in its own scrollport while below the page fold.
export function focusInView(element: HTMLElement | null) {
  element?.focus({ preventScroll: true });
  element?.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
}

// Overlay fixture 09 outcomes and a locked route without adding or renaming positions.
const degraded = studioFixtures.degraded;
export const partialFleet = fleet.map((row, index): FleetPositionRow => {
  if (index > 2) return row;
  const unavailable = index === 0 ? degraded.no_route_dual_valuation : degraded.unpriced_dual_valuation;
  const unpriced = index === 1 && unavailable.mark_outcome === "unpriced";
  return {
    ...row, markBase: unpriced ? null : row.markBase, markOutcome: unpriced ? "unpriced" : "valued",
    exitBase: null, gapBps: null, unwindOutcome: index === 2 ? "locked" : unpriced ? "unpriced" : "no_executable_route",
    riskBand: "unassessed", status: "incomplete", reasonCodes: [], exceptionNote: "Exit unavailable",
  };
});

export function Num({ value, signed = false, reason = "Unavailable", unit = "" }: {
  value: number | string | null; signed?: boolean; reason?: string; unit?: string;
}) {
  const { locale } = usePreferences();
  return value === null ? <span className="pf-muted">— {reason}</span> :
    <bdi dir="ltr" data-ui-number="">{formatDecimalString(String(value), { locale, signed })}{unit}</bdi>;
}

export function exitReason(row: FleetPositionRow) {
  switch (row.unwindOutcome) {
    case "locked": return "Locked";
    case "unpriced": return "Unpriced";
    case "no_executable_route": return "No route";
    default: return "Unavailable";
  }
}

export function explanation(row: FleetPositionRow) {
  if (row.exitBase === null) return exitReason(row);
  if (row.healthFactorBps !== null && row.healthFactorBps < RISK_THRESHOLDS.healthCautionBps) return "Low health factor";
  if (row.gapBps !== null && row.gapBps >= cap) return "Exit gap above cap";
  if (row.reasonCodes.length) return "Elevated spread";
  return "Within exit policy";
}

export function tag(row: FleetPositionRow) {
  return row.label.split(" · ")[1] ?? row.positionId;
}

export function label(row: FleetPositionRow) {
  return row.label.split(" · ")[0];
}

export function claimName(node: StrataNodeData) {
  return node.label.split(/ -> | \(| \/ /)[0];
}

export function Risk({ row }: { row: FleetPositionRow }) {
  return <span className="pf-risk" data-band={row.riskBand}>
    <span aria-hidden="true">{{ nominal: "○", caution: "△", elevated: "▲", critical: "◆", unassessed: "?" }[row.riskBand]}</span>
    {row.riskBand}
  </span>;
}

export function Ruler({ gap }: { gap: number | null }) {
  const point = exitGapRuler(gap);
  if (point.kind === "unavailable") return <span className="pf-muted">— No gap</span>;
  return <span className="pf-ruler">
    <span aria-hidden="true"><i style={{ left: exitGapRuler(cap).percent + "%" }} />
      {point.kind !== "zero" && <b style={{ left: point.percent + "%" }} />}
    </span>
    <bdi dir="ltr">{gap} bp</bdi>
  </span>;
}

export function Page({ section, title, children, actions, narrow = false }: {
  section: string; title: string; children: ReactNode; actions?: ReactNode; narrow?: boolean;
}) {
  return <main className={"pf studio-type-body" + (narrow ? " pf-narrow" : "")}>
    <header className="pf-head">
      <div>
        <div className="pf-kicker"><svg width="24" height="16" aria-hidden="true" viewBox="0 0 24 16">
          <path fill="currentColor" d="M0 15 9 0l3 5-6 10zm9 0 8-13 7 13h-6l-2-4-2 4z"/>
        </svg>{section}<span> / </span>Demo</div>
        <h1 className="studio-type-page">{title}</h1>
      </div>
      {actions && <div className="pf-tools">{actions}</div>}
    </header>
    {children}
  </main>;
}
