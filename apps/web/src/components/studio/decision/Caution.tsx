import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { RISK_THRESHOLDS } from "@/lib/domain/riskThresholds";
import { Money, useReview } from "./Review";

export function Caution() {
  const { option, spread, threshold, valuation, warningCount } = useReview();
  return (
    <section className={"d-advice d-advice-" + option} aria-label="Plan advisory">
      <div>
        <h2 className="d-row studio-type-title">
          {option === "C" && <span className="d-count">{String(warningCount).padStart(2, "0")}</span>}
          <StatusGlyph state="caution" decorative /> Plan caution
        </h2>
        <p>Thin liquidity in the Pendle PT pool raises exit costs.</p>
      </div>
      <dl className="d-thresholds" aria-label="Exit costs in basis points">
        <div><dt>Warning</dt><dd>{threshold} bps</dd></div>
        <div><dt>Exit cost</dt><dd><strong>{spread} bps</strong></dd></div>
        <div><dt>Limit</dt><dd>{RISK_THRESHOLDS.spreadCapBps} bps</dd></div>
      </dl>
      <details>
        <summary>Inspect exit costs</summary>
        <p>The Solo exit is <Money raw={valuation.inefficiency_gap_base} /> below the accounting mark.
          Review the price impact before confirming the digest.</p>
      </details>
    </section>
  );
}
