import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { Money, useReview } from "./Review";

export function Caution() {
  const { option, spread, threshold, valuation, warningCount } = useReview();
  return (
    <section className={"d-advice d-advice-" + option} aria-label="Plan advisory">
      <h2 className="d-row studio-type-title">
        {option === "C" && <span className="d-count">{String(warningCount).padStart(2, "0")}</span>}
        <StatusGlyph state="caution" decorative /> Plan caution
      </h2>
      <div>
        <p className="studio-type-section">Exit costs reach {spread} bps</p>
        <p>Thin liquidity in the Pendle PT pool puts costs above the {threshold} bps warning threshold,
          below the 250 bps limit.</p>
        <details>
          <summary>Inspect exit costs</summary>
          <p>The Solo exit is <Money raw={valuation.inefficiency_gap_base} /> below the accounting mark.
            Review the price impact before confirming the digest.</p>
        </details>
      </div>
    </section>
  );
}
