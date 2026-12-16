import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { RISK_THRESHOLDS } from "@/lib/domain/riskThresholds";
import { Money, useReview } from "./Review";

export function Hazard() {
  const { option, hazard } = useReview();
  return (
    <section className={"d-hazard d-hazard-" + option} data-lock="Hazard">
      <div className="d-hatch" aria-hidden="true" />
      <div className="d-hazard-body">
        <div className="d-consequence">
          <h2 className="d-row"><StatusGlyph state="critical" decorative />Do not sign.</h2>
          <p>An unapproved spender could withdraw all your USDC.</p>
          <div className="d-loss">
            <p className="d-label">Simulated loss</p>
            <p className="studio-type-figure"><Money raw={hazard.loss} loss /></p>
            <p>{hazard.bps} bps exceeds the {RISK_THRESHOLDS.spreadCapBps} bps limit.</p>
          </div>
          <div className="d-recovery">
            <p><strong>Export blocked.</strong> Remove the flagged approval and untrusted call, then simulate again.</p>
            <details>
              <summary>Inspect repair steps</summary>
              <p>Check the spender against the allowlist. Limit any replacement approval to the required
                amount and verify the target code hash before continuing.</p>
            </details>
          </div>
        </div>
        <div className="d-offender">
          <h3 className="d-label">Base · Unlimited USDC</h3>
          <div><p>Spender</p><code>{hazard.spender}</code></div>
          <p>Unverified call · <strong>DELEGATECALL</strong></p>
          <details>
            <summary>Guard evidence · {hazard.diagnostic}</summary>
            <code>USDC.approve({hazard.spender}, MAX_UINT256)</code>
            <code>{hazard.reason}</code>
          </details>
        </div>
      </div>
    </section>
  );
}
