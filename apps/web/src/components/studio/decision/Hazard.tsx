import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { Money, useReview } from "./Review";

export function Hazard() {
  const { option, hazard } = useReview();
  const call = (
    <div className="d-offender">
      <p className="d-label">Offending call · Base</p>
      <code>USDC.approve({hazard.spender}, MAX_UINT256)</code>
      <p>DELEGATECALL also targets unverified code.</p>
    </div>
  );
  return (
    <section className={"d-hazard d-hazard-" + option} data-lock="Hazard">
      <div className="d-hatch" aria-hidden="true" />
      <div className="d-hazard-body">
        <div className="d-consequence">
          <h2 className="d-row"><StatusGlyph state="critical" decorative />Do not sign.</h2>
          <p>This call gives an unapproved spender unlimited access to your USDC.</p>
          <p>Simulated loss <strong><Money raw={hazard.loss} loss /></strong> · {hazard.bps} bps exceeds the 250 bps limit.</p>
        </div>
        {option !== "C" && call}
        <details open={option === "C"}>
          <summary>Guard evidence · {hazard.diagnostic}</summary>
          {option === "C" && call}
          <code>{hazard.reason}</code>
        </details>
        <div className="d-recovery">
          <p><strong>Export blocked.</strong> Remove the flagged approval and untrusted call, then simulate again.</p>
          <details>
            <summary>Inspect repair steps</summary>
            <p>Check the spender against the allowlist. Limit any replacement approval to the required
              amount and verify the target code hash before continuing.</p>
          </details>
        </div>
      </div>
    </section>
  );
}
