import { useState } from "react";
import type { Candidate } from "./model";
import { Desk, Icon, useDecisionFocus } from "./parts";

function Code({ value }: { value: string }) {
  return <bdi dir="ltr" className="ho-code" data-studio-figure="">
    <span>{value.slice(0, 3)}</span>{" "}<span>{value.slice(3)}</span>
  </bdi>;
}

export function LinkSAS({ option }: Candidate) {
  const [changed, setChanged] = useState(false);
  const [decision, setDecision] = useState<"waiting" | "match" | "cancel">("waiting");
  const desktop = "a7f4d9";
  const phone = changed ? "a7f4b9" : desktop;
  const mismatch = desktop !== phone;
  const { action, reset } = useDecisionFocus(decision !== "waiting");
  const devices = [
    { icon: "desktop", label: "This desktop", code: desktop },
    { icon: "phone", label: "Companion phone", code: phone },
  ] as const;

  return (
    <Desk section="Pairing">
      <article className="ho-paper ho-stack ho-link" data-option={option}>
        <div className="ho-between ho-link-tools">
          <div className="ho-kicker">HPM Link / Pairing SAS</div>
          <label className="ho-inline"><input type="checkbox" checked={changed}
            onChange={event => { setChanged(event.target.checked); setDecision("waiting"); }} />Show different codes</label>
        </div>
        <h1 className="studio-type-page">Compare all six characters</h1>
        <p>Check the short authentication string (SAS) on both screens.</p>
        {option === "C" ? (
          <div className="ho-stack">
            <div className="ho-large-code studio-field"><span>Desktop pairing SAS</span><Code value={desktop} /></div>
            <div className="ho-between"><span className="ho-inline"><Icon name="phone" />Companion phone</span><Code value={phone} /></div>
          </div>
        ) : (
          <div className="ho-devices">
            {devices.map(device => (
              <div key={device.icon} className="ho-device">
                <h2 className="ho-inline"><Icon name={device.icon} size={24} />{device.label}</h2>
                <Code value={device.code} />
              </div>
            ))}
          </div>
        )}
        <p className="ho-note">Pairing only. The HPM approval digest identifies a plan and the wallet signing hash identifies a transaction.</p>
        {decision === "waiting" ? <>
          {mismatch && <div role="alert" className="ho-alert"><Icon name="stop" />Codes differ. Cancel this pairing.</div>}
          <div className="ho-actions">
            <button type="button" className="ho-primary" ref={mismatch ? undefined : action} disabled={mismatch}
              onClick={() => { if (!mismatch) setDecision("match"); }}><Icon name="check" />Codes match</button>
            <button type="button" ref={mismatch ? action : undefined} onClick={() => setDecision("cancel")}><Icon name="close" />Mismatch — cancel</button>
          </div>
        </> : (
          <div className="ho-between">
            <strong role="status">{decision === "cancel" ? "Pairing cancelled. No devices linked." : "Match acknowledged in preview. No devices linked."}</strong>
            <button type="button" ref={reset} onClick={() => setDecision("waiting")}>Reset preview</button>
          </div>
        )}
      </article>
    </Desk>
  );
}
