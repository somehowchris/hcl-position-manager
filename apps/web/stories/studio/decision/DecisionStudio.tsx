import { useState } from "react";
import { Caution } from "@/components/studio/decision/Caution";
import { CertificateLatch } from "@/components/studio/decision/CertificateLatch";
import { DigestConfirm } from "@/components/studio/decision/DigestConfirm";
import { GuardEvidence } from "@/components/studio/decision/GuardEvidence";
import { Hazard } from "@/components/studio/decision/Hazard";
import { HoldToArm } from "@/components/studio/decision/HoldToArm";
import { LockedStates } from "@/components/studio/decision/LockedStates";
import { Binding, ExportControls, Pin, ReviewContext, Solo, useReview, type Option } from "@/components/studio/decision/Review";
import { SignRail } from "@/components/studio/decision/SignRail";
import { Verdict, Waymark } from "@/components/studio/decision/Verdict";
import "@/components/studio/decision/decision.css";
import { scenarios, useSession, type Family, type Scenario } from "./session";

const timers = ["clean", "nominal", "warning", "final", "expired", "MissingCertificate", "changed"] as const;
const choices: Record<Family, readonly Scenario[]> = {
  Verdict: Object.keys(scenarios) as Scenario[],
  Caution: ["caution", "expired", "changed"],
  Hazard: ["hazard", "BlockedByHazard"],
  LockedStates: ["expired", "offline", "preview", "demo", "MissingCertificate", "StaleBlockPin", "SimulationPending", "changed", "clean"],
  SignRail: [...timers, "failed", "conflict", "hazard", "caution", "missingPlan"],
  CertificateLatch: timers,
  HoldToArm: [...timers, "race"],
  DigestConfirm: ["caution", "changed", "missingPlan", "final", "expired", "race"],
  GuardEvidence: ["conflict", "failed", "clean", "hazard"],
};

function Surface({ family }: { family: Family }) {
  const { lock, seconds, eligible } = useReview();
  if (family === "Verdict") return <Verdict />;
  if (lock === "Hazard") return <Hazard />;
  const guard = family === "GuardEvidence";
  const latch = family === "CertificateLatch";
  const hold = family === "HoldToArm";
  const digest = family === "DigestConfirm";
  const heading = latch ? "Certificate lifetime" : hold ? "Confirm the Safe hash" : guard ? "Guard checks" :
    digest ? "Verify this plan" : family === "Caution" ? "Review exit costs" : "Export status";
  return (
    <div className="d-page d-stack">
      <div className="d-between"><h1 className="studio-type-page">{heading}</h1><Pin /></div>
      {guard && <GuardEvidence />}
      {lock && <LockedStates />}
      {latch && seconds !== null && <div className="d-panel d-stack">
        <CertificateLatch />
        <Binding />
      </div>}
      {!lock && !guard && !latch && <>
        {family === "Caution" && <Caution />}
        <div className="d-panel d-stack">
          <div className="d-between"><Solo small /><CertificateLatch variant="C" /></div>
          {(digest || family === "Caution") && <DigestConfirm />}
          {hold && <HoldToArm />}
          {family === "LockedStates" && <Binding />}
        </div>
      </>}
      {(hold || digest) && lock && <div className="d-panel">{hold ? <HoldToArm /> : <DigestConfirm />}</div>}
      <div className="d-between d-action-row">
        <p className="studio-type-title">{eligible ? "Eligible for export" : !lock && hold ? "Confirmation required" : "Export locked"}</p>
        <ExportControls />
      </div>
    </div>
  );
}

interface Props {
  family: Family;
  option: Option;
  initial?: Scenario;
}

export function DecisionStudio({ family, option, initial }: Props) {
  const [state, setState] = useState({ scenario: initial ?? choices[family][0]!, revision: 0, gap: 1 });
  return <Session key={state.revision} family={family} option={option} initial={state.scenario} gap={state.gap}
    reset={(scenario, gap) => setState({ scenario, revision: state.revision + 1, gap })} />;
}

function Session({ family, option, initial, gap, reset }: Required<Props> & {
  gap: number; reset: (scenario: Scenario, gap: number) => void;
}) {
  const { model, armCount, calls, webCode, nativeCode } = useSession(family, option, initial, gap);
  const { lock, seconds, lifetime } = model;
  const controls = (
    <footer className="d-controls d-between">
      <label className="d-row">Fixture
        <select value={initial} onChange={(event) => reset(event.target.value as Scenario, 1)}>
          {choices[family].map((key) => <option key={key} value={key}>{scenarios[key]}</option>)}
        </select>
      </label>
      <button type="button" className="d-button" onClick={() => reset(
        family === "CertificateLatch" ? "clean" : initial, 1 - (seconds ?? 0) / lifetime,
      )}>{family === "CertificateLatch" ? "Resimulate" : "Reset fixture"}</button>
    </footer>
  );
  const announcement = seconds === 0 ? "Certificate expired. Export locked." :
    seconds !== null && seconds <= 20 ? "Certificate expires within 20 seconds." : "";
  return (
    <ReviewContext.Provider value={model}>
      <main className="d-studio studio-type-body" data-family={family} data-option={option}
        data-web={webCode} data-native={nativeCode} data-eligible={model.eligible}
        data-armed-count={armCount} data-export-count={calls.export} data-copy-count={calls.copy}>
        <header className={"d-mast d-between" + (family === "Verdict" && !lock && option === "A" ? " studio-field" : "")}>
          <span className="d-row"><Waymark /><strong>HPM</strong><span>Review</span></span>
          <span className="d-label">Simulation only</span>
        </header>
        <span role="status" data-threshold className="sr-only">{announcement}</span>
        {family === "SignRail" ? <SignRail controls={controls} /> : <>
          <Surface family={family} />
          {controls}
        </>}
      </main>
    </ReviewContext.Provider>
  );
}
