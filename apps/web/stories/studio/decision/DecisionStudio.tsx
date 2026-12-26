import { useLayoutEffect, useRef, useState } from "react";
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
  Caution: ["caution", "expired", "changed", "warning", "race"],
  Hazard: ["hazard", "BlockedByHazard"],
  LockedStates: ["expired", "offline", "preview", "demo", "MissingCertificate", "StaleBlockPin", "SimulationPending", "changed", "clean"],
  SignRail: [...timers, "failed", "conflict", "hazard", "caution", "missingPlan"],
  CertificateLatch: timers,
  HoldToArm: [...timers, "race"],
  DigestConfirm: ["caution", "changed", "missingPlan", "final", "expired", "race"],
  GuardEvidence: ["conflict", "failed", "clean", "hazard"],
};

function Surface({ family, resimulate }: { family: Family; resimulate: () => void }) {
  const { lock, seconds, eligible } = useReview();
  if (family === "Verdict") return <Verdict />;
  if (lock === "Hazard") return <Hazard />;
  const guard = family === "GuardEvidence";
  const latch = family === "CertificateLatch";
  const hold = family === "HoldToArm";
  const digest = family === "DigestConfirm";
  const heading = latch ? "Certificate lifetime" : guard ? "Guard checks" : lock ? "Export status" :
    hold ? "Confirm the Safe hash" : digest ? "Verify this plan" : family === "Caution" ? "Review exit costs" : "Export status";
  return (
    <div className="d-page d-stack">
      <div className="d-between"><h1 className="studio-type-page" tabIndex={-1}>{heading}</h1><Pin /></div>
      {guard && <GuardEvidence />}
      {lock && !(guard && lock === "Guards") && <LockedStates resimulate={latch ? resimulate : undefined} />}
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
      {!lock && <div className="d-between d-action-row">
        <p className="studio-type-title">{eligible ? "Unsigned preview ready" : hold ? "Confirm the hash first" : "Confirm the suffix first"}</p>
        <ExportControls />
      </div>}
    </div>
  );
}

interface Props {
  family: Family;
  option: Option;
  initial?: Scenario;
}

type FocusTarget = "fixture" | "reset" | "certificate";

export function DecisionStudio({ family, option, initial }: Props) {
  const [state, setState] = useState({
    scenario: initial ?? choices[family][0]!, revision: 0, gap: 1, focus: null as FocusTarget | null,
  });
  return <Session key={state.revision} family={family} option={option} initial={state.scenario} gap={state.gap}
    focus={state.focus} reset={(scenario, gap, focus) => setState({ scenario, revision: state.revision + 1, gap, focus })} />;
}

function Session({ family, option, initial, gap, focus, reset }: Required<Props> & {
  gap: number;
  focus: FocusTarget | null;
  reset: (scenario: Scenario, gap: number, focus: FocusTarget) => void;
}) {
  const { model, armCount, calls, webCode, nativeCode } = useSession(family, option, initial, gap);
  const { lock, seconds, lifetime } = model;
  const main = useRef<HTMLElement>(null);
  const fixture = useRef<HTMLSelectElement>(null);
  const restart = useRef<HTMLButtonElement>(null);
  const previous = useRef(lock);
  const hadFocus = useRef(false);
  // A keyed session discards every trace of the last review. Restore the
  // initiating control before paint, including inside comparison iframes.
  useLayoutEffect(() => {
    if (focus === "fixture") fixture.current?.focus();
    if (focus === "reset") restart.current?.focus();
    if (focus === "certificate") main.current?.querySelector<HTMLElement>("h1")?.focus();
  }, [focus]);
  useLayoutEffect(() => {
    if (lock === "Expired" && previous.current !== lock && hadFocus.current && document.hasFocus() &&
        (document.activeElement === document.body || document.activeElement?.matches(":disabled"))) {
      const scope = main.current?.querySelector("dialog[open]") ?? main.current;
      scope?.querySelector<HTMLElement>("[data-lock] h2")?.focus();
    }
    previous.current = lock;
  }, [lock]);

  const latch = family === "CertificateLatch";
  const resimulate = () => reset("clean", 1 - (seconds ?? 0) / lifetime, "certificate");
  const controls = (
    <footer className="d-controls d-between">
      <label className="d-row">Fixture
        <select ref={fixture} value={initial} onChange={(event) => reset(event.target.value as Scenario, 1, "fixture")}>
          {choices[family].map((key) => <option key={key} value={key}>{scenarios[key]}</option>)}
        </select>
      </label>
      {!(latch && lock) && <button ref={restart} type="button" className="d-button"
        onClick={latch ? resimulate : () => reset(initial, 1, "reset")}>
        {latch ? "Resimulate" : "Reset fixture"}
      </button>}
    </footer>
  );
  const announcement = lock === "Identity" ? "" : seconds === 0 ? "Certificate expired. Export locked." :
    seconds !== null && seconds <= 20 ? "Certificate expires within 20 seconds." : "";
  return (
    <ReviewContext.Provider value={model}>
      <main ref={main} onFocusCapture={() => { hadFocus.current = true; }} className="d-studio studio-type-body" data-family={family} data-option={option}
        data-web={webCode} data-native={nativeCode} data-eligible={model.eligible}
        data-armed-count={armCount} data-export-count={calls.export} data-copy-count={calls.copy}>
        <header className={"d-mast d-between" + (family === "Verdict" && !lock && option !== "B" ? " studio-field" : "")}>
          <span className="d-row"><Waymark /><strong>HPM</strong><span>Review</span></span>
          <span className="d-label">Simulation only</span>
        </header>
        <span role="status" data-threshold className="sr-only">{announcement}</span>
        {family === "SignRail" ? <SignRail controls={controls} /> : <>
          <Surface family={family} resimulate={resimulate} />
          {controls}
        </>}
      </main>
    </ReviewContext.Provider>
  );
}
