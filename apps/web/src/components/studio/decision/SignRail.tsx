import { useId, useRef, useState, type ReactNode } from "react";
import { Binding, ExportControls, Pin, Solo, useReview } from "./Review";
import { CertificateLatch } from "./CertificateLatch";
import { Caution } from "./Caution";
import { DigestConfirm } from "./DigestConfirm";
import { GuardEvidence } from "./GuardEvidence";
import { Hazard } from "./Hazard";
import { LockedStates, notices } from "./LockedStates";
import { Ledger } from "./Verdict";

function Evidence() {
  const { lock, advisory, needsDigest } = useReview();
  if (lock === "Hazard") return <Hazard />;
  return (
    <div className="d-stack">
      <LockedStates rail />
      {!lock && <Ledger />}
      {advisory && !lock && <Caution />}
      {needsDigest && !lock && <DigestConfirm />}
      <Binding />
      {(!lock || lock === "Guards") && <GuardEvidence />}
    </div>
  );
}

export function SignRail({ controls }: { controls: ReactNode }) {
  const { eligible, lock, option, guards } = useReview();
  const title = useId();
  const [sheetOpen, setSheetOpen] = useState(false);
  const dialog = useRef<HTMLDialogElement>(null);
  const passed = guards.filter((guard) => guard.result === "Passed").length;
  const reason = lock === "Hazard" ? "Do not sign." : lock ? notices[lock].title : "";
  const rail = (
    <aside className="d-rail" aria-label="Export decision" data-blocked={!!lock}>
      {lock ? <strong>Export locked · {reason}</strong> : <>
        <Solo small />
        <strong className="d-rail-status">{eligible ? "Unsigned preview ready" : "Export locked · Confirm digest"} · {passed}/{guards.length} checks passed</strong>
        <CertificateLatch variant="C" />
      </>}
      {option === "C" ? <button type="button" className="d-button d-primary" aria-haspopup="dialog"
        onClick={() => { setSheetOpen(true); dialog.current?.showModal(); }}>Review evidence</button> :
        !lock && <ExportControls compact />}
    </aside>
  );
  return (
    <div className={"d-rail-host d-rail-" + option}>
      {/* The first tab stop is the preview. Its own grid row reserves space
          even when the receipt or large text changes the height of the rail. */}
      {option !== "B" && rail}
      <div className="d-scroll">
        <div className="d-page d-stack">
          <div className="d-between"><h1 className="studio-type-page">Review exit</h1><Pin /></div>
          {option === "B" && rail}
          {option === "C" && !lock ? <Ledger /> : <Evidence />}
          {controls}
        </div>
      </div>
      {option === "C" && <dialog className="d-sheet studio-e2" aria-labelledby={title} ref={dialog} onClose={() => setSheetOpen(false)}>
        <div className="d-stack">
          <div className="d-between">
            <h2 className="studio-type-section" id={title}>Export evidence</h2>
            <button className="d-button" type="button" onClick={() => dialog.current?.close()}>Close</button>
          </div>
          <div className="d-between"><Pin />{!lock && <CertificateLatch variant="C" />}</div>
          <Evidence />
          {sheetOpen && !lock && <ExportControls />}
        </div>
      </dialog>}
    </div>
  );
}
