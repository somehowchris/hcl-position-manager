import { useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";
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
      <LockedStates />
      {!lock && <Ledger />}
      <Binding />
      {advisory && !lock && <Caution />}
      {needsDigest && !lock && <DigestConfirm />}
      {(!lock || lock === "Guards") && <GuardEvidence />}
    </div>
  );
}

export function SignRail({ controls }: { controls: ReactNode }) {
  const { eligible, lock, option } = useReview();
  const title = useId();
  const [sheetOpen, setSheetOpen] = useState(false);
  const dialog = useRef<HTMLDialogElement>(null);
  const dock = useRef<HTMLElement>(null);
  const host = useRef<HTMLDivElement>(null);
  // Reserve the measured dock height, including wrapped labels, *outside*
  // the scrollable evidence. Tabbing never puts a target underneath it.
  useLayoutEffect(() => {
    const element = dock.current;
    if (option !== "C" || !element) return;
    const observer = new ResizeObserver(() => {
      host.current?.style.setProperty("--dock-height", element.offsetHeight + "px");
    });
    observer.observe(element);
    return () => observer.disconnect();
  }, [option]);
  const reason = lock === "Hazard" ? "Do not sign." : lock ? notices[lock].title :
    eligible ? "Eligible for export" : "Confirm digest";
  const rail = (
    <aside className="d-rail" ref={dock} aria-label="Export decision">
      <Solo small />
      <div>
        <strong>{reason}</strong>
        <p className="d-note">{eligible ? "Unsigned preview only" : "Export locked"}</p>
      </div>
      <CertificateLatch variant="C" />
      {option === "C" ? <button type="button" className="d-button d-primary" aria-haspopup="dialog"
        onClick={() => { setSheetOpen(true); dialog.current?.showModal(); }}>Review evidence</button> : <ExportControls compact />}
    </aside>
  );
  return (
    <div className={"d-rail-host d-rail-" + option} ref={host}>
      <div className="d-scroll">
        <div className="d-page d-stack">
          <div className="d-between"><h1 className="studio-type-page">Review exit</h1><Pin /></div>
          {option === "B" && rail}
          {option === "C" && !lock ? <Ledger /> : <Evidence />}
          {controls}
        </div>
      </div>
      {option !== "B" && rail}
      {option === "C" && <dialog className="d-sheet studio-e2" aria-labelledby={title} ref={dialog} onClose={() => setSheetOpen(false)}>
        <div className="d-stack">
          <div className="d-between">
            <h2 className="studio-type-section" id={title}>Export evidence</h2>
            <button className="d-button" type="button" onClick={() => dialog.current?.close()}>Close</button>
          </div>
          <div className="d-between"><Pin /><CertificateLatch variant="C" /></div>
          <Evidence />
          {sheetOpen && <ExportControls />}
        </div>
      </dialog>}
    </div>
  );
}
