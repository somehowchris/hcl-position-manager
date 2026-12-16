import { useEffect, useId, useRef, useState } from "react";
import { Action, Block, Icon, Ledger, Lock, Paper, type Specimen } from "./shared";
import "./controls.css";

export function Actions({ option, sample }: Specimen) {
  const title = useId();
  const review = useRef<HTMLDialogElement>(null);
  const [costs, setCosts] = useState(false);
  function inspect(showCosts: boolean) {
    setCosts(showCosts);
    review.current?.showModal();
  }
  useEffect(() => {
    if (option !== "C") return;
    function shortcut(event: KeyboardEvent) {
      if (!event.altKey || event.ctrlKey || event.metaKey || review.current?.open) return;
      if (event.code === "KeyR" || event.code === "KeyC") {
        event.preventDefault();
        inspect(event.code === "KeyC");
      }
    }
    window.addEventListener("keydown", shortcut);
    return () => window.removeEventListener("keydown", shortcut);
  }, [option]);

  const tools = (
    <div className="fd-row fd-tools">
      <Action aria-haspopup="dialog" aria-keyshortcuts={option === "C" ? "Alt+R" : undefined} onClick={() => inspect(false)}>
        Open Review {option === "C" ? <kbd>Alt R</kbd> : <Icon name="arrow" />}
      </Action>
      <Action kind={option === "A" ? "secondary" : option === "B" ? "link" : "quiet"}
        aria-haspopup="dialog" aria-keyshortcuts={option === "C" ? "Alt+C" : undefined} onClick={() => inspect(true)}>
        Inspect costs {option === "C" && <kbd>Alt C</kbd>}
      </Action>
    </div>
  );
  return (
    <Paper context="Plan">
      <div className="fd-frame fd-narrow fd-stack fd-actions" data-option={option}>
        <div className="fd-stack">
          <h1 className="studio-type-page">Review your plan</h1>
          <div className="fd-split"><Block sample={sample} />{tools}</div>
        </div>
        <section className="studio-field fd-stack">
          <h2 className="studio-type-section">Check the exit before you continue.</h2>
          {tools}
        </section>
        <div className="fd-split fd-rule">
          <p className="fd-muted">Export requires a verified plan outside the demo.</p>
          <Action disabled><Icon name="lock" />Export</Action>
        </div>
        <dialog ref={review} className="studio-e2 fd-overlay" aria-labelledby={title}>
          <div className="fd-stack">
            <div className="fd-split">
              <h2 id={title} className="studio-type-section">{costs ? "Exit costs" : "Review"}</h2>
              <Action kind="quiet" onClick={() => review.current?.close()}>Close <Icon name="close" /></Action>
            </div>
            <Ledger sample={sample} costs={costs} />
            <Lock />
          </div>
        </dialog>
      </div>
    </Paper>
  );
}
