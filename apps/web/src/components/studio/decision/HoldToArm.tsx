import { useEffect, useId, useRef, useState, type PointerEvent } from "react";
import { useReview } from "./Review";

const stepMs = 120;
const duration = 6 * stepMs;

export function HoldToArm() {
  const { option, lock, armed, arm, walletHash } = useReview();
  const [step, setStep] = useState(0);
  const pending = useRef<{ pointer: number; timer: number; started: number } | null>(null);
  const description = useId();
  const disabled = !!lock || armed;
  function cancel() {
    if (pending.current) window.clearTimeout(pending.current.timer);
    pending.current = null;
    setStep(0);
  }
  useEffect(() => {
    if (disabled) cancel();
    window.addEventListener("blur", cancel);
    document.addEventListener("visibilitychange", cancel);
    return () => {
      window.removeEventListener("blur", cancel);
      document.removeEventListener("visibilitychange", cancel);
      cancel();
    };
  }, [disabled]);

  function start(event: PointerEvent<HTMLButtonElement>) {
    if (disabled || pending.current || event.button !== 0 || !event.isPrimary) return;
    event.currentTarget.setPointerCapture(event.pointerId);
    const started = performance.now();
    function advance() {
      const active = pending.current;
      if (!active) return;
      const elapsed = performance.now() - started;
      if (elapsed >= duration) {
        cancel();
        arm();
        return;
      }
      const index = Math.floor(elapsed / stepMs);
      setStep(index);
      active.timer = window.setTimeout(advance, Math.ceil((index + 1) * stepMs - elapsed));
    }
    pending.current = { started, pointer: event.pointerId, timer: window.setTimeout(advance, stepMs) };
  }

  function release(event: PointerEvent<HTMLButtonElement>) {
    const active = pending.current;
    if (!active || active.pointer !== event.pointerId) return;
    cancel();
    if (performance.now() - active.started >= duration) arm();
  }

  return (
    <section className={"d-arm d-arm-" + option} data-progress={armed ? 6 : step}>
      <div>
        <p className="d-label">Safe transaction hash · last six</p>
        <div className="d-fingerprint" aria-label={"Safe fingerprint " + walletHash.slice(-6)}>
          {walletHash.slice(-6).split("").map((digit, index) =>
            <span key={index} data-lit={armed || step > index}>{digit}</span>)}
        </div>
      </div>
      <p id={description}>Confirm that the Safe hash matches your wallet. This unlocks the unsigned export preview.
        Nothing is signed or sent.</p>
      <div className="d-row">
        {option !== "C" && <button type="button" className="d-button d-primary d-hold" disabled={disabled}
          aria-describedby={description} onPointerDown={start} onPointerUp={release}
          onPointerCancel={cancel} onLostPointerCapture={cancel} onBlur={cancel}
          onContextMenu={(event) => event.preventDefault()}
          onClick={(event) => { if (event.detail === 0) arm(); }}>
          Hold to confirm · 720 ms
          {option === "B" && <span className="d-fill" style={{ width: (armed ? 100 : step / 6 * 100) + "%" }} />}
        </button>}
        <button className={"d-button d-once" + (option === "C" ? " d-primary" : "")} type="button"
          aria-describedby={description} onClick={arm} disabled={disabled}>
          {armed ? "Confirmed" : "Confirm matching hash"}
        </button>
      </div>
      <p role="status">{armed && "Confirmed once. Unsigned preview unlocked."}</p>
    </section>
  );
}
