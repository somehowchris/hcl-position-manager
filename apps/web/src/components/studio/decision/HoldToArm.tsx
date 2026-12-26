import { useId, useLayoutEffect, useRef, useState } from "react";
import { useReview } from "./Review";

const stepMs = 120;
const duration = 6 * stepMs;
type Input = number | "Enter" | " ";

export function HoldToArm() {
  const { option, lock, armed, arm, walletHash } = useReview();
  const [step, setStep] = useState<number | null>(null);
  const [method, setMethod] = useState<"hold" | "once">("hold");
  const pending = useRef<{ input: Input; timer: number; started: number } | null>(null);
  const description = useId();
  const disabled = !!lock || armed;

  function cancel() {
    if (pending.current) window.clearTimeout(pending.current.timer);
    pending.current = null;
    setStep(null);
  }
  useLayoutEffect(() => {
    if (disabled) cancel();
    window.addEventListener("blur", cancel);
    document.addEventListener("visibilitychange", cancel);
    return () => {
      window.removeEventListener("blur", cancel);
      document.removeEventListener("visibilitychange", cancel);
      cancel();
    };
  }, [disabled]);

  function start(input: Input) {
    if (disabled || pending.current) return;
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
    setMethod("hold");
    setStep(0);
    pending.current = { started, input, timer: window.setTimeout(advance, stepMs) };
  }

  function release(input: Input) {
    const active = pending.current;
    if (!active || active.input !== input) return;
    cancel();
    if (performance.now() - active.started >= duration) arm();
  }

  const progress = armed ? 6 : step ?? 0;
  const state = { "aria-disabled": disabled, tabIndex: disabled ? -1 : 0 };
  return (
    <section className={"d-arm d-arm-" + option} data-progress={progress}>
      <div>
        <p className="d-label">Safe transaction hash · last six</p>
        <code className="d-fingerprint" dir="ltr">
          {walletHash.slice(-6).split("").map((digit, index) =>
            <span key={index} data-lit={progress > index}>{digit}</span>)}
        </code>
        <code className="d-full-hash" dir="ltr">safeTxHash <span>{walletHash}</span></code>
      </div>
      {!lock && <>
        <p id={description}>{!armed && "Confirm that the Safe hash matches your wallet. This unlocks the unsigned export preview. "}
          Nothing is signed or sent.</p>
        <div className="d-row d-methods" data-confirmed={armed ? method : undefined}>
          {option !== "C" && <>
            <button type="button" className="d-button d-primary d-hold" {...state}
              aria-label={armed ? "Confirmed" : "Hold to confirm · 720 ms"}
              aria-describedby={armed ? description : description + " " + description + "-keys"}
              onPointerDown={(event) => {
                if (event.button !== 0 || !event.isPrimary || disabled) return;
                event.currentTarget.setPointerCapture(event.pointerId);
                start(event.pointerId);
              }}
              onPointerUp={(event) => release(event.pointerId)}
              onPointerCancel={cancel} onLostPointerCapture={cancel} onBlur={cancel}
              onContextMenu={(event) => event.preventDefault()}
              onKeyDown={(event) => {
                if (event.key === "Escape") cancel();
                if (event.key !== "Enter" && event.key !== " ") return;
                event.preventDefault();
                if (!event.repeat) start(event.key);
              }}
              onKeyUp={(event) => {
                if (event.key !== "Enter" && event.key !== " ") return;
                event.preventDefault();
                release(event.key);
              }}>
              {armed ? "Confirmed" : step === null ? "Hold to confirm · 720 ms" : "Holding · " + step * stepMs + " / 720 ms"}
              <span className="d-fill" style={{ width: progress / 6 * 100 + "%" }} />
            </button>
            <span className="d-or">or</span>
          </>}
          <button className={"d-button d-once" + (option === "C" ? " d-primary" : "")} type="button"
            aria-describedby={description} onClick={() => {
              if (!disabled) {
                setMethod("once");
                arm();
              }
            }} {...state}>
            {armed ? "Confirmed" : "Confirm matching hash · single press"}
          </button>
        </div>
        {option !== "C" && !armed && <p className="d-note d-keys" id={description + "-keys"}>
          Hold Enter, Space or the button for 720 ms. Release early or press Escape to cancel.
        </p>}
        {step !== null && <div className="sr-only" role="progressbar" aria-label="Hash confirmation hold" aria-valuemin={0}
          aria-valuemax={duration} aria-valuenow={progress * stepMs} aria-valuetext={progress * stepMs + " of 720 ms"}>
          {progress * stepMs} / 720 ms
        </div>}
      </>}
      <p className={armed ? "" : "sr-only"} role="status">{armed ? "Confirmed once. Unsigned preview unlocked." :
        step !== null ? "Holding. Keep pressing for 720 milliseconds." : ""}</p>
    </section>
  );
}
