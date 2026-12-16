import { useId, useLayoutEffect, useRef, useState, useSyncExternalStore, type KeyboardEvent } from "react";
import { createPortal } from "react-dom";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { formatInteger } from "@/lib/format/amount";
import { clean, expires, firstTx, type Candidate } from "./model";
import { Decoded, ExitAmount, Expiry, Icon, Plan, SafeFields, SigningHash } from "./parts";
import "./sheet.css";

function Registration() {
  const pattern = useId();
  return (
    <svg data-studio-art="" aria-hidden="true" className="ho-registration" viewBox="0 0 1440 900" preserveAspectRatio="none">
      <defs>
        <pattern id={pattern} width="5" height="5" patternUnits="userSpaceOnUse">
          <circle cx="2" cy="2" r=".85" fill="currentColor" />
        </pattern>
      </defs>
      <g fill="none" stroke="currentColor" strokeWidth=".8">
        <path d="M-10 140 220 250 475 315M-10 735 158 640 390 578M1450 216 1150 390 1040 397M1450 753 1275 660 1050 585" />
        {[[-5, 140], [220, 250], [158, 640], [1150, 390], [1275, 660]].map(([x, y]) =>
          <circle key={x} cx={x} cy={y} r="4" fill="currentColor" />)}
      </g>
      <path fill={`url(#${pattern})`} d="M0 900V800Q720 530 1440 800V900Q790 556 0 900" />
    </svg>
  );
}

// Cover the edges explicitly so Tab cannot jump to browser chrome from the modal.
function containFocus(event: KeyboardEvent<HTMLDialogElement>) {
  if (event.key !== "Tab") return;
  const stops = event.currentTarget.querySelectorAll<HTMLElement>("button:enabled, summary, [tabindex='0']");
  const first = stops[0];
  const last = stops[stops.length - 1];
  if (event.shiftKey && event.target === first) {
    event.preventDefault();
    last?.focus();
  } else if (!event.shiftKey && event.target === last) {
    event.preventDefault();
    first?.focus();
  }
}

const compactQuery = "(width < 40rem), (height < 48rem)";
function observeViewport(notify: () => void) {
  const media = window.matchMedia(compactQuery);
  media.addEventListener("change", notify);
  return () => media.removeEventListener("change", notify);
}

export function SigningSheet({ option }: Candidate) {
  const compact = useSyncExternalStore(observeViewport, () => window.matchMedia(compactQuery).matches, () => false);
  const { locale } = usePreferences();
  const launcher = useRef<HTMLButtonElement>(null);
  const sheet = useRef<HTMLDialogElement>(null);
  const title = useId();
  const [ledger, setLedger] = useState(false);
  const [expired, setExpired] = useState(false);
  const scroll = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const dialog = sheet.current!;
    dialog.showModal();
    return () => dialog.close();
  }, []);
  function changeView(next: boolean) {
    setLedger(next);
    scroll.current?.scrollTo(0, 0);
  }

  return (
    <main className="handoff ho-launch" data-option={option}>
      {option === "A" && <Registration />}
      <section className="ho-stack">
        <div className="ho-inline ho-kicker"><Icon name="mark" /> HPM / Studio preview</div>
        <h1 className="studio-type-page">Base treasury exit</h1>
        <div className="studio-type-figure-xl"><ExitAmount /></div>
        <p>Safe · Nonce {firstTx.nonce} · External wallet only</p>
        <button type="button" ref={launcher} aria-haspopup="dialog" className="ho-primary"
          onClick={() => sheet.current?.showModal()}>Open signing handoff <Icon name="arrow" /></button>
      </section>
      {createPortal(
        <dialog ref={sheet} className="handoff ho-sheet" data-option={option} aria-labelledby={title}
          onKeyDown={containFocus} onClose={() => { if (!sheet.current?.open) launcher.current?.focus(); }}>
          <header className="ho-sheet-head studio-field">
            <div className="ho-inline"><Icon name="safe" /><h1 id={title}>Signing handoff</h1></div>
            <span className="ho-pin">Base #{formatInteger(clean.certificate.block_ref.number, locale)}</span>
            <button type="button" aria-label="Close signing handoff" onClick={() => sheet.current?.close()}>
              <Icon name="close" />
            </button>
          </header>
          <div className="ho-inset">
            <div className="ho-scroll" role="region" aria-label="Verification details" tabIndex={0} ref={scroll}>
              <div className="ho-measure ho-stack">
                <div className="ho-between ho-kicker">
                  <span>Safe / Base · {firstTx.chain_id}</span><span>Studio preview</span>
                </div>
                <div>
                  <h2 className="studio-type-page">{ledger ? "Transaction ledger" : "Review the Base exit"}</h2>
                  <p className="ho-note">{ledger
                    ? "Unsigned EIP-1559 preview. Use the Safe transaction hash for the Safe prompt."
                    : "Check every field in your external wallet. Reject any difference."}</p>
                </div>
                {expired && <Expiry />}
                {ledger ? (
                  <div className="ho-evidence">
                    <Decoded tx={firstTx} /><SigningHash tx={firstTx} />
                  </div>
                ) : (
                  <div className="ho-evidence">
                    <section className="ho-stack">
                      <h2>What your wallet will show</h2>
                      <SafeFields />
                    </section>
                    <Plan compact={compact} />
                  </div>
                )}
              </div>
            </div>
            <footer>
              <div className="ho-measure ho-between">
                {option === "C" && <div className="ho-inline">
                  <span className="ho-note">Solo exit</span>
                  <strong><ExitAmount /></strong>
                </div>}
                <div>
                  <strong>{expired ? "Expired · Dismiss wallet prompt" : "Preview only · No signing"}</strong>
                  <p className="ho-note">{expired ? "Simulate again before export." : `Expires ${expires.slice(11)}`}</p>
                </div>
                <div className="ho-actions">
                  <button type="button" onClick={() => { changeView(false); setExpired(!expired); }}>
                    {expired ? "Reset preview" : "Show expiry"}
                  </button>
                  <button type="button" className="ho-primary" onClick={() => changeView(!ledger)}>
                    {ledger ? "Back to review" : "View ledger"}
                  </button>
                </div>
              </div>
            </footer>
          </div>
        </dialog>, document.body,
      )}
    </main>
  );
}
