import { useEffect, useRef, useState } from "react";
import { createStudioSpies, expires, signGates, signingHandoff, transactions, type Candidate, type Transaction } from "./model";
import { Decoded, Desk, Expiry, Icon, SigningHash } from "./parts";

function ReceiptReview({ option, denied, locked, tx, checkExpiry }: Candidate & {
  denied: boolean; locked: boolean; tx: Transaction; checkExpiry: () => boolean;
}) {
  const [spies] = useState(createStudioSpies);
  const [feedback, setFeedback] = useState<"denied" | "preview" | "download" | "waiting" | null>(null);
  const fallback = useRef<HTMLPreElement>(null);
  const selectText = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (feedback === "denied") selectText.current?.focus();
  }, [feedback]);

  async function copy() {
    if (locked || checkExpiry()) return;
    setFeedback("waiting");
    try {
      const write = denied ? spies.clipboardDenied : spies.copy;
      await write(signingHandoff.unsigned_payload_json);
      if (!checkExpiry()) setFeedback("preview");
    } catch {
      if (!checkExpiry()) setFeedback("denied");
    }
  }

  const raw = feedback === "denied" ? (
    <>
      <div className="ho-alert ho-caution" role="alert">
        <Icon name="warn" /><div><strong>Clipboard denied. Nothing was copied.</strong>
          <p>Select the preview below and copy it manually.</p></div>
      </div>
      <button type="button" ref={selectText} onClick={() => {
        if (checkExpiry() || !fallback.current) return;
        fallback.current.focus();
        window.getSelection()?.selectAllChildren(fallback.current);
      }}>Select preview text</button>
      <pre ref={fallback} role="region" aria-label="Manual copy fallback" tabIndex={0} className="ho-json">{tx.json}</pre>
    </>
  ) : <pre className="ho-json">{tx.json}</pre>;
  return (
    <div className="ho-stack">
      <div className={option === "A" && !locked ? "ho-columns" : "ho-stack"}>
        <section className="ho-stack">
          {option === "C" && <SigningHash tx={tx} />}
          {option === "A" && <h2>Decoded values</h2>}
          <Decoded tx={tx} />
          {option !== "C" && <SigningHash tx={tx} />}
        </section>
        {!locked && (option === "A" || feedback === "denied"
          ? <section className="ho-stack"><h2>Raw unsigned JSON</h2>{raw}</section>
          : <details><summary>Raw unsigned JSON</summary>{raw}</details>)}
      </div>
      <div className="ho-actions">
        <button type="button" className="ho-primary" disabled={locked || feedback === "waiting"} onClick={copy}>
          <Icon name="copy" />Copy JSON
        </button>
        <button type="button" disabled={locked} onClick={() => {
          if (locked || checkExpiry()) return;
          spies.export();
          setFeedback("download");
        }}><Icon name="download" />Download JSON</button>
      </div>
      {feedback === "preview" && <p role="status">Copy preview only. The system clipboard was unchanged.</p>}
      {feedback === "download" && <p role="status">Download preview only. No file was written.</p>}
    </div>
  );
}

const lifetime = signGates.Ready.remaining_secs * 1000;

export function UnsignedReceipt({ option }: Candidate) {
  const [index, setIndex] = useState<0 | 1>(0);
  const [denied, setDenied] = useState(true);
  const [origin, setOrigin] = useState(() => performance.now());
  const [expired, setExpired] = useState(false);
  const tx = transactions[index];

  // Advance relative to the recorded studio time, independent of the host clock.
  useEffect(() => {
    const timer = setTimeout(() => setExpired(true), Math.max(0, origin + lifetime - performance.now()));
    return () => clearTimeout(timer);
  }, [origin]);
  function checkExpiry() {
    if (!expired && performance.now() < origin + lifetime) return false;
    setExpired(true);
    return true;
  }
  const controls = <>
    <label className="ho-inline"><input type="checkbox" checked={denied} onChange={event => setDenied(event.target.checked)} />
      Deny clipboard access
    </label>
    <button type="button" onClick={() => {
      if (expired) setOrigin(performance.now());
      setExpired(!expired);
    }}>{expired ? "Reset preview" : "Expire receipt"}</button>
  </>;

  return (
    <Desk section="Unsigned receipt" width={option === "A" ? "wide" : "medium"} controls={controls}>
      <article className="ho-paper ho-stack">
        <header className="ho-between">
          <h1 className="studio-type-page">Unsigned receipt</h1>
          <span className="ho-note">{expired ? "Export locked" : `Expires ${expires.slice(11)}`}</span>
        </header>
        <p className="ho-note">Synthetic Base calls · Copy and download are simulated.</p>
        {expired && <Expiry />}
        <div className="ho-between">
          {option === "C" ? <div className="ho-inline">
            <button type="button" aria-label="Previous transaction" disabled={index === 0} onClick={() => setIndex(0)}>←</button>
            <strong>Transaction {index + 1} of 2</strong>
            <button type="button" aria-label="Next transaction" disabled={index === 1} onClick={() => setIndex(1)}>→</button>
          </div> : (
            <div className="ho-options" role="group" aria-label="Transaction">
              {([0, 1] as const).map(i => <button type="button" key={i}
                aria-pressed={i === index} onClick={() => setIndex(i)}>Transaction {i + 1}</button>)}
            </div>
          )}
          <strong>Nonce {tx.nonce}</strong>
        </div>
        <ReceiptReview option={option} key={`${tx.nonce}-${denied}-${expired}`}
          checkExpiry={checkExpiry} tx={tx} denied={denied} locked={expired} />
      </article>
    </Desk>
  );
}
