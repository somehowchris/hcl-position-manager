import { useId, useLayoutEffect, useRef, useState } from "react";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { useReview } from "./Review";

const nonHex = /[^0-9a-f]/i;

export function DigestConfirm() {
  const { option, lock, incomplete, digest, suffix, setSuffix, matched } = useReview();
  const id = useId();
  const disabled = !!lock && !incomplete;
  const field = useRef<HTMLDivElement>(null);
  const [error, setError] = useState("");
  const mismatch = !!error || (suffix.length === 6 && !matched);
  useLayoutEffect(() => {
    if (mismatch && field.current?.matches(":focus-within")) field.current.scrollIntoView({ block: "nearest" });
  }, [mismatch, error]);

  function edit(value: string) {
    const rejection = value.length > 6
      ? `Expected exactly 6 hex characters (received ${value.length}). Paste only the last 6 hex characters.`
      : nonHex.test(value) ? "Use only hex characters (0–9, A–F). Enter the last six again." : "";
    setError(rejection);
    setSuffix(rejection ? "" : value);
  }
  const prefix = digest.slice(2, -6);
  return (
    <section className={"d-digest d-digest-" + option} aria-label="Tier 2 confirmation">
      <div>
        <h2 className="studio-type-title">HPM approval digest</h2>
        <p className="d-note">{incomplete ? "Comparison only. A match cannot supply the missing route." :
          "Internal plan binding. Your wallet shows a different hash."}</p>
        <code className="d-hash" dir="ltr">{option === "A" ? digest.slice(0, -6) :
          prefix.match(/.{1,8}/g)?.map((group, index) => (
            <span key={index}>{index === 0 && "0x"}{group}</span>
          ))}<mark>{digest.slice(-6)}</mark></code>
      </div>
      <div className="d-input" ref={field}>
        <label htmlFor={id}>Last six hex characters</label>
        <input id={id} type="text" autoCapitalize="off" autoComplete="off" autoCorrect="off" spellCheck={false}
          pattern="[0-9a-fA-F]{6}" value={suffix} disabled={disabled}
          aria-invalid={mismatch} aria-describedby={id + "-status"}
          onPaste={(event) => {
            // Validate the original text before the browser can strip newlines.
            const raw = event.clipboardData.getData("text/plain");
            if (raw.length > 6 || nonHex.test(raw)) {
              event.preventDefault();
              edit(raw.trim());
            }
          }}
          onChange={(event) => edit(event.currentTarget.value)} />
        <span id={id + "-status"} role="status" className={mismatch ? "d-error" : matched ? "d-pass" : "d-note"}>
          {disabled ? "Review locked" : error || (mismatch ? "Mismatch. Check the digest and try again." :
            matched ? <><StatusGlyph state="succeeded" decorative /> HPM suffix matched</> : "Type or paste the suffix.")}
        </span>
      </div>
    </section>
  );
}
