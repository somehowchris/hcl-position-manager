import { useId } from "react";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { useReview } from "./Review";

export function DigestConfirm() {
  const { option, lock, incomplete, digest, suffix, setSuffix, matched } = useReview();
  const id = useId();
  const disabled = !!lock && !incomplete;
  const mismatch = suffix.length === 6 && !matched;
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
      <div className="d-input">
        <label htmlFor={id}>Last six hex characters</label>
        <input id={id} type="text" autoCapitalize="off" autoComplete="off" autoCorrect="off" spellCheck={false}
          maxLength={6} pattern="[0-9a-fA-F]{6}" value={suffix} disabled={disabled}
          aria-invalid={mismatch} aria-describedby={id + "-status"}
          onChange={(event) => setSuffix(event.currentTarget.value)} />
        <span id={id + "-status"} role="status" className={mismatch ? "d-error" : matched ? "d-pass" : "d-note"}>
          {disabled ? "Review locked" : mismatch ? "Mismatch. Check the digest and try again." :
            matched ? <><StatusGlyph state="succeeded" decorative /> HPM suffix matched</> : "Type or paste the suffix."}
        </span>
      </div>
    </section>
  );
}
