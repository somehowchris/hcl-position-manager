import { useId } from "react";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { useReview } from "./Review";

export function DigestConfirm() {
  const { option, lock, digest, suffix, setSuffix, matched } = useReview();
  const id = useId();
  const mismatch = suffix.length === 6 && !matched;
  const input = (
    <div className="d-input">
      <label htmlFor={id}>Last six hex characters</label>
      <input id={id} type="text" autoCapitalize="off" autoComplete="off" autoCorrect="off" spellCheck={false}
        maxLength={6} pattern="[0-9a-fA-F]{6}" value={suffix} disabled={!!lock}
        aria-invalid={mismatch} aria-describedby={id + "-status"}
        onChange={(event) => setSuffix(event.currentTarget.value)} />
      <span id={id + "-status"} role="status" className={mismatch ? "d-error" : "d-note"}>
        {lock ? "Review locked" : mismatch ? "Mismatch. Check the digest and try again." :
          matched ? "Digest matched" : "Type or paste from the HPM digest."}
      </span>
    </div>
  );
  return (
    <section className={"d-digest d-digest-" + option} aria-label="Tier 2 confirmation">
      <div>
        <div className="d-between">
          <h2 className="studio-type-title">HPM approval digest</h2>
          {option === "C" && <span className={"d-tag " + (matched ? "d-good" : "d-neutral")}>
            <StatusGlyph state={matched ? "succeeded" : "awaiting-approval"} decorative />
            {matched ? "Verified" : "Unverified"}
          </span>}
        </div>
        <p className="d-note">Internal plan binding. Your wallet shows a different hash.</p>
        <code className="d-hash" dir="ltr">{option === "A" ? digest :
          digest.slice(2).match(/.{8}/g)?.map((group, index) => (
            <span key={index}>{index === 0 && "0x"}{group}</span>
          ))}</code>
      </div>
      {input}
    </section>
  );
}
