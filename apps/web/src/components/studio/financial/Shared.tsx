import { useId, useLayoutEffect, useRef, type ReactNode, type RefObject } from "react";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { formatUtcTimestamp } from "@/lib/format/amount";
import { analysis, block, decimal, missingDate, series, type Basis } from "./model";
import "./financial.css";

export function Amount({ raw, decimals, signed, full, className, groupFraction }: {
  raw: bigint | string; decimals?: number; signed?: boolean; full?: boolean; className?: string; groupFraction?: boolean;
}) {
  const { locale } = usePreferences();
  const text = decimal(BigInt(raw), locale, decimals, signed, full);
  const [whole, fraction] = text.split(".");
  return <bdi dir="ltr" data-ui-number className={className}>
    {groupFraction && fraction ? <>{whole}.{fraction.match(/.{1,3}/g)?.map((part, i) =>
      <span className="fin-triplet" key={i}>{part}</span>)}</> : text}
  </bdi>;
}

export function Sheet({ title, context, children, controls, compact }: {
  title: string; context?: ReactNode; children: ReactNode; controls?: ReactNode; compact?: boolean;
}) {
  return (
    <main className="fin studio-type-body" data-compact={compact}>
      <header className="fin-heading">
        <div className="fin-row">
          <svg aria-hidden="true" width="32" height="32" viewBox="0 0 32 32" fill="none" stroke="var(--brand)">
            {[4, 7, 10, 13].map(r => <circle key={r} cx="16" cy="16" r={r} />)}
            <path d="M16 0V8M16 24V32M0 16H8M24 16H32" />
          </svg>
          <h1 className="studio-type-page">{title}</h1>
        </div>
        <div className="fin-muted studio-type-code">{context ?? <>Base · #<Amount raw={BigInt(block.number)} decimals={0} /></>}</div>
      </header>
      <div className="fin-paper">
        {controls && <div className="fin-tools">{controls}</div>}
        {children}
      </div>
    </main>
  );
}

export function Switch<T extends string>({ label, values, value, onChange }: {
  label: string; values: readonly T[]; value: T; onChange: (next: T) => void;
}) {
  return (
    <div role="group" aria-label={label} className="fin-switch">
      {values.map(item => <button key={item} type="button" aria-pressed={item === value}
        onClick={() => onChange(item)}>{item}</button>)}
    </div>
  );
}

export function BasisPicker({ basis, onChange }: { basis: Basis; onChange: (next: Basis) => void }) {
  return <>
    <span className="studio-type-title">Exit basis · USDC</span>
    <Switch label="Exit basis" value={basis} values={["Solo", "Joint"]} onChange={onChange} />
  </>;
}

export function BasisLabel({ basis }: { basis: Basis }) {
  return basis === "Solo"
    ? <span className="fin-seal"><span aria-hidden="true">✓ </span>Certified Solo</span>
    : <span className="fin-estimate">Joint estimate</span>;
}

export function Inspector({ title, children, onDismiss, anchor }: {
  title: string; children: ReactNode; onDismiss: () => void; anchor?: RefObject<HTMLElement | null>;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const heading = useId();
  useLayoutEffect(() => {
    const node = dialog.current!;
    const trigger = document.activeElement;
    node.showModal();
    function place() {
      const box = anchor?.current?.getBoundingClientRect();
      if (!box) return;
      const below = window.innerHeight - box.bottom - 20;
      const above = box.top - 20;
      const placeBelow = below >= node.scrollHeight + 4 || below >= above;
      node.style.maxHeight = Math.max(120, placeBelow ? below : above) + "px";
      const { offsetWidth: width, offsetHeight: height } = node;
      const top = placeBelow ? box.bottom + 8 : box.top - height - 8;
      node.style.left = Math.max(12, Math.min(box.right - width, window.innerWidth - width - 12)) + "px";
      node.style.top = Math.max(12, Math.min(top, window.innerHeight - height - 12)) + "px";
    }
    place();
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    return () => {
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
      node.close();
      if (trigger instanceof HTMLElement) trigger.focus();
    };
  }, [anchor]);
  return (
    <dialog ref={dialog} aria-labelledby={heading} className="fin-inspector studio-e2" data-anchor={!!anchor}
      onCancel={onDismiss} onClick={event => {
        if (event.target === event.currentTarget) {
          const rect = event.currentTarget.getBoundingClientRect();
          if (event.clientX < rect.left || event.clientX > rect.right ||
            event.clientY < rect.top || event.clientY > rect.bottom) onDismiss();
        }
      }}>
      <div className="fin-tools">
        <h2 className="studio-type-section" id={heading}>{title}</h2>
        <button type="button" onClick={onDismiss}>Close</button>
      </div>
      {children}
    </dialog>
  );
}

export const coverage = series.filter(item => item.onchain_mark_base_raw !== null && item.swap_realizable_base_raw !== null).length
  + " of " + series.length + " priced";

export function Warning() {
  return <aside aria-label="Accounting warning" className="fin-warning">
    <strong><span aria-hidden="true">⚠ </span>{missingDate} · missing oracle price</strong>
    <details>
      <summary>Accounting warning details</summary>
      {analysis.lot_accounting_warnings.map(w => <p key={w}>{w}</p>)}
    </details>
  </aside>;
}

export function HistoryContext() {
  return <>{formatUtcTimestamp(analysis.export.from_unix_secs).slice(0, 10)} → {formatUtcTimestamp(analysis.export.to_unix_secs).slice(0, 10)} · Base</>;
}
