import { useLayoutEffect, useRef, type ReactNode } from "react";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { formatDecimalString, formatInteger, scaleRawToDecimalString } from "@/lib/format/amount";
import { formatChainLabelFromId, formatWeiToEth, formatWeiToGwei } from "@/lib/evm/eip1559Hash";
import { clean, expires, firstTx, signGates, signingHandoff, walletVerification, type Transaction } from "./model";
import "./handoff.css";

const paths = {
  mark: "M2 18 10 4l3 5-5 9H2Zm10 0 5-9 5 9H12Z",
  safe: "M12 2 3 6v5q0 7 9 11 9-4 9-11V6L12 2Zm-4 10 3 3 5-6",
  close: "M5 5l14 14M5 19 19 5",
  compare: "M3 7h17l-5-5M21 17H4l5 5",
  clock: "M12 2a10 10 0 1 0 0 20 10 10 0 1 0 0-20Zm0 5v5l4 2",
  wait: "M5 3h14M5 21h14M7 3v4l10 10v4M17 3v4L7 17v4",
  warn: "M12 3 2 21h20L12 3Zm0 6v5m0 3v.5",
  stop: "M8 2h8l6 6v8l-6 6H8l-6-6V8Zm4 5v6m0 3v1",
  check: "m4 12 5 5L20 6",
  confirm: "M12 2a10 10 0 1 0 0 20 10 10 0 1 0 0-20ZM7 12l3 3 7-7",
  file: "M5 2h9l5 5v15H5V2Zm8 0v6h6M9 12h6m-6 4h4",
  desktop: "M2 3h20v14H2V3Zm10 14v4m-5 0h10",
  phone: "M7 2h10q1 0 1 1v18q0 1-1 1H7q-1 0-1-1V3q0-1 1-1Zm4 16h2",
  copy: "M8 8h13v13H8V8Zm-5 8V3h13",
  download: "M12 2v13m-5-5 5 5 5-5M3 16v5h18v-5",
  print: "M6 8V3h12v5M6 17H2V8h20v9h-4M6 13h12v8H6z",
  arrow: "M3 12h18m-7-7 7 7-7 7",
  lock: "M5 10h14v12H5zM8 10V7a4 4 0 0 1 8 0v3m-4 5v2",
};
export type SymbolName = keyof typeof paths;

export function Icon({ name, size = 18 }: { name: SymbolName; size?: number }) {
  return <svg aria-hidden="true" viewBox="0 0 24 24" width={size} height={size} fill="none"
    stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
    <path d={paths[name]} />
  </svg>;
}

export function Desk({ section, children, controls, context, width = "medium" }: {
  section: string; context?: ReactNode; children: ReactNode; controls?: ReactNode; width?: "small" | "medium" | "wide";
}) {
  return (
    <main className="handoff ho-desk" data-width={width}>
      <div className="ho-frame">
        <div className="ho-document">
          <header className="ho-mast ho-between studio-field">
            <div className="ho-inline"><Icon name="mark" size={22} /><strong>HPM</strong><span>/</span>{section}</div>
            {context}
            <span className="ho-preview">Studio preview</span>
          </header>
          {children}
        </div>
        {controls && <div className="ho-scenario ho-between">{controls}</div>}
      </div>
    </main>
  );
}

// Move focus only on a decision or reset, never on initial render or scenario changes.
export function useDecisionFocus(done: boolean) {
  const action = useRef<HTMLButtonElement>(null);
  const reset = useRef<HTMLButtonElement>(null);
  const previous = useRef(done);
  useLayoutEffect(() => {
    if (previous.current !== done) (done ? reset : action).current?.focus();
    previous.current = done;
  }, [done]);
  return { action, reset };
}

export function Scenario<T extends string>({ label, choices, value, onChange }: {
  label: string; choices: Record<T, string>; value: T; onChange: (next: T) => void;
}) {
  return (
    <label className="ho-inline">{label}
      <select value={value} onChange={event => onChange(event.target.value as T)}>
        {Object.entries<string>(choices).map(([key, text]) => <option value={key} key={key}>{text}</option>)}
      </select>
    </label>
  );
}

export function Ledger({ rows }: { rows: readonly (readonly [string, ReactNode])[] }) {
  return <dl className="ho-ledger">
    {rows.map(([label, value]) => (
      <div key={label}>
        <dt>{label}</dt>
        <dd>{typeof value === "string" && value.startsWith("0x") ? <Identifier value={value} /> : value}</dd>
      </div>
    ))}
  </dl>;
}

// Use spacing between byte groups, keeping the underlying text intact for selection.
export function Identifier({ value }: { value: string | number }) {
  if (typeof value !== "string" || !value.startsWith("0x")) return <code dir="ltr">{value}</code>;
  const groups = value.slice(2).match(value.length === 42 ? /.{1,10}/g : /.{1,8}/g) ?? [""];
  return <code className="ho-id" dir="ltr">{groups.map((group, i) =>
    <span key={i}>{i === 0 && "0x"}{group}</span>)}</code>;
}

export function ExitAmount() {
  const { locale } = usePreferences();
  const amount = scaleRawToDecimalString(clean.dual_valuation.swap_realizable_base, 6);
  return <bdi dir="ltr" data-ui-number>{formatDecimalString(amount, { locale })} USDC</bdi>;
}

export function SafeFields({ expiresAt }: { expiresAt?: string }) {
  const safe = walletVerification.Safe;
  return <Ledger rows={[
    ["safeTxHash", safe.safe_tx_hash], ["Recipient", firstTx.to],
    ["Nonce", safe.nonce], ["Operation", safe.operation_label],
    ...(expiresAt ? [["Co-signing deadline", expiresAt] as const] : []),
  ]} />;
}

export function Binding() {
  return (
    <section className="ho-binding">
      <h3>HPM approval digest</h3>
      <p>Internal plan binding only. Your wallet never computes this digest.</p>
      <Identifier value={signingHandoff.approval_digest} />
    </section>
  );
}

export function PlanIdentifiers() {
  return <>
    <Ledger rows={[["Execution ID", signingHandoff.execution_id]]} />
    <Binding />
  </>;
}

export function Plan() {
  const { locale } = usePreferences();
  return (
    <section className="ho-stack ho-plan">
      <h2>HPM plan details</h2>
      <Ledger rows={[
        ["Solo exit", <ExitAmount key="solo" />], ["Pinned block", formatInteger(clean.certificate.block_ref.number, locale)],
        ["Expires", expires],
      ]} />
      <details><summary>Execution ID and approval digest</summary><PlanIdentifiers /></details>
    </section>
  );
}

export function Decoded({ tx }: { tx: Transaction }) {
  const { locale } = usePreferences();
  return <Ledger rows={[
    ["Chain", formatChainLabelFromId(tx.chain_id)], ["From", tx.from], ["Recipient", tx.to],
    ["Method", tx.method], ["Nonce", tx.nonce],
    ["Value", <bdi key="value" dir="ltr" data-ui-number>{formatWeiToEth(tx.value_wei)}</bdi>],
    ["Gas limit", formatInteger(tx.gas_limit, locale)],
    ["Max fee per gas", <bdi key="fee" dir="ltr" data-ui-number>{formatWeiToGwei(tx.max_fee_per_gas_wei)}</bdi>],
    ["Priority per gas", <bdi key="priority" dir="ltr" data-ui-number>{formatWeiToGwei(tx.max_priority_fee_per_gas_wei)}</bdi>],
    ["Calldata", tx.data_hex],
  ]} />;
}

export function SigningHash({ tx, expired }: { tx: Transaction; expired: boolean }) {
  return <section className="ho-binding ho-signing-hash" data-expired={expired}>
    <div className="ho-between">
      <h3>EIP-1559 signing hash</h3>
      <strong className="ho-inline">{expired && <Icon name="stop" />}{expired ? "Expired record" : "For EIP-1559 only"}</strong>
    </div>
    {!expired && <p>Compare this hash on your hardware wallet. Safe uses safeTxHash.</p>}
    <Identifier value={tx.signingHash} />
  </section>;
}

export function Expiry() {
  return <div role="alert" className="ho-alert">
    <Icon name="stop" size={22} />
    <div><strong>{signGates.Expired.label}</strong><p>{signGates.Expired.recovery_hint}</p></div>
  </div>;
}
