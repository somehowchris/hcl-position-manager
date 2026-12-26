import type { ButtonHTMLAttributes, ReactNode } from "react";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { formatDecimalString, formatInteger, scaleRawToDecimalString } from "@/lib/format/amount";
import "./foundation.css";

export type Option = "A" | "B" | "C";
export interface Sample {
  block: { number: number; hash: string; timestamp: number; chain_id: number };
  observed: number;
  staleAge: number;
  maxAge: number;
  gateway: string;
  mark: string;
  solo: string;
  joint: string;
  gap: string;
  fees: string;
  gas: string;
  slippage: string;
}
export interface Specimen {
  option: Option;
  sample: Sample;
}

const paths = {
  arrow: "M3 10h14m-6-6 6 6-6 6",
  down: "m5 8 5 5 5-5",
  close: "m4 4 12 12M16 4 4 16",
  copy: "M7 7h10v10H7zM3 13V3h10",
  pin: "M6 3h8l-1 6 3 3H4l3-3zM10 12v6",
  lock: "M4 9h12v8H4zM7 9V6a3 3 0 1 1 6 0v3M10 12v2",
  search: "M14 8.5a5.5 5.5 0 1 1-11 0 5.5 5.5 0 0 1 11 0ZM13 13l5 5",
  menu: "M2 6h16M2 14h16",
  settings: "M2 6h4m4 0h8M2 14h8m4 0h4M6 4h4v4H6zm4 8h4v4h-4z",
  retry: "M3 3v5h5M3 8a7 7 0 1 1 1 6",
  check: "m3 10 5 5 9-10",
  Review: "M4 2h12v16H4zM7 6h6m-6 5 2 2 4-4",
  Fleet: "M2 3h16v14H2zM2 8h16M2 13h16M8 8v9",
  Strata: "m2 6 8-4 8 4-8 4zM2 10l8 4 8-4M2 14l8 4 8-4",
  History: "M3 3v14h15M6 12l4-5 3 3 5-7",
  Score: "m6 6-4 4 4 4m8-8 4 4-4 4M12 3 8 17",
  Rail: "M2 2h5v5H2zM13 13h5v5h-5zM7 4.5h8.5V13M4.5 7v8.5H13",
};

export function Icon({ name }: { name: keyof typeof paths }) {
  return (
    <svg width="18" height="18" viewBox="0 0 20 20" fill="none" stroke="currentColor"
      strokeWidth="1.5" strokeLinejoin="round" strokeLinecap="round" aria-hidden="true">
      <path d={paths[name]} />
    </svg>
  );
}

export function Mark() {
  return (
    <svg width="32" height="28" viewBox="0 0 32 28" fill="currentColor" aria-hidden="true">
      <path d="M0 23 12 3l4 6-8 14zm11 0L22 5l10 18h-8l-3-6-3 6z" />
      <path d="M2 26h27" fill="none" stroke="currentColor" strokeWidth="1.5" />
    </svg>
  );
}

export function Brand() {
  return <span className="fd-brand"><Mark />HPM</span>;
}

export function Lock({ children = "Demo · Export locked" }: { children?: ReactNode }) {
  return <span className="fd-row fd-lock studio-type-label"><Icon name="lock" />{children}</span>;
}

export function Paper({ children, context, tools }: { children: ReactNode; context: string; tools?: ReactNode }) {
  return (
    <div className="fd">
      <header className="fd-mast fd-split">
        <div className="fd-row"><Brand /><span className="fd-context">{context}</span></div>
        {tools ?? <Lock />}
      </header>
      <main>{children}</main>
    </div>
  );
}

export function Action({ kind = "primary", className = "", ...props }: ButtonHTMLAttributes<HTMLButtonElement> & {
  kind?: "primary" | "secondary" | "quiet" | "link";
}) {
  return <button type="button" className={`fd-action studio-type-control ${className}`} data-action={kind} {...props} />;
}

export function Block({ sample }: Pick<Specimen, "sample">) {
  const { locale } = usePreferences();
  return (
    <span className="fd-row fd-block studio-type-code">
      <Icon name="pin" />Base #{formatInteger(sample.block.number, locale)}
    </span>
  );
}

export function Amount({ raw, large = false, debit = false }: { raw: string; large?: boolean; debit?: boolean }) {
  const { locale } = usePreferences();
  const value = formatDecimalString(scaleRawToDecimalString(debit ? "-" + raw : raw, 6), { locale });
  return (
    <bdi dir="ltr" data-ui-number className={large ? "studio-type-figure-xl" : undefined}>
      {value} <span className={large ? "studio-type-title" : "studio-type-label"}>USDC</span>
    </bdi>
  );
}

export function Ledger({ sample, costs = false, netFirst = false }: Pick<Specimen, "sample"> & { costs?: boolean; netFirst?: boolean }) {
  const rows = costs ? [
    ["Slippage", sample.slippage, "cost"],
    ["Protocol fees", sample.fees, "cost"],
    ["Gas", sample.gas, "cost"],
  ] as const : [
    ["Accounting mark", sample.mark, "mark"],
    ["Exit costs", sample.gap, "cost"],
    ["Solo exit", sample.solo, "exit"],
  ] as const;
  return (
    <dl className="fd-ledger studio-type-table">
      {(netFirst && !costs ? [rows[2], rows[0], rows[1]] : rows).map(([label, raw, mark]) => (
        <div key={label} className="fd-split">
          <dt className="fd-row"><span data-swatch={mark} aria-hidden="true" />{label}</dt>
          <dd><Amount raw={raw} debit={mark === "cost"} /></dd>
        </div>
      ))}
    </dl>
  );
}
