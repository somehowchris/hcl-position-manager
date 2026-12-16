import { createContext, useContext, useId } from "react";
import { useGlowClaim } from "@/components/glacier/GlowProvider";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { formatDecimalString, formatInteger, scaleRawToDecimalString, truncateAddress } from "@/lib/format/amount";

export type Option = "A" | "B" | "C";
export type Lock = "Expired" | "Offline" | "Demo" | "Preview" | "MissingCertificate" | "StaleBlockPin"
  | "SimulationPending" | "Reverted" | "NotSignable" | "Identity" | "Guards" | "Hazard";

export interface Guard {
  label: string;
  detail: string;
  operation: string;
  evidence: string;
  result: "Passed" | "Failed" | "Conflict" | "Unchecked";
}

export interface Review {
  option: Option;
  lock: Lock | null;
  execution: string;
  plan: string;
  digest: string;
  block: number;
  walletHash: string;
  valuation: { onchain_mark_base: string; swap_realizable_base: string; inefficiency_gap_base: string };
  incomplete: boolean;
  advisory: boolean;
  warningCount: number;
  spread: number;
  threshold: number;
  hazard: { spender: string; reason: string; diagnostic: string; loss: string; bps: number };
  guards: Guard[];
  seconds: number | null;
  deadline: number | null;
  lifetime: number;
  sealGap: number;
  suffix: string;
  setSuffix: (value: string) => void;
  matched: boolean;
  needsDigest: boolean;
  armed: boolean;
  arm: () => void;
  eligible: boolean;
  verifying: boolean;
  receipt: boolean;
  feedback: string;
  intent: (action: "export" | "copy" | "download") => void;
}

export const ReviewContext = createContext<Review | null>(null);

export function useReview() {
  const review = useContext(ReviewContext);
  if (!review) throw new Error("Decision requires an isolated review fixture");
  return review;
}

export function Money({ raw, loss = false }: { raw: string; loss?: boolean }) {
  const { locale } = usePreferences();
  const decimal = scaleRawToDecimalString((loss ? "-" : "") + raw, 6);
  return <bdi dir="ltr" data-ui-number>{formatDecimalString(decimal, { locale, maximumFractionDigits: 6 })} <span>USDC</span></bdi>;
}

export function Pin() {
  const { locale } = usePreferences();
  const { block } = useReview();
  return <span className="studio-type-code">Base · #{formatInteger(block, locale)}</span>;
}

export function Solo({ small = false }: { small?: boolean }) {
  const { valuation, incomplete, lock } = useReview();
  const unavailable = incomplete || lock !== null;
  return (
    <div className="d-solo">
      <p className="d-label">{unavailable ? "Solo exit" : "Realizable · Solo exit"}</p>
      <p className={small ? "studio-type-figure" : "studio-type-figure-xl"}>
        {unavailable ? "—" : <Money raw={valuation.swap_realizable_base} />}
      </p>
      {unavailable && <p>{incomplete ? "No executable route" : "No valid certificate"}</p>}
    </div>
  );
}

export function Binding() {
  const { execution, plan, digest } = useReview();
  return (
    <details className="d-binding">
      <summary>Execution <span className="studio-type-code">{truncateAddress(execution)}</span></summary>
      <dl className="d-records">
        <div><dt>Plan</dt><dd>{plan || "Missing"}</dd></div>
        <div><dt>Execution</dt><dd>{execution || "Missing"}</dd></div>
        <div><dt>HPM approval digest</dt><dd>{digest}</dd></div>
      </dl>
    </details>
  );
}

export function ExportControls({ compact = false }: { compact?: boolean }) {
  const { eligible, receipt, verifying, feedback, intent, needsDigest, lock } = useReview();
  const enabled = eligible && !verifying;
  const { isGlowing } = useGlowClaim(useId(), "armed-sign", enabled && !receipt && !needsDigest);
  return (
    <div className="d-export">
      <div className="d-row">
        <button type="button" className="d-button d-primary" data-intent="export" data-glow={isGlowing}
          disabled={!enabled} onClick={() => intent("export")}>
          {verifying ? "Verifying…" : eligible ? "Preview unsigned export" : "Export locked"}
        </button>
        {(!compact || receipt) && <>
          <button type="button" className="d-button" data-intent="copy" disabled={!enabled} onClick={() => intent("copy")}>Copy</button>
          <button type="button" className="d-button" data-intent="download" disabled={!enabled} onClick={() => intent("download")}>Download</button>
        </>}
      </div>
      <div role="status">
        {verifying && "Checking the current certificate."}
        {receipt && <p className="d-receipt" data-receipt><StatusGlyph state="succeeded" decorative /> {feedback}</p>}
        {!eligible && !lock && needsDigest && <span className="d-note">Match the approval digest to unlock export.</span>}
      </div>
    </div>
  );
}
