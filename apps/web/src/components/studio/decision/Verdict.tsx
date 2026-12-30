import { type ReactNode, useId } from "react";
import { StatusGlyph } from "@/components/glacier/StatusGlyph";
import { MAX_FIXED1_BYTES, decodeAscii, writeFixed1 } from "../fixed1";
import { Caution } from "./Caution";
import { CertificateLatch } from "./CertificateLatch";
import { DigestConfirm } from "./DigestConfirm";
import { GuardEvidence } from "./GuardEvidence";
import { Hazard } from "./Hazard";
import { LockedStates } from "./LockedStates";
import { Binding, ExportControls, Money, Pin, Solo, useReview } from "./Review";

const CONTOUR_RINGS = 94;
const CONTOUR_STEPS = 101;
const POINT_HEADROOM = MAX_FIXED1_BYTES * 2 + 4;

const ASCII_M = 77;
const ASCII_L = 76;
const ASCII_SPACE = 32;

let cachedContours: readonly ReactNode[] | null = null;

// Stippled, non-concentric contours on a shallow elliptical projection. Built lazily
// on first `<Horizon />` render so non-Horizon imports do zero trig/JSX work, factoring
// per-step and per-ring harmonic trig via angle-addition identities and writing ASCII
// path data directly into a single reused byte buffer.
export function buildVerdictContours(): readonly ReactNode[] {
  const cosTable = new Float64Array(CONTOUR_STEPS);
  const sinYTable = new Float64Array(CONTOUR_STEPS);
  const sin9 = new Float64Array(CONTOUR_STEPS);
  const cos9 = new Float64Array(CONTOUR_STEPS);
  const sin5 = new Float64Array(CONTOUR_STEPS);
  const cos5 = new Float64Array(CONTOUR_STEPS);
  const sin19 = new Float64Array(CONTOUR_STEPS);
  const cos19 = new Float64Array(CONTOUR_STEPS);

  for (let i = 0; i < CONTOUR_STEPS; i++) {
    const angle = (i * Math.PI) / 50;
    cosTable[i] = Math.cos(angle);
    sinYTable[i] = Math.sin(angle) * 0.146;
    const a9 = 9 * angle;
    const a5 = 5 * angle;
    const a19 = angle * 19;
    sin9[i] = Math.sin(a9);
    cos9[i] = Math.cos(a9);
    sin5[i] = Math.sin(a5);
    cos5[i] = Math.cos(a5);
    sin19[i] = Math.sin(a19);
    cos19[i] = Math.cos(a19);
  }

  // Worst-case ring size is strictly bounded by CONTOUR_STEPS * POINT_HEADROOM (~6.7 KiB),
  // eliminating per-point capacity checks across all 9,494 contour vertices.
  const buf = new Uint8Array(CONTOUR_STEPS * POINT_HEADROOM);
  const nodes: ReactNode[] = [];
  for (let index = 0; index < CONTOUR_RINGS; index++) {
    const radius = 26 + index * 9;
    const phase9 = index * 0.12;
    const phase5 = index * 0.08;
    const phase19 = index * 1.7;
    const sinP9 = Math.sin(phase9);
    const cosP9 = Math.cos(phase9);
    const sinP5 = Math.sin(phase5);
    const cosP5 = Math.cos(phase5);
    const sinP19 = Math.sin(phase19);
    const cosP19 = Math.cos(phase19);

    let pos = 0;
    for (let i = 0; i < CONTOUR_STEPS; i++) {
      // sin(a9 + p9) + cos(a5 - p5) and sin(p19 + a19) via angle-addition (0 trig in inner loop).
      const ripple =
        (sin9[i]! * cosP9 + cos9[i]! * sinP9) + (cos5[i]! * cosP5 + sin5[i]! * sinP5);
      const r = radius + ripple * 7 + 2 * (sin19[i]! * cosP19 + cos19[i]! * sinP19);
      const x = 720 + r * cosTable[i]!;
      const y = 108 + r * sinYTable[i]! + ripple * 1.1;

      buf[pos++] = ASCII_L;
      pos = writeFixed1(buf, pos, x);
      buf[pos++] = ASCII_SPACE;
      pos = writeFixed1(buf, pos, y);
    }
    buf[0] = ASCII_M;
    const d = decodeAscii(buf, pos);
    const strong = (index + Math.round(2 * Math.sin(index / 8))) % 9 < 4;
    nodes.push(
      <path
        key={index}
        d={d}
        strokeWidth={strong ? 1.5 : 0.8}
        strokeDasharray={strong ? ".15 2.8 .4 4 .2 1.9" : ".2 5 .1 7 .3 3"}
        strokeDashoffset={index * 7}
      />,
    );
  }
  return nodes;
}

export function isVerdictContoursInitialized(): boolean {
  return cachedContours !== null;
}

export function getVerdictContours(): readonly ReactNode[] {
  if (cachedContours === null) {
    cachedContours = buildVerdictContours();
  }
  return cachedContours;
}

export function Waymark() {
  return (
    <svg aria-hidden="true" viewBox="0 0 32 32" width="28" height="28" fill="currentColor">
      <path d="M1 24 12 5l4 7-7 12zm11 0L22 7l9 17h-8l-2-5-3 5z" />
    </svg>
  );
}

function Horizon() {
  const clip = useId();
  const edge = "M0 64Q720 -54 1440 64V224H0Z";
  return (
    <div data-studio-art className="d-horizon" aria-hidden="true">
      <svg viewBox="0 0 1440 224" preserveAspectRatio="none">
        <defs><clipPath id={clip}><path d={edge} /></clipPath></defs>
        <path d={edge} fill="var(--art-sand)" />
        <g clipPath={"url(#" + clip + ")"} stroke="var(--field)" fill="none" strokeLinecap="round">{getVerdictContours()}</g>
      </svg>
      <Waymark />
    </div>
  );
}

export function Ledger() {
  const { valuation, incomplete } = useReview();
  return (
    <dl className="d-ledger">
      <div><dt><i data-mark="mark" />Accounting mark</dt><dd><Money raw={valuation.onchain_mark_base} /></dd></div>
      <div><dt><i data-mark="cost" />Exit costs</dt><dd>{incomplete ? "Unavailable" : <Money raw={valuation.inefficiency_gap_base} loss />}</dd></div>
      <div><dt><i data-mark="exit" />Solo exit</dt><dd>{incomplete ? "No route" : <Money raw={valuation.swap_realizable_base} />}</dd></div>
    </dl>
  );
}

function Certificate() {
  const { option, advisory, needsDigest, eligible, incomplete } = useReview();
  return (
    <section className="d-certificate" aria-label="Simulation certificate">
      <div className="d-between d-cert-head">
        <span className="d-row"><StatusGlyph state={incomplete ? "incomplete" : "simulated"} decorative />Simulation certificate</span>
        <Pin />
      </div>
      <div className="d-cert-body studio-paper">
        <div className="d-between d-balance">
          <Solo />
          {incomplete ? <ExportControls compact /> : <CertificateLatch variant="A" />}
        </div>
        {option === "B" && !incomplete && <Ledger />}
        {advisory && <Caution />}
        {needsDigest && <DigestConfirm />}
        {!incomplete && <div className="d-between d-decision">
          <span className={"d-tag " + (eligible ? "d-good" : "d-warn")}>
            <StatusGlyph state={eligible ? "simulated" : "awaiting-approval"} decorative />
            {eligible ? "Simulation passed" : "Confirmation required"}
          </span>
          <ExportControls compact />
        </div>}
        <Binding />
      </div>
    </section>
  );
}

export function Verdict() {
  const { option, lock, eligible, incomplete, guards } = useReview();
  if (lock === "Hazard") return <Hazard />;
  if (lock && !incomplete) return <div className="d-page d-stack">
    <LockedStates />
    {lock === "Guards" && <GuardEvidence />}
  </div>;
  const lead = incomplete ? "Exit incomplete" : eligible ?
    <>Ready for unsigned <em className="studio-type-editorial">export</em></> : "Review the exit costs";
  return (
    <div className={"d-verdict d-verdict-" + option} data-incomplete={incomplete}>
      <div className="d-hero">
        <div className="d-lead">
          <h1 className={option === "C" ? "studio-type-page" : "studio-type-verdict"}>
            {incomplete && <StatusGlyph state="caution" decorative size={20} />} {lead}
          </h1>
          <p>{incomplete ? "Export locked. Choose an executable Solo route and simulate again." :
            eligible ? "Check the Solo exit before you preview. Nothing is signed or sent." :
              "Compare the plan costs and confirm the HPM digest."}</p>
        </div>
        {option === "A" && !incomplete && <Horizon />}
        <Certificate />
      </div>
      <div className="d-evidence d-stack">
        {option === "A" && !incomplete && <Ledger />}
        {option === "C" && !incomplete && <details>
          <summary>Exit breakdown</summary>
          <Ledger />
        </details>}
        <details>
          <summary>Guard evidence · {guards.filter((guard) => guard.result === "Passed").length} of {guards.length} passed</summary>
          <GuardEvidence />
        </details>
      </div>
    </div>
  );
}
