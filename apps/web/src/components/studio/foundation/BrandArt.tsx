import { useId, useState } from "react";
import { MAX_FIXED1_BYTES, decodeAscii, ensureByteCapacity, writeFixed1 } from "../fixed1";
import { Action, Block, Brand, Icon, Ledger, Lock, type Option, type Specimen } from "./shared";
import "./print.css";

const ENGRAVE_RADII = [58, 94, 112, 165, 200, 216, 274, 292, 352, 425, 448, 505, 584, 665, 710, 804] as const;
const INV_2_32 = 1 / 4294967296;
const TAU_OVER_2_32 = (Math.PI * 2) / 4294967296;
const SEGMENT_HEADROOM = MAX_FIXED1_BYTES * 2 + 8;

const ASCII_M = 77;
const ASCII_SPACE = 32;
const ASCII_H = 104;
const ASCII_DOT = 46;
const ASCII_ONE = 49;

let cachedPlates: readonly [string, string, string] | null = null;

// Broken elliptical strata, printed with a repeatable distribution of fine and coarse dots.
// Use three compound paths, keeping tens of thousands of points out of the DOM.
export function buildBrandArtPlates(): readonly [string, string, string] {
  let seed = 8453;
  // Exact plate lengths are 183,604 / 169,212 / 83,079 bytes; pre-size with headroom and grow-guard.
  let b0 = new Uint8Array(196_608);
  let b1 = new Uint8Array(196_608);
  let b2 = new Uint8Array(98_304);
  let l0 = 0;
  let l1 = 0;
  let l2 = 0;

  for (let ri = 0; ri < ENGRAVE_RADII.length; ri++) {
    const radius = ENGRAVE_RADII[ri]!;
    const count = radius * 5;
    const cosR = Math.cos(radius);
    const sinR = Math.sin(radius);
    const r01 = radius * 0.1;
    const cosR01 = Math.cos(r01);
    const sinR01 = Math.sin(r01);
    const scatterScale = 80 + r01;
    const radiusPenalty = radius / 3200;

    for (let i = 0; i < count; i++) {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      const t = seed * TAU_OVER_2_32;
      const c = Math.cos(t);
      const s = Math.sin(t);
      // Derive sin(5t + r) and sin(11t + 0.1r) from (cos t, sin t) via angle-addition identities,
      // halving transcendental trig calls across all 29,520 engraved dots.
      const c2 = c * c - s * s;
      const s2 = 2 * s * c;
      const c4 = c2 * c2 - s2 * s2;
      const s4 = 2 * s2 * c2;
      const c5 = c4 * c - s4 * s;
      const s5 = s4 * c + c4 * s;
      const c10 = c5 * c5 - s5 * s5;
      const s10 = 2 * s5 * c5;
      const c11 = c10 * c - s10 * s;
      const s11 = s10 * c + c10 * s;
      const wave = (s5 * cosR + c5 * sinR) + (s11 * cosR01 + c11 * sinR01);

      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      const u1 = seed * INV_2_32;
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      const u2 = seed * INV_2_32;
      const scatter = u1 * u1 * u1 * (u2 - 0.5);

      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      const u3 = seed * INV_2_32;
      const r = radius + wave * 3 + scatter * scatterScale + u3 * 7;
      const x = 720 + r * c;
      const y = 110 + r * 0.141 * s + scatter * 7;

      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      const size = seed * INV_2_32 + wave * 0.12 - (scatter < 0 ? -scatter : scatter) - radiusPenalty;

      if (size > 0.6) {
        if (l2 + SEGMENT_HEADROOM > b2.length) b2 = ensureByteCapacity(b2, l2, SEGMENT_HEADROOM);
        b2[l2++] = ASCII_M;
        l2 = writeFixed1(b2, l2, x);
        b2[l2++] = ASCII_SPACE;
        l2 = writeFixed1(b2, l2, y);
        b2[l2] = ASCII_H;
        b2[l2 + 1] = ASCII_DOT;
        b2[l2 + 2] = ASCII_ONE;
        l2 += 3;
      } else if (size > 0.2) {
        if (l1 + SEGMENT_HEADROOM > b1.length) b1 = ensureByteCapacity(b1, l1, SEGMENT_HEADROOM);
        b1[l1++] = ASCII_M;
        l1 = writeFixed1(b1, l1, x);
        b1[l1++] = ASCII_SPACE;
        l1 = writeFixed1(b1, l1, y);
        b1[l1] = ASCII_H;
        b1[l1 + 1] = ASCII_DOT;
        b1[l1 + 2] = ASCII_ONE;
        l1 += 3;
      } else {
        if (l0 + SEGMENT_HEADROOM > b0.length) b0 = ensureByteCapacity(b0, l0, SEGMENT_HEADROOM);
        b0[l0++] = ASCII_M;
        l0 = writeFixed1(b0, l0, x);
        b0[l0++] = ASCII_SPACE;
        l0 = writeFixed1(b0, l0, y);
        b0[l0] = ASCII_H;
        b0[l0 + 1] = ASCII_DOT;
        b0[l0 + 2] = ASCII_ONE;
        l0 += 3;
      }
    }
  }
  return [decodeAscii(b0, l0), decodeAscii(b1, l1), decodeAscii(b2, l2)];
}

export function getBrandArtPlates(): readonly [string, string, string] {
  if (cachedPlates === null) {
    cachedPlates = buildBrandArtPlates();
  }
  return cachedPlates;
}

function Horizon() {
  const clip = useId();
  const fade = useId();
  const plates = getBrandArtPlates();
  return (
    <svg data-studio-art="" className="fd-horizon" viewBox="0 0 1440 220"
      preserveAspectRatio="xMidYMid slice" aria-hidden="true">
      <defs>
        <clipPath id={clip}><path d="M0 54Q720 -34 1440 54V222H0Z" /></clipPath>
        <linearGradient id={fade} x2="0" y2="1">
          <stop offset="0" stopColor="var(--art-sand)" stopOpacity="0" />
          <stop offset=".9" stopColor="var(--canvas)" />
        </linearGradient>
      </defs>
      <g clipPath={`url(#${clip})`}>
        <rect width="1440" height="222" fill="var(--art-sand)" />
        {plates.map((d, i) => (
          <path key={i} d={d} stroke="var(--field)" strokeWidth={1 + i * .65}
            opacity={.4 + .3 * i} strokeLinecap="round" fill="none" />
        ))}
        <rect x="0" y="170" width="1440" height="52" fill={`url(#${fade})`} />
        <g transform="translate(0 -18)" fill="var(--field)">
          <path d="m720 79 12 20-12 29-12-29z" />
          <path d="m720 79-12 20 12 7z" fill="var(--field-stroke)" />
          <path d="m720 79 12 20-12 7z" fill="var(--field-ink)" />
          <path d="m720 128 40 2-9-5z" />
        </g>
      </g>
    </svg>
  );
}

function Ridge() {
  const grain = useId();
  const ridge = "M0 64 112 37 192 56 265 34 305 36 380 7 461 46 484 40 600 71 720 84 848 58 938 31 973 43 1090 4 1132 28 1188 21 1302 66 1440 42V112H0Z";
  return (
    <div data-studio-art="" className="fd-ridge" aria-hidden="true">
      <svg viewBox="0 0 1440 112" preserveAspectRatio="none">
        <defs>
          <pattern id={grain} width="29" height="16" patternUnits="userSpaceOnUse" patternTransform="rotate(-32)">
            <path d="M0 1h11m4 0h8M5 5h14m4 0h6M0 9h5m6 0h15M3 13h8m8 0h5"
              stroke="var(--field)" strokeWidth="1.4" strokeDasharray="1 2 4 1" />
          </pattern>
        </defs>
        <path d={ridge} fill="var(--art-sand)" />
        <path d={ridge} fill={`url(#${grain})`} opacity=".65" />
        <path d="M0 70 192 56 311 51 380 7 337 74 490 69 720 92 910 68 1090 4 1018 62 1166 50 1275 79 1440 67V112H0Z"
          fill="var(--canvas)" />
        <path d="M192 56 304 48 380 7 287 61ZM1090 4 1166 50 1302 66 1150 41Z" fill="var(--field)" />
      </svg>
      <span className="fd-waymark" />
    </div>
  );
}

function Fragments() {
  return (
    <svg data-studio-art="" viewBox="0 0 1440 160" preserveAspectRatio="none" aria-hidden="true"
      className="fd-fragments" stroke="var(--field-stroke)" fill="none">
      {Array.from({ length: 32 }, (_, n) => (
        <path key={n} vectorEffect="non-scaling-stroke" strokeDasharray={n % 6 ? undefined : "1 4"}
          d={`M-4 ${n * 3}C${180 - 3 * n} ${180 - n} ${260 + 3 * n} ${n * 2} ${445 + n * 9} 162
              M1444 ${n * 4}C${1220 - n * 6} ${140 + n} ${1110 + n * 6} ${10 - n} ${850 - n * 3} 162`} />
      ))}
    </svg>
  );
}

export function Landscape({ option }: { option: Option }) {
  return option === "A" ? <Ridge /> : option === "B" ? <Horizon /> : <Fragments />;
}

export function BrandArt({ option, sample }: Specimen) {
  const [open, setOpen] = useState(false);
  const details = useId();
  return (
    <div className="fd fd-art" data-option={option}>
      <header className="studio-field fd-mast fd-split"><Brand /><Lock /></header>
      <main>
        <div className="studio-field">
          <div className="fd-hero fd-stack">
            <h1 className="studio-type-verdict">A clear view of<br />your <em className="studio-type-editorial">exit.</em></h1>
            <p className="fd-muted">Compare the accounting mark with the amount you could receive.</p>
            <Action aria-expanded={open} aria-controls={details} onClick={() => setOpen(!open)}>
              {open ? "Hide" : "Show"} exit costs <Icon name="down" />
            </Action>
          </div>
          <Landscape option={option} />
        </div>
        <div className="fd-frame fd-narrow fd-stack fd-art-ledger">
          <div className="fd-split"><h2 className="studio-type-section">Demo portfolio</h2><Block sample={sample} /></div>
          <Ledger sample={sample} netFirst={option === "A"} />
          <div hidden={!open} id={details}><Ledger sample={sample} costs /></div>
        </div>
      </main>
    </div>
  );
}
