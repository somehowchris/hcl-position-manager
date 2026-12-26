import { useId, useState } from "react";
import { Action, Block, Brand, Icon, Ledger, Lock, type Option, type Specimen } from "./shared";
import "./print.css";

const ENGRAVE_RADII = [58, 94, 112, 165, 200, 216, 274, 292, 352, 425, 448, 505, 584, 665, 710, 804] as const;

let cachedPlates: readonly [string, string, string] | null = null;

// Broken elliptical strata, printed with a repeatable distribution of fine and coarse dots.
// Use three compound paths, keeping tens of thousands of points out of the DOM.
function engrave(): readonly [string, string, string] {
  let seed = 8453;
  const random = () => ((seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0) / 4294967296);
  const p0: string[] = [];
  const p1: string[] = [];
  const p2: string[] = [];
  for (const radius of ENGRAVE_RADII) {
    for (let i = 0; i < radius * 5; i++) {
      const t = random() * Math.PI * 2;
      const wave = Math.sin(5 * t + radius) + Math.sin(11 * t + radius * 0.1);
      const scatter = Math.pow(random(), 3) * (random() - 0.5);
      const r = radius + wave * 3 + scatter * (80 + radius * 0.1) + random() * 7;
      const x = 720 + r * Math.cos(t);
      const y = 110 + r * 0.141 * Math.sin(t) + scatter * 7;
      const size = random() + wave * 0.12 - Math.abs(scatter) - radius / 3200;
      const seg = `M${x.toFixed(1)} ${y.toFixed(1)}h.1`;
      if (size > 0.6) p2.push(seg);
      else if (size > 0.2) p1.push(seg);
      else p0.push(seg);
    }
  }
  return [p0.join(""), p1.join(""), p2.join("")];
}

export function getBrandArtPlates(): readonly [string, string, string] {
  if (cachedPlates === null) {
    cachedPlates = engrave();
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
