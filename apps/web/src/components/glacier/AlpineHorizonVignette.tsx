import React, { memo, useId } from "react";

// Each plate uses a different grain size. The seeded dash sequences and
// slightly wandering radii keep the engraving identical on server and client.
function engrave() {
  let seed = 8453;
  const random = () => ((seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0) / 4294967296);
  const plates: React.ReactNode[] = [];
  for (const radius of [54, 96, 126, 180, 214, 268, 284, 348, 420, 452, 523, 610, 685, 735, 820]) {
    for (let pass = 0; pass < 7; pass++) {
      const scatter = pass * 2 + radius / 90;
      const r = radius + (random() - .5) * scatter * 2;
      const dots = Array.from({ length: 19 }, () => `.1 ${(1.3 + random() * (3 + scatter / 2)).toFixed(1)}`);
      plates.push(
        <ellipse key={plates.length} cx={720 + Math.round((random() - .5) * scatter * 2)}
          cy={112 + Math.round((random() - .5) * scatter)} rx={r} ry={r * .142}
          strokeWidth={.8 + random() * 1.65} opacity={1 - pass * .12}
          strokeDasharray={dots.join(" ")} />,
      );
    }
  }
  return plates;
}

const contours = engrave();

export const AlpineHorizonVignette = memo(function AlpineHorizonVignette({
  variant = "paper", className = "",
}: {
  readonly variant?: "paper" | "on-glacier";
  readonly className?: string;
}) {
  const clip = useId();
  const panorama = variant === "on-glacier";
  return (
    <div className={`alpine-horizon ${panorama ? "viz-verdict-horizon" : ""} ${className}`}
      data-testid={panorama ? "review-horizon" : undefined} aria-hidden="true">
      <svg viewBox="0 0 1440 220" preserveAspectRatio="none" fill="none">
        <defs><clipPath id={clip}><path d="M0 58Q720 -38 1440 58V221H0Z" /></clipPath></defs>
        <g clipPath={`url(#${clip})`}>
          <rect width="1440" height="221" fill="var(--art-sand)" />
          <g stroke="var(--field)" strokeLinecap="round">{contours}</g>
          <path d="M720 112l55 3-18-5Z" fill="var(--field)" />
        </g>
      </svg>
    </div>
  );
});
