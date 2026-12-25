import React, { memo } from "react";

/**
 * Decorative contour-horizon vignette rendered via theme-switched static WebP assets
 * (`/art/review-contour-field.webp` & `/art/review-contour-field-dark.webp` in `visualizations.css`).
 * Zero inline SVG ellipse payloads and zero per-repaint Skia dashed-stroke rasterization.
 */
export const AlpineHorizonVignette = memo(function AlpineHorizonVignette({
  variant = "paper",
  className = "",
}: {
  readonly variant?: "paper" | "on-glacier";
  readonly className?: string;
}) {
  const panorama = variant === "on-glacier";
  return (
    <div
      className={`alpine-horizon ${panorama ? "viz-verdict-horizon" : "alpine-horizon-paper"} ${className}`.trim()}
      data-testid={panorama ? "review-horizon" : undefined}
      aria-hidden="true"
    />
  );
});
