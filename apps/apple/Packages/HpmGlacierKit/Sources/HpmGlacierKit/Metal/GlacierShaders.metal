// GlacierShaders.metal — 120Hz Metal Shading Language (MSL) primitives for Glacier Ledger ("Firn & Ice").
// Conforms to SPEC-16 §5.3 (Firn archival stipple vs Ice solid, 135-deg Gap hatch, 45-deg Incentive stripes,
// horizontal Cost hatch, and subtle Reduce-Motion-aware glacier-shimmer sweep).
// Strictly presentation-layer GPU geometry; zero monetary logic.

#include <metal_stdlib>
#include <SwiftUI/SwiftUI_Metal.h>
using namespace metal;

/// Procedural 6x6 pt staggered archival stipple pattern representing "Firn" (unfinalized / hypothetical
/// on-chain accounting mark, `onchain_mark_base`). Survives 100% achromatopsia by dot density vs solid Ice.
[[ stitchable ]] half4 firnArchivalStipple(
    float2 position,
    half4 baseColor,
    half4 dotColor,
    float cellSize,
    float dotRadius
) {
    // Pixel-snap stipple period in bar-local space to prevent moire at non-integer DPI scales (C12).
    float cell = round(max(cellSize, 2.0f));
    float2 snappedPos = floor(position) + 0.5f;
    float2 grid = floor(snappedPos / cell);
    float rowParity = fmod(abs(grid.y), 2.0f);
    float2 shifted = float2(snappedPos.x + rowParity * (cell * 0.5f), snappedPos.y);
    float2 local = fract(shifted / cell) * cell - (cell * 0.5f);
    float dist = length(local);
    float aa = 0.65f;
    float dotMask = 1.0f - smoothstep(dotRadius - aa, dotRadius + aa, dist);
    return mix(baseColor, dotColor, half(dotMask));
}

/// 135-degree diagonal hatch rendered across the Firn-vs-Ice exit friction Gap band and Gap Lens.
[[ stitchable ]] half4 gapFrictionHatch(
    float2 position,
    half4 backgroundColor,
    half4 lineColor,
    float pitch,
    float strokeWidth
) {
    float p = max(pitch, 3.0f);
    float diag = position.x + position.y;
    float d = abs(fmod(abs(diag), p) - (p * 0.5f));
    float halfStroke = strokeWidth * 0.5f;
    float aa = 0.55f;
    float mask = 1.0f - smoothstep(halfStroke - aa, halfStroke + aa, d);
    return mix(backgroundColor, lineColor, half(mask));
}

/// 45-degree diagonal stripes for Hazard Slab top warning bar (Garnet) and Incentive strata segments (Lilac).
[[ stitchable ]] half4 diagonalBandStripe(
    float2 position,
    half4 backgroundColor,
    half4 stripeColor,
    float pitch,
    float dutyCycle
) {
    float p = max(pitch, 4.0f);
    float coord = position.x - position.y;
    float phase = fract(coord / p);
    float aa = 0.08f;
    float mask = smoothstep(0.0f, aa, phase) * (1.0f - smoothstep(dutyCycle - aa, dutyCycle, phase));
    return mix(backgroundColor, stripeColor, half(clamp(mask, 0.0f, 1.0f)));
}

/// Horizontal hatch for Debt / FeesPaid waterfall bars under CVD+ & achromatopsia differentiation.
[[ stitchable ]] half4 horizontalCostHatch(
    float2 position,
    half4 backgroundColor,
    half4 stripeColor,
    float pitch,
    float strokeWidth
) {
    float p = max(pitch, 3.0f);
    float d = abs(fmod(abs(position.y), p) - (p * 0.5f));
    float halfStroke = strokeWidth * 0.5f;
    float mask = 1.0f - smoothstep(halfStroke - 0.5f, halfStroke + 0.5f, d);
    return mix(backgroundColor, stripeColor, half(mask));
}

/// Subtle 120Hz glacier-shimmer sweep for Tier-2 bounded loading skeletons and freshly sealed frames.
/// Callers pass `reduceMotion >= 0.5` (or `HPM_TEST_DISABLE_MOTION=1`) to snap cleanly to a static tonal wash.
[[ stitchable ]] half4 glacierShimmerSweep(
    float2 position,
    half4 currentColor,
    float2 size,
    float phase,
    half4 highlightColor,
    float intensity,
    float reduceMotion
) {
    if (reduceMotion >= 0.5f || size.x <= 1.0f) {
        return currentColor;
    }
    float2 uv = position / max(size, float2(1.0f, 1.0f));
    float sweepCoord = uv.x * 0.85f + uv.y * 0.15f;
    float center = mix(-0.35f, 1.35f, fract(phase));
    float bandWidth = 0.24f;
    float dist = abs(sweepCoord - center);
    float envelope = exp(-(dist * dist) / (2.0f * bandWidth * bandWidth * 0.18f));
    half alpha = half(clamp(envelope * intensity, 0.0f, 0.35f)) * currentColor.a;
    return half4(mix(currentColor.rgb, highlightColor.rgb, alpha), currentColor.a);
}
