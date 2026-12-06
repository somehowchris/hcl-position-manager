package dev.hpm.glacier.design

import android.graphics.RuntimeShader
import android.os.Build
import androidx.annotation.RequiresApi
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ShaderBrush
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.clipRect
import kotlin.math.ceil
import kotlin.math.round

/** Minimum bar height (`14.dp`) before Firn stipple degrades to a clean solid fill (anti-moiré). */
private const val MIN_STIPPLE_HEIGHT_DP: Float = 14f

/**
 * AGSL `RuntimeShader` programs for Android 13+ (API 33+) with deterministic Compose `Canvas`
 * path/circle fallbacks on API 28–32 and software screenshot renderers (SPEC-16 §5.3).
 *
 * Strictly banned behind financial numbers — used solely inside graphic Firn/Ice comparator
 * tracks, diagonal exit-gap / hazard hatch strips, and Tier-2 skeleton loading wells.
 */
object GlacierShaders {

    /**
     * Procedural `6x6 dp` archival Firn stipple dot field representing `onchain_mark_base`.
     * Staggered micro-dots survive 100% achromatopsia by density contrast vs solid Ice fill.
     */
    const val FIRN_STIPPLE_AGSL: String = """
        uniform float2 uCellSize;
        uniform float2 uOrigin;
        uniform float uDotRadius;
        layout(color) uniform half4 uBaseColor;
        layout(color) uniform half4 uDotColor;

        half4 main(float2 fragCoord) {
            float2 local = fragCoord - uOrigin;
            float row = floor(local.y / uCellSize.y);
            float shiftedX = local.x + mod(row, 2.0) * (uCellSize.x * 0.5);
            float2 cellPos = float2(mod(shiftedX, uCellSize.x), mod(local.y, uCellSize.y));
            float2 delta = cellPos - (uCellSize * 0.5);
            float dist = length(delta);
            float alpha = 1.0 - smoothstep(uDotRadius - 0.6, uDotRadius + 0.6, dist);
            return mix(uBaseColor, uDotColor, half(alpha));
        }
    """

    /**
     * Subtle editorial glacier shimmer (`well -> surface` breath) for Tier-2 async skeletons.
     * Frozen cleanly when `HPM_TEST_DISABLE_MOTION=1` or `ANIMATOR_DURATION_SCALE == 0`.
     */
    const val GLACIER_SHIMMER_AGSL: String = """
        uniform float uWidth;
        uniform float uPhase;
        layout(color) uniform half4 uWellColor;
        layout(color) uniform half4 uHighlightColor;

        half4 main(float2 fragCoord) {
            float normX = fragCoord.x / max(uWidth, 1.0);
            float bandCenter = -0.3 + uPhase * 1.6;
            float dist = abs(normX - bandCenter);
            float weight = smoothstep(0.28, 0.0, dist) * 0.55;
            return mix(uWellColor, uHighlightColor, half(weight));
        }
    """

    /**
     * Crisp repeating diagonal hatch used for the 135-degree Firn-vs-Ice gap strip
     * and the 45-degree Garnet hazard top band (`HazardSlab` only).
     */
    const val DIAGONAL_HATCH_AGSL: String = """
        uniform float uPeriodPx;
        uniform float uStrokePx;
        uniform float uDirection;
        layout(color) uniform half4 uGroundColor;
        layout(color) uniform half4 uStripeColor;

        half4 main(float2 fragCoord) {
            float proj = fragCoord.x + (uDirection * fragCoord.y);
            float m = mod(proj, uPeriodPx);
            if (m < 0.0) {
                m += uPeriodPx;
            }
            float edge = smoothstep(uStrokePx - 0.5, uStrokePx + 0.5, m);
            return mix(uStripeColor, uGroundColor, half(edge));
        }
    """

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun createFirnStippleBrush(
        cellSizePx: Float,
        dotRadiusPx: Float,
        baseColor: Color,
        dotColor: Color,
        originPx: Offset = Offset.Zero,
    ): ShaderBrush? {
        return try {
            val snappedCell = round(cellSizePx).coerceAtLeast(4f)
            val shader = RuntimeShader(FIRN_STIPPLE_AGSL).apply {
                setFloatUniform("uCellSize", snappedCell, snappedCell)
                setFloatUniform("uOrigin", round(originPx.x), round(originPx.y))
                setFloatUniform("uDotRadius", dotRadiusPx.coerceAtLeast(0.8f))
                setColorUniform("uBaseColor", baseColor.toArgbInt())
                setColorUniform("uDotColor", dotColor.toArgbInt())
            }
            ShaderBrush(shader)
        } catch (_: RuntimeException) {
            null
        }
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun createGlacierShimmerBrush(
        widthPx: Float,
        phase: Float,
        wellColor: Color,
        highlightColor: Color,
    ): ShaderBrush? {
        return try {
            val shader = RuntimeShader(GLACIER_SHIMMER_AGSL).apply {
                setFloatUniform("uWidth", widthPx.coerceAtLeast(1f))
                setFloatUniform("uPhase", phase.coerceIn(0f, 1f))
                setColorUniform("uWellColor", wellColor.toArgbInt())
                setColorUniform("uHighlightColor", highlightColor.toArgbInt())
            }
            ShaderBrush(shader)
        } catch (_: RuntimeException) {
            null
        }
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun createDiagonalHatchBrush(
        periodPx: Float,
        strokePx: Float,
        reverseSlope: Boolean,
        groundColor: Color,
        stripeColor: Color,
    ): ShaderBrush? {
        return try {
            val shader = RuntimeShader(DIAGONAL_HATCH_AGSL).apply {
                setFloatUniform("uPeriodPx", periodPx.coerceAtLeast(4f))
                setFloatUniform("uStrokePx", strokePx.coerceAtLeast(1f))
                setFloatUniform("uDirection", if (reverseSlope) -1f else 1f)
                setColorUniform("uGroundColor", groundColor.toArgbInt())
                setColorUniform("uStripeColor", stripeColor.toArgbInt())
            }
            ShaderBrush(shader)
        } catch (_: RuntimeException) {
            null
        }
    }

    /**
     * Draws Firn archival stipple anchored in bar-local space with pixel-snapped period
     * (prevents moiré at non-integer DPI scales like 2.625x) and degrades to solid tint below 14dp.
     */
    fun DrawScope.drawFirnStippleRect(
        topLeft: Offset,
        rectSize: Size,
        baseColor: Color,
        dotColor: Color,
        cellSizePx: Float = 6f * density,
        dotRadiusPx: Float = 1.15f * density,
    ) {
        if (rectSize.width <= 0f || rectSize.height <= 0f) return
        // Degrade smoothly to crisp flat fill below 14dp bar height (Fable 5.2 C12)
        if (rectSize.height < MIN_STIPPLE_HEIGHT_DP * density) {
            drawRect(color = baseColor, topLeft = topLeft, size = rectSize)
            drawRect(color = dotColor.copy(alpha = (dotColor.alpha * 0.45f).coerceIn(0f, 1f)), topLeft = topLeft, size = rectSize)
            return
        }
        val snappedCell = round(cellSizePx).coerceAtLeast(4f)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val brush = createFirnStippleBrush(snappedCell, dotRadiusPx, baseColor, dotColor, originPx = topLeft)
            if (brush != null) {
                drawRect(brush = brush, topLeft = topLeft, size = rectSize)
                return
            }
        }
        // Deterministic Canvas fallback (API 28–32 and preview renderers)
        clipRect(
            left = topLeft.x,
            top = topLeft.y,
            right = topLeft.x + rectSize.width,
            bottom = topLeft.y + rectSize.height,
        ) {
            drawRect(color = baseColor, topLeft = topLeft, size = rectSize)
            val step = snappedCell
            val rows = ceil(rectSize.height / step).toInt() + 1
            val cols = ceil(rectSize.width / step).toInt() + 2
            for (r in 0 until rows) {
                val y = round(topLeft.y + (r + 0.5f) * step)
                val xShift = if (r % 2 == 1) step * 0.5f else 0f
                for (c in -1 until cols) {
                    val x = round(topLeft.x + (c + 0.5f) * step + xShift)
                    drawCircle(color = dotColor, radius = dotRadiusPx, center = Offset(x, y))
                }
            }
        }
    }

    /** Draws repeating 45° or 135° hatch using AGSL on API 33+ or Canvas lines on API 28–32. */
    fun DrawScope.drawDiagonalHatchRect(
        topLeft: Offset,
        rectSize: Size,
        groundColor: Color,
        stripeColor: Color,
        periodPx: Float = 7f * density,
        strokePx: Float = 2f * density,
        reverseSlope: Boolean = false,
    ) {
        if (rectSize.width <= 0f || rectSize.height <= 0f) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val brush = createDiagonalHatchBrush(periodPx, strokePx, reverseSlope, groundColor, stripeColor)
            if (brush != null) {
                drawRect(brush = brush, topLeft = topLeft, size = rectSize)
                return
            }
        }
        clipRect(
            left = topLeft.x,
            top = topLeft.y,
            right = topLeft.x + rectSize.width,
            bottom = topLeft.y + rectSize.height,
        ) {
            drawRect(color = groundColor, topLeft = topLeft, size = rectSize)
            val step = periodPx.coerceAtLeast(4f)
            val span = rectSize.width + rectSize.height
            var offset = -rectSize.height
            while (offset <= span) {
                val start = if (reverseSlope) {
                    Offset(topLeft.x + offset, topLeft.y + rectSize.height)
                } else {
                    Offset(topLeft.x + offset, topLeft.y)
                }
                val end = if (reverseSlope) {
                    Offset(topLeft.x + offset + rectSize.height, topLeft.y)
                } else {
                    Offset(topLeft.x + offset + rectSize.height, topLeft.y + rectSize.height)
                }
                drawLine(color = stripeColor, start = start, end = end, strokeWidth = strokePx)
                offset += step
            }
        }
    }

    /** Draws a subtle tonal skeleton shimmer bar (`well -> surface`), static under reduced motion. */
    fun DrawScope.drawGlacierShimmerRect(
        topLeft: Offset,
        rectSize: Size,
        wellColor: Color,
        highlightColor: Color,
        phase: Float,
        reducedMotion: Boolean,
    ) {
        if (rectSize.width <= 0f || rectSize.height <= 0f) return
        if (reducedMotion) {
            drawRect(color = wellColor, topLeft = topLeft, size = rectSize)
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val brush = createGlacierShimmerBrush(rectSize.width, phase, wellColor, highlightColor)
            if (brush != null) {
                drawRect(brush = brush, topLeft = topLeft, size = rectSize)
                return
            }
        }
        drawRect(color = wellColor, topLeft = topLeft, size = rectSize)
        val bandWidth = rectSize.width * 0.35f
        val bandX = topLeft.x - bandWidth + (rectSize.width + bandWidth * 2f) * phase.coerceIn(0f, 1f)
        clipRect(
            left = topLeft.x,
            top = topLeft.y,
            right = topLeft.x + rectSize.width,
            bottom = topLeft.y + rectSize.height,
        ) {
            drawRect(
                color = highlightColor.copy(alpha = 0.42f),
                topLeft = Offset(bandX, topLeft.y),
                size = Size(bandWidth, rectSize.height),
            )
        }
    }

    private fun Color.toArgbInt(): Int {
        val a = (alpha * 255f + 0.5f).toInt().coerceIn(0, 255)
        val r = (red * 255f + 0.5f).toInt().coerceIn(0, 255)
        val g = (green * 255f + 0.5f).toInt().coerceIn(0, 255)
        val b = (blue * 255f + 0.5f).toInt().coerceIn(0, 255)
        return (a shl 24) or (r shl 16) or (g shl 8) or b
    }
}
