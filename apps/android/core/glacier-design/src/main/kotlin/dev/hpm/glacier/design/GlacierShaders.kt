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
import java.util.EnumMap
import java.util.concurrent.atomic.AtomicInteger
import kotlin.math.ceil
import kotlin.math.round

/** Minimum bar height (`14.dp`) before Firn stipple degrades to a clean solid fill (anti-moiré). */
private const val MIN_STIPPLE_HEIGHT_DP: Float = 14f

/** Closed catalog of Glacier AGSL shader programs eligible for per-thread compiled-shader caching. */
internal enum class GlacierShaderProgram(val agslSource: String) {
    FIRN_STIPPLE(GlacierShaders.FIRN_STIPPLE_AGSL),
    GLACIER_SHIMMER(GlacierShaders.GLACIER_SHIMMER_AGSL),
    DIAGONAL_HATCH(GlacierShaders.DIAGONAL_HATCH_AGSL),
}

/**
 * Thread-local compiled-shader cache storing at most one compiled handle per
 * [GlacierShaderProgram] per thread.
 *
 * Eliminates per-draw SkSL/AGSL recompilation while keeping mutable `RuntimeShader` uniform state
 * strictly confined to the owning draw thread (zero cross-thread uniform races and zero lock
 * contention on the UI/Render hot path).
 */
internal class ThreadLocalShaderCache<S : Any>(
    private val compiler: (GlacierShaderProgram) -> S,
) {
    private val perThread = ThreadLocal<EnumMap<GlacierShaderProgram, S>>()
    private val totalCompilations = AtomicInteger(0)

    fun getOrCompile(program: GlacierShaderProgram): S {
        var table = perThread.get()
        if (table == null) {
            table = EnumMap(GlacierShaderProgram::class.java)
            perThread.set(table)
        }
        val existing = table[program]
        if (existing != null) {
            return existing
        }
        val compiled = compiler(program)
        totalCompilations.incrementAndGet()
        table[program] = compiled
        return compiled
    }

    fun clearCurrentThread() {
        perThread.remove()
    }

    fun compilationCount(): Int = totalCompilations.get()
}

/**
 * API 33+ isolated pool so ART class verification on API 28–32 never resolves
 * `android.graphics.RuntimeShader`.
 */
@RequiresApi(Build.VERSION_CODES.TIRAMISU)
private object Api33ShaderPool {
    class CachedShaderEntry(
        val shader: RuntimeShader,
        val brush: ShaderBrush,
    ) {
        var initialized: Boolean = false
        var lastF0: Float = Float.NaN
        var lastF1: Float = Float.NaN
        var lastF2: Float = Float.NaN
        var lastF3: Float = Float.NaN
        var lastC0: Int = 0
        var lastC1: Int = 0
    }

    val cache: ThreadLocalShaderCache<CachedShaderEntry> = ThreadLocalShaderCache { program ->
        val shader = RuntimeShader(program.agslSource)
        CachedShaderEntry(shader = shader, brush = ShaderBrush(shader))
    }

    fun firnStippleBrush(
        snappedCell: Float,
        originX: Float,
        originY: Float,
        dotRadius: Float,
        baseArgb: Int,
        dotArgb: Int,
    ): ShaderBrush {
        val entry = cache.getOrCompile(GlacierShaderProgram.FIRN_STIPPLE)
        val shader = entry.shader
        if (!entry.initialized || entry.lastF0 != snappedCell) {
            shader.setFloatUniform("uCellSize", snappedCell, snappedCell)
            entry.lastF0 = snappedCell
        }
        if (!entry.initialized || entry.lastF1 != originX || entry.lastF2 != originY) {
            shader.setFloatUniform("uOrigin", originX, originY)
            entry.lastF1 = originX
            entry.lastF2 = originY
        }
        if (!entry.initialized || entry.lastF3 != dotRadius) {
            shader.setFloatUniform("uDotRadius", dotRadius)
            entry.lastF3 = dotRadius
        }
        if (!entry.initialized || entry.lastC0 != baseArgb) {
            shader.setColorUniform("uBaseColor", baseArgb)
            entry.lastC0 = baseArgb
        }
        if (!entry.initialized || entry.lastC1 != dotArgb) {
            shader.setColorUniform("uDotColor", dotArgb)
            entry.lastC1 = dotArgb
        }
        entry.initialized = true
        return entry.brush
    }

    fun glacierShimmerBrush(
        widthPx: Float,
        phase: Float,
        wellArgb: Int,
        highlightArgb: Int,
    ): ShaderBrush {
        val entry = cache.getOrCompile(GlacierShaderProgram.GLACIER_SHIMMER)
        val shader = entry.shader
        if (!entry.initialized || entry.lastF0 != widthPx) {
            shader.setFloatUniform("uWidth", widthPx)
            entry.lastF0 = widthPx
        }
        if (!entry.initialized || entry.lastF1 != phase) {
            shader.setFloatUniform("uPhase", phase)
            entry.lastF1 = phase
        }
        if (!entry.initialized || entry.lastC0 != wellArgb) {
            shader.setColorUniform("uWellColor", wellArgb)
            entry.lastC0 = wellArgb
        }
        if (!entry.initialized || entry.lastC1 != highlightArgb) {
            shader.setColorUniform("uHighlightColor", highlightArgb)
            entry.lastC1 = highlightArgb
        }
        entry.initialized = true
        return entry.brush
    }

    fun diagonalHatchBrush(
        periodPx: Float,
        strokePx: Float,
        direction: Float,
        groundArgb: Int,
        stripeArgb: Int,
    ): ShaderBrush {
        val entry = cache.getOrCompile(GlacierShaderProgram.DIAGONAL_HATCH)
        val shader = entry.shader
        if (!entry.initialized || entry.lastF0 != periodPx) {
            shader.setFloatUniform("uPeriodPx", periodPx)
            entry.lastF0 = periodPx
        }
        if (!entry.initialized || entry.lastF1 != strokePx) {
            shader.setFloatUniform("uStrokePx", strokePx)
            entry.lastF1 = strokePx
        }
        if (!entry.initialized || entry.lastF2 != direction) {
            shader.setFloatUniform("uDirection", direction)
            entry.lastF2 = direction
        }
        if (!entry.initialized || entry.lastC0 != groundArgb) {
            shader.setColorUniform("uGroundColor", groundArgb)
            entry.lastC0 = groundArgb
        }
        if (!entry.initialized || entry.lastC1 != stripeArgb) {
            shader.setColorUniform("uStripeColor", stripeArgb)
            entry.lastC1 = stripeArgb
        }
        entry.initialized = true
        return entry.brush
    }
}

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
            Api33ShaderPool.firnStippleBrush(
                snappedCell = snappedCell,
                originX = round(originPx.x),
                originY = round(originPx.y),
                dotRadius = dotRadiusPx.coerceAtLeast(0.8f),
                baseArgb = baseColor.toArgbInt(),
                dotArgb = dotColor.toArgbInt(),
            )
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
            Api33ShaderPool.glacierShimmerBrush(
                widthPx = widthPx.coerceAtLeast(1f),
                phase = phase.coerceIn(0f, 1f),
                wellArgb = wellColor.toArgbInt(),
                highlightArgb = highlightColor.toArgbInt(),
            )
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
            Api33ShaderPool.diagonalHatchBrush(
                periodPx = periodPx.coerceAtLeast(4f),
                strokePx = strokePx.coerceAtLeast(1f),
                direction = if (reverseSlope) -1f else 1f,
                groundArgb = groundColor.toArgbInt(),
                stripeArgb = stripeColor.toArgbInt(),
            )
        } catch (_: RuntimeException) {
            null
        }
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    internal fun compiledApi33ProgramCount(): Int = Api33ShaderPool.cache.compilationCount()

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    internal fun clearApi33CacheForCurrentThread() {
        Api33ShaderPool.cache.clearCurrentThread()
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
