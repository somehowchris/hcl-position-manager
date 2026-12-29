package dev.hpm.glacier.design

import kotlin.math.ceil
import kotlin.math.round

/**
 * Pure-Kotlin coordinate batch builder for API 28–32 `Canvas.drawPoints` / `Canvas.drawLines`
 * fallbacks in [GlacierShaders].
 *
 * Uses a bounded per-thread `FloatArray` scratch buffer (capped at [MAX_CACHED_FLOATS]) so steady-
 * state phone/tablet Firn/Ice bars perform zero heap allocations while abnormally huge temporary
 * canvases fall back to a local array without retaining oversized thread-local memory.
 */
object GlacierShaderBatchGeometry {
    /** Initial thread-local scratch capacity (`512` floats = `256` stipple dots or `128` hatch segments). */
    const val INITIAL_SCRATCH_FLOATS: Int = 512

    /** Maximum scratch buffer retained in [ThreadLocal] (`65,536` floats = `256 KiB`). */
    const val MAX_CACHED_FLOATS: Int = 65_536

    data class FloatBatch(
        val coords: FloatArray,
        val floatCount: Int,
        val retainedInScratch: Boolean,
    )

    private val scratchBuffer: ThreadLocal<FloatArray> =
        ThreadLocal.withInitial { FloatArray(INITIAL_SCRATCH_FLOATS) }

    internal fun acquireBuffer(neededFloats: Int): Pair<FloatArray, Boolean> {
        if (neededFloats <= 0) return FloatArray(0) to false
        if (neededFloats > MAX_CACHED_FLOATS) {
            return FloatArray(neededFloats) to false
        }
        var buf = scratchBuffer.get()
        if (buf == null || buf.size < neededFloats) {
            var nextCap = (buf?.size ?: INITIAL_SCRATCH_FLOATS).coerceAtLeast(INITIAL_SCRATCH_FLOATS)
            while (nextCap < neededFloats && nextCap < MAX_CACHED_FLOATS) {
                nextCap = (nextCap * 2).coerceAtMost(MAX_CACHED_FLOATS)
            }
            buf = FloatArray(nextCap.coerceAtLeast(neededFloats))
            scratchBuffer.set(buf)
        }
        return buf to true
    }

    /**
     * Populates `[x0, y0, x1, y1, ...]` pixel-snapped staggered dot coordinates for
     * `Canvas.drawPoints`, matching the original nested `drawCircle` fallback bit-for-bit.
     */
    fun buildFirnStipplePoints(
        topLeftX: Float,
        topLeftY: Float,
        width: Float,
        height: Float,
        snappedCellPx: Float,
    ): FloatBatch {
        if (width <= 0f || height <= 0f) {
            return FloatBatch(FloatArray(0), 0, retainedInScratch = false)
        }
        val step = snappedCellPx.coerceAtLeast(4f)
        val rows = ceil(height / step).toInt() + 1
        val cols = ceil(width / step).toInt() + 2
        if (rows <= 0 || cols < 0) {
            return FloatBatch(FloatArray(0), 0, retainedInScratch = false)
        }
        val pointsPerRow = cols + 1 // col in -1 until cols
        val neededFloats = rows * pointsPerRow * 2
        val (pts, retained) = acquireBuffer(neededFloats)
        var idx = 0
        for (r in 0 until rows) {
            val y = round(topLeftY + (r + 0.5f) * step)
            val xShift = if (r % 2 == 1) step * 0.5f else 0f
            for (c in -1 until cols) {
                pts[idx++] = round(topLeftX + (c + 0.5f) * step + xShift)
                pts[idx++] = y
            }
        }
        return FloatBatch(pts, idx, retained)
    }

    /**
     * Populates `[x0, y0, x1, y1, ...]` diagonal stripe endpoint coordinates for
     * `Canvas.drawLines`, matching the original per-stripe `drawLine` loop bit-for-bit.
     */
    fun buildDiagonalHatchLines(
        topLeftX: Float,
        topLeftY: Float,
        width: Float,
        height: Float,
        periodPx: Float,
        reverseSlope: Boolean,
    ): FloatBatch {
        if (width <= 0f || height <= 0f) {
            return FloatBatch(FloatArray(0), 0, retainedInScratch = false)
        }
        val step = periodPx.coerceAtLeast(4f)
        val span = width + height
        val estimatedLines = ceil((span + height) / step).toInt() + 3
        val neededFloats = (estimatedLines * 4).coerceAtLeast(4)
        var (lines, retained) = acquireBuffer(neededFloats)
        var idx = 0
        var offset = -height
        while (offset <= span) {
            if (idx + 4 > lines.size) {
                val grown = lines.copyOf(lines.size * 2)
                if (retained && grown.size <= MAX_CACHED_FLOATS) {
                    scratchBuffer.set(grown)
                } else {
                    retained = false
                }
                lines = grown
            }
            val startX = topLeftX + offset
            val endX = startX + height
            if (reverseSlope) {
                lines[idx++] = startX
                lines[idx++] = topLeftY + height
                lines[idx++] = endX
                lines[idx++] = topLeftY
            } else {
                lines[idx++] = startX
                lines[idx++] = topLeftY
                lines[idx++] = endX
                lines[idx++] = topLeftY + height
            }
            offset += step
        }
        return FloatBatch(lines, idx, retained)
    }
}
