package dev.hpm.glacier

import dev.hpm.glacier.design.GlacierShaderBatchGeometry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.ceil
import kotlin.math.round

/**
 * Bit-exact coordinate parity and bounded scratch-buffer tests for [GlacierShaderBatchGeometry].
 */
class GlacierShadersBatchGeometryTest {

    private fun referenceFirnStipplePoints(
        topLeftX: Float,
        topLeftY: Float,
        width: Float,
        height: Float,
        snappedCellPx: Float,
    ): FloatArray {
        if (width <= 0f || height <= 0f) return FloatArray(0)
        val step = snappedCellPx.coerceAtLeast(4f)
        val rows = ceil(height / step).toInt() + 1
        val cols = ceil(width / step).toInt() + 2
        val out = ArrayList<Float>(rows * (cols + 1) * 2)
        for (r in 0 until rows) {
            val y = round(topLeftY + (r + 0.5f) * step)
            val xShift = if (r % 2 == 1) step * 0.5f else 0f
            for (c in -1 until cols) {
                out.add(round(topLeftX + (c + 0.5f) * step + xShift))
                out.add(y)
            }
        }
        return out.toFloatArray()
    }

    private fun referenceDiagonalHatchLines(
        topLeftX: Float,
        topLeftY: Float,
        width: Float,
        height: Float,
        periodPx: Float,
        reverseSlope: Boolean,
    ): FloatArray {
        if (width <= 0f || height <= 0f) return FloatArray(0)
        val step = periodPx.coerceAtLeast(4f)
        val span = width + height
        val out = ArrayList<Float>()
        var offset = -height
        while (offset <= span) {
            if (reverseSlope) {
                out.add(topLeftX + offset)
                out.add(topLeftY + height)
                out.add(topLeftX + offset + height)
                out.add(topLeftY)
            } else {
                out.add(topLeftX + offset)
                out.add(topLeftY)
                out.add(topLeftX + offset + height)
                out.add(topLeftY + height)
            }
            offset += step
        }
        return out.toFloatArray()
    }

    @Test
    fun firnStippleCoordinatesMatchOriginalLoopBitForBit() {
        val cases = listOf(
            floatArrayOf(0f, 0f, 0f, 0f, 6f),
            floatArrayOf(0f, 0f, 100f, 0f, 6f),
            floatArrayOf(3.5f, 7.25f, 12f, 14f, 6f),
            floatArrayOf(0f, 0f, 360f, 28f, 6f),
            floatArrayOf(14.5f, 22.0f, 1080f, 64f, 6f),
            floatArrayOf(0f, 0f, 360f, 28f, 2f), // clamps to 4f
        )
        for (c in cases) {
            val expected = referenceFirnStipplePoints(c[0], c[1], c[2], c[3], c[4])
            val actual = GlacierShaderBatchGeometry.buildFirnStipplePoints(c[0], c[1], c[2], c[3], c[4])
            assertEquals("floatCount mismatch for ${c.contentToString()}", expected.size, actual.floatCount)
            for (i in expected.indices) {
                assertEquals(
                    "coord[$i] mismatch for ${c.contentToString()}",
                    expected[i].toRawBits(),
                    actual.coords[i].toRawBits(),
                )
            }
        }
        // Verify exact 378 dots (756 floats) for 360x28 and 2,196 dots (4,392 floats) for 1080x64
        val phone = GlacierShaderBatchGeometry.buildFirnStipplePoints(0f, 0f, 360f, 28f, 6f)
        assertEquals(378 * 2, phone.floatCount)
        assertTrue(phone.retainedInScratch)

        val tablet = GlacierShaderBatchGeometry.buildFirnStipplePoints(0f, 0f, 1080f, 64f, 6f)
        assertEquals(2_196 * 2, tablet.floatCount)
        assertTrue(tablet.retainedInScratch)
    }

    @Test
    fun diagonalHatchCoordinatesMatchOriginalLoopBitForBit() {
        val cases = listOf(
            floatArrayOf(0f, 0f, 0f, 0f, 7f),
            floatArrayOf(12f, 4f, 8f, 8f, 7f),
            floatArrayOf(0f, 0f, 360f, 28f, 7f),
            floatArrayOf(18.25f, 9.5f, 1080f, 64f, 11.5f),
            floatArrayOf(0f, 0f, 360f, 28f, 2f), // clamps to 4f
        )
        for (reverse in listOf(false, true)) {
            for (c in cases) {
                val expected = referenceDiagonalHatchLines(c[0], c[1], c[2], c[3], c[4], reverse)
                val actual = GlacierShaderBatchGeometry.buildDiagonalHatchLines(c[0], c[1], c[2], c[3], c[4], reverse)
                assertEquals("hatch floatCount mismatch reverse=$reverse ${c.contentToString()}", expected.size, actual.floatCount)
                for (i in expected.indices) {
                    assertEquals(
                        "hatch coord[$i] mismatch reverse=$reverse",
                        expected[i].toRawBits(),
                        actual.coords[i].toRawBits(),
                    )
                }
            }
        }
    }

    @Test
    fun oversizedCanvasFallsBackToLocalAllocationWithoutPinningThreadLocal() {
        // 1600x1600 at step=4 => ~401 * 403 * 2 = 323,206 floats (> 65,536 MAX_CACHED_FLOATS)
        val huge = GlacierShaderBatchGeometry.buildFirnStipplePoints(0f, 0f, 1600f, 1600f, 4f)
        assertTrue(huge.floatCount > GlacierShaderBatchGeometry.MAX_CACHED_FLOATS)
        assertFalse(huge.retainedInScratch)

        // Subsequent normal call still reuses bounded ThreadLocal buffer cleanly
        val normal = GlacierShaderBatchGeometry.buildFirnStipplePoints(0f, 0f, 360f, 28f, 6f)
        assertTrue(normal.retainedInScratch)
        assertTrue(normal.coords.size <= GlacierShaderBatchGeometry.MAX_CACHED_FLOATS)
    }
}
