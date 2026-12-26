package dev.hpm.glacier.signing

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import dev.hpm.glacier.design.LocalGlacierColors
import dev.hpm.glacier.design.LocalGlacierType
import java.nio.charset.StandardCharsets

/**
 * Pure-Kotlin ISO/IEC 18004 QR Code encoder (Versions 1–12, Byte mode, Reed-Solomon GF(256)
 * error correction at EC Level M with automatic EC Level L fallback for large unsigned
 * transaction payloads, BCH(15,5) format info, BCH(18,6) version info, and 8-mask penalty
 * minimization — zero external dependencies, `P0-09`).
 *
 * Replaces the former pseudorandom artwork matrix with genuinely scannable QR symbols for
 * air-gap ERC-4527 / unsigned payload export.
 */
object IsoQrCodeEncoder {

    enum class EcLevel(val formatBits: Int) {
        M(0), // 00
        L(1), // 01
    }

    data class QrMatrix(
        val version: Int,
        val ecLevel: EcLevel,
        val size: Int,
        val modules: BooleanArray,
    ) {
        fun isDark(x: Int, y: Int): Boolean = modules[y * size + x]

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is QrMatrix) return false
            return version == other.version &&
                ecLevel == other.ecLevel &&
                size == other.size &&
                modules.contentEquals(other.modules)
        }

        override fun hashCode(): Int {
            var res = version
            res = 31 * res + ecLevel.hashCode()
            res = 31 * res + size
            res = 31 * res + modules.contentHashCode()
            return res
        }
    }

    private data class VersionSpec(
        val version: Int,
        val totalCodewords: Int,
        val ecPerBlock: Int,
        val numBlocks: Int,
    ) {
        val dataCodewords: Int get() = totalCodewords - ecPerBlock * numBlocks
        val byteLengthBits: Int get() = if (version <= 9) 8 else 16
        val maxByteCapacity: Int get() = (dataCodewords * 8 - 4 - byteLengthBits) / 8
    }

    // ISO/IEC 18004 Table 9 exact specs (Versions 1..12)
    private val SPECS_M = arrayOf(
        VersionSpec(1, 26, 10, 1),
        VersionSpec(2, 44, 16, 1),
        VersionSpec(3, 70, 26, 1),
        VersionSpec(4, 100, 18, 2),
        VersionSpec(5, 134, 24, 2),
        VersionSpec(6, 172, 16, 4),
        VersionSpec(7, 196, 18, 4),
        VersionSpec(8, 242, 22, 4),
        VersionSpec(9, 292, 22, 5),
        VersionSpec(10, 346, 26, 5),
        VersionSpec(11, 404, 30, 5),
        VersionSpec(12, 466, 22, 8),
    )

    private val SPECS_L = arrayOf(
        VersionSpec(1, 26, 7, 1),
        VersionSpec(2, 44, 10, 1),
        VersionSpec(3, 70, 15, 1),
        VersionSpec(4, 100, 20, 1),
        VersionSpec(5, 134, 26, 1),
        VersionSpec(6, 172, 18, 2),
        VersionSpec(7, 196, 20, 2),
        VersionSpec(8, 242, 24, 2),
        VersionSpec(9, 292, 30, 2),
        VersionSpec(10, 346, 18, 4),
        VersionSpec(11, 404, 20, 4),
        VersionSpec(12, 466, 24, 4),
    )

    private val ALIGNMENT_POSITIONS = arrayOf(
        intArrayOf(), // v1
        intArrayOf(6, 18), // v2
        intArrayOf(6, 22), // v3
        intArrayOf(6, 26), // v4
        intArrayOf(6, 30), // v5
        intArrayOf(6, 34), // v6
        intArrayOf(6, 22, 38), // v7
        intArrayOf(6, 24, 42), // v8
        intArrayOf(6, 26, 46), // v9
        intArrayOf(6, 28, 50), // v10
        intArrayOf(6, 30, 54), // v11
        intArrayOf(6, 32, 58), // v12
    )

    // Precomputed GF(256) exp/log lookup tables (primitive polynomial 0x11D) and RS generator divisors.
    private val GF_EXP = IntArray(512)
    private val GF_LOG = IntArray(256)
    private val RS_DIVISORS: Array<ByteArray?> = arrayOfNulls(31)

    init {
        var x = 1
        for (i in 0 until 255) {
            GF_EXP[i] = x
            GF_EXP[i + 255] = x
            GF_LOG[x] = i
            x = (x shl 1) xor ((x ushr 7) * 0x11D)
        }
        for (spec in SPECS_M) {
            if (RS_DIVISORS[spec.ecPerBlock] == null) {
                RS_DIVISORS[spec.ecPerBlock] = rsComputeDivisor(spec.ecPerBlock)
            }
        }
        for (spec in SPECS_L) {
            if (RS_DIVISORS[spec.ecPerBlock] == null) {
                RS_DIVISORS[spec.ecPerBlock] = rsComputeDivisor(spec.ecPerBlock)
            }
        }
    }

    /**
     * Merges horizontally contiguous dark modules in [matrix] into packed runs
     * `(y shl 16) or (startX shl 8) or endX` (`endX` exclusive) for single-path Canvas rendering.
     */
    fun extractDarkRuns(matrix: QrMatrix): IntArray {
        val size = matrix.size
        val modules = matrix.modules
        var runCount = 0
        for (y in 0 until size) {
            val rowOff = y * size
            var x = 0
            while (x < size) {
                if (modules[rowOff + x]) {
                    runCount += 1
                    while (x < size && modules[rowOff + x]) x += 1
                } else {
                    x += 1
                }
            }
        }
        val runs = IntArray(runCount)
        var out = 0
        for (y in 0 until size) {
            val rowOff = y * size
            val yBits = y shl 16
            var x = 0
            while (x < size) {
                if (modules[rowOff + x]) {
                    val startX = x
                    while (x < size && modules[rowOff + x]) x += 1
                    runs[out++] = yBits or (startX shl 8) or x
                } else {
                    x += 1
                }
            }
        }
        return runs
    }

    /**
     * Encodes UTF-8 [text] into a standards-compliant ISO/IEC 18004 [QrMatrix], preferring
     * EC Level M and falling back to EC Level L if the payload exceeds Version 12-M capacity.
     *
     * Returns `null` if the payload is blank or exceeds Version 12-L (`367` UTF-8 bytes).
     */
    fun encodeText(text: String): QrMatrix? {
        if (text.isEmpty()) return null
        return encodeBytes(text.toByteArray(StandardCharsets.UTF_8))
    }

    /** Encodes raw [bytes] into an ISO/IEC 18004 [QrMatrix] (Versions 1–12). */
    fun encodeBytes(bytes: ByteArray): QrMatrix? {
        if (bytes.isEmpty()) return null
        val chosen = SPECS_M.firstOrNull { bytes.size <= it.maxByteCapacity }?.let { it to EcLevel.M }
            ?: SPECS_L.firstOrNull { bytes.size <= it.maxByteCapacity }?.let { it to EcLevel.L }
            ?: return null

        val (spec, ecLevel) = chosen
        val dataCodewords = encodeByteModeCodewords(bytes, spec)
        val allCodewords = addEccAndInterleave(dataCodewords, spec)
        return buildBestMaskedMatrix(spec.version, ecLevel, allCodewords)
    }

    private fun encodeByteModeCodewords(bytes: ByteArray, spec: VersionSpec): ByteArray {
        val bits = BitBuffer(spec.dataCodewords)
        // Byte mode indicator = 0100 (4 bits)
        bits.append(0b0100, 4)
        // Character count indicator (8 bits for v1..9, 16 bits for v10..12)
        bits.append(bytes.size, spec.byteLengthBits)
        for (b in bytes) {
            bits.append(b.toInt() and 0xFF, 8)
        }
        val capacityBits = spec.dataCodewords * 8
        // Terminator (up to 4 zero bits)
        val termBits = minOf(4, capacityBits - bits.bitLength)
        bits.append(0, termBits)
        // Pad to next byte boundary
        val padZero = (8 - (bits.bitLength % 8)) % 8
        bits.append(0, padZero)
        // Alternating pad codewords 0xEC, 0x11
        var toggle = true
        while (bits.bitLength < capacityBits) {
            bits.append(if (toggle) 0xEC else 0x11, 8)
            toggle = !toggle
        }
        return bits.toByteArray()
    }

    private fun addEccAndInterleave(data: ByteArray, spec: VersionSpec): ByteArray {
        val numBlocks = spec.numBlocks
        val ecLen = spec.ecPerBlock
        val shortDataLen = spec.dataCodewords / numBlocks
        val numLongBlocks = spec.dataCodewords % numBlocks
        val numShortBlocks = numBlocks - numLongBlocks

        val divisor = RS_DIVISORS[ecLen] ?: rsComputeDivisor(ecLen)
        val blockOffsets = IntArray(numBlocks)
        val blockLens = IntArray(numBlocks)

        var offset = 0
        val eccBlocks = Array(numBlocks) { i ->
            val blockDataLen = shortDataLen + if (i >= numShortBlocks) 1 else 0
            blockOffsets[i] = offset
            blockLens[i] = blockDataLen
            val ecc = rsComputeRemainder(data, offset, blockDataLen, divisor)
            offset += blockDataLen
            ecc
        }

        val result = ByteArray(spec.totalCodewords)
        var outIdx = 0
        val maxDataLen = shortDataLen + if (numLongBlocks > 0) 1 else 0
        for (i in 0 until maxDataLen) {
            for (b in 0 until numBlocks) {
                if (i < blockLens[b]) {
                    result[outIdx++] = data[blockOffsets[b] + i]
                }
            }
        }
        for (i in 0 until ecLen) {
            for (b in 0 until numBlocks) {
                result[outIdx++] = eccBlocks[b][i]
            }
        }
        return result
    }

    private fun buildBestMaskedMatrix(
        version: Int,
        ecLevel: EcLevel,
        codewords: ByteArray,
    ): QrMatrix {
        val size = 17 + version * 4
        val total = size * size
        val isFunction = BooleanArray(total)
        val baseModules = BooleanArray(total)

        drawFunctionPatterns(version, size, baseModules, isFunction)
        drawCodewords(size, codewords, baseModules, isFunction)

        var bestPenalty = Int.MAX_VALUE
        var bestModules = BooleanArray(total)
        var candidate = BooleanArray(total)

        for (mask in 0 until 8) {
            System.arraycopy(baseModules, 0, candidate, 0, total)
            applyMask(size, mask, candidate, isFunction)
            drawFormatBits(size, ecLevel, mask, candidate, isFunction)
            val penalty = evaluatePenalty(size, candidate)
            if (penalty < bestPenalty) {
                bestPenalty = penalty
                val swap = bestModules
                bestModules = candidate
                candidate = swap
            }
        }
        return QrMatrix(
            version = version,
            ecLevel = ecLevel,
            size = size,
            modules = bestModules,
        )
    }

    private fun drawFunctionPatterns(
        version: Int,
        size: Int,
        modules: BooleanArray,
        isFunction: BooleanArray,
    ) {
        fun setFn(x: Int, y: Int, dark: Boolean) {
            val idx = y * size + x
            modules[idx] = dark
            isFunction[idx] = true
        }

        // Timing patterns
        for (i in 0 until size) {
            setFn(6, i, i % 2 == 0)
            setFn(i, 6, i % 2 == 0)
        }

        // 3 Finder patterns + separators
        drawFinderPattern(3, 3, size, ::setFn)
        drawFinderPattern(size - 4, 3, size, ::setFn)
        drawFinderPattern(3, size - 4, size, ::setFn)

        // Alignment patterns
        val alignPos = ALIGNMENT_POSITIONS[version - 1]
        for (i in alignPos.indices) {
            for (j in alignPos.indices) {
                val isCornerFinder = (i == 0 && j == 0) ||
                    (i == 0 && j == alignPos.lastIndex) ||
                    (i == alignPos.lastIndex && j == 0)
                if (!isCornerFinder) {
                    drawAlignmentPattern(alignPos[i], alignPos[j], ::setFn)
                }
            }
        }

        // Reserve format info bits (drawn after mask selection)
        drawFormatBits(size, EcLevel.M, 0, modules, isFunction)

        // Version info blocks for versions >= 7
        if (version >= 7) {
            drawVersionBits(version, size, ::setFn)
        }
    }

    private fun drawFinderPattern(
        cx: Int,
        cy: Int,
        size: Int,
        setFn: (Int, Int, Boolean) -> Unit,
    ) {
        for (dy in -4..4) {
            for (dx in -4..4) {
                val x = cx + dx
                val y = cy + dy
                if (x in 0 until size && y in 0 until size) {
                    val dist = maxOf(kotlin.math.abs(dx), kotlin.math.abs(dy))
                    setFn(x, y, dist != 2 && dist != 4)
                }
            }
        }
    }

    private fun drawAlignmentPattern(
        cx: Int,
        cy: Int,
        setFn: (Int, Int, Boolean) -> Unit,
    ) {
        for (dy in -2..2) {
            for (dx in -2..2) {
                val dist = maxOf(kotlin.math.abs(dx), kotlin.math.abs(dy))
                setFn(cx + dx, cy + dy, dist != 1)
            }
        }
    }

    private fun drawFormatBits(
        size: Int,
        ecLevel: EcLevel,
        mask: Int,
        modules: BooleanArray,
        isFunction: BooleanArray,
    ) {
        val data = (ecLevel.formatBits shl 3) or mask
        var rem = data
        repeat(10) {
            rem = (rem shl 1) xor ((rem ushr 9) * 0x537)
        }
        val bits = ((data shl 10) or rem) xor 0x5412

        fun setFn(x: Int, y: Int, dark: Boolean) {
            val idx = y * size + x
            modules[idx] = dark
            isFunction[idx] = true
        }
        fun bit(pos: Int): Boolean = ((bits ushr pos) and 1) != 0

        // First copy around top-left finder
        for (i in 0..5) setFn(8, i, bit(i))
        setFn(8, 7, bit(6))
        setFn(8, 8, bit(7))
        setFn(7, 8, bit(8))
        for (i in 9..14) setFn(14 - i, 8, bit(i))

        // Second copy along top-right & bottom-left finders + mandatory dark module
        for (i in 0..7) setFn(size - 1 - i, 8, bit(i))
        for (i in 8..14) setFn(8, size - 15 + i, bit(i))
        setFn(8, size - 8, true)
    }

    private fun drawVersionBits(
        version: Int,
        size: Int,
        setFn: (Int, Int, Boolean) -> Unit,
    ) {
        var rem = version
        repeat(12) {
            rem = (rem shl 1) xor ((rem ushr 11) * 0x1F25)
        }
        val bits = (version shl 12) or rem
        for (i in 0 until 18) {
            val dark = ((bits ushr i) and 1) != 0
            val a = size - 11 + (i % 3)
            val b = i / 3
            setFn(a, b, dark)
            setFn(b, a, dark)
        }
    }

    private fun drawCodewords(
        size: Int,
        codewords: ByteArray,
        modules: BooleanArray,
        isFunction: BooleanArray,
    ) {
        var bitIdx = 0
        val totalBits = codewords.size * 8
        var right = size - 1
        var upward = true

        while (right >= 1) {
            if (right == 6) right = 5
            for (vert in 0 until size) {
                val y = if (upward) size - 1 - vert else vert
                for (j in 0..1) {
                    val x = right - j
                    val idx = y * size + x
                    if (!isFunction[idx]) {
                        val dark = if (bitIdx < totalBits) {
                            val b = codewords[bitIdx ushr 3].toInt() and 0xFF
                            ((b ushr (7 - (bitIdx and 7))) and 1) != 0
                        } else {
                            false
                        }
                        modules[idx] = dark
                        bitIdx += 1
                    }
                }
            }
            upward = !upward
            right -= 2
        }
    }

    private fun applyMask(
        size: Int,
        mask: Int,
        modules: BooleanArray,
        isFunction: BooleanArray,
    ) {
        when (mask) {
            0 -> {
                for (y in 0 until size) {
                    val rowOff = y * size
                    var x = y and 1
                    while (x < size) {
                        val idx = rowOff + x
                        if (!isFunction[idx]) modules[idx] = !modules[idx]
                        x += 2
                    }
                }
            }
            1 -> {
                var y = 0
                while (y < size) {
                    val rowOff = y * size
                    for (x in 0 until size) {
                        val idx = rowOff + x
                        if (!isFunction[idx]) modules[idx] = !modules[idx]
                    }
                    y += 2
                }
            }
            2 -> {
                for (y in 0 until size) {
                    val rowOff = y * size
                    var x = 0
                    while (x < size) {
                        val idx = rowOff + x
                        if (!isFunction[idx]) modules[idx] = !modules[idx]
                        x += 3
                    }
                }
            }
            3 -> {
                for (y in 0 until size) {
                    val rowOff = y * size
                    var x = (3 - (y % 3)) % 3
                    while (x < size) {
                        val idx = rowOff + x
                        if (!isFunction[idx]) modules[idx] = !modules[idx]
                        x += 3
                    }
                }
            }
            4 -> {
                for (y in 0 until size) {
                    val rowOff = y * size
                    val yHalf = y ushr 1
                    for (x in 0 until size) {
                        if (((yHalf + x / 3) and 1) == 0) {
                            val idx = rowOff + x
                            if (!isFunction[idx]) modules[idx] = !modules[idx]
                        }
                    }
                }
            }
            5 -> {
                for (y in 0 until size) {
                    val rowOff = y * size
                    val step = when {
                        y % 6 == 0 -> 1
                        (y and 1) == 0 -> 3
                        y % 3 == 0 -> 2
                        else -> 6
                    }
                    var x = 0
                    while (x < size) {
                        val idx = rowOff + x
                        if (!isFunction[idx]) modules[idx] = !modules[idx]
                        x += step
                    }
                }
            }
            6 -> {
                for (y in 0 until size) {
                    val rowOff = y * size
                    for (x in 0 until size) {
                        val xy = x * y
                        if ((((xy and 1) + (xy % 3)) and 1) == 0) {
                            val idx = rowOff + x
                            if (!isFunction[idx]) modules[idx] = !modules[idx]
                        }
                    }
                }
            }
            7 -> {
                for (y in 0 until size) {
                    val rowOff = y * size
                    for (x in 0 until size) {
                        if (((((x + y) and 1) + ((x * y) % 3)) and 1) == 0) {
                            val idx = rowOff + x
                            if (!isFunction[idx]) modules[idx] = !modules[idx]
                        }
                    }
                }
            }
        }
    }

    private fun evaluatePenalty(size: Int, modules: BooleanArray): Int {
        var penalty = 0
        var darkCount = 0

        // Rule N1 + N3 on rows (also accumulates darkCount for Rule N4)
        for (y in 0 until size) {
            var runColor = false
            var runLen = 0
            var h0 = 0
            var h1 = 0
            var h2 = 0
            var h3 = 0
            var h4 = 0
            var h5 = 0
            var h6 = 0
            val rowOff = y * size
            for (x in 0 until size) {
                val dark = modules[rowOff + x]
                if (dark) darkCount += 1
                if (dark == runColor) {
                    runLen += 1
                    if (runLen == 5) penalty += 3 else if (runLen > 5) penalty += 1
                } else {
                    h6 = h5
                    h5 = h4
                    h4 = h3
                    h3 = h2
                    h2 = h1
                    h1 = h0
                    h0 = runLen
                    if (!dark) penalty += finderPenaltyCount(h0, h1, h2, h3, h4, h5, h6)
                    runColor = dark
                    runLen = 1
                }
            }
            if (runColor) {
                h6 = h5
                h5 = h4
                h4 = h3
                h3 = h2
                h2 = h1
                h1 = h0
                h0 = runLen
                h6 = h5
                h5 = h4
                h4 = h3
                h3 = h2
                h2 = h1
                h1 = h0
                h0 = 0
                penalty += finderPenaltyCount(h0, h1, h2, h3, h4, h5, h6)
            } else {
                h6 = h5
                h5 = h4
                h4 = h3
                h3 = h2
                h2 = h1
                h1 = h0
                h0 = runLen + size
                penalty += finderPenaltyCount(h0, h1, h2, h3, h4, h5, h6)
            }
        }

        // Rule N1 + N3 on columns
        val total = size * size
        for (x in 0 until size) {
            var runColor = false
            var runLen = 0
            var h0 = 0
            var h1 = 0
            var h2 = 0
            var h3 = 0
            var h4 = 0
            var h5 = 0
            var h6 = 0
            var idx = x
            while (idx < total) {
                val dark = modules[idx]
                if (dark == runColor) {
                    runLen += 1
                    if (runLen == 5) penalty += 3 else if (runLen > 5) penalty += 1
                } else {
                    h6 = h5
                    h5 = h4
                    h4 = h3
                    h3 = h2
                    h2 = h1
                    h1 = h0
                    h0 = runLen
                    if (!dark) penalty += finderPenaltyCount(h0, h1, h2, h3, h4, h5, h6)
                    runColor = dark
                    runLen = 1
                }
                idx += size
            }
            if (runColor) {
                h6 = h5
                h5 = h4
                h4 = h3
                h3 = h2
                h2 = h1
                h1 = h0
                h0 = runLen
                h6 = h5
                h5 = h4
                h4 = h3
                h3 = h2
                h2 = h1
                h1 = h0
                h0 = 0
                penalty += finderPenaltyCount(h0, h1, h2, h3, h4, h5, h6)
            } else {
                h6 = h5
                h5 = h4
                h4 = h3
                h3 = h2
                h2 = h1
                h1 = h0
                h0 = runLen + size
                penalty += finderPenaltyCount(h0, h1, h2, h3, h4, h5, h6)
            }
        }

        // Rule N2: 2x2 blocks of same color
        for (y in 0 until size - 1) {
            val r0 = y * size
            val r1 = r0 + size
            var prevVal = modules[r0]
            var prevVertSame = prevVal == modules[r1]
            for (x in 1 until size) {
                val curVal = modules[r0 + x]
                val curVertSame = curVal == modules[r1 + x]
                if (prevVertSame && curVertSame && prevVal == curVal) {
                    penalty += 3
                }
                prevVal = curVal
                prevVertSame = curVertSame
            }
        }

        // Rule N4: balance of dark and light modules
        val k = (kotlin.math.abs(darkCount * 20 - total * 10) + total - 1) / total - 1
        if (k > 0) penalty += k * 10

        return penalty
    }

    private fun finderPenaltyCount(
        h0: Int,
        h1: Int,
        h2: Int,
        h3: Int,
        h4: Int,
        h5: Int,
        h6: Int,
    ): Int {
        if (h1 <= 0 || h2 != h1 || h3 != h1 * 3 || h4 != h1 || h5 != h1) return 0
        var count = 0
        if (h0 >= h1 * 4 && h6 >= h1) count += 40
        if (h6 >= h1 * 4 && h0 >= h1) count += 40
        return count
    }

    // --- Reed-Solomon over GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D) ---

    private fun rsComputeDivisor(degree: Int): ByteArray {
        val result = ByteArray(degree)
        result[degree - 1] = 1
        var root = 1
        for (i in 0 until degree) {
            for (j in 0 until degree) {
                result[j] = gfMultiply(result[j].toInt() and 0xFF, root).toByte()
                if (j + 1 < degree) {
                    result[j] = (result[j].toInt() xor result[j + 1].toInt()).toByte()
                }
            }
            root = gfMultiply(root, 0x02)
        }
        return result
    }

    private fun rsComputeRemainder(
        data: ByteArray,
        dataOffset: Int,
        dataLen: Int,
        divisor: ByteArray,
    ): ByteArray {
        val deg = divisor.size
        val result = ByteArray(deg)
        for (idx in 0 until dataLen) {
            val factor = (data[dataOffset + idx].toInt() xor result[0].toInt()) and 0xFF
            System.arraycopy(result, 1, result, 0, deg - 1)
            result[deg - 1] = 0
            if (factor != 0) {
                val logFactor = GF_LOG[factor]
                for (i in 0 until deg) {
                    val d = divisor[i].toInt() and 0xFF
                    if (d != 0) {
                        result[i] = (result[i].toInt() xor GF_EXP[GF_LOG[d] + logFactor]).toByte()
                    }
                }
            }
        }
        return result
    }

    private fun gfMultiply(x: Int, y: Int): Int {
        if (x == 0 || y == 0) return 0
        return GF_EXP[GF_LOG[x] + GF_LOG[y]]
    }

    private class BitBuffer(capacityBytes: Int) {
        private val bytes = ByteArray(capacityBytes)
        var bitLength: Int = 0
            private set

        fun append(value: Int, len: Int) {
            for (i in len - 1 downTo 0) {
                if (((value ushr i) and 1) != 0) {
                    val byteIdx = bitLength ushr 3
                    bytes[byteIdx] = (bytes[byteIdx].toInt() or (1 shl (7 - (bitLength and 7)))).toByte()
                }
                bitLength += 1
            }
        }

        fun toByteArray(): ByteArray = bytes
    }
}

private class CachedQrPath {
    var width: Float = -1f
    var height: Float = -1f
    val path: Path = Path()
}

/**
 * Renders a genuinely scannable ISO/IEC 18004 QR Code with standard 4-module quiet zone
 * (pure black on pure white for reliable air-gap hardware wallet camera scanning, `P0-09`).
 *
 * Batches all horizontally contiguous dark modules into a single cached [Path] so each draw pass
 * executes one `drawPath` call instead of `877–2,990` individual `drawRect` JNI calls.
 *
 * Callers MUST guard rendering behind `review.exportAuthorization.canDisplayQr && handoff.journalCommitted`.
 */
@Composable
fun IsoQrCodeMatrix(
    payload: String,
    contentDescriptionText: String,
    modifier: Modifier = Modifier,
    sizeDp: Dp = 200.dp,
) {
    val colors = LocalGlacierColors.current
    val typography = LocalGlacierType.current
    val matrix = remember(payload) { IsoQrCodeEncoder.encodeText(payload) }

    if (matrix == null) {
        Box(
            modifier = modifier
                .size(sizeDp)
                .clip(RoundedCornerShape(12.dp))
                .background(colors.surface)
                .border(1.dp, colors.lineHair, RoundedCornerShape(12.dp))
                .padding(12.dp),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = "Payload exceeds single-frame QR capacity (${payload.toByteArray().size} B). Export unsigned JSON instead.",
                style = typography.label,
                color = colors.ink2,
            )
        }
        return
    }

    val darkRuns = remember(matrix) { IsoQrCodeEncoder.extractDarkRuns(matrix) }
    val cachedPath = remember(matrix) { CachedQrPath() }

    Box(
        modifier = modifier
            .size(sizeDp)
            .aspectRatio(1f)
            .clip(RoundedCornerShape(12.dp))
            .background(Color.White)
            .border(1.dp, colors.lineHair, RoundedCornerShape(12.dp))
            .semantics { contentDescription = contentDescriptionText },
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            drawRect(color = Color.White, size = size)

            if (cachedPath.width != size.width || cachedPath.height != size.height) {
                val quietZone = 4
                val totalModules = matrix.size + quietZone * 2
                val cellSize = minOf(size.width, size.height) / totalModules.toFloat()
                val offsetX = (size.width - cellSize * totalModules) / 2f
                val offsetY = (size.height - cellSize * totalModules) / 2f

                val path = cachedPath.path
                path.reset()
                for (packed in darkRuns) {
                    val y = packed ushr 16
                    val startX = (packed ushr 8) and 0xFF
                    val endX = packed and 0xFF
                    val left = offsetX + (startX + quietZone) * cellSize
                    val top = offsetY + (y + quietZone) * cellSize
                    val right = offsetX + (endX + quietZone) * cellSize + 0.3f
                    val bottom = top + cellSize + 0.3f
                    path.addRect(Rect(left = left, top = top, right = right, bottom = bottom))
                }
                cachedPath.width = size.width
                cachedPath.height = size.height
            }

            drawPath(path = cachedPath.path, color = Color.Black)
        }
    }
}
