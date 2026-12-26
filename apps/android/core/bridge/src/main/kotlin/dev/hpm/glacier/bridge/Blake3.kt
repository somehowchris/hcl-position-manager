package dev.hpm.glacier.bridge

/**
 * Pure-Kotlin BLAKE3-256 reference implementation (zero external dependencies) matching
 * `blake3::Hasher` in `crates/hpm-app-core/src/link.rs` byte-for-byte.
 *
 * Used for:
 * - Canonical `HPM-LINK/1` 6-character visual SAS derivation (`deriveVisualSas`) in stub/offline
 *   mode when UniFFI native bindings are not staged.
 * - Deterministic HCL source content hashing (`hashHex`) for Review certification binding.
 */
object Blake3 {
    private const val BLOCK_LEN = 64
    private const val CHUNK_LEN = 1024
    private const val CHUNK_START = 1
    private const val CHUNK_END = 2
    private const val PARENT = 4
    private const val ROOT = 8

    private val IV = intArrayOf(
        0x6A09E667,
        0xBB67AE85.toInt(),
        0x3C6EF372,
        0xA54FF53A.toInt(),
        0x510E527F,
        0x9B05688C.toInt(),
        0x1F83D9AB,
        0x5BE0CD19,
    )

    private val MSG_PERMUTATION = intArrayOf(
        2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8,
    )

    private val HEX_DIGITS = charArrayOf(
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    )

    private val SAS_DOMAIN_PREFIX = "hpm-link/1:sas:".toByteArray(Charsets.UTF_8)

    /**
     * Computes the canonical 32-byte BLAKE3 hash of [input].
     *
     * Reuses local scratch buffers across all blocks and chunks (zero per-block or per-chunk heap
     * allocations) while remaining strictly stateless and thread-safe.
     */
    fun hash(input: ByteArray): ByteArray {
        val state = IntArray(16)
        val msgA = IntArray(16)
        val msgB = IntArray(16)
        val chunkCv = IntArray(8)

        // Single-chunk fast path (<= 1,024 B): skips Merkle stack allocation completely.
        if (input.size <= CHUNK_LEN) {
            compressChunkInto(
                input = input,
                chunkOffset = 0,
                chunkLen = input.size,
                chunkCounter = 0L,
                isRootChunk = true,
                chunkCv = chunkCv,
                state = state,
                msgA = msgA,
                msgB = msgB,
            )
            return wordsToBytes32(state)
        }

        // Flat chaining-value stack (max 54 levels * 8 words = 432 ints) — zero per-chunk IntArray allocs.
        val cvStack = IntArray(54 * 8)
        var stackDepth = 0
        var chunkCounter = 0L
        var offset = 0

        while (true) {
            val remaining = input.size - offset
            val isLastChunk = remaining <= CHUNK_LEN
            val chunkLen = if (isLastChunk) remaining else CHUNK_LEN
            compressChunkInto(
                input = input,
                chunkOffset = offset,
                chunkLen = chunkLen,
                chunkCounter = chunkCounter,
                isRootChunk = false,
                chunkCv = chunkCv,
                state = state,
                msgA = msgA,
                msgB = msgB,
            )
            offset += chunkLen

            if (isLastChunk) {
                // state[0..7] currently holds the last chunk's chaining value; copy into chunkCv.
                System.arraycopy(state, 0, chunkCv, 0, 8)
                while (stackDepth > 1) {
                    stackDepth -= 1
                    val leftOff = stackDepth * 8
                    System.arraycopy(cvStack, leftOff, msgA, 0, 8)
                    System.arraycopy(chunkCv, 0, msgA, 8, 8)
                    compressInPlace(IV, msgA, 0L, BLOCK_LEN, PARENT, state, msgB)
                    System.arraycopy(state, 0, chunkCv, 0, 8)
                }
                // Final root parent merge (stackDepth == 1)
                stackDepth -= 1
                val leftOff = stackDepth * 8
                System.arraycopy(cvStack, leftOff, msgA, 0, 8)
                System.arraycopy(chunkCv, 0, msgA, 8, 8)
                compressInPlace(IV, msgA, 0L, BLOCK_LEN, PARENT or ROOT, state, msgB)
                return wordsToBytes32(state)
            } else {
                System.arraycopy(state, 0, chunkCv, 0, 8)
                chunkCounter += 1L
                var totalChunks = chunkCounter
                while ((totalChunks and 1L) == 0L) {
                    stackDepth -= 1
                    val leftOff = stackDepth * 8
                    System.arraycopy(cvStack, leftOff, msgA, 0, 8)
                    System.arraycopy(chunkCv, 0, msgA, 8, 8)
                    compressInPlace(IV, msgA, 0L, BLOCK_LEN, PARENT, state, msgB)
                    System.arraycopy(state, 0, chunkCv, 0, 8)
                    totalChunks = totalChunks ushr 1
                }
                System.arraycopy(chunkCv, 0, cvStack, stackDepth * 8, 8)
                stackDepth += 1
            }
        }
    }

    /** Returns lowercase 64-char hex BLAKE3-256 digest of [input]. */
    fun hashHex(input: ByteArray): String = toLowerHex(hash(input))

    /** Returns lowercase 64-char hex BLAKE3-256 digest of UTF-8 [text]. */
    fun hashHex(text: String): String = hashHex(text.toByteArray(Charsets.UTF_8))

    /**
     * Derives the canonical `HPM-LINK/1` 6-char lowercase hex Short Authentication String (SAS),
     * matching `hpm_app_core::link::derive_visual_sas`:
     * `BLAKE3("hpm-link/1:sas:" || initiator_pk[32] || responder_pk[32] || sas_salt[16])[0..3]`.
     */
    fun deriveVisualSas(
        initiatorPk: ByteArray,
        responderPk: ByteArray,
        sasSalt: ByteArray,
    ): String {
        require(initiatorPk.size == 32) { "initiatorPk must be 32 bytes, got ${initiatorPk.size}" }
        require(responderPk.size == 32) { "responderPk must be 32 bytes, got ${responderPk.size}" }
        require(sasSalt.size == 16) { "sasSalt must be 16 bytes, got ${sasSalt.size}" }
        val preimage = ByteArray(SAS_DOMAIN_PREFIX.size + 32 + 32 + 16)
        var pos = 0
        System.arraycopy(SAS_DOMAIN_PREFIX, 0, preimage, pos, SAS_DOMAIN_PREFIX.size)
        pos += SAS_DOMAIN_PREFIX.size
        System.arraycopy(initiatorPk, 0, preimage, pos, 32)
        pos += 32
        System.arraycopy(responderPk, 0, preimage, pos, 32)
        pos += 32
        System.arraycopy(sasSalt, 0, preimage, pos, 16)
        val digest = hash(preimage)
        val chars = CharArray(6)
        for (i in 0 until 3) {
            val v = digest[i].toInt() and 0xFF
            chars[i * 2] = HEX_DIGITS[v ushr 4]
            chars[i * 2 + 1] = HEX_DIGITS[v and 0x0F]
        }
        return String(chars)
    }

    /** Parses an optional `0x`-prefixed hex string into raw bytes, returning `null` on invalid input. */
    fun decodeHexExact(rawHex: String, expectedBytes: Int): ByteArray? {
        val clean = rawHex.trim().removePrefix("0x").removePrefix("0X")
        if (clean.length != expectedBytes * 2) return null
        val out = ByteArray(expectedBytes)
        for (i in 0 until expectedBytes) {
            val hi = hexNibble(clean[i * 2])
            val lo = hexNibble(clean[i * 2 + 1])
            if (hi < 0 || lo < 0) return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    fun toLowerHex(bytes: ByteArray): String {
        val chars = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            chars[i * 2] = HEX_DIGITS[v ushr 4]
            chars[i * 2 + 1] = HEX_DIGITS[v and 0x0F]
        }
        return String(chars)
    }

    private fun hexNibble(c: Char): Int = when (c) {
        in '0'..'9' -> c.code - '0'.code
        in 'a'..'f' -> c.code - 'a'.code + 10
        in 'A'..'F' -> c.code - 'A'.code + 10
        else -> -1
    }

    /**
     * Compresses an entire chunk (`0..1024` bytes) in place, leaving the final 8-word chaining value
     * (or root hash words when [isRootChunk] is `true`) in `state[0..7]`.
     */
    private fun compressChunkInto(
        input: ByteArray,
        chunkOffset: Int,
        chunkLen: Int,
        chunkCounter: Long,
        isRootChunk: Boolean,
        chunkCv: IntArray,
        state: IntArray,
        msgA: IntArray,
        msgB: IntArray,
    ) {
        System.arraycopy(IV, 0, chunkCv, 0, 8)
        var blocksCompressed = 0
        var pos = 0

        while (chunkLen - pos > BLOCK_LEN) {
            loadBlockWordsLittleEndian(input, chunkOffset + pos, BLOCK_LEN, msgA)
            val flags = if (blocksCompressed == 0) CHUNK_START else 0
            compressInPlace(chunkCv, msgA, chunkCounter, BLOCK_LEN, flags, state, msgB)
            System.arraycopy(state, 0, chunkCv, 0, 8)
            blocksCompressed += 1
            pos += BLOCK_LEN
        }

        val lastLen = chunkLen - pos
        loadBlockWordsLittleEndian(input, chunkOffset + pos, lastLen, msgA)
        var lastFlags = CHUNK_END
        if (blocksCompressed == 0) {
            lastFlags = lastFlags or CHUNK_START
        }
        if (isRootChunk) {
            lastFlags = lastFlags or ROOT
        }
        val finalCounter = if (isRootChunk) 0L else chunkCounter
        compressInPlace(chunkCv, msgA, finalCounter, lastLen, lastFlags, state, msgB)
    }

    private fun loadBlockWordsLittleEndian(src: ByteArray, offset: Int, len: Int, dst: IntArray) {
        val fullWords = len ushr 2
        var i = 0
        while (i < fullWords) {
            val base = offset + (i shl 2)
            dst[i] = (src[base].toInt() and 0xFF) or
                ((src[base + 1].toInt() and 0xFF) shl 8) or
                ((src[base + 2].toInt() and 0xFF) shl 16) or
                ((src[base + 3].toInt() and 0xFF) shl 24)
            i += 1
        }
        if (fullWords < 16) {
            var tail = 0
            val rem = len and 3
            val tailBase = offset + (fullWords shl 2)
            for (k in 0 until rem) {
                tail = tail or ((src[tailBase + k].toInt() and 0xFF) shl (k shl 3))
            }
            dst[fullWords] = tail
            for (j in fullWords + 1 until 16) {
                dst[j] = 0
            }
        }
    }

    private fun wordsToBytes32(state: IntArray): ByteArray {
        val out = ByteArray(32)
        for (i in 0 until 8) {
            val w = state[i]
            out[i * 4] = (w and 0xFF).toByte()
            out[i * 4 + 1] = ((w ushr 8) and 0xFF).toByte()
            out[i * 4 + 2] = ((w ushr 16) and 0xFF).toByte()
            out[i * 4 + 3] = ((w ushr 24) and 0xFF).toByte()
        }
        return out
    }

    private fun compressInPlace(
        cv: IntArray,
        msgA: IntArray,
        counter: Long,
        blockLen: Int,
        flags: Int,
        state: IntArray,
        msgB: IntArray,
    ) {
        state[0] = cv[0]
        state[1] = cv[1]
        state[2] = cv[2]
        state[3] = cv[3]
        state[4] = cv[4]
        state[5] = cv[5]
        state[6] = cv[6]
        state[7] = cv[7]
        state[8] = IV[0]
        state[9] = IV[1]
        state[10] = IV[2]
        state[11] = IV[3]
        state[12] = counter.toInt()
        state[13] = (counter ushr 32).toInt()
        state[14] = blockLen
        state[15] = flags

        var cur = msgA
        var nxt = msgB
        for (r in 0 until 7) {
            round(state, cur)
            if (r < 6) {
                for (i in 0 until 16) {
                    nxt[i] = cur[MSG_PERMUTATION[i]]
                }
                val tmp = cur
                cur = nxt
                nxt = tmp
            }
        }

        for (i in 0 until 8) {
            state[i] = state[i] xor state[i + 8]
            state[i + 8] = state[i + 8] xor cv[i]
        }
    }

    private fun round(s: IntArray, m: IntArray) {
        // Columns
        g(s, 0, 4, 8, 12, m[0], m[1])
        g(s, 1, 5, 9, 13, m[2], m[3])
        g(s, 2, 6, 10, 14, m[4], m[5])
        g(s, 3, 7, 11, 15, m[6], m[7])
        // Diagonals
        g(s, 0, 5, 10, 15, m[8], m[9])
        g(s, 1, 6, 11, 12, m[10], m[11])
        g(s, 2, 7, 8, 13, m[12], m[13])
        g(s, 3, 4, 9, 14, m[14], m[15])
    }

    private fun g(s: IntArray, a: Int, b: Int, c: Int, d: Int, mx: Int, my: Int) {
        s[a] = s[a] + s[b] + mx
        s[d] = Integer.rotateRight(s[d] xor s[a], 16)
        s[c] = s[c] + s[d]
        s[b] = Integer.rotateRight(s[b] xor s[c], 12)
        s[a] = s[a] + s[b] + my
        s[d] = Integer.rotateRight(s[d] xor s[a], 8)
        s[c] = s[c] + s[d]
        s[b] = Integer.rotateRight(s[b] xor s[c], 7)
    }
}
