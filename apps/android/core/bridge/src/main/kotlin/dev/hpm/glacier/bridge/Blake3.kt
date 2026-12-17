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

    private val SAS_DOMAIN_PREFIX = "hpm-link/1:sas:".toByteArray(Charsets.UTF_8)

    /**
     * Computes the canonical 32-byte BLAKE3 hash of [input].
     */
    fun hash(input: ByteArray): ByteArray {
        val cvStack = ArrayList<IntArray>(54)
        var chunkCounter = 0L
        var offset = 0

        while (true) {
            val remaining = input.size - offset
            val isLastChunk = remaining <= CHUNK_LEN
            val chunkLen = if (isLastChunk) remaining else CHUNK_LEN
            val output = processChunk(input, offset, chunkLen, chunkCounter)
            offset += chunkLen

            if (isLastChunk) {
                var current = output
                while (cvStack.isNotEmpty()) {
                    val left = cvStack.removeAt(cvStack.size - 1)
                    current = parentOutput(left, current.chainingValue())
                }
                return current.rootBytes32()
            } else {
                var newCv = output.chainingValue()
                chunkCounter += 1L
                var totalChunks = chunkCounter
                while ((totalChunks and 1L) == 0L) {
                    val left = cvStack.removeAt(cvStack.size - 1)
                    newCv = parentOutput(left, newCv).chainingValue()
                    totalChunks = totalChunks ushr 1
                }
                cvStack.add(newCv)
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
        return toLowerHex(digest.copyOfRange(0, 3))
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
        val hexChars = "0123456789abcdef"
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            sb.append(hexChars[v ushr 4])
            sb.append(hexChars[v and 0x0F])
        }
        return sb.toString()
    }

    private fun hexNibble(c: Char): Int = when (c) {
        in '0'..'9' -> c.code - '0'.code
        in 'a'..'f' -> c.code - 'a'.code + 10
        in 'A'..'F' -> c.code - 'A'.code + 10
        else -> -1
    }

    private class Output(
        val inputCv: IntArray,
        val blockWords: IntArray,
        val counter: Long,
        val blockLen: Int,
        val flags: Int,
    ) {
        fun chainingValue(): IntArray {
            val state = compress(inputCv, blockWords, counter, blockLen, flags)
            return state.copyOfRange(0, 8)
        }

        fun rootBytes32(): ByteArray {
            val state = compress(inputCv, blockWords, 0L, blockLen, flags or ROOT)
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
    }

    private fun processChunk(
        input: ByteArray,
        chunkOffset: Int,
        chunkLen: Int,
        chunkCounter: Long,
    ): Output {
        var cv = IV.copyOf()
        var blocksCompressed = 0
        var pos = 0

        while (chunkLen - pos > BLOCK_LEN) {
            val words = wordsFromLittleEndianBytes(input, chunkOffset + pos, BLOCK_LEN)
            val flags = if (blocksCompressed == 0) CHUNK_START else 0
            cv = compress(cv, words, chunkCounter, BLOCK_LEN, flags).copyOfRange(0, 8)
            blocksCompressed += 1
            pos += BLOCK_LEN
        }

        val lastLen = chunkLen - pos
        val lastBlock = ByteArray(BLOCK_LEN)
        if (lastLen > 0) {
            System.arraycopy(input, chunkOffset + pos, lastBlock, 0, lastLen)
        }
        val lastWords = wordsFromLittleEndianBytes(lastBlock, 0, BLOCK_LEN)
        var lastFlags = CHUNK_END
        if (blocksCompressed == 0) {
            lastFlags = lastFlags or CHUNK_START
        }
        return Output(
            inputCv = cv,
            blockWords = lastWords,
            counter = chunkCounter,
            blockLen = lastLen,
            flags = lastFlags,
        )
    }

    private fun parentOutput(leftCv: IntArray, rightCv: IntArray): Output {
        val blockWords = IntArray(16)
        System.arraycopy(leftCv, 0, blockWords, 0, 8)
        System.arraycopy(rightCv, 0, blockWords, 8, 8)
        return Output(
            inputCv = IV.copyOf(),
            blockWords = blockWords,
            counter = 0L,
            blockLen = BLOCK_LEN,
            flags = PARENT,
        )
    }

    private fun wordsFromLittleEndianBytes(src: ByteArray, offset: Int, len: Int): IntArray {
        val words = IntArray(16)
        val fullWords = len / 4
        for (i in 0 until fullWords) {
            val base = offset + i * 4
            words[i] = (src[base].toInt() and 0xFF) or
                ((src[base + 1].toInt() and 0xFF) shl 8) or
                ((src[base + 2].toInt() and 0xFF) shl 16) or
                ((src[base + 3].toInt() and 0xFF) shl 24)
        }
        return words
    }

    private fun compress(
        cv: IntArray,
        blockWords: IntArray,
        counter: Long,
        blockLen: Int,
        flags: Int,
    ): IntArray {
        val state = intArrayOf(
            cv[0], cv[1], cv[2], cv[3],
            cv[4], cv[5], cv[6], cv[7],
            IV[0], IV[1], IV[2], IV[3],
            counter.toInt(),
            (counter ushr 32).toInt(),
            blockLen,
            flags,
        )
        var m = blockWords.copyOf()

        for (r in 0 until 7) {
            round(state, m)
            if (r < 6) {
                val permuted = IntArray(16)
                for (i in 0 until 16) {
                    permuted[i] = m[MSG_PERMUTATION[i]]
                }
                m = permuted
            }
        }

        for (i in 0 until 8) {
            state[i] = state[i] xor state[i + 8]
            state[i + 8] = state[i + 8] xor cv[i]
        }
        return state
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
