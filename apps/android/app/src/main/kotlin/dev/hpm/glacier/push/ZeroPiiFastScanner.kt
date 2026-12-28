package dev.hpm.glacier.push

import java.util.regex.Pattern

/**
 * Zero-allocation single-pass ASCII scanner with exact Android/Unicode regex fallback for
 * `ZeroPiiPushGuard` (`NAT-008`).
 *
 * Pure-ASCII payloads stay on the zero-regex, zero-allocation fast path (`0 B/op`). Whenever
 * [containsCurrencyAmount] encounters any non-ASCII code unit (`>= 0x80`) before completing an
 * ASCII-guaranteed match, it delegates to a lazily compiled Unicode-aware `Pattern` matching
 * Android's native ICU regex semantics (Unicode `\d`, Unicode `\s`, and Unicode case folding).
 */
internal object ZeroPiiFastScanner {

    private const val MATCH_NONE = 0
    private const val MATCH_FOUND = 1
    private const val MATCH_NON_ASCII = -1

    internal const val AMOUNT_PATTERN_SOURCE: String =
        """(?i)(\$\s*\d|(?<![a-z0-9])\d[\d,.'\u2019]*(?:\.\d+)?[\s_]*(?:usdc|usdt|eth|weth|wsteth|btc|cbbtc|dai|usd|eur|chf)(?![a-z0-9]))"""

    /**
     * Lazy Unicode-aware fallback compiled only when a payload contains non-ASCII code units
     * (`>= 0x80`). On host JVMs, `Pattern.UNICODE_CHARACTER_CLASS` enables UTS#18 Unicode `\d`,
     * `\s`, and `UNICODE_CASE`; on Android ART/ICU, Unicode character classes are unconditionally
     * enabled and passing `Pattern.UNICODE_CHARACTER_CLASS` throws `IllegalArgumentException`, so
     * we fall back cleanly to `Pattern.compile(AMOUNT_PATTERN_SOURCE)`.
     */
    private val unicodeAmountPattern: Pattern by lazy(LazyThreadSafetyMode.PUBLICATION) {
        compileUnicodeAmountPattern()
    }

    internal fun compileUnicodeAmountPattern(): Pattern =
        try {
            Pattern.compile(AMOUNT_PATTERN_SOURCE, Pattern.UNICODE_CHARACTER_CLASS)
        } catch (_: IllegalArgumentException) {
            Pattern.compile(AMOUNT_PATTERN_SOURCE)
        } catch (_: UnsupportedOperationException) {
            Pattern.compile(AMOUNT_PATTERN_SOURCE)
        }

    /** Returns true iff `text` contains a `0x` followed by 40 ASCII hexadecimal digits. */
    fun containsEvmHex40(text: String): Boolean {
        val len = text.length
        if (len < 42) return false
        var i = 0
        while (i + 42 <= len) {
            val idx = text.indexOf("0x", i)
            if (idx < 0 || idx + 42 > len) return false
            var run = 0
            while (run < 40 && isAsciiHex(text[idx + 2 + run])) {
                run++
            }
            if (run == 40) return true
            // Preserve overlapping `0x0x<40 hex>` match when the mismatching char is 'x' after a '0'.
            i = if (run > 0 && idx + 2 + run < len && text[idx + 2 + run] == 'x') {
                idx + 1 + run
            } else {
                idx + 2 + run
            }
        }
        return false
    }

    /**
     * Returns true iff `text` matches [AMOUNT_PATTERN_SOURCE] with Android's Unicode-aware
     * `\d`, `\s`, and `(?i)` semantics.
     */
    fun containsCurrencyAmount(text: String): Boolean {
        val len = text.length
        var i = 0
        while (i < len) {
            val c = text[i]
            if (c.code >= 0x80) return unicodeAmountPattern.matcher(text).find()
            if (c == '$') {
                var j = i + 1
                while (j < len) {
                    val cj = text[j]
                    if (cj.code >= 0x80) return unicodeAmountPattern.matcher(text).find()
                    if (isAsciiRegexSpace(cj)) {
                        j++
                    } else {
                        break
                    }
                }
                if (j < len && text[j] in '0'..'9') return true
                i = j
                continue
            }
            if (c in '0'..'9' && (i == 0 || !isAsciiAlnum(text[i - 1]))) {
                var j = i + 1
                while (j < len) {
                    val cj = text[j]
                    if (cj.code >= 0x80) return unicodeAmountPattern.matcher(text).find()
                    if (cj in '0'..'9' || cj == ',' || cj == '.' || cj == '\'') {
                        j++
                    } else {
                        break
                    }
                }
                var k = j
                while (k < len) {
                    val ck = text[k]
                    if (ck.code >= 0x80) return unicodeAmountPattern.matcher(text).find()
                    if (isAsciiRegexSpace(ck) || ck == '_') {
                        k++
                    } else {
                        break
                    }
                }
                when (matchCurrencyTokenAt(text, k)) {
                    MATCH_FOUND -> return true
                    MATCH_NON_ASCII -> return unicodeAmountPattern.matcher(text).find()
                }
                i = k
                continue
            }
            i++
        }
        return false
    }

    /**
     * Single-pass quote-jump (`indexOf('"')`) scan for banned quoted JSON field names in exact
     * precedence order: `private_key`, `mnemonic`, `seed_phrase`, `wallet_address`, `balance_usd`.
     *
     * Skips opaque Base64 ciphertext payloads in `O(num_quotes)` SIMD jumps with zero heap
     * allocations and exact `Locale.ROOT` case-folding parity (including `U+212A` Kelvin -> `'k'`).
     */
    fun findFirstBannedQuotedKey(rawEnvelopeJson: String): String? {
        val len = rawEnvelopeJson.length
        var pos = 0
        var bestRank = Int.MAX_VALUE
        var bestKey: String? = null
        while (true) {
            val q = rawEnvelopeJson.indexOf('"', pos)
            if (q < 0 || q + 10 > len) break // shortest banned literal is `"mnemonic"` (10 chars)
            val c1 = foldAsciiLower(rawEnvelopeJson[q + 1])
            when (c1) {
                'p' -> if (asciiEqualsIgnoreCaseAt(rawEnvelopeJson, q + 1, "private_key\"")) {
                    return "private_key" // highest precedence (rank 0) — immediate exit
                }
                'm' -> if (bestRank > 1 && asciiEqualsIgnoreCaseAt(rawEnvelopeJson, q + 1, "mnemonic\"")) {
                    bestRank = 1
                    bestKey = "mnemonic"
                }
                's' -> if (bestRank > 2 && asciiEqualsIgnoreCaseAt(rawEnvelopeJson, q + 1, "seed_phrase\"")) {
                    bestRank = 2
                    bestKey = "seed_phrase"
                }
                'w' -> if (bestRank > 3 && asciiEqualsIgnoreCaseAt(rawEnvelopeJson, q + 1, "wallet_address\"")) {
                    bestRank = 3
                    bestKey = "wallet_address"
                }
                'b' -> if (bestRank > 4 && asciiEqualsIgnoreCaseAt(rawEnvelopeJson, q + 1, "balance_usd\"")) {
                    bestRank = 4
                    bestKey = "balance_usd"
                }
            }
            pos = q + 1
        }
        return bestKey
    }

    private fun isAsciiHex(c: Char): Boolean =
        c in '0'..'9' || c in 'a'..'f' || c in 'A'..'F'

    private fun isAsciiAlnum(c: Char): Boolean =
        c in '0'..'9' || c in 'a'..'z' || c in 'A'..'Z'

    private fun isAsciiRegexSpace(c: Char): Boolean =
        c == ' ' || c == '\t' || c == '\n' || c == '\u000B' || c == '\u000C' || c == '\r'

    private fun foldAsciiLower(c: Char): Char =
        if (c in 'A'..'Z') (c.code + 32).toChar() else c

    private fun asciiEqualsIgnoreCaseAt(s: String, pos: Int, lowerLit: String): Boolean {
        val tLen = lowerLit.length
        if (pos + tLen > s.length) return false
        for (j in 0 until tLen) {
            val sc = s[pos + j]
            val lc = lowerLit[j]
            if (sc != lc) {
                if (sc in 'A'..'Z') {
                    if ((sc.code + 32).toChar() != lc) return false
                } else if (sc == '\u212A' && lc == 'k') {
                    continue
                } else {
                    return false
                }
            }
        }
        return true
    }

    private fun matchTokenWithBoundary(s: String, pos: Int, lowerToken: String): Int {
        val end = pos + lowerToken.length
        if (end > s.length) return MATCH_NONE
        for (j in 0 until lowerToken.length) {
            val sc = s[pos + j]
            if (sc.code >= 0x80) return MATCH_NON_ASCII
            val lc = lowerToken[j]
            if (sc != lc) {
                if (sc !in 'A'..'Z' || (sc.code + 32).toChar() != lc) return MATCH_NONE
            }
        }
        if (end == s.length) return MATCH_FOUND
        val next = s[end]
        if (next.code >= 0x80) return MATCH_NON_ASCII
        return if (!isAsciiAlnum(next)) MATCH_FOUND else MATCH_NONE
    }

    private fun matchTwoTokens(s: String, pos: Int, t1: String, t2: String): Int {
        val r1 = matchTokenWithBoundary(s, pos, t1)
        if (r1 != MATCH_NONE) return r1
        return matchTokenWithBoundary(s, pos, t2)
    }

    private fun matchThreeTokens(s: String, pos: Int, t1: String, t2: String, t3: String): Int {
        val r1 = matchTokenWithBoundary(s, pos, t1)
        if (r1 != MATCH_NONE) return r1
        val r2 = matchTokenWithBoundary(s, pos, t2)
        if (r2 != MATCH_NONE) return r2
        return matchTokenWithBoundary(s, pos, t3)
    }

    private fun matchCurrencyTokenAt(s: String, pos: Int): Int {
        if (pos >= s.length) return MATCH_NONE
        val first = s[pos]
        if (first.code >= 0x80) return MATCH_NON_ASCII
        return when (foldAsciiLower(first)) {
            'u' -> matchThreeTokens(s, pos, "usdc", "usdt", "usd")
            'e' -> matchTwoTokens(s, pos, "eth", "eur")
            'w' -> matchTwoTokens(s, pos, "weth", "wsteth")
            'b' -> matchTokenWithBoundary(s, pos, "btc")
            'c' -> matchTwoTokens(s, pos, "cbbtc", "chf")
            'd' -> matchTokenWithBoundary(s, pos, "dai")
            else -> MATCH_NONE
        }
    }
}
