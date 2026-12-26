package dev.hpm.glacier.push

/**
 * Zero-regex, zero-allocation single-pass ASCII scanner for `ZeroPiiPushGuard` (`NAT-008`).
 *
 * Preserves exact behavioral parity with the original `Regex("0x[0-9a-fA-F]{40}")`,
 * `AMOUNT_REGEX`, and `rawEnvelopeJson.lowercase().contains("\"$banned\"")` checks while
 * eliminating regex `Matcher` allocations and multi-KB envelope lowercasing copies.
 */
internal object ZeroPiiFastScanner {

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
     * Returns true iff `text` matches:
     * `(?i)(\$\s*\d|(?<![a-z0-9])\d[\d,.'\u2019]*(?:\.\d+)?[\s_]*(?:usdc|usdt|eth|weth|wsteth|btc|cbbtc|dai|usd|eur|chf)(?![a-z0-9]))`.
     */
    fun containsCurrencyAmount(text: String): Boolean {
        val len = text.length
        var i = 0
        while (i < len) {
            val c = text[i]
            if (c == '$') {
                var j = i + 1
                while (j < len && isRegexSpace(text[j])) j++
                if (j < len && text[j] in '0'..'9') return true
                i = j
                continue
            }
            if (c in '0'..'9' && (i == 0 || !isAsciiAlnum(text[i - 1]))) {
                var j = i + 1
                while (j < len) {
                    val cj = text[j]
                    if (cj in '0'..'9' || cj == ',' || cj == '.' || cj == '\'' || cj == '\u2019') {
                        j++
                    } else {
                        break
                    }
                }
                var k = j
                while (k < len) {
                    val ck = text[k]
                    if (isRegexSpace(ck) || ck == '_') {
                        k++
                    } else {
                        break
                    }
                }
                if (matchCurrencyTokenAt(text, k)) return true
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

    private fun isRegexSpace(c: Char): Boolean =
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

    private fun matchTokenWithBoundary(s: String, pos: Int, lowerToken: String): Boolean {
        val end = pos + lowerToken.length
        if (end > s.length) return false
        for (j in 0 until lowerToken.length) {
            val sc = s[pos + j]
            val lc = lowerToken[j]
            if (sc != lc) {
                if (sc !in 'A'..'Z' || (sc.code + 32).toChar() != lc) return false
            }
        }
        return end == s.length || !isAsciiAlnum(s[end])
    }

    private fun matchCurrencyTokenAt(s: String, pos: Int): Boolean {
        if (pos >= s.length) return false
        return when (foldAsciiLower(s[pos])) {
            'u' -> matchTokenWithBoundary(s, pos, "usdc") ||
                matchTokenWithBoundary(s, pos, "usdt") ||
                matchTokenWithBoundary(s, pos, "usd")
            'e' -> matchTokenWithBoundary(s, pos, "eth") ||
                matchTokenWithBoundary(s, pos, "eur")
            'w' -> matchTokenWithBoundary(s, pos, "weth") ||
                matchTokenWithBoundary(s, pos, "wsteth")
            'b' -> matchTokenWithBoundary(s, pos, "btc")
            'c' -> matchTokenWithBoundary(s, pos, "cbbtc") ||
                matchTokenWithBoundary(s, pos, "chf")
            'd' -> matchTokenWithBoundary(s, pos, "dai")
            else -> false
        }
    }
}
