package dev.hpm.glacier.design

import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Test
import java.util.Random

/**
 * Exhaustive differential verification for [GlacierAmountFormatter]'s zero-regex monetary prose
 * redactor and single-buffer integer formatters:
 * - 100% character-for-character parity against the original `MONETARY_PROSE_REGEX` across
 *   handcrafted adversarial edge cases + 2,500 randomized prose strings (all 14 currencies,
 *   magnitude suffixes, separators, word boundaries, whitespace variants).
 * - Reference identity (`assertSame`, zero heap allocation) on non-monetary operational prose.
 * - 12,000+ numeric formatter checks covering `Long.MIN_VALUE`, `Long.MAX_VALUE`, `0`, negatives,
 *   `en-US` / `de-CH` / `fr-CH` / `de-DE`, `formatRawUnits`, `formatBps`, `formatHealthFactorBps`,
 *   `formatCountdownSeconds`, `formatBlockNumber`, and `groupDigits`.
 */
class GlacierTypographyHotpathTest {

    private val oracleMonetaryRegex = Regex(
        """(?:\$\s?\d[\d,'’._]*[kKmMbB]?|\b\d[\d,'’._]*[kKmMbB]?\s?(?:USDC|USDT|DAI|ETH|WETH|stETH|wstETH|WBTC|cbBTC|USDe|sUSDe|USD|EUR|CHF)\b)""",
    )

    private fun oracleRedact(text: String, redacted: Boolean): String {
        if (!redacted || text.isBlank()) return text
        return oracleMonetaryRegex.replace(text, GlacierAmountFormatter.PRIVACY_MASK)
    }

    private fun oracleGroupDigits(digits: String, separator: Char): String {
        if (digits.length <= 3) return digits
        val sb = StringBuilder(digits.length + digits.length / 3)
        val firstLen = digits.length % 3
        if (firstLen > 0) {
            sb.append(digits, 0, firstLen)
            if (firstLen < digits.length) sb.append(separator)
        }
        var i = firstLen
        while (i < digits.length) {
            sb.append(digits, i, i + 3)
            i += 3
            if (i < digits.length) sb.append(separator)
        }
        return sb.toString()
    }

    private fun oracleFormatScaledInteger(
        minorUnits: Long,
        decimals: Int,
        symbol: String,
        localeTag: String,
        explicitPlus: Boolean,
        partial: Boolean,
    ): String {
        val isNegative = minorUnits < 0L
        val absStr = if (minorUnits == Long.MIN_VALUE) {
            "9223372036854775808"
        } else {
            kotlin.math.abs(minorUnits).toString()
        }
        val wholeRaw: String
        val fracPart: String
        if (decimals <= 0) {
            wholeRaw = absStr
            fracPart = ""
        } else if (absStr.length <= decimals) {
            wholeRaw = "0"
            fracPart = absStr.padStart(decimals, '0')
        } else {
            val splitAt = absStr.length - decimals
            wholeRaw = absStr.substring(0, splitAt)
            fracPart = absStr.substring(splitAt)
        }
        val sep = GlacierAmountFormatter.groupSeparatorForLocale(localeTag)
        val groupedWhole = oracleGroupDigits(wholeRaw, sep)
        val sign = when {
            isNegative -> GlacierAmountFormatter.UNICODE_MINUS
            explicitPlus && minorUnits > 0L -> "+"
            else -> ""
        }
        val prefix = if (partial) GlacierAmountFormatter.PARTIAL_PREFIX else ""
        val suffix = if (symbol.isNotBlank()) " $symbol" else ""
        val numberBody = if (fracPart.isEmpty()) groupedWhole else "$groupedWhole.$fracPart"
        return "$prefix$sign$numberBody$suffix"
    }

    @Test
    fun nonMatchingOperationalProseReturnsOriginalStringReferenceZeroAlloc() {
        val nonMonetary = listOf(
            "",
            "   \t\n  ",
            "All watched ExEx feeds nominal (140ms lag, #54,218,400)",
            "Bridge Transit (2/6 Base confirmations) — 41 bps exit gap",
            "foo_100 USDC should not match because underscore breaks word boundary",
            "100 USDX and 100 USDC_1 and 100 ETH2 must stay intact",
            "\$ alone and \$  100 (double space) and \$abc must stay intact",
            "1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1",
            "a0_100 USDC",
            "100kfoo",
        )
        for (line in nonMonetary) {
            assertEquals("Oracle mismatch on '$line'", oracleRedact(line, true), GlacierAmountFormatter.redactMonetaryProse(line, true))
            assertSame("Expected zero-alloc original reference for '$line'", line, GlacierAmountFormatter.redactMonetaryProse(line, true))
        }
    }

    @Test
    fun monetaryProseRedactionMatchesRegexOracleAcrossAdversarialAnd2500FuzzCases() {
        val adversarial = listOf(
            "$142,000 at risk on Base (27 bps)",
            "Ready to claim 50,000.00 USDC on Ethereum L1",
            "$ 100.5k and $2.45M and $1b and $99B",
            "$$100 and $ $200 and $100$200",
            "abc$100def",
            "$100 USD and $ 100 USDC",
            "100$50 and 100k$50 and 100.5$50",
            "100k.50 USDC and 100k 50 USDC and a0.100 USDC",
            "0_100 USDC and 100_ETH and 100_kETH",
            "428\u2019910.40 CHF / 1,234'567.89 EUR / 100 USDe / 200 sUSDe",
            "0.5 stETH + 1.25 wstETH + 0.1 WBTC + 0.2 cbBTC + 3 WETH + 4 DAI + 5 USDT + 6 ETH + 7 USD",
            "100\tUSDC\n200\rETH\u000B300\u000CDAI",
            "100 USDC. 100 USDC! (100 USDC) [100 USD] 100 USD_not 100 USDX",
            "foo-100 USDC bar/200.50k WETH",
            "100.200.300 USDC",
            "$0 $0.00 $0,000 $0'000 $0\u2019000 $0_000",
            "100  USDC", // two spaces -> must NOT match
            "$  100", // two spaces -> must NOT match
            "100USDC",
            "100kUSDC",
            "100b USDC",
            "Bridge Transit (2/6 ETH confirmations) — 41 bps exit gap",
        )
        for (s in adversarial) {
            assertEquals("Adversarial mismatch (redacted=true) on '$s'", oracleRedact(s, true), GlacierAmountFormatter.redactMonetaryProse(s, true))
            assertEquals("Adversarial mismatch (redacted=false) on '$s'", oracleRedact(s, false), GlacierAmountFormatter.redactMonetaryProse(s, false))
        }

        val currencies = arrayOf(
            "USDC", "USDT", "DAI", "ETH", "WETH", "stETH", "wstETH",
            "WBTC", "cbBTC", "USDe", "sUSDe", "USD", "EUR", "CHF",
            "USDX", "USDC_1", "BTC", "bps", "s",
        )
        val seps = arrayOf("", " ", "  ", "\t", "\n", "-", "_", ".", "/", "$", "$$", "$ ")
        val numFragments = arrayOf(
            "0", "5", "42", "1,234.56", "428\u2019910.40", "100'000", "1_000_000",
            "100k", "2.5M", "1.2b", "99B", "100K", "100m", "100.", "1.2.3",
        )
        val prefixes = arrayOf("", " ", "foo ", "foo_", "foo-", "a0.", "(", "[", "$", "$ ", "100k.")
        val suffixes = arrayOf("", " ", ".", ",", "!", ")", "_x", "X", "2", "$50", " at risk")

        val rng = Random(0xF02A_1234L)
        for (caseIdx in 0 until 2_500) {
            val sb = StringBuilder()
            val segments = 1 + rng.nextInt(5)
            for (s in 0 until segments) {
                sb.append(prefixes[rng.nextInt(prefixes.size)])
                if (rng.nextInt(4) == 0) {
                    sb.append("ExEx block #54,218,400 lag 120ms")
                } else {
                    if (rng.nextBoolean()) sb.append('$')
                    if (rng.nextInt(3) == 0) sb.append(seps[rng.nextInt(seps.size)])
                    sb.append(numFragments[rng.nextInt(numFragments.size)])
                    sb.append(seps[rng.nextInt(seps.size)])
                    if (rng.nextBoolean()) sb.append(currencies[rng.nextInt(currencies.size)])
                }
                sb.append(suffixes[rng.nextInt(suffixes.size)])
            }
            val text = sb.toString()
            val expected = oracleRedact(text, true)
            val actual = GlacierAmountFormatter.redactMonetaryProse(text, true)
            assertEquals("Fuzz #$caseIdx mismatch on '$text'", expected, actual)
            if (actual == text && !oracleMonetaryRegex.containsMatchIn(text)) {
                assertSame("Fuzz #$caseIdx non-match should return original ref", text, actual)
            }
        }
    }

    @Test
    fun integerFormattersMatchReferenceExactlyAcross12000Cases() {
        val locales = arrayOf("en-US", "de-CH", "fr-CH", "de-DE", "en-GB", "ja-JP")
        val symbols = arrayOf("", "USDC", "ETH", "   ", "CHF")
        val edgeValues = longArrayOf(
            Long.MIN_VALUE,
            Long.MIN_VALUE + 1L,
            Long.MAX_VALUE,
            Long.MAX_VALUE - 1L,
            0L,
            1L,
            -1L,
            9L,
            -9L,
            99L,
            -99L,
            100L,
            -100L,
            999L,
            1_000L,
            -1_000L,
            124_050L,
            -124_050L,
            42_630_500_000L,
            -42_630_500_000L,
        )

        var checks = 0
        for (v in edgeValues) {
            for (dec in intArrayOf(-1, 0, 1, 2, 6, 18)) {
                for (loc in locales) {
                    val sym = symbols[checks % symbols.size]
                    val plus = (checks and 1) != 0
                    val partial = (checks and 2) != 0
                    assertEquals(
                        oracleFormatScaledInteger(v, dec, sym, loc, plus, partial),
                        GlacierAmountFormatter.formatScaledInteger(v, dec, sym, loc, plus, partial),
                    )
                    checks += 1
                }
            }
        }

        val rng = Random(0x5CA1_ED01L)
        for (i in 0 until 2_000) {
            val v = when (i % 8) {
                0 -> rng.nextLong()
                1 -> rng.nextInt(1_000_000).toLong()
                2 -> -rng.nextInt(1_000_000).toLong()
                3 -> rng.nextInt(200).toLong() - 100L
                else -> rng.nextLong() / 1_000_000L
            }
            val loc = locales[i % locales.size]
            val sym = symbols[i % symbols.size]
            val dec = intArrayOf(0, 2, 4, 6)[i % 4]
            val plus = (i and 1) != 0
            val partial = (i and 2) != 0

            // 1. formatScaledInteger
            assertEquals(
                oracleFormatScaledInteger(v, dec, sym, loc, plus, partial),
                GlacierAmountFormatter.formatScaledInteger(v, dec, sym, loc, plus, partial),
            )

            // 2. formatRawUnits
            val rawDec = intArrayOf(0, 2, 6, 8, 18)[i % 5]
            val dispDec = (i % (rawDec + 1)).coerceAtMost(6)
            var div = 1L
            repeat(rawDec - dispDec) { div *= 10L }
            val expectedRaw = oracleFormatScaledInteger(v / div, dispDec, sym, loc, plus, partial)
            assertEquals(expectedRaw, GlacierAmountFormatter.formatRawUnits(v, rawDec, dispDec, sym, loc, plus, partial))

            // 3. formatBps
            val sep = GlacierAmountFormatter.groupSeparatorForLocale(loc)
            val bpsAbs = if (v == Long.MIN_VALUE) "9223372036854775808" else kotlin.math.abs(v).toString()
            val bpsSign = when {
                v < 0L -> GlacierAmountFormatter.UNICODE_MINUS
                plus && v > 0L -> "+"
                else -> ""
            }
            assertEquals("$bpsSign${oracleGroupDigits(bpsAbs, sep)} bps", GlacierAmountFormatter.formatBps(v, loc, plus))

            // 4. formatHealthFactorBps
            val hfInput: Int? = if (i % 17 == 0) null else (v.toInt() and 0x00FF_FFFF) - 1000
            val expectedHf = if (hfInput == null) {
                GlacierAmountFormatter.EM_DASH_UNPRICED
            } else {
                val c = hfInput.coerceAtLeast(0)
                "${c / 10_000}.${((c % 10_000) / 100).toString().padStart(2, '0')}"
            }
            assertEquals(expectedHf, GlacierAmountFormatter.formatHealthFactorBps(hfInput))

            // 5. formatCountdownSeconds
            val secInput = if (i % 11 == 0) -5L else (v and 0x000F_FFFFL)
            val cSec = secInput.coerceAtLeast(0L)
            val h = cSec / 3600L
            val m = (cSec % 3600L) / 60L
            val s = cSec % 60L
            val expectedCd = if (h > 0L) {
                "${h.toString().padStart(2, '0')}:${m.toString().padStart(2, '0')}:${s.toString().padStart(2, '0')}"
            } else {
                "${m.toString().padStart(2, '0')}:${s.toString().padStart(2, '0')}"
            }
            assertEquals(expectedCd, GlacierAmountFormatter.formatCountdownSeconds(secInput))

            // 6. formatBlockNumber
            val blkInput = if (i % 13 == 0) -10L else (v and Long.MAX_VALUE)
            val expectedBlk = "#${oracleGroupDigits(blkInput.coerceAtLeast(0L).toString(), sep)}"
            assertEquals(expectedBlk, GlacierAmountFormatter.formatBlockNumber(blkInput, loc))

            checks += 6
        }

        // Verify groupDigits directly for lengths 0..19
        for (len in 0..19) {
            val digits = "1234567890123456789".take(len)
            assertEquals(oracleGroupDigits(digits, ','), GlacierAmountFormatter.groupDigits(digits, ','))
            assertEquals(oracleGroupDigits(digits, '\u2019'), GlacierAmountFormatter.groupDigits(digits, '\u2019'))
        }

        // Verify dropDigits > 18 safe zero truncation without overflow
        assertEquals("0 USDC", GlacierAmountFormatter.formatRawUnits(Long.MAX_VALUE, rawDecimals = 24, displayDecimals = 0))
        assertEquals("0 USDC", GlacierAmountFormatter.formatRawUnits(Long.MIN_VALUE, rawDecimals = 24, displayDecimals = 0))
        assertEquals(true, checks >= 12_000)
    }
}
