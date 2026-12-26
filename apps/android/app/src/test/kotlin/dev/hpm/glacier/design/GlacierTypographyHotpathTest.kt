package dev.hpm.glacier.design

import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Test
import java.util.Random
import java.util.regex.Matcher
import java.util.regex.Pattern

/**
 * Exhaustive differential verification for [GlacierAmountFormatter]'s zero-regex monetary prose
 * redactor and single-buffer integer formatters:
 * - 100% character-for-character parity against the original `MONETARY_PROSE_REGEX` compiled with
 *   `Pattern.UNICODE_CHARACTER_CLASS` (matching Android's ICU Unicode `\d`, `\s`, `\w`, `\b`
 *   semantics) across exhaustive BMP char-class checks (`0x0000..0xFFFF`), Unicode & supplementary
 *   digit/whitespace/word-boundary cases, handcrafted adversarial edge cases, and 3,500+
 *   randomized ASCII + Unicode prose strings.
 * - Reference identity (`assertSame`, zero heap allocation) on non-monetary operational prose.
 * - 12,000+ numeric formatter checks covering `Long.MIN_VALUE`, `Long.MAX_VALUE`, `0`, negatives,
 *   `en-US` / `de-CH` / `fr-CH` / `de-DE`, `formatRawUnits`, `formatBps`, `formatHealthFactorBps`,
 *   `formatCountdownSeconds`, `formatBlockNumber`, and `groupDigits`.
 */
class GlacierTypographyHotpathTest {

    private val oracleMonetaryPattern: Pattern = Pattern.compile(
        """(?:\$\s?\d[\d,'’._]*[kKmMbB]?|\b\d[\d,'’._]*[kKmMbB]?\s?(?:USDC|USDT|DAI|ETH|WETH|stETH|wstETH|WBTC|cbBTC|USDe|sUSDe|USD|EUR|CHF)\b)""",
        Pattern.UNICODE_CHARACTER_CLASS,
    )

    private val escapedMask: String = Matcher.quoteReplacement(GlacierAmountFormatter.PRIVACY_MASK)

    private fun oracleRedact(text: String, redacted: Boolean): String {
        if (!redacted || text.isBlank()) return text
        return oracleMonetaryPattern.matcher(text).replaceAll(escapedMask)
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
            if (actual == text && !oracleMonetaryPattern.matcher(text).find()) {
                assertSame("Fuzz #$caseIdx non-match should return original ref", text, actual)
            }
        }
    }

    @Test
    fun monetaryProseRedactionPreservesAndroidIcuUnicodeSemantics() {
        val mathBold123 = "\uD835\uDFCF\uD835\uDFD0\uD835\uDFD1" // 𝟏𝟐𝟑
        val mathBoldA = "\uD835\uDC00" // 𝐀
        val rocket = "\uD83D\uDE80" // 🚀

        val unicodeCases = listOf(
            // Non-breaking & Unicode whitespace between amount and currency / after '$'
            "100\u00A0USDC" to GlacierAmountFormatter.PRIVACY_MASK,
            "100\u202FCHF" to GlacierAmountFormatter.PRIVACY_MASK,
            "100\u3000WBTC" to GlacierAmountFormatter.PRIVACY_MASK,
            "1\u2019250.00\u00A0ETH" to GlacierAmountFormatter.PRIVACY_MASK,
            "\u2212428\u2019910.40\u202FCHF" to "\u2212${GlacierAmountFormatter.PRIVACY_MASK}",
            "$\u00A0142,000" to GlacierAmountFormatter.PRIVACY_MASK,
            "$\u202F99.5k" to GlacierAmountFormatter.PRIVACY_MASK,
            "$\u00A0\u00A0100\u00A0USDC" to "$\u00A0\u00A0${GlacierAmountFormatter.PRIVACY_MASK}",
            // Arabic-Indic, Devanagari, fullwidth, mixed, and supplementary decimal digits
            "$\u0661\u0662\u0663" to GlacierAmountFormatter.PRIVACY_MASK, // $١٢٣
            "$1\u06623" to GlacierAmountFormatter.PRIVACY_MASK, // $1٢3
            "\u0661\u0662\u0663\u00A0USDC" to GlacierAmountFormatter.PRIVACY_MASK,
            "\u0967\u0968\u0969.\u096A\u096B\u202FETH" to GlacierAmountFormatter.PRIVACY_MASK,
            "\uFF11,\uFF12\uFF13\uFF14\u3000USD" to GlacierAmountFormatter.PRIVACY_MASK,
            "\$\$$mathBold123" to "\$${GlacierAmountFormatter.PRIVACY_MASK}",
            "\$$mathBold123" to GlacierAmountFormatter.PRIVACY_MASK,
            "\$1\uD835\uDFD03" to GlacierAmountFormatter.PRIVACY_MASK,
            "${mathBold123}.45\u00A0ETH" to GlacierAmountFormatter.PRIVACY_MASK,
            "${mathBold123}k\u202FUSDC" to GlacierAmountFormatter.PRIVACY_MASK,
            // Currency prefixes not in original pattern stay unmasked, suffixed EUR is masked
            "$1,234.56" to GlacierAmountFormatter.PRIVACY_MASK,
            "\u20AC\u0665\u0660\u0660" to "\u20AC\u0665\u0660\u0660", // €٥٠٠
            "\u0665\u0660\u0660\u00A0EUR" to GlacierAmountFormatter.PRIVACY_MASK,
            // Unicode word boundaries (\b): accented letters, combining marks, Join_Control, supplementary letters vs emoji
            "caf\u00E9100 USDC" to "caf\u00E9100 USDC",
            "100 USDC\u00E9" to "100 USDC\u00E9",
            "e\u0301100 USDC" to "e\u0301100 USDC",
            "100 USDC\u0301" to "100 USDC\u0301",
            "${mathBoldA}100 USDC" to "${mathBoldA}100 USDC",
            "100 USDC${mathBoldA}" to "100 USDC${mathBoldA}",
            "${mathBoldA}${mathBold123} USDC" to "${mathBoldA}${mathBold123} USDC",
            "${rocket}100 USDC" to "${rocket}${GlacierAmountFormatter.PRIVACY_MASK}",
            "100 USDC${rocket}" to "${GlacierAmountFormatter.PRIVACY_MASK}${rocket}",
            "100 USDC\u200C" to "100 USDC\u200C",
            "\u200D100 USDC" to "\u200D100 USDC",
            "100\u00A0USDC\u2014safe" to "${GlacierAmountFormatter.PRIVACY_MASK}\u2014safe",
            // Unpaired surrogates behave identically to Pattern.UNICODE_CHARACTER_CLASS
            "\uD835100 USDC" to "\uD835${GlacierAmountFormatter.PRIVACY_MASK}",
            "\uDC00100 USDC" to "\uDC00${GlacierAmountFormatter.PRIVACY_MASK}",
            "100 USDC\uD835" to "${GlacierAmountFormatter.PRIVACY_MASK}\uD835",
            "100 USDC\uDC00" to "${GlacierAmountFormatter.PRIVACY_MASK}\uDC00",
            "$\uD835100" to "$\uD835100",
            "$\uDC00100" to "$\uDC00100",
            // Mixed real-world notification prose
            "Sentinel alert: 1\u2019250.00\u00A0USDC & \$\u0661\u0662\u0663 (100\u202FCHF) vs caf\u00E9100 ETH" to
                "Sentinel alert: ${GlacierAmountFormatter.PRIVACY_MASK} & ${GlacierAmountFormatter.PRIVACY_MASK} (${GlacierAmountFormatter.PRIVACY_MASK}) vs caf\u00E9100 ETH",
        )
        for ((input, expectedHardcoded) in unicodeCases) {
            val oracle = oracleRedact(input, true)
            val actual = GlacierAmountFormatter.redactMonetaryProse(input, true)
            assertEquals("Oracle mismatch on Unicode input '$input'", oracle, expectedHardcoded)
            assertEquals("Scanner mismatch on Unicode input '$input'", oracle, actual)
            assertEquals("Unredacted mismatch on Unicode input '$input'", input, GlacierAmountFormatter.redactMonetaryProse(input, false))
            if (!oracleMonetaryPattern.matcher(input).find()) {
                assertSame("Non-matching Unicode input should return original ref: '$input'", input, actual)
            }
        }

        // Exhaustive BMP character-class differential verification across all 63,488 scalar BMP
        // code points for \d, \s, leading \b, and trailing \b.
        for (cp in 0..0xFFFF) {
            if (cp in 0xD800..0xDFFF) continue
            val ch = cp.toChar()
            val sDigitDollar = "$$ch"
            assertEquals("BMP \\d($) mismatch at U+${cp.toString(16)}", oracleRedact(sDigitDollar, true), GlacierAmountFormatter.redactMonetaryProse(sDigitDollar, true))
            val sDigitCurr = "${ch} USDC"
            assertEquals("BMP \\d(curr) mismatch at U+${cp.toString(16)}", oracleRedact(sDigitCurr, true), GlacierAmountFormatter.redactMonetaryProse(sDigitCurr, true))
            val sSpaceDollar = "$${ch}100"
            assertEquals("BMP \\s($) mismatch at U+${cp.toString(16)}", oracleRedact(sSpaceDollar, true), GlacierAmountFormatter.redactMonetaryProse(sSpaceDollar, true))
            val sSpaceCurr = "100${ch}USDC"
            assertEquals("BMP \\s(curr) mismatch at U+${cp.toString(16)}", oracleRedact(sSpaceCurr, true), GlacierAmountFormatter.redactMonetaryProse(sSpaceCurr, true))
            val sWordBefore = "${ch}100 USDC"
            assertEquals("BMP \\b(before) mismatch at U+${cp.toString(16)}", oracleRedact(sWordBefore, true), GlacierAmountFormatter.redactMonetaryProse(sWordBefore, true))
            val sWordAfter = "100 USDC${ch}"
            assertEquals("BMP \\b(after) mismatch at U+${cp.toString(16)}", oracleRedact(sWordAfter, true), GlacierAmountFormatter.redactMonetaryProse(sWordAfter, true))
        }

        // Supplementary code points: digits, letters, combining marks, symbols/emoji
        val supplementarySamples = intArrayOf(
            0x104A0, 0x104A9, // Osmanya digits
            0x1D7CE, 0x1D7D8, 0x1D7FF, // Mathematical digits
            0x1D400, 0x10400, // Supplementary letters
            0x1D165, 0x1D167, // Supplementary combining marks
            0x1F680, 0x1F4B0, // Emoji non-word
        )
        for (cp in supplementarySamples) {
            val s = String(Character.toChars(cp))
            for (probe in listOf("$$s", "${s} USDC", "\$1${s}2", "${s}100 USDC", "100 USDC${s}", "1${s}0\u00A0CHF")) {
                assertEquals("Supplementary U+${cp.toString(16)} mismatch on '$probe'", oracleRedact(probe, true), GlacierAmountFormatter.redactMonetaryProse(probe, true))
            }
        }

        // 1,000 randomized Unicode prose fuzz cases
        val unicodeDigits = arrayOf("1", "0", "\u0661", "\u0662", "\u0663", "\u0967", "\uFF15", mathBold123)
        val unicodeSpaces = arrayOf("", " ", "\u00A0", "\u202F", "\u2009", "\u3000", "\u0085", "\u2028", "\u00A0\u202F")
        val unicodeBounds = arrayOf("", " ", "\u2014", "caf\u00E9", "e\u0301", mathBoldA, rocket, "\u200C", "\u200D", "_")
        val currencies = arrayOf("USDC", "CHF", "ETH", "WBTC", "EUR", "USD", "stETH", "USDX")
        val rng = Random(0x01C0_DE24L)
        for (idx in 0 until 1_000) {
            val sb = StringBuilder()
            repeat(1 + rng.nextInt(4)) {
                sb.append(unicodeBounds[rng.nextInt(unicodeBounds.size)])
                if (rng.nextBoolean()) sb.append('$')
                sb.append(unicodeSpaces[rng.nextInt(unicodeSpaces.size)])
                repeat(1 + rng.nextInt(3)) {
                    sb.append(unicodeDigits[rng.nextInt(unicodeDigits.size)])
                    if (rng.nextInt(4) == 0) sb.append(if (rng.nextBoolean()) '\u2019' else '.')
                }
                if (rng.nextInt(3) == 0) sb.append('k')
                sb.append(unicodeSpaces[rng.nextInt(unicodeSpaces.size)])
                if (rng.nextBoolean()) sb.append(currencies[rng.nextInt(currencies.size)])
                sb.append(unicodeBounds[rng.nextInt(unicodeBounds.size)])
            }
            val text = sb.toString()
            val expected = oracleRedact(text, true)
            val actual = GlacierAmountFormatter.redactMonetaryProse(text, true)
            assertEquals("Unicode fuzz #$idx mismatch on '$text'", expected, actual)
            if (actual == text && !oracleMonetaryPattern.matcher(text).find()) {
                assertSame("Unicode fuzz #$idx non-match should return original ref", text, actual)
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
