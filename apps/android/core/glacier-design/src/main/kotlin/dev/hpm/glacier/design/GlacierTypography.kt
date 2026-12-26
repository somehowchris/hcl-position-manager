package dev.hpm.glacier.design

import androidx.compose.material3.Typography
import androidx.compose.runtime.Immutable
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import dev.hpm.glacier.tokens.GlacierTypography

/**
 * Three-Voice Glacier Ledger font families (SPEC-16 §4.1).
 *
 * Strictly zero external CDN fetches (ADR-001). Defaults resolve to offline OS faces;
 * operators may inject self-hosted TTF resources (`instrument_serif_regular.ttf`,
 * `geist_sans_{regular,medium}.ttf`, `geist_mono_regular.ttf`) placed in `res/font/`.
 */
@Immutable
data class GlacierFontFamilies(
    val displaySerif: FontFamily = FontFamily.Serif,
    val uiSans: FontFamily = FontFamily.SansSerif,
    val technicalMono: FontFamily = FontFamily.Monospace,
)

/**
 * Extended Glacier typographic tokens mapping 1:1 to SPEC-16 §4.2 Dynamic Type Ladder.
 *
 * Every financial figure and code role enforces OpenType tabular lining numerals
 * (`tnum, lnum`) for zero layout shift (`stableBounds <= 1.0px`) during live ticks.
 */
@Immutable
data class GlacierTypeScale(
    val material: Typography,
    val verdict: TextStyle,
    val verdictCompact: TextStyle,
    val pageTitle: TextStyle,
    val figure: TextStyle,
    val title: TextStyle,
    val bodyLg: TextStyle,
    val body: TextStyle,
    val bodyMediumWeight: TextStyle,
    val label: TextStyle,
    val code: TextStyle,
    val hash: TextStyle,
    val axisTick: TextStyle,
)

object GlacierTypographyDefaults {
    const val TABULAR_FEATURES: String = "tnum, lnum"
    const val UI_NUMERIC_FEATURES: String = "tnum, lnum, cv02, cv03, cv04, cv11"
    const val REFLOW_FONT_SCALE_THRESHOLD: Float = 1.3f

    /** Returns true when horizontal label/value pairs should stack vertically (AX1–AX5 reflow). */
    fun requiresVerticalReflow(fontScale: Float): Boolean = fontScale >= REFLOW_FONT_SCALE_THRESHOLD

    fun create(
        fonts: GlacierFontFamilies = GlacierFontFamilies(),
        fontScale: Float = 1.0f,
    ): GlacierTypeScale {
        // Taper display tracking to 0 under large accessibility font scales (prevents wrapped collisions)
        val isAccessibilityScale = fontScale >= REFLOW_FONT_SCALE_THRESHOLD
        val scale = GlacierTypography.buildTextStyles(
            displayFamily = fonts.displaySerif,
            sansFamily = fonts.uiSans,
            monoFamily = fonts.technicalMono,
        )
        fun heading(style: TextStyle) = if (isAccessibilityScale) style.copy(letterSpacing = 0.em) else style
        val verdict = heading(scale.verdict)
        val verdictCompact = heading(scale.verdictMobile)
        val pageTitle = heading(scale.pageTitle)
        val figure = scale.figure.copy(fontFeatureSettings = UI_NUMERIC_FEATURES)
        val title = scale.title.copy(fontFeatureSettings = TABULAR_FEATURES)
        val bodyLg = scale.bodyLg.copy(fontFeatureSettings = TABULAR_FEATURES)
        val body = scale.body.copy(fontFeatureSettings = TABULAR_FEATURES)
        val bodyMediumWeight = scale.control.copy(fontFeatureSettings = TABULAR_FEATURES)
        val label = scale.label.copy(fontFeatureSettings = TABULAR_FEATURES)
        val code = scale.code
        val hash = scale.hash
        val axisTick = scale.axisTick

        val material = Typography(
            displayLarge = verdict,
            displayMedium = pageTitle,
            displaySmall = pageTitle.copy(fontSize = 26.sp, lineHeight = 30.sp),
            headlineLarge = figure,
            headlineMedium = figure.copy(fontSize = 24.sp, lineHeight = 30.sp),
            headlineSmall = scale.section,
            titleLarge = title,
            titleMedium = bodyLg.copy(fontWeight = FontWeight.Medium),
            titleSmall = bodyMediumWeight,
            bodyLarge = bodyLg,
            bodyMedium = body,
            bodySmall = code,
            labelLarge = label,
            labelMedium = label.copy(fontSize = 11.5.sp, lineHeight = 16.sp),
            labelSmall = hash,
        )

        return GlacierTypeScale(
            material = material,
            verdict = verdict,
            verdictCompact = verdictCompact,
            pageTitle = pageTitle,
            figure = figure,
            title = title,
            bodyLg = bodyLg,
            body = body,
            bodyMediumWeight = bodyMediumWeight,
            label = label,
            code = code,
            hash = hash,
            axisTick = axisTick,
        )
    }
}

/**
 * Pure integer/string numeric formatter matching `hpm-app-core::format` parity (SPEC-16 §4.3).
 *
 * Strictly ZERO floating-point arithmetic in monetary, basis-point, or health-factor formatting.
 * Uses explicit `+` and true Unicode minus `−` (`U+2212`) for polarity, authentic `de-CH`
 * grouping (`U+2019`), and Unicode LRI/PDI isolates for RTL safety.
 */
object GlacierAmountFormatter {
    const val UNICODE_MINUS: String = "\u2212"
    const val SWISS_GROUP_SEP: Char = '\u2019'
    const val US_GROUP_SEP: Char = ','
    const val EM_DASH_UNPRICED: String = "\u2014"
    const val PARTIAL_PREFIX: String = "\u2265 "
    const val PRIVACY_MASK: String = "\u2022\u2022\u2022\u2022"
    private const val LRI: String = "\u2066"
    private const val PDI: String = "\u2069"
    private val MIN_LONG_DIGITS = charArrayOf(
        '9', '2', '2', '3', '3', '7', '2', '0', '3', '6', '8', '5', '4', '7', '7', '5', '8', '0', '8',
    )
    private val POW10 = longArrayOf(
        1L,
        10L,
        100L,
        1_000L,
        10_000L,
        100_000L,
        1_000_000L,
        10_000_000L,
        100_000_000L,
        1_000_000_000L,
        10_000_000_000L,
        100_000_000_000L,
        1_000_000_000_000L,
        10_000_000_000_000L,
        100_000_000_000_000L,
        1_000_000_000_000_000L,
        10_000_000_000_000_000L,
        100_000_000_000_000_000L,
        1_000_000_000_000_000_000L,
    )

    fun groupSeparatorForLocale(localeTag: String): Char =
        if (localeTag.startsWith("de-CH", ignoreCase = true) || localeTag.startsWith("fr-CH", ignoreCase = true)) {
            SWISS_GROUP_SEP
        } else {
            US_GROUP_SEP
        }

    /** Isolates a formatted numeric value strictly left-to-right inside RTL locales. */
    fun isolateLtr(value: String): String = "$LRI$value$PDI"

    /**
     * Formats an integer minor-unit amount (e.g. cents / 2-decimal USDC = `decimals = 2`)
     * with zero floating-point conversion.
     */
    fun formatScaledInteger(
        minorUnits: Long,
        decimals: Int = 2,
        symbol: String = "",
        localeTag: String = "en-US",
        explicitPlus: Boolean = false,
        partial: Boolean = false,
    ): String {
        val digitsBuf = CharArray(20)
        val digitStart = writeAbsDigits(minorUnits, digitsBuf)
        val digitLen = 20 - digitStart
        val sep = groupSeparatorForLocale(localeTag)
        val hasSymbol = symbol.isNotBlank()
        val extraCapacity = (if (partial) 2 else 0) + 1 + (if (hasSymbol) symbol.length + 1 else 0)
        val bodyCapacity = if (decimals <= 0) {
            digitLen + digitLen / 3
        } else if (digitLen <= decimals) {
            decimals + 2
        } else {
            digitLen + (digitLen - decimals) / 3 + 1
        }
        val sb = StringBuilder(extraCapacity + bodyCapacity)
        if (partial) sb.append(PARTIAL_PREFIX)
        if (minorUnits < 0L) {
            sb.append('\u2212')
        } else if (explicitPlus && minorUnits > 0L) {
            sb.append('+')
        }
        if (decimals <= 0) {
            appendGroupedDigits(sb, digitsBuf, digitStart, digitLen, sep)
        } else if (digitLen <= decimals) {
            sb.append('0').append('.')
            for (z in 0 until (decimals - digitLen)) {
                sb.append('0')
            }
            sb.append(digitsBuf, digitStart, digitLen)
        } else {
            val wholeLen = digitLen - decimals
            appendGroupedDigits(sb, digitsBuf, digitStart, wholeLen, sep)
            sb.append('.')
            sb.append(digitsBuf, digitStart + wholeLen, decimals)
        }
        if (hasSymbol) {
            sb.append(' ').append(symbol)
        }
        return sb.toString()
    }

    /**
     * Formats an integer raw on-chain token unit (e.g. 6-decimal USDC `rawDecimals = 6`) into
     * [displayDecimals] display precision (default `2`) using strictly integer truncation toward
     * zero (zero floating-point conversion, prevents 10,000x micro-unit scaling bugs, `P1-09`).
     */
    fun formatRawUnits(
        rawUnits: Long,
        rawDecimals: Int = 6,
        displayDecimals: Int = 2,
        symbol: String = "USDC",
        localeTag: String = "en-US",
        explicitPlus: Boolean = false,
        partial: Boolean = false,
    ): String {
        val safeRawDec = rawDecimals.coerceAtLeast(0)
        val safeDispDec = displayDecimals.coerceIn(0, safeRawDec)
        val dropDigits = safeRawDec - safeDispDec
        val scaledMinor = if (dropDigits < POW10.size) {
            rawUnits / POW10[dropDigits]
        } else {
            0L
        }
        return formatScaledInteger(
            minorUnits = scaledMinor,
            decimals = safeDispDec,
            symbol = symbol,
            localeTag = localeTag,
            explicitPlus = explicitPlus,
            partial = partial,
        )
    }

    /**
     * Masks monetary amounts embedded inside human-readable prose (`$142,000`, `50,000.00 USDC`,
     * `2.45 ETH`, `100\u00A0USDC`, `100\u202FCHF`, `$١٢٣`) when privacy redaction is active
     * (`P2-13`), preserving non-monetary operational facts (timings, block counts, basis points).
     *
     * Implemented as a single-pass O(N) zero-regex scanner with an inline ASCII fast path and
     * full Android/ICU Unicode character-class parity (`\d`, `\s`, `\w`, `\b`, including
     * supplementary decimal digits and word characters), returning the original [text] reference
     * with zero heap allocations whenever no monetary pattern matches.
     */
    fun redactMonetaryProse(text: String, redacted: Boolean): String {
        if (!redacted || text.isEmpty()) return text
        val len = text.length
        var sb: StringBuilder? = null
        var lastCopied = 0
        var i = 0
        while (i < len) {
            val ch = text[i]
            if (ch == '$') {
                var p = i + 1
                if (p < len && isRegexWhitespace(text[p])) {
                    p += 1
                }
                val firstDigitLen = digitCharCountAt(text, p, len)
                if (firstDigitLen > 0) {
                    p = scanNumberBodyEnd(text, p + firstDigitLen, len)
                    if (p < len && isMagnitudeSuffix(text[p])) {
                        p += 1
                    }
                    val out = sb ?: StringBuilder(len).also { sb = it }
                    if (lastCopied < i) {
                        out.append(text, lastCopied, i)
                    }
                    out.append(PRIVACY_MASK)
                    lastCopied = p
                    i = p
                    continue
                }
                i += 1
                continue
            }
            val firstDigitLen = if (ch.code < 0x80) {
                if (ch in '0'..'9') {
                    1
                } else {
                    i += 1
                    continue
                }
            } else {
                val dLen = unicodeDigitCharCountAt(text, i, ch, len)
                if (dLen == 0) {
                    i += if (Character.isHighSurrogate(ch) && i + 1 < len && Character.isLowSurrogate(text[i + 1])) 2 else 1
                    continue
                }
                dLen
            }
            if (isRegexWordCharBefore(text, i)) {
                i += firstDigitLen
                continue
            }
            val bodyEnd = scanNumberBodyEnd(text, i + firstDigitLen, len)
            var p = bodyEnd
            if (p < len && isMagnitudeSuffix(text[p])) {
                p += 1
            }
            if (p < len && isRegexWhitespace(text[p])) {
                p += 1
            }
            val matchEnd = if (p < len) matchCurrencyTokenEnd(text, p, len) else -1
            if (matchEnd >= 0) {
                val out = sb ?: StringBuilder(len).also { sb = it }
                if (lastCopied < i) {
                    out.append(text, lastCopied, i)
                }
                out.append(PRIVACY_MASK)
                lastCopied = matchEnd
                i = matchEnd
                continue
            }
            // Safe O(N) skip: no character in [i, bodyEnd) is '$', and any digit inside
            // [i, bodyEnd) terminates its greedy number-body scan at the exact same bodyEnd.
            i = bodyEnd
        }
        val result = sb ?: return text
        if (lastCopied < len) {
            result.append(text, lastCopied, len)
        }
        return result.toString()
    }

    /** Formats a signed delta string replacing any leading ASCII hyphen with Unicode `−` (U+2212). */
    fun normalizeSignedDisplay(raw: String, explicitPlus: Boolean = false): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed == EM_DASH_UNPRICED || trimmed == PRIVACY_MASK) {
            return trimmed
        }
        return when {
            trimmed.startsWith("-") -> UNICODE_MINUS + trimmed.removePrefix("-")
            trimmed.startsWith(UNICODE_MINUS) -> trimmed
            trimmed.startsWith("+") -> trimmed
            explicitPlus && trimmed.first().isDigit() -> "+$trimmed"
            else -> trimmed
        }
    }

    /** Formats basis points using exact integer arithmetic (`1420` -> `"1,420 bps"` or `"+1,420 bps"`). */
    fun formatBps(
        bps: Long,
        localeTag: String = "en-US",
        signed: Boolean = false,
    ): String {
        val sep = groupSeparatorForLocale(localeTag)
        val digitsBuf = CharArray(20)
        val start = writeAbsDigits(bps, digitsBuf)
        val len = 20 - start
        val sb = StringBuilder(len + len / 3 + 5)
        if (bps < 0L) {
            sb.append('\u2212')
        } else if (signed && bps > 0L) {
            sb.append('+')
        }
        appendGroupedDigits(sb, digitsBuf, start, len, sep)
        sb.append(" bps")
        return sb.toString()
    }

    /** Formats integer health-factor bps (`21400` -> `"2.14"`, `10000` -> `"1.00"`). */
    fun formatHealthFactorBps(hfBps: Int?): String {
        if (hfBps == null) return EM_DASH_UNPRICED
        val clamped = hfBps.coerceAtLeast(0)
        val whole = clamped / 10_000
        val hundredths = (clamped % 10_000) / 100
        val sb = StringBuilder(8)
        sb.append(whole)
        sb.append('.')
        sb.append(('0'.code + (hundredths / 10)).toChar())
        sb.append(('0'.code + (hundredths % 10)).toChar())
        return sb.toString()
    }

    /** Formats remaining seconds as tabular `MM:SS` (or `HH:MM:SS` when >= 1 hour). */
    fun formatCountdownSeconds(totalSeconds: Long): String {
        val clamped = totalSeconds.coerceAtLeast(0L)
        val hours = clamped / 3600L
        val minutes = ((clamped % 3600L) / 60L).toInt()
        val seconds = (clamped % 60L).toInt()
        if (hours == 0L) {
            val chars = CharArray(5)
            chars[0] = ('0'.code + (minutes / 10)).toChar()
            chars[1] = ('0'.code + (minutes % 10)).toChar()
            chars[2] = ':'
            chars[3] = ('0'.code + (seconds / 10)).toChar()
            chars[4] = ('0'.code + (seconds % 10)).toChar()
            return String(chars)
        }
        val sb = StringBuilder(12)
        if (hours < 10L) sb.append('0')
        sb.append(hours)
        sb.append(':')
        sb.append(('0'.code + (minutes / 10)).toChar())
        sb.append(('0'.code + (minutes % 10)).toChar())
        sb.append(':')
        sb.append(('0'.code + (seconds / 10)).toChar())
        sb.append(('0'.code + (seconds % 10)).toChar())
        return sb.toString()
    }

    /** Formats a block number pin with locale grouping (`54218400` -> `"#54,218,400"` or `"#54’218’400"`). */
    fun formatBlockNumber(blockNumber: Long, localeTag: String = "en-US"): String {
        val clamped = blockNumber.coerceAtLeast(0L)
        val sep = groupSeparatorForLocale(localeTag)
        val digitsBuf = CharArray(20)
        val start = writeAbsDigits(clamped, digitsBuf)
        val len = 20 - start
        val sb = StringBuilder(1 + len + len / 3)
        sb.append('#')
        appendGroupedDigits(sb, digitsBuf, start, len, sep)
        return sb.toString()
    }

    /** Extracts the canonical trailing 6-hex approval digest tail (lowercase, no `0x` prefix). */
    fun formatDigestFingerprint6(digestHex: String, usePrefix: Boolean = false): String {
        val clean = digestHex.trim().removePrefix("0x").removePrefix("0X").lowercase()
        if (clean.length <= 6) return clean
        return if (usePrefix) clean.take(6) else clean.takeLast(6)
    }

    /** Groups ASCII digit strings in 3-digit clusters from right to left. */
    fun groupDigits(digits: String, separator: Char): String {
        val len = digits.length
        if (len <= 3) return digits
        val out = CharArray(len + (len - 1) / 3)
        val firstLen = len % 3
        var src = 0
        var dst = 0
        if (firstLen > 0) {
            for (k in 0 until firstLen) {
                out[dst++] = digits[src++]
            }
            out[dst++] = separator
        }
        while (src < len) {
            out[dst++] = digits[src++]
            out[dst++] = digits[src++]
            out[dst++] = digits[src++]
            if (src < len) {
                out[dst++] = separator
            }
        }
        return String(out)
    }

    private fun writeAbsDigits(value: Long, buf: CharArray): Int {
        if (value == Long.MIN_VALUE) {
            MIN_LONG_DIGITS.copyInto(buf, destinationOffset = 1)
            return 1
        }
        var v = if (value < 0L) -value else value
        var pos = buf.size
        do {
            val q = v / 10L
            val r = (v - q * 10L).toInt()
            buf[--pos] = ('0'.code + r).toChar()
            v = q
        } while (v != 0L)
        return pos
    }

    private fun appendGroupedDigits(
        sb: StringBuilder,
        digits: CharArray,
        offset: Int,
        len: Int,
        separator: Char,
    ) {
        if (len <= 3) {
            sb.append(digits, offset, len)
            return
        }
        val firstLen = len % 3
        var pos = offset
        val end = offset + len
        if (firstLen > 0) {
            sb.append(digits, pos, firstLen)
            pos += firstLen
            sb.append(separator)
        }
        while (pos < end) {
            sb.append(digits, pos, 3)
            pos += 3
            if (pos < end) {
                sb.append(separator)
            }
        }
    }

    private fun scanNumberBodyEnd(text: String, start: Int, len: Int): Int {
        var p = start
        while (p < len) {
            val c = text[p]
            if (c.code < 0x80) {
                if ((c in '0'..'9') || c == ',' || c == '\'' || c == '.' || c == '_') {
                    p += 1
                } else {
                    break
                }
            } else if (c == '\u2019') {
                p += 1
            } else {
                val dLen = unicodeDigitCharCountAt(text, p, c, len)
                if (dLen > 0) {
                    p += dLen
                } else {
                    break
                }
            }
        }
        return p
    }

    private fun digitCharCountAt(text: String, pos: Int, len: Int): Int {
        if (pos >= len) return 0
        val c = text[pos]
        return if (c.code < 0x80) {
            if (c in '0'..'9') 1 else 0
        } else {
            unicodeDigitCharCountAt(text, pos, c, len)
        }
    }

    private fun unicodeDigitCharCountAt(text: String, pos: Int, firstChar: Char, len: Int): Int {
        if (Character.isHighSurrogate(firstChar)) {
            if (pos + 1 >= len) return 0
            val low = text[pos + 1]
            if (!Character.isLowSurrogate(low)) return 0
            val cp = Character.toCodePoint(firstChar, low)
            return if (Character.getType(cp) == Character.DECIMAL_DIGIT_NUMBER.toInt()) 2 else 0
        }
        return if (Character.getType(firstChar.code) == Character.DECIMAL_DIGIT_NUMBER.toInt()) 1 else 0
    }

    private fun isRegexWhitespace(c: Char): Boolean {
        if (c.code < 0x80) {
            return c == ' ' || (c in '\t'..'\r')
        }
        return c == '\u0085' ||
            c == '\u00A0' ||
            c == '\u1680' ||
            (c in '\u2000'..'\u200A') ||
            c == '\u2028' ||
            c == '\u2029' ||
            c == '\u202F' ||
            c == '\u205F' ||
            c == '\u3000'
    }

    private fun isAsciiWordChar(c: Char): Boolean =
        (c in 'a'..'z') || (c in 'A'..'Z') || (c in '0'..'9') || c == '_'

    private fun isUnicodeWordCodePoint(cp: Int): Boolean {
        val type = Character.getType(cp)
        return Character.isAlphabetic(cp) ||
            type == Character.NON_SPACING_MARK.toInt() ||
            type == Character.ENCLOSING_MARK.toInt() ||
            type == Character.COMBINING_SPACING_MARK.toInt() ||
            type == Character.DECIMAL_DIGIT_NUMBER.toInt() ||
            type == Character.CONNECTOR_PUNCTUATION.toInt() ||
            cp == 0x200C ||
            cp == 0x200D
    }

    private fun isRegexWordCharBefore(text: String, index: Int): Boolean {
        if (index <= 0) return false
        val prev = text[index - 1]
        if (prev.code < 0x80) return isAsciiWordChar(prev)
        val cp = if (Character.isLowSurrogate(prev) && index >= 2 && Character.isHighSurrogate(text[index - 2])) {
            Character.toCodePoint(text[index - 2], prev)
        } else {
            prev.code
        }
        return isUnicodeWordCodePoint(cp)
    }

    private fun isRegexWordCharAt(text: String, index: Int, len: Int): Boolean {
        if (index >= len) return false
        val c = text[index]
        if (c.code < 0x80) return isAsciiWordChar(c)
        val cp = if (Character.isHighSurrogate(c) && index + 1 < len && Character.isLowSurrogate(text[index + 1])) {
            Character.toCodePoint(c, text[index + 1])
        } else {
            c.code
        }
        return isUnicodeWordCodePoint(cp)
    }

    private fun isMagnitudeSuffix(c: Char): Boolean =
        c == 'k' || c == 'K' || c == 'm' || c == 'M' || c == 'b' || c == 'B'

    private fun matchTokenAt(text: String, pos: Int, len: Int, token: String): Int {
        val end = pos + token.length
        if (end > len) return -1
        if (!text.regionMatches(pos, token, 0, token.length)) return -1
        return if (!isRegexWordCharAt(text, end, len)) end else -1
    }

    private fun matchCurrencyTokenEnd(text: String, pos: Int, len: Int): Int = when (text[pos]) {
        'U' -> {
            val usdc = matchTokenAt(text, pos, len, "USDC")
            if (usdc >= 0) usdc else {
                val usdt = matchTokenAt(text, pos, len, "USDT")
                if (usdt >= 0) usdt else {
                    val usde = matchTokenAt(text, pos, len, "USDe")
                    if (usde >= 0) usde else matchTokenAt(text, pos, len, "USD")
                }
            }
        }
        'D' -> matchTokenAt(text, pos, len, "DAI")
        'E' -> {
            val eth = matchTokenAt(text, pos, len, "ETH")
            if (eth >= 0) eth else matchTokenAt(text, pos, len, "EUR")
        }
        'W' -> {
            val weth = matchTokenAt(text, pos, len, "WETH")
            if (weth >= 0) weth else matchTokenAt(text, pos, len, "WBTC")
        }
        's' -> {
            val stEth = matchTokenAt(text, pos, len, "stETH")
            if (stEth >= 0) stEth else matchTokenAt(text, pos, len, "sUSDe")
        }
        'w' -> matchTokenAt(text, pos, len, "wstETH")
        'c' -> matchTokenAt(text, pos, len, "cbBTC")
        'C' -> matchTokenAt(text, pos, len, "CHF")
        else -> -1
    }
}
