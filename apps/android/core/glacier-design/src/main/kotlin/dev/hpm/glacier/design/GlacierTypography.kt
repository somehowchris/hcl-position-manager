package dev.hpm.glacier.design

import androidx.compose.material3.Typography
import androidx.compose.runtime.Immutable
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp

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
        val verdict = TextStyle(
            fontFamily = fonts.displaySerif,
            fontWeight = FontWeight.Normal,
            fontSize = 42.sp,
            lineHeight = 46.sp,
            letterSpacing = if (isAccessibilityScale) 0.em else (-0.03).em,
        )
        val verdictCompact = TextStyle(
            fontFamily = fonts.displaySerif,
            fontWeight = FontWeight.Normal,
            fontSize = 34.sp,
            lineHeight = 40.sp,
            letterSpacing = if (isAccessibilityScale) 0.em else (-0.015).em,
        )
        val pageTitle = TextStyle(
            fontFamily = fonts.displaySerif,
            fontWeight = FontWeight.Normal,
            fontSize = 32.sp,
            lineHeight = 36.sp,
            letterSpacing = if (isAccessibilityScale) 0.em else (-0.025).em,
        )
        val figure = TextStyle(
            fontFamily = fonts.uiSans,
            fontWeight = FontWeight.Medium,
            fontSize = 28.sp,
            lineHeight = 34.sp,
            letterSpacing = (-0.02).em,
            fontFeatureSettings = UI_NUMERIC_FEATURES,
        )
        val title = TextStyle(
            fontFamily = fonts.uiSans,
            fontWeight = FontWeight.Medium,
            fontSize = 18.sp,
            lineHeight = 24.sp,
            letterSpacing = (-0.01).em,
            fontFeatureSettings = TABULAR_FEATURES,
        )
        val bodyLg = TextStyle(
            fontFamily = fonts.uiSans,
            fontWeight = FontWeight.Normal,
            fontSize = 16.sp,
            lineHeight = 24.sp,
            letterSpacing = 0.sp,
            fontFeatureSettings = TABULAR_FEATURES,
        )
        val body = TextStyle(
            fontFamily = fonts.uiSans,
            fontWeight = FontWeight.Normal,
            fontSize = 14.sp,
            lineHeight = 20.sp,
            letterSpacing = 0.sp,
            fontFeatureSettings = TABULAR_FEATURES,
        )
        val bodyMediumWeight = body.copy(fontWeight = FontWeight.Medium)
        val label = TextStyle(
            fontFamily = fonts.uiSans,
            fontWeight = FontWeight.Medium,
            fontSize = 12.sp,
            lineHeight = 16.sp,
            letterSpacing = 0.sp,
            fontFeatureSettings = TABULAR_FEATURES,
        )
        val code = TextStyle(
            fontFamily = fonts.technicalMono,
            fontWeight = FontWeight.Normal,
            fontSize = 13.sp,
            lineHeight = 20.sp,
            letterSpacing = 0.sp,
            fontFeatureSettings = TABULAR_FEATURES,
        )
        val hash = TextStyle(
            fontFamily = fonts.technicalMono,
            fontWeight = FontWeight.Normal,
            fontSize = 12.sp,
            lineHeight = 16.sp,
            letterSpacing = 0.sp,
            fontFeatureSettings = TABULAR_FEATURES,
        )
        val axisTick = TextStyle(
            fontFamily = fonts.technicalMono,
            fontWeight = FontWeight.Normal,
            fontSize = 11.sp,
            lineHeight = 14.sp,
            letterSpacing = 0.sp,
            fontFeatureSettings = TABULAR_FEATURES,
        )

        val material = Typography(
            displayLarge = verdict,
            displayMedium = pageTitle,
            displaySmall = pageTitle.copy(fontSize = 26.sp, lineHeight = 30.sp),
            headlineLarge = figure,
            headlineMedium = figure.copy(fontSize = 24.sp, lineHeight = 30.sp),
            headlineSmall = title.copy(fontSize = 20.sp, lineHeight = 26.sp),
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

        val sep = groupSeparatorForLocale(localeTag)
        val groupedWhole = groupDigits(wholeRaw, sep)
        val sign = when {
            isNegative -> UNICODE_MINUS
            explicitPlus && minorUnits > 0L -> "+"
            else -> ""
        }
        val prefix = if (partial) PARTIAL_PREFIX else ""
        val suffix = if (symbol.isNotBlank()) " $symbol" else ""
        val numberBody = if (fracPart.isEmpty()) groupedWhole else "$groupedWhole.$fracPart"
        return "$prefix$sign$numberBody$suffix"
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
        val absDigits = if (bps == Long.MIN_VALUE) "9223372036854775808" else kotlin.math.abs(bps).toString()
        val grouped = groupDigits(absDigits, sep)
        val sign = when {
            bps < 0L -> UNICODE_MINUS
            signed && bps > 0L -> "+"
            else -> ""
        }
        return "$sign$grouped bps"
    }

    /** Formats integer health-factor bps (`21400` -> `"2.14"`, `10000` -> `"1.00"`). */
    fun formatHealthFactorBps(hfBps: Int?): String {
        if (hfBps == null) return EM_DASH_UNPRICED
        val clamped = hfBps.coerceAtLeast(0)
        val whole = clamped / 10_000
        val hundredths = (clamped % 10_000) / 100
        return "$whole.${hundredths.toString().padStart(2, '0')}"
    }

    /** Formats remaining seconds as tabular `MM:SS` (or `HH:MM:SS` when >= 1 hour). */
    fun formatCountdownSeconds(totalSeconds: Long): String {
        val clamped = totalSeconds.coerceAtLeast(0L)
        val hours = clamped / 3600L
        val minutes = (clamped % 3600L) / 60L
        val seconds = clamped % 60L
        return if (hours > 0L) {
            "${hours.toString().padStart(2, '0')}:${minutes.toString().padStart(2, '0')}:${seconds.toString().padStart(2, '0')}"
        } else {
            "${minutes.toString().padStart(2, '0')}:${seconds.toString().padStart(2, '0')}"
        }
    }

    /** Formats a block number pin with locale grouping (`54218400` -> `"#54,218,400"` or `"#54’218’400"`). */
    fun formatBlockNumber(blockNumber: Long, localeTag: String = "en-US"): String {
        val sep = groupSeparatorForLocale(localeTag)
        return "#${groupDigits(blockNumber.coerceAtLeast(0L).toString(), sep)}"
    }

    /** Extracts the canonical trailing 6-hex approval digest tail (lowercase, no `0x` prefix). */
    fun formatDigestFingerprint6(digestHex: String, usePrefix: Boolean = false): String {
        val clean = digestHex.trim().removePrefix("0x").removePrefix("0X").lowercase()
        if (clean.length <= 6) return clean
        return if (usePrefix) clean.take(6) else clean.takeLast(6)
    }

    /** Groups ASCII digit strings in 3-digit clusters from right to left. */
    fun groupDigits(digits: String, separator: Char): String {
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
}
