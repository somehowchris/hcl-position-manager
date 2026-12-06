// GENERATED FILE - DO NOT EDIT BY HAND.
// Source: design-tokens/tokens.native.json (schema v1.0.0) <- apps/web/src/styles/tokens.css
// Source SHA-256: 86ca688623c85baa571d3b962faf149790658208ceb9ca22473ca58ea0cde298
// Generator: scripts/native-tokens/generate-native-tokens.py
// Spec: docs/specs/16-native-apple-glacier-design-system.md (SPEC-16)

package dev.hpm.glacier.tokens

import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.SpringSpec
import androidx.compose.animation.core.TweenSpec
import androidx.compose.animation.core.tween
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp

/** Provenance and invariant metadata for compiled Glacier Ledger native tokens. */
object GlacierTokenMetadata {
    const val SCHEMA_VERSION: String = "1.0.0"
    const val SOURCE_PALETTE: String = "apps/web/src/styles/tokens.css"
    const val SOURCE_SHA256: String = "86ca688623c85baa571d3b962faf149790658208ceb9ca22473ca58ea0cde298"
    const val IN_GAMUT_TOKEN_COUNT: Int = 66
    const val SEMANTIC_TOKEN_COUNT_PER_SCHEME: Int = 33
    const val ALLOW_LIST_COUNT: Int = 0
    const val MAX_GLOW_CLAIMANTS_PER_VIEWPORT: Int = 1
    const val SAFFRON_TTL_WARNING_THRESHOLD_S: Int = 20
    const val GARNET_TTL_EXPIRED_S: Int = 0
}

/** Verified Light scheme ARGB colors (33 canonical in-gamut tokens). */
object GlacierLightColors {
    val Canvas: Color = Color(0xFFF5EEE4L) // #f5eee4
    val Surface: Color = Color(0xFFFEFBF8L) // #fefbf8
    val Raised: Color = Color(0xFFFFFEFDL) // #fffefd
    val Well: Color = Color(0xFFEFE5DAL) // #efe5da
    val Ink: Color = Color(0xFF190F17L) // #190f17
    val Ink2: Color = Color(0xFF53464FL) // #53464f
    val Ink3: Color = Color(0xFF6B5E66L) // #6b5e66
    val LineHair: Color = Color(0xFFD7CDC5L) // #d7cdc5
    val LineControl: Color = Color(0xFF7F707AL) // #7f707a
    val Glacier: Color = Color(0xFF4A1D3EL) // #4a1d3e
    val GlacierField: Color = Color(0xFF211120L) // #211120
    val OnGlacier: Color = Color(0xFFFCF8F2L) // #fcf8f2
    val SignalCore: Color = Color(0xFF78CBE7L) // #78cbe7
    val SignalInk: Color = Color(0xFF0B5E92L) // #0b5e92
    val SignalWash: Color = Color(0xFFD5EEFCL) // #d5eefc
    val LagoonInk: Color = Color(0xFF0C6357L) // #0c6357
    val LagoonMark: Color = Color(0xFF15907DL) // #15907d
    val LagoonWash: Color = Color(0xFFD9F2ECL) // #d9f2ec
    val EmberInk: Color = Color(0xFF9F3211L) // #9f3211
    val EmberMark: Color = Color(0xFFD2502CL) // #d2502c
    val EmberWash: Color = Color(0xFFFEE6DEL) // #fee6de
    val SaffronInk: Color = Color(0xFF764E05L) // #764e05
    val SaffronMark: Color = Color(0xFFE6AF3BL) // #e6af3b
    val SaffronWash: Color = Color(0xFFFBEDCFL) // #fbedcf
    val GarnetInk: Color = Color(0xFF97073BL) // #97073b
    val GarnetMark: Color = Color(0xFFAD0445L) // #ad0445
    val GarnetWash: Color = Color(0xFFFCE3E5L) // #fce3e5
    val LilacInk: Color = Color(0xFF723D82L) // #723d82
    val LilacMark: Color = Color(0xFF9F64ACL) // #9f64ac
    val LilacWash: Color = Color(0xFFF4E7F7L) // #f4e7f7
    val SlateMark: Color = Color(0xFF75626FL) // #75626f
    val CvdGainMark: Color = Color(0xFF094B58L) // #094b58
    val CvdLossMark: Color = Color(0xFFC06A0EL) // #c06a0e
    val Action: Color = Glacier
    val OnAction: Color = OnGlacier
    val OnGlacierField: Color = OnGlacier
    val HclKeyword: Color = Color(0xFF4A1D3EL) // #4a1d3e
    val AccentSystem: Color = Glacier
    val FocusLineWash: Color = SignalWash
    val CtaFg: Color = OnGlacier
    val OnSignal: Color = Ink
    val RingHair: Color = Color(0x1A190F17L) // alpha 0.10
    val DotGridInk: Color = Color(0x164A1D3EL) // alpha 0.085
    val LaneTintA: Color = Color(0x0A4A1D3EL) // alpha 0.038
    val LaneTintB: Color = Color(0x0915907DL) // alpha 0.036
}

/** Verified Dark scheme ARGB colors (33 canonical in-gamut tokens). */
object GlacierDarkColors {
    val Canvas: Color = Color(0xFF150C13L) // #150c13
    val Surface: Color = Color(0xFF21151EL) // #21151e
    val Raised: Color = Color(0xFF2C1E29L) // #2c1e29
    val Well: Color = Color(0xFF0E060CL) // #0e060c
    val Ink: Color = Color(0xFFF7F2EBL) // #f7f2eb
    val Ink2: Color = Color(0xFFC6B7BCL) // #c6b7bc
    val Ink3: Color = Color(0xFF9E9096L) // #9e9096
    val LineHair: Color = Color(0xFF3A2D37L) // #3a2d37
    val LineControl: Color = Color(0xFF82717BL) // #82717b
    val Glacier: Color = Color(0xFFFA9073L) // #fa9073
    val GlacierField: Color = Color(0xFF381E31L) // #381e31
    val OnGlacier: Color = Color(0xFFFBF7F2L) // #fbf7f2
    val SignalCore: Color = Color(0xFF66DDFCL) // #66ddfc
    val SignalInk: Color = Color(0xFF71B4E2L) // #71b4e2
    val SignalWash: Color = Color(0xFF0C2F3BL) // #0c2f3b
    val LagoonInk: Color = Color(0xFF5FCDB0L) // #5fcdb0
    val LagoonMark: Color = Color(0xFF47BDA6L) // #47bda6
    val LagoonWash: Color = Color(0xFF0A2D29L) // #0a2d29
    val EmberInk: Color = Color(0xFFFEA684L) // #fea684
    val EmberMark: Color = Color(0xFFF28360L) // #f28360
    val EmberWash: Color = Color(0xFF3B1E16L) // #3b1e16
    val SaffronInk: Color = Color(0xFFF6CC70L) // #f6cc70
    val SaffronMark: Color = Color(0xFFF2BB4CL) // #f2bb4c
    val SaffronWash: Color = Color(0xFF31250EL) // #31250e
    val GarnetInk: Color = Color(0xFFFC8F9EL) // #fc8f9e
    val GarnetMark: Color = Color(0xFFE7436DL) // #e7436d
    val GarnetWash: Color = Color(0xFF43151DL) // #43151d
    val LilacInk: Color = Color(0xFFDAABE9L) // #daabe9
    val LilacMark: Color = Color(0xFFC68DD7L) // #c68dd7
    val LilacWash: Color = Color(0xFF311E37L) // #311e37
    val SlateMark: Color = Color(0xFF968390L) // #968390
    val CvdGainMark: Color = Color(0xFF229398L) // #229398
    val CvdLossMark: Color = Color(0xFFFEC778L) // #fec778
    val Action: Color = Ink
    val OnAction: Color = Canvas
    val OnGlacierField: Color = OnGlacier
    val HclKeyword: Color = Color(0xFFECCDE2L) // #eccde2
    val AccentSystem: Color = SignalInk
    val FocusLineWash: Color = SignalWash
    val CtaFg: Color = Canvas
    val OnSignal: Color = Well
    val RingHair: Color = Color(0x1FF7F2EBL) // alpha 0.12
    val DotGridInk: Color = Color(0x13F7F2EBL) // alpha 0.075
    val LaneTintA: Color = Color(0x0EFA9073L) // alpha 0.055
    val LaneTintB: Color = Color(0x0C47BDA6L) // alpha 0.048
}

/**
 * Resolved Glacier Ledger semantic color scheme for Jetpack Compose.
 * Garnet tokens (`garnetInk`, `garnetMark`, `garnetWash`) are restricted strictly to
 * HazardSlab (`blocks_approval == true`) and expired certificates - never generic M3 `error`.
 */
@Immutable
data class GlacierColorScheme(
    val canvas: Color,
    val surface: Color,
    val raised: Color,
    val well: Color,
    val ink: Color,
    val ink2: Color,
    val ink3: Color,
    val lineHair: Color,
    val lineControl: Color,
    val glacier: Color,
    val glacierField: Color,
    val onGlacier: Color,
    val signalCore: Color,
    val signalInk: Color,
    val signalWash: Color,
    val lagoonInk: Color,
    val lagoonMark: Color,
    val lagoonWash: Color,
    val emberInk: Color,
    val emberMark: Color,
    val emberWash: Color,
    val saffronInk: Color,
    val saffronMark: Color,
    val saffronWash: Color,
    val garnetInk: Color,
    val garnetMark: Color,
    val garnetWash: Color,
    val lilacInk: Color,
    val lilacMark: Color,
    val lilacWash: Color,
    val slateMark: Color,
    val cvdGainMark: Color,
    val cvdLossMark: Color,
    val action: Color,
    val onAction: Color,
    val onGlacierField: Color,
    val hclKeyword: Color,
    val accentSystem: Color,
    val focusLineWash: Color,
    val ctaFg: Color,
    val onSignal: Color,
    val ringHair: Color,
    val dotGridInk: Color,
    val laneTintA: Color,
    val laneTintB: Color,
    val ttlFillRest: Color,
    val ttlFillWarn: Color,
    val ttlFillExpired: Color,
    val cautionBorder: Color,
    val statusGlyphSize: Dp,
    val controlBorder: Dp,
    val forceCategoricalPatterns: Boolean,
    val isDark: Boolean,
    val isHighContrast: Boolean,
    val isCvdPlus: Boolean,
    val prefersOpaqueChrome: Boolean,
)

/** Resolves a [GlacierColorScheme] for Light/Dark, High Contrast, CVD+, and Reduce Transparency. */
fun resolveGlacierColorScheme(
    isDark: Boolean,
    isHighContrast: Boolean = false,
    isCvdPlus: Boolean = false,
    reduceTransparency: Boolean = false,
): GlacierColorScheme {
    val boostHair = isHighContrast || isCvdPlus
    val canvas = if (isDark) GlacierDarkColors.Canvas else GlacierLightColors.Canvas
    val surface = if (isDark) GlacierDarkColors.Surface else GlacierLightColors.Surface
    val raised = if (isDark) GlacierDarkColors.Raised else GlacierLightColors.Raised
    val well = if (isDark) GlacierDarkColors.Well else GlacierLightColors.Well
    val ink = if (isDark) GlacierDarkColors.Ink else GlacierLightColors.Ink
    val ink2 = if (isDark) GlacierDarkColors.Ink2 else GlacierLightColors.Ink2
    val ink3Base = if (isDark) GlacierDarkColors.Ink3 else GlacierLightColors.Ink3
    val lineHairBase = if (isDark) GlacierDarkColors.LineHair else GlacierLightColors.LineHair
    val lineControl = if (isDark) GlacierDarkColors.LineControl else GlacierLightColors.LineControl
    val glacier = if (isDark) GlacierDarkColors.Glacier else GlacierLightColors.Glacier
    val glacierField = if (isDark) GlacierDarkColors.GlacierField else GlacierLightColors.GlacierField
    val onGlacier = if (isDark) GlacierDarkColors.OnGlacier else GlacierLightColors.OnGlacier
    val signalCore = if (isDark) GlacierDarkColors.SignalCore else GlacierLightColors.SignalCore
    val signalInk = if (isDark) GlacierDarkColors.SignalInk else GlacierLightColors.SignalInk
    val signalWash = if (isDark) GlacierDarkColors.SignalWash else GlacierLightColors.SignalWash
    val lagoonInk = if (isDark) GlacierDarkColors.LagoonInk else GlacierLightColors.LagoonInk
    val lagoonMarkBase = if (isDark) GlacierDarkColors.LagoonMark else GlacierLightColors.LagoonMark
    val lagoonWash = if (isDark) GlacierDarkColors.LagoonWash else GlacierLightColors.LagoonWash
    val emberInk = if (isDark) GlacierDarkColors.EmberInk else GlacierLightColors.EmberInk
    val emberMarkBase = if (isDark) GlacierDarkColors.EmberMark else GlacierLightColors.EmberMark
    val emberWash = if (isDark) GlacierDarkColors.EmberWash else GlacierLightColors.EmberWash
    val saffronInk = if (isDark) GlacierDarkColors.SaffronInk else GlacierLightColors.SaffronInk
    val saffronMark = if (isDark) GlacierDarkColors.SaffronMark else GlacierLightColors.SaffronMark
    val saffronWash = if (isDark) GlacierDarkColors.SaffronWash else GlacierLightColors.SaffronWash
    val garnetInk = if (isDark) GlacierDarkColors.GarnetInk else GlacierLightColors.GarnetInk
    val garnetMark = if (isDark) GlacierDarkColors.GarnetMark else GlacierLightColors.GarnetMark
    val garnetWash = if (isDark) GlacierDarkColors.GarnetWash else GlacierLightColors.GarnetWash
    val lilacInk = if (isDark) GlacierDarkColors.LilacInk else GlacierLightColors.LilacInk
    val lilacMark = if (isDark) GlacierDarkColors.LilacMark else GlacierLightColors.LilacMark
    val lilacWash = if (isDark) GlacierDarkColors.LilacWash else GlacierLightColors.LilacWash
    val slateMark = if (isDark) GlacierDarkColors.SlateMark else GlacierLightColors.SlateMark
    val cvdGainMark = if (isDark) GlacierDarkColors.CvdGainMark else GlacierLightColors.CvdGainMark
    val cvdLossMark = if (isDark) GlacierDarkColors.CvdLossMark else GlacierLightColors.CvdLossMark
    val ringHairBase = if (isDark) GlacierDarkColors.RingHair else GlacierLightColors.RingHair
    return GlacierColorScheme(
        canvas = canvas,
        surface = surface,
        raised = raised,
        well = well,
        ink = ink,
        ink2 = ink2,
        ink3 = if (boostHair) ink2 else ink3Base,
        lineHair = if (boostHair) lineControl else lineHairBase,
        lineControl = lineControl,
        glacier = glacier,
        glacierField = glacierField,
        onGlacier = onGlacier,
        signalCore = signalCore,
        signalInk = signalInk,
        signalWash = signalWash,
        lagoonInk = lagoonInk,
        lagoonMark = if (isCvdPlus) cvdGainMark else lagoonMarkBase,
        lagoonWash = lagoonWash,
        emberInk = emberInk,
        emberMark = if (isCvdPlus) cvdLossMark else emberMarkBase,
        emberWash = emberWash,
        saffronInk = saffronInk,
        saffronMark = saffronMark,
        saffronWash = saffronWash,
        garnetInk = garnetInk,
        garnetMark = garnetMark,
        garnetWash = garnetWash,
        lilacInk = lilacInk,
        lilacMark = lilacMark,
        lilacWash = lilacWash,
        slateMark = slateMark,
        cvdGainMark = cvdGainMark,
        cvdLossMark = cvdLossMark,
        action = if (isDark) ink else glacier,
        onAction = if (isDark) canvas else onGlacier,
        onGlacierField = onGlacier,
        hclKeyword = if (isDark) GlacierDarkColors.HclKeyword else GlacierLightColors.HclKeyword,
        accentSystem = if (isDark) signalInk else glacier,
        focusLineWash = signalWash,
        ctaFg = if (isDark) canvas else onGlacier,
        onSignal = if (isDark) well else ink,
        ringHair = if (isHighContrast) lineControl else ringHairBase,
        dotGridInk = if (isDark) GlacierDarkColors.DotGridInk else GlacierLightColors.DotGridInk,
        laneTintA = if (isDark) GlacierDarkColors.LaneTintA else GlacierLightColors.LaneTintA,
        laneTintB = if (isDark) GlacierDarkColors.LaneTintB else GlacierLightColors.LaneTintB,
        ttlFillRest = if (isCvdPlus) ink else glacier,
        ttlFillWarn = if (isCvdPlus) ink else saffronMark,
        ttlFillExpired = garnetMark,
        cautionBorder = if (isCvdPlus) saffronInk else saffronMark,
        statusGlyphSize = if (isCvdPlus) 20.dp else 16.dp,
        controlBorder = if (isHighContrast) 1.5.dp else 1.dp,
        forceCategoricalPatterns = isCvdPlus,
        isDark = isDark,
        isHighContrast = isHighContrast,
        isCvdPlus = isCvdPlus,
        prefersOpaqueChrome = reduceTransparency || isHighContrast || isCvdPlus,
    )
}

val LightGlacierColorScheme: GlacierColorScheme = resolveGlacierColorScheme(isDark = false)
val DarkGlacierColorScheme: GlacierColorScheme = resolveGlacierColorScheme(isDark = true)
val LightHighContrastGlacierColorScheme: GlacierColorScheme = resolveGlacierColorScheme(isDark = false, isHighContrast = true)
val DarkHighContrastGlacierColorScheme: GlacierColorScheme = resolveGlacierColorScheme(isDark = true, isHighContrast = true)
val LightCvdPlusGlacierColorScheme: GlacierColorScheme = resolveGlacierColorScheme(isDark = false, isCvdPlus = true)
val DarkCvdPlusGlacierColorScheme: GlacierColorScheme = resolveGlacierColorScheme(isDark = true, isCvdPlus = true)
val LightHighContrastCvdPlusGlacierColorScheme: GlacierColorScheme = resolveGlacierColorScheme(isDark = false, isHighContrast = true, isCvdPlus = true)
val DarkHighContrastCvdPlusGlacierColorScheme: GlacierColorScheme = resolveGlacierColorScheme(isDark = true, isHighContrast = true, isCvdPlus = true)

/** CompositionLocal providing the active [GlacierColorScheme]. */
val LocalGlacierColors = staticCompositionLocalOf { LightGlacierColorScheme }

/** Day/night color pair ready for Jetpack Glance `ColorProvider(day = light, night = dark)`. */
@Immutable
data class GlacierGlanceColorPair(
    val light: Color,
    val dark: Color,
    val argbLight: Long,
    val argbDark: Long,
)

/** Complete Jetpack Glance Home Screen widget palette (zero `androidx.glance` compile coupling). */
@Immutable
data class GlacierGlancePalette(
    val canvas: GlacierGlanceColorPair,
    val surface: GlacierGlanceColorPair,
    val raised: GlacierGlanceColorPair,
    val well: GlacierGlanceColorPair,
    val ink: GlacierGlanceColorPair,
    val ink2: GlacierGlanceColorPair,
    val ink3: GlacierGlanceColorPair,
    val lineHair: GlacierGlanceColorPair,
    val lineControl: GlacierGlanceColorPair,
    val glacier: GlacierGlanceColorPair,
    val glacierField: GlacierGlanceColorPair,
    val onGlacier: GlacierGlanceColorPair,
    val signalCore: GlacierGlanceColorPair,
    val signalInk: GlacierGlanceColorPair,
    val signalWash: GlacierGlanceColorPair,
    val lagoonInk: GlacierGlanceColorPair,
    val lagoonMark: GlacierGlanceColorPair,
    val lagoonWash: GlacierGlanceColorPair,
    val emberInk: GlacierGlanceColorPair,
    val emberMark: GlacierGlanceColorPair,
    val emberWash: GlacierGlanceColorPair,
    val saffronInk: GlacierGlanceColorPair,
    val saffronMark: GlacierGlanceColorPair,
    val saffronWash: GlacierGlanceColorPair,
    val garnetInk: GlacierGlanceColorPair,
    val garnetMark: GlacierGlanceColorPair,
    val garnetWash: GlacierGlanceColorPair,
    val lilacInk: GlacierGlanceColorPair,
    val lilacMark: GlacierGlanceColorPair,
    val lilacWash: GlacierGlanceColorPair,
    val slateMark: GlacierGlanceColorPair,
    val cvdGainMark: GlacierGlanceColorPair,
    val cvdLossMark: GlacierGlanceColorPair,
    val action: GlacierGlanceColorPair,
    val onAction: GlacierGlanceColorPair,
    val onGlacierField: GlacierGlanceColorPair,
    val hclKeyword: GlacierGlanceColorPair,
    val accentSystem: GlacierGlanceColorPair,
    val focusLineWash: GlacierGlanceColorPair,
    val ctaFg: GlacierGlanceColorPair,
    val onSignal: GlacierGlanceColorPair,
    val ttlFillRest: GlacierGlanceColorPair,
    val ttlFillWarn: GlacierGlanceColorPair,
    val ttlFillExpired: GlacierGlanceColorPair,
    val cautionBorder: GlacierGlanceColorPair,
) {
    companion object {
        val Default: GlacierGlancePalette = forMode(isHighContrast = false, isCvdPlus = false)
        val HighContrast: GlacierGlancePalette = forMode(isHighContrast = true, isCvdPlus = false)
        val CvdPlus: GlacierGlancePalette = forMode(isHighContrast = false, isCvdPlus = true)

        fun forMode(
            isHighContrast: Boolean = false,
            isCvdPlus: Boolean = false,
        ): GlacierGlancePalette {
            val boostHair = isHighContrast || isCvdPlus
            val pCanvas = GlacierGlanceColorPair(GlacierLightColors.Canvas, GlacierDarkColors.Canvas, 0xFFF5EEE4L, 0xFF150C13L)
            val pSurface = GlacierGlanceColorPair(GlacierLightColors.Surface, GlacierDarkColors.Surface, 0xFFFEFBF8L, 0xFF21151EL)
            val pRaised = GlacierGlanceColorPair(GlacierLightColors.Raised, GlacierDarkColors.Raised, 0xFFFFFEFDL, 0xFF2C1E29L)
            val pWell = GlacierGlanceColorPair(GlacierLightColors.Well, GlacierDarkColors.Well, 0xFFEFE5DAL, 0xFF0E060CL)
            val pInk = GlacierGlanceColorPair(GlacierLightColors.Ink, GlacierDarkColors.Ink, 0xFF190F17L, 0xFFF7F2EBL)
            val pInk2 = GlacierGlanceColorPair(GlacierLightColors.Ink2, GlacierDarkColors.Ink2, 0xFF53464FL, 0xFFC6B7BCL)
            val pInk3 = GlacierGlanceColorPair(GlacierLightColors.Ink3, GlacierDarkColors.Ink3, 0xFF6B5E66L, 0xFF9E9096L)
            val pLineHair = GlacierGlanceColorPair(GlacierLightColors.LineHair, GlacierDarkColors.LineHair, 0xFFD7CDC5L, 0xFF3A2D37L)
            val pLineControl = GlacierGlanceColorPair(GlacierLightColors.LineControl, GlacierDarkColors.LineControl, 0xFF7F707AL, 0xFF82717BL)
            val pGlacier = GlacierGlanceColorPair(GlacierLightColors.Glacier, GlacierDarkColors.Glacier, 0xFF4A1D3EL, 0xFFFA9073L)
            val pGlacierField = GlacierGlanceColorPair(GlacierLightColors.GlacierField, GlacierDarkColors.GlacierField, 0xFF211120L, 0xFF381E31L)
            val pOnGlacier = GlacierGlanceColorPair(GlacierLightColors.OnGlacier, GlacierDarkColors.OnGlacier, 0xFFFCF8F2L, 0xFFFBF7F2L)
            val pSignalCore = GlacierGlanceColorPair(GlacierLightColors.SignalCore, GlacierDarkColors.SignalCore, 0xFF78CBE7L, 0xFF66DDFCL)
            val pSignalInk = GlacierGlanceColorPair(GlacierLightColors.SignalInk, GlacierDarkColors.SignalInk, 0xFF0B5E92L, 0xFF71B4E2L)
            val pSignalWash = GlacierGlanceColorPair(GlacierLightColors.SignalWash, GlacierDarkColors.SignalWash, 0xFFD5EEFCL, 0xFF0C2F3BL)
            val pLagoonInk = GlacierGlanceColorPair(GlacierLightColors.LagoonInk, GlacierDarkColors.LagoonInk, 0xFF0C6357L, 0xFF5FCDB0L)
            val pLagoonMark = GlacierGlanceColorPair(GlacierLightColors.LagoonMark, GlacierDarkColors.LagoonMark, 0xFF15907DL, 0xFF47BDA6L)
            val pLagoonWash = GlacierGlanceColorPair(GlacierLightColors.LagoonWash, GlacierDarkColors.LagoonWash, 0xFFD9F2ECL, 0xFF0A2D29L)
            val pEmberInk = GlacierGlanceColorPair(GlacierLightColors.EmberInk, GlacierDarkColors.EmberInk, 0xFF9F3211L, 0xFFFEA684L)
            val pEmberMark = GlacierGlanceColorPair(GlacierLightColors.EmberMark, GlacierDarkColors.EmberMark, 0xFFD2502CL, 0xFFF28360L)
            val pEmberWash = GlacierGlanceColorPair(GlacierLightColors.EmberWash, GlacierDarkColors.EmberWash, 0xFFFEE6DEL, 0xFF3B1E16L)
            val pSaffronInk = GlacierGlanceColorPair(GlacierLightColors.SaffronInk, GlacierDarkColors.SaffronInk, 0xFF764E05L, 0xFFF6CC70L)
            val pSaffronMark = GlacierGlanceColorPair(GlacierLightColors.SaffronMark, GlacierDarkColors.SaffronMark, 0xFFE6AF3BL, 0xFFF2BB4CL)
            val pSaffronWash = GlacierGlanceColorPair(GlacierLightColors.SaffronWash, GlacierDarkColors.SaffronWash, 0xFFFBEDCFL, 0xFF31250EL)
            val pGarnetInk = GlacierGlanceColorPair(GlacierLightColors.GarnetInk, GlacierDarkColors.GarnetInk, 0xFF97073BL, 0xFFFC8F9EL)
            val pGarnetMark = GlacierGlanceColorPair(GlacierLightColors.GarnetMark, GlacierDarkColors.GarnetMark, 0xFFAD0445L, 0xFFE7436DL)
            val pGarnetWash = GlacierGlanceColorPair(GlacierLightColors.GarnetWash, GlacierDarkColors.GarnetWash, 0xFFFCE3E5L, 0xFF43151DL)
            val pLilacInk = GlacierGlanceColorPair(GlacierLightColors.LilacInk, GlacierDarkColors.LilacInk, 0xFF723D82L, 0xFFDAABE9L)
            val pLilacMark = GlacierGlanceColorPair(GlacierLightColors.LilacMark, GlacierDarkColors.LilacMark, 0xFF9F64ACL, 0xFFC68DD7L)
            val pLilacWash = GlacierGlanceColorPair(GlacierLightColors.LilacWash, GlacierDarkColors.LilacWash, 0xFFF4E7F7L, 0xFF311E37L)
            val pSlateMark = GlacierGlanceColorPair(GlacierLightColors.SlateMark, GlacierDarkColors.SlateMark, 0xFF75626FL, 0xFF968390L)
            val pCvdGainMark = GlacierGlanceColorPair(GlacierLightColors.CvdGainMark, GlacierDarkColors.CvdGainMark, 0xFF094B58L, 0xFF229398L)
            val pCvdLossMark = GlacierGlanceColorPair(GlacierLightColors.CvdLossMark, GlacierDarkColors.CvdLossMark, 0xFFC06A0EL, 0xFFFEC778L)
            return GlacierGlancePalette(
                canvas = pCanvas,
                surface = pSurface,
                raised = pRaised,
                well = pWell,
                ink = pInk,
                ink2 = pInk2,
                ink3 = if (boostHair) pInk2 else pInk3,
                lineHair = if (boostHair) pLineControl else pLineHair,
                lineControl = pLineControl,
                glacier = pGlacier,
                glacierField = pGlacierField,
                onGlacier = pOnGlacier,
                signalCore = pSignalCore,
                signalInk = pSignalInk,
                signalWash = pSignalWash,
                lagoonInk = pLagoonInk,
                lagoonMark = if (isCvdPlus) pCvdGainMark else pLagoonMark,
                lagoonWash = pLagoonWash,
                emberInk = pEmberInk,
                emberMark = if (isCvdPlus) pCvdLossMark else pEmberMark,
                emberWash = pEmberWash,
                saffronInk = pSaffronInk,
                saffronMark = pSaffronMark,
                saffronWash = pSaffronWash,
                garnetInk = pGarnetInk,
                garnetMark = pGarnetMark,
                garnetWash = pGarnetWash,
                lilacInk = pLilacInk,
                lilacMark = pLilacMark,
                lilacWash = pLilacWash,
                slateMark = pSlateMark,
                cvdGainMark = pCvdGainMark,
                cvdLossMark = pCvdLossMark,
                action = GlacierGlanceColorPair(GlacierLightColors.Glacier, GlacierDarkColors.Ink, 0xFF4A1D3EL, 0xFFF7F2EBL),
                onAction = GlacierGlanceColorPair(GlacierLightColors.OnGlacier, GlacierDarkColors.Canvas, 0xFFFCF8F2L, 0xFF150C13L),
                onGlacierField = GlacierGlanceColorPair(GlacierLightColors.OnGlacier, GlacierDarkColors.OnGlacier, 0xFFFCF8F2L, 0xFFFBF7F2L),
                hclKeyword = GlacierGlanceColorPair(GlacierLightColors.HclKeyword, GlacierDarkColors.HclKeyword, 0xFF4A1D3EL, 0xFFECCDE2L),
                accentSystem = GlacierGlanceColorPair(GlacierLightColors.Glacier, GlacierDarkColors.SignalInk, 0xFF4A1D3EL, 0xFF71B4E2L),
                focusLineWash = GlacierGlanceColorPair(GlacierLightColors.SignalWash, GlacierDarkColors.SignalWash, 0xFFD5EEFCL, 0xFF0C2F3BL),
                ctaFg = GlacierGlanceColorPair(GlacierLightColors.OnGlacier, GlacierDarkColors.Canvas, 0xFFFCF8F2L, 0xFF150C13L),
                onSignal = GlacierGlanceColorPair(GlacierLightColors.Ink, GlacierDarkColors.Well, 0xFF190F17L, 0xFF0E060CL),
                ttlFillRest = if (isCvdPlus) pInk else pGlacier,
                ttlFillWarn = if (isCvdPlus) pInk else pSaffronMark,
                ttlFillExpired = pGarnetMark,
                cautionBorder = if (isCvdPlus) pSaffronInk else pSaffronMark,
            )
        }
    }
}

/** Physics spring specification (`SPEC-16` section 6.1). */
@Immutable
data class GlacierSpringConfig(
    val durationSeconds: Float,
    val bounce: Float,
    val response: Float,
    val dampingRatio: Float,
    val mass: Float,
    val stiffness: Float,
    val damping: Float,
    val isRationed: Boolean,
) {
    fun <T> toSpringSpec(visibilityThreshold: T? = null): SpringSpec<T> =
        SpringSpec(dampingRatio = dampingRatio, stiffness = stiffness, visibilityThreshold = visibilityThreshold)
}

/** Canonical Glacier Ledger motion vocabulary (`SPEC-16` section 6.1). */
object GlacierMotion {
    val Snappy: GlacierSpringConfig = GlacierSpringConfig(durationSeconds = 0.24f, bounce = 0.05f, response = 0.24f, dampingRatio = 0.95f, mass = 1.0f, stiffness = 685.4f, damping = 49.7f, isRationed = false)
    val Smooth: GlacierSpringConfig = GlacierSpringConfig(durationSeconds = 0.36f, bounce = 0.00f, response = 0.36f, dampingRatio = 1.00f, mass = 1.0f, stiffness = 304.6f, damping = 34.9f, isRationed = false)
    val Bouncy: GlacierSpringConfig = GlacierSpringConfig(durationSeconds = 0.42f, bounce = 0.22f, response = 0.42f, dampingRatio = 0.78f, mass = 1.0f, stiffness = 223.8f, damping = 23.3f, isRationed = true)
    const val SEAL_DRAW_MS: Int = 480
    const val SEAL_SETTLE_DELAY_MS: Int = 1400
    const val SEAL_SETTLE_FADE_MS: Int = 640
    const val REDUCED_MOTION_FADE_MS: Int = 120
    const val QUICK_MS: Int = 120
    const val BASE_MS: Int = 200
    const val SHIMMER_DELAY_MS: Int = 250
    const val LATCH_SEAL_DRAW_MS: Int = 340
    const val HOLD_TO_ARM_MS: Int = 720
    const val STILL_WATER_SETTLE_MS: Int = 800
    const val STILL_WATER_IDLE_FADE_MS: Int = 20000
    const val NUMERIC_ROLL_MIN_INTERVAL_MS: Int = 1000
    const val HAPTIC_TICK_MIN_INTERVAL_MS: Int = 45
    const val LIVE_CELL_FLASH_MS: Int = 600
    const val LIVE_CELL_FLASH_COOLDOWN_MS: Int = 10000
    const val MARCH_CYCLE_MS: Int = 1200
    const val FRAME_BUDGET_120HZ_MS: Float = 8.33f
    const val FRAME_BUDGET_60HZ_MS: Float = 16.67f
    val SealEnterEasing: CubicBezierEasing = CubicBezierEasing(0.22f, 1.00f, 0.36f, 1.00f)
    val SealExitEasing: CubicBezierEasing = CubicBezierEasing(0.55f, 0.00f, 1.00f, 0.45f)
    val MoveEasing: CubicBezierEasing = CubicBezierEasing(0.65f, 0.00f, 0.35f, 1.00f)

    fun <T> reducedFadeSpec(): TweenSpec<T> = tween(durationMillis = REDUCED_MOTION_FADE_MS)
}

/** Semantic haptic vocabulary (`SPEC-16` section 6.3). */
enum class GlacierHaptic(val tokenId: String) {
    Tick("tick"),
    Confirm("confirm"),
    ApprovalSealed("approval_sealed"),
    SentinelWarning("sentinel_warning"),
    UrgentThreat("urgent_threat"),
    SettlementComplete("settlement_complete"),
}

/** Three-voice Glacier Ledger typography scale for Android Compose (`SPEC-16` section 4.2). */
@Immutable
data class GlacierTextStyles(
    val brand: TextStyle,
    val verdict: TextStyle,
    val pageTitle: TextStyle,
    val figure: TextStyle,
    val title: TextStyle,
    val bodyLg: TextStyle,
    val body: TextStyle,
    val label: TextStyle,
    val code: TextStyle,
    val hash: TextStyle,
    val axisTick: TextStyle,
)

object GlacierTypography {
    const val DISPLAY_FAMILY_NAME: String = "Instrument Serif"
    const val SANS_FAMILY_NAME: String = "Geist Sans"
    const val MONO_FAMILY_NAME: String = "Geist Mono"
    const val NUMERIC_FONT_FEATURES: String = "tnum, lnum"
    const val EDITORIAL_FONT_FEATURES: String = "cv02, cv03, cv04, cv11"
    const val MAX_PROSE_MEASURE_CH: Int = 68

    fun buildTextStyles(
        displayFamily: FontFamily = FontFamily.Serif,
        sansFamily: FontFamily = FontFamily.SansSerif,
        monoFamily: FontFamily = FontFamily.Monospace,
    ): GlacierTextStyles = GlacierTextStyles(
        brand = TextStyle(fontFamily = displayFamily, fontWeight = FontWeight.Normal, fontSize = 24.sp, lineHeight = 24.sp, letterSpacing = -0.02.em, fontFeatureSettings = null),
        verdict = TextStyle(fontFamily = displayFamily, fontWeight = FontWeight.Normal, fontSize = 40.sp, lineHeight = 44.sp, letterSpacing = -0.03.em, fontFeatureSettings = null),
        pageTitle = TextStyle(fontFamily = displayFamily, fontWeight = FontWeight.Normal, fontSize = 32.sp, lineHeight = 36.sp, letterSpacing = -0.025.em, fontFeatureSettings = null),
        figure = TextStyle(fontFamily = sansFamily, fontWeight = FontWeight.Medium, fontSize = 28.sp, lineHeight = 34.sp, letterSpacing = -0.02.em, fontFeatureSettings = "tnum, lnum"),
        title = TextStyle(fontFamily = sansFamily, fontWeight = FontWeight.Medium, fontSize = 18.sp, lineHeight = 24.sp, letterSpacing = -0.01.em, fontFeatureSettings = null),
        bodyLg = TextStyle(fontFamily = sansFamily, fontWeight = FontWeight.Normal, fontSize = 16.sp, lineHeight = 24.sp, letterSpacing = 0.em, fontFeatureSettings = null),
        body = TextStyle(fontFamily = sansFamily, fontWeight = FontWeight.Normal, fontSize = 14.sp, lineHeight = 20.sp, letterSpacing = 0.em, fontFeatureSettings = null),
        label = TextStyle(fontFamily = sansFamily, fontWeight = FontWeight.Medium, fontSize = 12.sp, lineHeight = 16.sp, letterSpacing = 0.em, fontFeatureSettings = null),
        code = TextStyle(fontFamily = monoFamily, fontWeight = FontWeight.Normal, fontSize = 13.sp, lineHeight = 20.sp, letterSpacing = 0.em, fontFeatureSettings = "tnum, lnum"),
        hash = TextStyle(fontFamily = monoFamily, fontWeight = FontWeight.Normal, fontSize = 12.sp, lineHeight = 16.sp, letterSpacing = 0.em, fontFeatureSettings = "tnum, lnum"),
        axisTick = TextStyle(fontFamily = monoFamily, fontWeight = FontWeight.Normal, fontSize = 11.sp, lineHeight = 14.sp, letterSpacing = 0.em, fontFeatureSettings = "tnum, lnum"),
    )

    val Default: GlacierTextStyles = buildTextStyles()
}

/** Two-Layer material boundary constants (`SPEC-16` section 3). */
object GlacierMaterials {
    const val EDITORIAL_DATA_OPACITY: Float = 1.0f
    const val BLUR_PERMITTED_ON_DATA: Boolean = false
    val OpaqueCollapseBorder: Dp = 1.5.dp
    val FocusRingWidth: Dp = 2.dp
    val FocusRingOffset: Dp = 3.dp
}

/** Spacing ladder (`dp`). */
object GlacierSpacing {
    val Unit: Dp = 4.dp
    val Xs: Dp = 8.dp
    val Sm: Dp = 12.dp
    val Md: Dp = 16.dp
    val Lg: Dp = 24.dp
    val Xl: Dp = 32.dp
    val Section: Dp = 40.dp
    val SectionLg: Dp = 48.dp
    val HazardBand: Dp = 6.dp
    val TtlTrackHeight: Dp = 6.dp
    val MobileExportBarMin: Dp = 56.dp
}

/** Corner radius ladder (`dp`). */
object GlacierRadius {
    val Sheet: Dp = 0.dp
    val Chip: Dp = 4.dp
    val Badge: Dp = 6.dp
    val Input: Dp = 8.dp
    val WebCard: Dp = 10.dp
    val Card: Dp = 12.dp
    val WatchCard: Dp = 14.dp
    val Panel: Dp = 16.dp
    val Pill: Dp = 9999.dp
}

/** Platform touch-target floors (`SPEC-16` section 7.2). */
object GlacierTouchTargets {
    const val IOS_MIN_PT: Float = 44f
    const val WATCHOS_MIN_PT: Float = 44f
    val AndroidMin: Dp = 48.dp
    val PrimaryCta: Dp = 48.dp
    const val DESKTOP_MIN_PX: Float = 24f
}

/** Single-Glow Arbitration priority (`SPEC-16` section 3.3). */
enum class GlacierGlowClaimant(val priorityRank: Int) {
    ArmedSign(0),
    LiveNode(1),
    NowMarker(2),
    ActiveSelection(3),
}

/** All 16 canonical `hpm.status.*` icons plus `hpm.brand.alpine-peak` (`SPEC-16` section 5.1). */
enum class GlacierSymbol(
    val symbolId: String,
    val stateKey: String,
    val semanticColorToken: String,
    val strokeWidthDp: Float,
    val isAuthorityRestrictedGarnet: Boolean,
) {
    NotStarted("hpm.status.not-started", "not-started", "ink-3", 1.5f, false),
    Simulated("hpm.status.simulated", "simulated", "ink-2", 1.5f, false),
    Queued("hpm.status.queued", "queued", "ink-2", 1.5f, false),
    Live("hpm.status.live", "live", "signal-ink", 1.5f, false),
    AwaitingApproval("hpm.status.awaiting-approval", "awaiting-approval", "signal-ink", 1.5f, false),
    Succeeded("hpm.status.succeeded", "succeeded", "lagoon-ink", 1.5f, false),
    FinalSealed("hpm.status.final-sealed", "final-sealed", "lagoon-ink", 1.5f, false),
    Caution("hpm.status.caution", "caution", "saffron-ink", 1.5f, false),
    Failed("hpm.status.failed", "failed", "ember-ink", 1.5f, false),
    Critical("hpm.status.critical", "critical", "garnet-ink", 1.6f, true),
    Incomplete("hpm.status.incomplete", "incomplete", "ink-3", 1.5f, false),
    Skipped("hpm.status.skipped", "skipped", "ink-3", 1.5f, false),
    BridgePending("hpm.status.bridge-pending", "bridge-pending", "ink-2", 1.5f, false),
    BridgeAttested("hpm.status.bridge-attested", "bridge-attested", "signal-ink", 1.5f, false),
    BridgeFinalized("hpm.status.bridge-finalized", "bridge-finalized", "lagoon-ink", 1.5f, false),
    AtomicBundle("hpm.status.atomic-bundle", "atomic-bundle", "ink-2", 1.4f, false),
    AlpinePeak("hpm.brand.alpine-peak", "alpine-peak", "glacier", 1.5f, false),
    ;

    companion object {
        val statusEntries: List<GlacierSymbol> = entries.filter { it != AlpinePeak }
    }
}
