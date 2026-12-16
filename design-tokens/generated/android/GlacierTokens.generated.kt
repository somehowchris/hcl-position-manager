// GENERATED FILE - DO NOT EDIT BY HAND.
// Source: design-tokens/tokens.native.json (schema v1.0.0) <- apps/web/src/styles/tokens.css
// Source SHA-256: 8abae08a71358b8aaee5a2bbb9ddbb3ba710f008824919ba8772433626c0c11b
// Generator: scripts/native-tokens/generate-native-tokens.py
// Palette and type scale: SPEC-10. Platform metadata: SPEC-16.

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
    const val SOURCE_SHA256: String = "8abae08a71358b8aaee5a2bbb9ddbb3ba710f008824919ba8772433626c0c11b"
    const val IN_GAMUT_TOKEN_COUNT: Int = 190
    const val SEMANTIC_TOKEN_COUNT_PER_SCHEME: Int = 95
    const val ALLOW_LIST_COUNT: Int = 0
    const val MAX_GLOW_CLAIMANTS_PER_VIEWPORT: Int = 1
    const val SAFFRON_TTL_WARNING_THRESHOLD_S: Int = 20
    const val GARNET_TTL_EXPIRED_S: Int = 0
}

/** Verified Light scheme ARGB colors (95 canonical in-gamut tokens). */
object GlacierLightColors {
    val Canvas: Color = Color(0xFFF7F0E2L) // #f7f0e2
    val Surface: Color = Color(0xFFFFFFFFL) // #ffffff
    val Raised: Color = Color(0xFFFFFFFFL) // #ffffff
    val Well: Color = Color(0xFFF0E6D5L) // #f0e6d5
    val Ink: Color = Color(0xFF090F17L) // #090f17
    val Ink2: Color = Color(0xFF3D4550L) // #3d4550
    val Ink3: Color = Color(0xFF585F69L) // #585f69
    val LineHair: Color = Color(0xFFD5CEC2L) // #d5cec2
    val LineControl: Color = Color(0xFF69727DL) // #69727d
    val Glacier: Color = Color(0xFF133596L) // #133596
    val GlacierField: Color = Color(0xFF133596L) // #133596
    val OnGlacier: Color = Color(0xFFFFFFFFL) // #ffffff
    val SignalCore: Color = Color(0xFF45D5F3L) // #45d5f3
    val SignalInk: Color = Color(0xFF066D82L) // #066d82
    val SignalWash: Color = Color(0xFFD3EFFAL) // #d3effa
    val LagoonInk: Color = Color(0xFF0E4725L) // #0e4725
    val LagoonMark: Color = Color(0xFF038D68L) // #038d68
    val LagoonWash: Color = Color(0xFFE0F6E7L) // #e0f6e7
    val EmberInk: Color = Color(0xFF843003L) // #843003
    val EmberMark: Color = Color(0xFFC7521AL) // #c7521a
    val EmberWash: Color = Color(0xFFFDE9DFL) // #fde9df
    val SaffronInk: Color = Color(0xFF614702L) // #614702
    val SaffronMark: Color = Color(0xFFEDB529L) // #edb529
    val SaffronWash: Color = Color(0xFFFDF1CCL) // #fdf1cc
    val GarnetInk: Color = Color(0xFF59031CL) // #59031c
    val GarnetMark: Color = Color(0xFF5D021EL) // #5d021e
    val GarnetWash: Color = Color(0xFFFEE5E7L) // #fee5e7
    val LilacInk: Color = Color(0xFF63347DL) // #63347d
    val LilacMark: Color = Color(0xFF8A55ABL) // #8a55ab
    val LilacWash: Color = Color(0xFFF2E8F9L) // #f2e8f9
    val SlateMark: Color = Color(0xFF646F7CL) // #646f7c
    val CvdGainMark: Color = Color(0xFF05373CL) // #05373c
    val CvdLossMark: Color = Color(0xFFBA691AL) // #ba691a
    val Hairline: Color = Color(0xFFD5CEC2L) // #d5cec2
    val Brand: Color = Color(0xFF133596L) // #133596
    val Field: Color = Color(0xFF133596L) // #133596
    val FieldInk: Color = Color(0xFFFFFFFFL) // #ffffff
    val FieldDim: Color = Color(0xFFCCDEFAL) // #ccdefa
    val FieldStroke: Color = Color(0xFF91B1E3L) // #91b1e3
    val ArtSand: Color = Color(0xFFEBDEC7L) // #ebdec7
    val Action: Color = Color(0xFF02105EL) // #02105e
    val OnAction: Color = Color(0xFFFFFFFFL) // #ffffff
    val OnGlacierField: Color = Color(0xFFFFFFFFL) // #ffffff
    val HclKeyword: Color = Color(0xFF133596L) // #133596
    val AccentSystem: Color = Color(0xFF133596L) // #133596
    val FocusLineWash: Color = Color(0xFFD3EFFAL) // #d3effa
    val CtaBg: Color = Color(0xFF02105EL) // #02105e
    val CtaFg: Color = Color(0xFFFFFFFFL) // #ffffff
    val OnSignal: Color = Color(0xFF090F17L) // #090f17
    val RingHair: Color = Color(0xFFD5CEC2L) // #d5cec2
    val GainMark: Color = Color(0xFF038D68L) // #038d68
    val LossMark: Color = Color(0xFFC7521AL) // #c7521a
    val TtlNominal: Color = Color(0xFF133596L) // #133596
    val TtlWarning: Color = Color(0xFFEDB529L) // #edb529
    val Paper: Color = Color(0xFFF7F0E2L) // #f7f0e2
    val Sheet: Color = Color(0xFFFFFFFFL) // #ffffff
    val Rule: Color = Color(0xFFD5CEC2L) // #d5cec2
    val SelectionBg: Color = Color(0xFFD3EFFAL) // #d3effa
    val FieldInk2: Color = Color(0xFFCCDEFAL) // #ccdefa
    val FieldInk3: Color = Color(0xFFCCDEFAL) // #ccdefa
    val FieldRule: Color = Color(0xFF91B1E3L) // #91b1e3
    val FieldWash: Color = Color(0xFF133596L) // #133596
    val FieldWarn: Color = Color(0xFFFFFFFFL) // #ffffff
    val ToneCobaltBg: Color = Color(0xFFE3ECFEL) // #e3ecfe
    val ToneCobaltBorder: Color = Color(0xFF133596L) // #133596
    val ToneCobaltFg: Color = Color(0xFF133596L) // #133596
    val ToneCobaltSolid: Color = Color(0xFF133596L) // #133596
    val ToneSignalBg: Color = Color(0xFFD3EFFAL) // #d3effa
    val ToneSignalBorder: Color = Color(0xFF066D82L) // #066d82
    val ToneSignalFg: Color = Color(0xFF066D82L) // #066d82
    val ToneSignalSolid: Color = Color(0xFF45D5F3L) // #45d5f3
    val ToneLagoonBg: Color = Color(0xFFE0F6E7L) // #e0f6e7
    val ToneLagoonBorder: Color = Color(0xFF038D68L) // #038d68
    val ToneLagoonFg: Color = Color(0xFF0E4725L) // #0e4725
    val ToneLagoonSolid: Color = Color(0xFF038D68L) // #038d68
    val ToneSaffronBg: Color = Color(0xFFFDF1CCL) // #fdf1cc
    val ToneSaffronBorder: Color = Color(0xFF614702L) // #614702
    val ToneSaffronFg: Color = Color(0xFF614702L) // #614702
    val ToneSaffronSolid: Color = Color(0xFFEDB529L) // #edb529
    val ToneEmberBg: Color = Color(0xFFFDE9DFL) // #fde9df
    val ToneEmberBorder: Color = Color(0xFFC7521AL) // #c7521a
    val ToneEmberFg: Color = Color(0xFF843003L) // #843003
    val ToneEmberSolid: Color = Color(0xFFC7521AL) // #c7521a
    val ToneGarnetBg: Color = Color(0xFFFEE5E7L) // #fee5e7
    val ToneGarnetBorder: Color = Color(0xFF59031CL) // #59031c
    val ToneGarnetFg: Color = Color(0xFF59031CL) // #59031c
    val ToneGarnetSolid: Color = Color(0xFF5D021EL) // #5d021e
    val ToneSlateBg: Color = Color(0xFFE8EDF3L) // #e8edf3
    val ToneSlateBorder: Color = Color(0xFF646F7CL) // #646f7c
    val ToneSlateFg: Color = Color(0xFF3D4550L) // #3d4550
    val ToneSlateSolid: Color = Color(0xFF646F7CL) // #646f7c
    val ToneLilacBg: Color = Color(0xFFF2E8F9L) // #f2e8f9
    val ToneLilacBorder: Color = Color(0xFF8A55ABL) // #8a55ab
    val ToneLilacFg: Color = Color(0xFF63347DL) // #63347d
    val ToneLilacSolid: Color = Color(0xFF8A55ABL) // #8a55ab
    val DotGridInk: Color = Color(0x16133596L) // alpha 0.085
    val LaneTintA: Color = Color(0x0A133596L) // alpha 0.038
    val LaneTintB: Color = Color(0x09038D68L) // alpha 0.036
}

/** Verified Dark scheme ARGB colors (95 canonical in-gamut tokens). */
object GlacierDarkColors {
    val Canvas: Color = Color(0xFF0A0F16L) // #0a0f16
    val Surface: Color = Color(0xFF121720L) // #121720
    val Raised: Color = Color(0xFF191F29L) // #191f29
    val Well: Color = Color(0xFF05080EL) // #05080e
    val Ink: Color = Color(0xFFFDF9F2L) // #fdf9f2
    val Ink2: Color = Color(0xFFB8C1CAL) // #b8c1ca
    val Ink3: Color = Color(0xFF8E98A1L) // #8e98a1
    val LineHair: Color = Color(0xFF2E353FL) // #2e353f
    val LineControl: Color = Color(0xFF6F7782L) // #6f7782
    val Glacier: Color = Color(0xFF8EB1FEL) // #8eb1fe
    val GlacierField: Color = Color(0xFF133596L) // #133596
    val OnGlacier: Color = Color(0xFFFFFFFFL) // #ffffff
    val SignalCore: Color = Color(0xFF27E3DEL) // #27e3de
    val SignalInk: Color = Color(0xFF149EB8L) // #149eb8
    val SignalWash: Color = Color(0xFF0B2C36L) // #0b2c36
    val LagoonInk: Color = Color(0xFF92D48BL) // #92d48b
    val LagoonMark: Color = Color(0xFF259375L) // #259375
    val LagoonWash: Color = Color(0xFF14291CL) // #14291c
    val EmberInk: Color = Color(0xFFFFAC7BL) // #ffac7b
    val EmberMark: Color = Color(0xFFFAA06EL) // #faa06e
    val EmberWash: Color = Color(0xFF381D11L) // #381d11
    val SaffronInk: Color = Color(0xFFFCD066L) // #fcd066
    val SaffronMark: Color = Color(0xFFFCD44BL) // #fcd44b
    val SaffronWash: Color = Color(0xFF30250EL) // #30250e
    val GarnetInk: Color = Color(0xFFFB5376L) // #fb5376
    val GarnetMark: Color = Color(0xFFFB5376L) // #fb5376
    val GarnetWash: Color = Color(0xFF391118L) // #391118
    val LilacInk: Color = Color(0xFFD2ACEAL) // #d2acea
    val LilacMark: Color = Color(0xFFBA88DCL) // #ba88dc
    val LilacWash: Color = Color(0xFF2C1E34L) // #2c1e34
    val SlateMark: Color = Color(0xFF818E9BL) // #818e9b
    val CvdGainMark: Color = Color(0xFF137A89L) // #137a89
    val CvdLossMark: Color = Color(0xFFFBA272L) // #fba272
    val Hairline: Color = Color(0xFF2E353FL) // #2e353f
    val Brand: Color = Color(0xFF8EB1FEL) // #8eb1fe
    val Field: Color = Color(0xFF133596L) // #133596
    val FieldInk: Color = Color(0xFFFFFFFFL) // #ffffff
    val FieldDim: Color = Color(0xFFCCDEFAL) // #ccdefa
    val FieldStroke: Color = Color(0xFF91B1E3L) // #91b1e3
    val ArtSand: Color = Color(0xFFEBDEC7L) // #ebdec7
    val Action: Color = Color(0xFFFDF9F2L) // #fdf9f2
    val OnAction: Color = Color(0xFF0A0F16L) // #0a0f16
    val OnGlacierField: Color = Color(0xFFFFFFFFL) // #ffffff
    val HclKeyword: Color = Color(0xFF8EB1FEL) // #8eb1fe
    val AccentSystem: Color = Color(0xFF8EB1FEL) // #8eb1fe
    val FocusLineWash: Color = Color(0xFF0B2C36L) // #0b2c36
    val CtaBg: Color = Color(0xFFFDF9F2L) // #fdf9f2
    val CtaFg: Color = Color(0xFF0A0F16L) // #0a0f16
    val OnSignal: Color = Color(0xFF05080EL) // #05080e
    val RingHair: Color = Color(0xFF2E353FL) // #2e353f
    val GainMark: Color = Color(0xFF259375L) // #259375
    val LossMark: Color = Color(0xFFFAA06EL) // #faa06e
    val TtlNominal: Color = Color(0xFF8EB1FEL) // #8eb1fe
    val TtlWarning: Color = Color(0xFFFCD44BL) // #fcd44b
    val Paper: Color = Color(0xFF0A0F16L) // #0a0f16
    val Sheet: Color = Color(0xFF121720L) // #121720
    val Rule: Color = Color(0xFF2E353FL) // #2e353f
    val SelectionBg: Color = Color(0xFF0B2C36L) // #0b2c36
    val FieldInk2: Color = Color(0xFFCCDEFAL) // #ccdefa
    val FieldInk3: Color = Color(0xFFCCDEFAL) // #ccdefa
    val FieldRule: Color = Color(0xFF91B1E3L) // #91b1e3
    val FieldWash: Color = Color(0xFF133596L) // #133596
    val FieldWarn: Color = Color(0xFFFFFFFFL) // #ffffff
    val ToneCobaltBg: Color = Color(0xFF152342L) // #152342
    val ToneCobaltBorder: Color = Color(0xFF8EB1FEL) // #8eb1fe
    val ToneCobaltFg: Color = Color(0xFF8EB1FEL) // #8eb1fe
    val ToneCobaltSolid: Color = Color(0xFF8EB1FEL) // #8eb1fe
    val ToneSignalBg: Color = Color(0xFF0B2C36L) // #0b2c36
    val ToneSignalBorder: Color = Color(0xFF149EB8L) // #149eb8
    val ToneSignalFg: Color = Color(0xFF149EB8L) // #149eb8
    val ToneSignalSolid: Color = Color(0xFF27E3DEL) // #27e3de
    val ToneLagoonBg: Color = Color(0xFF14291CL) // #14291c
    val ToneLagoonBorder: Color = Color(0xFF259375L) // #259375
    val ToneLagoonFg: Color = Color(0xFF92D48BL) // #92d48b
    val ToneLagoonSolid: Color = Color(0xFF259375L) // #259375
    val ToneSaffronBg: Color = Color(0xFF30250EL) // #30250e
    val ToneSaffronBorder: Color = Color(0xFFFCD066L) // #fcd066
    val ToneSaffronFg: Color = Color(0xFFFCD066L) // #fcd066
    val ToneSaffronSolid: Color = Color(0xFFFCD44BL) // #fcd44b
    val ToneEmberBg: Color = Color(0xFF381D11L) // #381d11
    val ToneEmberBorder: Color = Color(0xFFFAA06EL) // #faa06e
    val ToneEmberFg: Color = Color(0xFFFFAC7BL) // #ffac7b
    val ToneEmberSolid: Color = Color(0xFFFAA06EL) // #faa06e
    val ToneGarnetBg: Color = Color(0xFF391118L) // #391118
    val ToneGarnetBorder: Color = Color(0xFFFB5376L) // #fb5376
    val ToneGarnetFg: Color = Color(0xFFFB5376L) // #fb5376
    val ToneGarnetSolid: Color = Color(0xFFFB5376L) // #fb5376
    val ToneSlateBg: Color = Color(0xFF21262DL) // #21262d
    val ToneSlateBorder: Color = Color(0xFF818E9BL) // #818e9b
    val ToneSlateFg: Color = Color(0xFFB8C1CAL) // #b8c1ca
    val ToneSlateSolid: Color = Color(0xFF818E9BL) // #818e9b
    val ToneLilacBg: Color = Color(0xFF2C1E34L) // #2c1e34
    val ToneLilacBorder: Color = Color(0xFFBA88DCL) // #ba88dc
    val ToneLilacFg: Color = Color(0xFFD2ACEAL) // #d2acea
    val ToneLilacSolid: Color = Color(0xFFBA88DCL) // #ba88dc
    val DotGridInk: Color = Color(0x13FDF9F2L) // alpha 0.075
    val LaneTintA: Color = Color(0x0E8EB1FEL) // alpha 0.055
    val LaneTintB: Color = Color(0x0C259375L) // alpha 0.048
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
    val hairline: Color,
    val brand: Color,
    val field: Color,
    val fieldInk: Color,
    val fieldDim: Color,
    val fieldStroke: Color,
    val artSand: Color,
    val action: Color,
    val onAction: Color,
    val onGlacierField: Color,
    val hclKeyword: Color,
    val accentSystem: Color,
    val focusLineWash: Color,
    val ctaBg: Color,
    val ctaFg: Color,
    val onSignal: Color,
    val ringHair: Color,
    val gainMark: Color,
    val lossMark: Color,
    val ttlNominal: Color,
    val ttlWarning: Color,
    val paper: Color,
    val sheet: Color,
    val rule: Color,
    val selectionBg: Color,
    val fieldInk2: Color,
    val fieldInk3: Color,
    val fieldRule: Color,
    val fieldWash: Color,
    val fieldWarn: Color,
    val toneCobaltBg: Color,
    val toneCobaltBorder: Color,
    val toneCobaltFg: Color,
    val toneCobaltSolid: Color,
    val toneSignalBg: Color,
    val toneSignalBorder: Color,
    val toneSignalFg: Color,
    val toneSignalSolid: Color,
    val toneLagoonBg: Color,
    val toneLagoonBorder: Color,
    val toneLagoonFg: Color,
    val toneLagoonSolid: Color,
    val toneSaffronBg: Color,
    val toneSaffronBorder: Color,
    val toneSaffronFg: Color,
    val toneSaffronSolid: Color,
    val toneEmberBg: Color,
    val toneEmberBorder: Color,
    val toneEmberFg: Color,
    val toneEmberSolid: Color,
    val toneGarnetBg: Color,
    val toneGarnetBorder: Color,
    val toneGarnetFg: Color,
    val toneGarnetSolid: Color,
    val toneSlateBg: Color,
    val toneSlateBorder: Color,
    val toneSlateFg: Color,
    val toneSlateSolid: Color,
    val toneLilacBg: Color,
    val toneLilacBorder: Color,
    val toneLilacFg: Color,
    val toneLilacSolid: Color,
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
    val canvas = if (isDark) GlacierDarkColors.Canvas else GlacierLightColors.Canvas
    val surface = if (isDark) GlacierDarkColors.Surface else GlacierLightColors.Surface
    val raised = if (isDark) GlacierDarkColors.Raised else GlacierLightColors.Raised
    val well = if (isDark) GlacierDarkColors.Well else GlacierLightColors.Well
    val ink = if (isDark) GlacierDarkColors.Ink else GlacierLightColors.Ink
    val ink2 = if (isDark) GlacierDarkColors.Ink2 else GlacierLightColors.Ink2
    val ink3 = if (isDark) GlacierDarkColors.Ink3 else GlacierLightColors.Ink3
    val lineHair = if (isDark) GlacierDarkColors.LineHair else GlacierLightColors.LineHair
    val lineControl = if (isDark) GlacierDarkColors.LineControl else GlacierLightColors.LineControl
    val glacier = if (isDark) GlacierDarkColors.Glacier else GlacierLightColors.Glacier
    val glacierField = if (isDark) GlacierDarkColors.GlacierField else GlacierLightColors.GlacierField
    val onGlacier = if (isDark) GlacierDarkColors.OnGlacier else GlacierLightColors.OnGlacier
    val signalCore = if (isDark) GlacierDarkColors.SignalCore else GlacierLightColors.SignalCore
    val signalInk = if (isDark) GlacierDarkColors.SignalInk else GlacierLightColors.SignalInk
    val signalWash = if (isDark) GlacierDarkColors.SignalWash else GlacierLightColors.SignalWash
    val lagoonInk = if (isDark) GlacierDarkColors.LagoonInk else GlacierLightColors.LagoonInk
    val lagoonMark = if (isDark) GlacierDarkColors.LagoonMark else GlacierLightColors.LagoonMark
    val lagoonWash = if (isDark) GlacierDarkColors.LagoonWash else GlacierLightColors.LagoonWash
    val emberInk = if (isDark) GlacierDarkColors.EmberInk else GlacierLightColors.EmberInk
    val emberMark = if (isDark) GlacierDarkColors.EmberMark else GlacierLightColors.EmberMark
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
    val hairline = if (isDark) GlacierDarkColors.Hairline else GlacierLightColors.Hairline
    val brand = if (isDark) GlacierDarkColors.Brand else GlacierLightColors.Brand
    val field = if (isDark) GlacierDarkColors.Field else GlacierLightColors.Field
    val fieldInk = if (isDark) GlacierDarkColors.FieldInk else GlacierLightColors.FieldInk
    val fieldDim = if (isDark) GlacierDarkColors.FieldDim else GlacierLightColors.FieldDim
    val fieldStroke = if (isDark) GlacierDarkColors.FieldStroke else GlacierLightColors.FieldStroke
    val artSand = if (isDark) GlacierDarkColors.ArtSand else GlacierLightColors.ArtSand
    val action = if (isDark) GlacierDarkColors.Action else GlacierLightColors.Action
    val onAction = if (isDark) GlacierDarkColors.OnAction else GlacierLightColors.OnAction
    val onGlacierField = if (isDark) GlacierDarkColors.OnGlacierField else GlacierLightColors.OnGlacierField
    val hclKeyword = if (isDark) GlacierDarkColors.HclKeyword else GlacierLightColors.HclKeyword
    val accentSystem = if (isDark) GlacierDarkColors.AccentSystem else GlacierLightColors.AccentSystem
    val focusLineWash = if (isDark) GlacierDarkColors.FocusLineWash else GlacierLightColors.FocusLineWash
    val ctaBg = if (isDark) GlacierDarkColors.CtaBg else GlacierLightColors.CtaBg
    val ctaFg = if (isDark) GlacierDarkColors.CtaFg else GlacierLightColors.CtaFg
    val onSignal = if (isDark) GlacierDarkColors.OnSignal else GlacierLightColors.OnSignal
    val ringHair = if (isDark) GlacierDarkColors.RingHair else GlacierLightColors.RingHair
    val gainMark = if (isDark) GlacierDarkColors.GainMark else GlacierLightColors.GainMark
    val lossMark = if (isDark) GlacierDarkColors.LossMark else GlacierLightColors.LossMark
    val ttlNominal = if (isDark) GlacierDarkColors.TtlNominal else GlacierLightColors.TtlNominal
    val ttlWarning = if (isDark) GlacierDarkColors.TtlWarning else GlacierLightColors.TtlWarning
    val paper = if (isDark) GlacierDarkColors.Paper else GlacierLightColors.Paper
    val sheet = if (isDark) GlacierDarkColors.Sheet else GlacierLightColors.Sheet
    val rule = if (isDark) GlacierDarkColors.Rule else GlacierLightColors.Rule
    val selectionBg = if (isDark) GlacierDarkColors.SelectionBg else GlacierLightColors.SelectionBg
    val fieldInk2 = if (isDark) GlacierDarkColors.FieldInk2 else GlacierLightColors.FieldInk2
    val fieldInk3 = if (isDark) GlacierDarkColors.FieldInk3 else GlacierLightColors.FieldInk3
    val fieldRule = if (isDark) GlacierDarkColors.FieldRule else GlacierLightColors.FieldRule
    val fieldWash = if (isDark) GlacierDarkColors.FieldWash else GlacierLightColors.FieldWash
    val fieldWarn = if (isDark) GlacierDarkColors.FieldWarn else GlacierLightColors.FieldWarn
    val toneCobaltBg = if (isDark) GlacierDarkColors.ToneCobaltBg else GlacierLightColors.ToneCobaltBg
    val toneCobaltBorder = if (isDark) GlacierDarkColors.ToneCobaltBorder else GlacierLightColors.ToneCobaltBorder
    val toneCobaltFg = if (isDark) GlacierDarkColors.ToneCobaltFg else GlacierLightColors.ToneCobaltFg
    val toneCobaltSolid = if (isDark) GlacierDarkColors.ToneCobaltSolid else GlacierLightColors.ToneCobaltSolid
    val toneSignalBg = if (isDark) GlacierDarkColors.ToneSignalBg else GlacierLightColors.ToneSignalBg
    val toneSignalBorder = if (isDark) GlacierDarkColors.ToneSignalBorder else GlacierLightColors.ToneSignalBorder
    val toneSignalFg = if (isDark) GlacierDarkColors.ToneSignalFg else GlacierLightColors.ToneSignalFg
    val toneSignalSolid = if (isDark) GlacierDarkColors.ToneSignalSolid else GlacierLightColors.ToneSignalSolid
    val toneLagoonBg = if (isDark) GlacierDarkColors.ToneLagoonBg else GlacierLightColors.ToneLagoonBg
    val toneLagoonBorder = if (isDark) GlacierDarkColors.ToneLagoonBorder else GlacierLightColors.ToneLagoonBorder
    val toneLagoonFg = if (isDark) GlacierDarkColors.ToneLagoonFg else GlacierLightColors.ToneLagoonFg
    val toneLagoonSolid = if (isDark) GlacierDarkColors.ToneLagoonSolid else GlacierLightColors.ToneLagoonSolid
    val toneSaffronBg = if (isDark) GlacierDarkColors.ToneSaffronBg else GlacierLightColors.ToneSaffronBg
    val toneSaffronBorder = if (isDark) GlacierDarkColors.ToneSaffronBorder else GlacierLightColors.ToneSaffronBorder
    val toneSaffronFg = if (isDark) GlacierDarkColors.ToneSaffronFg else GlacierLightColors.ToneSaffronFg
    val toneSaffronSolid = if (isDark) GlacierDarkColors.ToneSaffronSolid else GlacierLightColors.ToneSaffronSolid
    val toneEmberBg = if (isDark) GlacierDarkColors.ToneEmberBg else GlacierLightColors.ToneEmberBg
    val toneEmberBorder = if (isDark) GlacierDarkColors.ToneEmberBorder else GlacierLightColors.ToneEmberBorder
    val toneEmberFg = if (isDark) GlacierDarkColors.ToneEmberFg else GlacierLightColors.ToneEmberFg
    val toneEmberSolid = if (isDark) GlacierDarkColors.ToneEmberSolid else GlacierLightColors.ToneEmberSolid
    val toneGarnetBg = if (isDark) GlacierDarkColors.ToneGarnetBg else GlacierLightColors.ToneGarnetBg
    val toneGarnetBorder = if (isDark) GlacierDarkColors.ToneGarnetBorder else GlacierLightColors.ToneGarnetBorder
    val toneGarnetFg = if (isDark) GlacierDarkColors.ToneGarnetFg else GlacierLightColors.ToneGarnetFg
    val toneGarnetSolid = if (isDark) GlacierDarkColors.ToneGarnetSolid else GlacierLightColors.ToneGarnetSolid
    val toneSlateBg = if (isDark) GlacierDarkColors.ToneSlateBg else GlacierLightColors.ToneSlateBg
    val toneSlateBorder = if (isDark) GlacierDarkColors.ToneSlateBorder else GlacierLightColors.ToneSlateBorder
    val toneSlateFg = if (isDark) GlacierDarkColors.ToneSlateFg else GlacierLightColors.ToneSlateFg
    val toneSlateSolid = if (isDark) GlacierDarkColors.ToneSlateSolid else GlacierLightColors.ToneSlateSolid
    val toneLilacBg = if (isDark) GlacierDarkColors.ToneLilacBg else GlacierLightColors.ToneLilacBg
    val toneLilacBorder = if (isDark) GlacierDarkColors.ToneLilacBorder else GlacierLightColors.ToneLilacBorder
    val toneLilacFg = if (isDark) GlacierDarkColors.ToneLilacFg else GlacierLightColors.ToneLilacFg
    val toneLilacSolid = if (isDark) GlacierDarkColors.ToneLilacSolid else GlacierLightColors.ToneLilacSolid
    return GlacierColorScheme(
        canvas = canvas,
        surface = surface,
        raised = raised,
        well = well,
        ink = ink,
        ink2 = ink2,
        ink3 = if (isHighContrast) ink2 else if (isCvdPlus) ink2 else ink3,
        lineHair = if (isHighContrast) ink2 else if (isCvdPlus) lineControl else lineHair,
        lineControl = if (isHighContrast) ink2 else lineControl,
        glacier = glacier,
        glacierField = glacierField,
        onGlacier = onGlacier,
        signalCore = signalCore,
        signalInk = if (isHighContrast) ink else signalInk,
        signalWash = signalWash,
        lagoonInk = if (isHighContrast) ink else lagoonInk,
        lagoonMark = if (isCvdPlus) cvdGainMark else lagoonMark,
        lagoonWash = lagoonWash,
        emberInk = if (isHighContrast) ink else emberInk,
        emberMark = if (isCvdPlus) cvdLossMark else emberMark,
        emberWash = emberWash,
        saffronInk = if (isHighContrast) ink else saffronInk,
        saffronMark = saffronMark,
        saffronWash = saffronWash,
        garnetInk = if (isHighContrast) ink else garnetInk,
        garnetMark = garnetMark,
        garnetWash = garnetWash,
        lilacInk = if (isHighContrast) ink else lilacInk,
        lilacMark = lilacMark,
        lilacWash = lilacWash,
        slateMark = slateMark,
        cvdGainMark = cvdGainMark,
        cvdLossMark = cvdLossMark,
        hairline = if (isHighContrast) ink2 else if (isCvdPlus) lineControl else hairline,
        brand = brand,
        field = field,
        fieldInk = fieldInk,
        fieldDim = fieldDim,
        fieldStroke = fieldStroke,
        artSand = artSand,
        action = action,
        onAction = onAction,
        onGlacierField = onGlacierField,
        hclKeyword = hclKeyword,
        accentSystem = accentSystem,
        focusLineWash = focusLineWash,
        ctaBg = ctaBg,
        ctaFg = ctaFg,
        onSignal = onSignal,
        ringHair = if (isHighContrast) ink2 else if (isCvdPlus) lineControl else ringHair,
        gainMark = if (isCvdPlus) cvdGainMark else gainMark,
        lossMark = if (isCvdPlus) cvdLossMark else lossMark,
        ttlNominal = if (isCvdPlus) ink else ttlNominal,
        ttlWarning = if (isCvdPlus) ink else ttlWarning,
        paper = paper,
        sheet = sheet,
        rule = if (isHighContrast) ink2 else if (isCvdPlus) lineControl else rule,
        selectionBg = selectionBg,
        fieldInk2 = fieldInk2,
        fieldInk3 = fieldInk3,
        fieldRule = fieldRule,
        fieldWash = fieldWash,
        fieldWarn = fieldWarn,
        toneCobaltBg = toneCobaltBg,
        toneCobaltBorder = toneCobaltBorder,
        toneCobaltFg = if (isHighContrast) ink else toneCobaltFg,
        toneCobaltSolid = toneCobaltSolid,
        toneSignalBg = toneSignalBg,
        toneSignalBorder = toneSignalBorder,
        toneSignalFg = if (isHighContrast) ink else toneSignalFg,
        toneSignalSolid = toneSignalSolid,
        toneLagoonBg = toneLagoonBg,
        toneLagoonBorder = toneLagoonBorder,
        toneLagoonFg = if (isHighContrast) ink else toneLagoonFg,
        toneLagoonSolid = toneLagoonSolid,
        toneSaffronBg = toneSaffronBg,
        toneSaffronBorder = toneSaffronBorder,
        toneSaffronFg = if (isHighContrast) ink else toneSaffronFg,
        toneSaffronSolid = toneSaffronSolid,
        toneEmberBg = toneEmberBg,
        toneEmberBorder = toneEmberBorder,
        toneEmberFg = if (isHighContrast) ink else toneEmberFg,
        toneEmberSolid = toneEmberSolid,
        toneGarnetBg = toneGarnetBg,
        toneGarnetBorder = toneGarnetBorder,
        toneGarnetFg = if (isHighContrast) ink else toneGarnetFg,
        toneGarnetSolid = toneGarnetSolid,
        toneSlateBg = toneSlateBg,
        toneSlateBorder = toneSlateBorder,
        toneSlateFg = if (isHighContrast) ink else toneSlateFg,
        toneSlateSolid = toneSlateSolid,
        toneLilacBg = toneLilacBg,
        toneLilacBorder = toneLilacBorder,
        toneLilacFg = if (isHighContrast) ink else toneLilacFg,
        toneLilacSolid = toneLilacSolid,
        dotGridInk = if (isDark) GlacierDarkColors.DotGridInk else GlacierLightColors.DotGridInk,
        laneTintA = if (isDark) GlacierDarkColors.LaneTintA else GlacierLightColors.LaneTintA,
        laneTintB = if (isDark) GlacierDarkColors.LaneTintB else GlacierLightColors.LaneTintB,
        ttlFillRest = if (isCvdPlus) ink else ttlNominal,
        ttlFillWarn = if (isCvdPlus) ink else ttlWarning,
        ttlFillExpired = garnetMark,
        cautionBorder = toneSaffronBorder,
        statusGlyphSize = if (isCvdPlus) 20.dp else 16.dp,
        controlBorder = if (isHighContrast) 2.dp else 1.dp,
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
    val hairline: GlacierGlanceColorPair,
    val brand: GlacierGlanceColorPair,
    val field: GlacierGlanceColorPair,
    val fieldInk: GlacierGlanceColorPair,
    val fieldDim: GlacierGlanceColorPair,
    val fieldStroke: GlacierGlanceColorPair,
    val artSand: GlacierGlanceColorPair,
    val action: GlacierGlanceColorPair,
    val onAction: GlacierGlanceColorPair,
    val onGlacierField: GlacierGlanceColorPair,
    val hclKeyword: GlacierGlanceColorPair,
    val accentSystem: GlacierGlanceColorPair,
    val focusLineWash: GlacierGlanceColorPair,
    val ctaBg: GlacierGlanceColorPair,
    val ctaFg: GlacierGlanceColorPair,
    val onSignal: GlacierGlanceColorPair,
    val ringHair: GlacierGlanceColorPair,
    val gainMark: GlacierGlanceColorPair,
    val lossMark: GlacierGlanceColorPair,
    val ttlNominal: GlacierGlanceColorPair,
    val ttlWarning: GlacierGlanceColorPair,
    val paper: GlacierGlanceColorPair,
    val sheet: GlacierGlanceColorPair,
    val rule: GlacierGlanceColorPair,
    val selectionBg: GlacierGlanceColorPair,
    val fieldInk2: GlacierGlanceColorPair,
    val fieldInk3: GlacierGlanceColorPair,
    val fieldRule: GlacierGlanceColorPair,
    val fieldWash: GlacierGlanceColorPair,
    val fieldWarn: GlacierGlanceColorPair,
    val toneCobaltBg: GlacierGlanceColorPair,
    val toneCobaltBorder: GlacierGlanceColorPair,
    val toneCobaltFg: GlacierGlanceColorPair,
    val toneCobaltSolid: GlacierGlanceColorPair,
    val toneSignalBg: GlacierGlanceColorPair,
    val toneSignalBorder: GlacierGlanceColorPair,
    val toneSignalFg: GlacierGlanceColorPair,
    val toneSignalSolid: GlacierGlanceColorPair,
    val toneLagoonBg: GlacierGlanceColorPair,
    val toneLagoonBorder: GlacierGlanceColorPair,
    val toneLagoonFg: GlacierGlanceColorPair,
    val toneLagoonSolid: GlacierGlanceColorPair,
    val toneSaffronBg: GlacierGlanceColorPair,
    val toneSaffronBorder: GlacierGlanceColorPair,
    val toneSaffronFg: GlacierGlanceColorPair,
    val toneSaffronSolid: GlacierGlanceColorPair,
    val toneEmberBg: GlacierGlanceColorPair,
    val toneEmberBorder: GlacierGlanceColorPair,
    val toneEmberFg: GlacierGlanceColorPair,
    val toneEmberSolid: GlacierGlanceColorPair,
    val toneGarnetBg: GlacierGlanceColorPair,
    val toneGarnetBorder: GlacierGlanceColorPair,
    val toneGarnetFg: GlacierGlanceColorPair,
    val toneGarnetSolid: GlacierGlanceColorPair,
    val toneSlateBg: GlacierGlanceColorPair,
    val toneSlateBorder: GlacierGlanceColorPair,
    val toneSlateFg: GlacierGlanceColorPair,
    val toneSlateSolid: GlacierGlanceColorPair,
    val toneLilacBg: GlacierGlanceColorPair,
    val toneLilacBorder: GlacierGlanceColorPair,
    val toneLilacFg: GlacierGlanceColorPair,
    val toneLilacSolid: GlacierGlanceColorPair,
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
            val pCanvas = GlacierGlanceColorPair(GlacierLightColors.Canvas, GlacierDarkColors.Canvas, 0xFFF7F0E2L, 0xFF0A0F16L)
            val pSurface = GlacierGlanceColorPair(GlacierLightColors.Surface, GlacierDarkColors.Surface, 0xFFFFFFFFL, 0xFF121720L)
            val pRaised = GlacierGlanceColorPair(GlacierLightColors.Raised, GlacierDarkColors.Raised, 0xFFFFFFFFL, 0xFF191F29L)
            val pWell = GlacierGlanceColorPair(GlacierLightColors.Well, GlacierDarkColors.Well, 0xFFF0E6D5L, 0xFF05080EL)
            val pInk = GlacierGlanceColorPair(GlacierLightColors.Ink, GlacierDarkColors.Ink, 0xFF090F17L, 0xFFFDF9F2L)
            val pInk2 = GlacierGlanceColorPair(GlacierLightColors.Ink2, GlacierDarkColors.Ink2, 0xFF3D4550L, 0xFFB8C1CAL)
            val pInk3 = GlacierGlanceColorPair(GlacierLightColors.Ink3, GlacierDarkColors.Ink3, 0xFF585F69L, 0xFF8E98A1L)
            val pLineHair = GlacierGlanceColorPair(GlacierLightColors.LineHair, GlacierDarkColors.LineHair, 0xFFD5CEC2L, 0xFF2E353FL)
            val pLineControl = GlacierGlanceColorPair(GlacierLightColors.LineControl, GlacierDarkColors.LineControl, 0xFF69727DL, 0xFF6F7782L)
            val pGlacier = GlacierGlanceColorPair(GlacierLightColors.Glacier, GlacierDarkColors.Glacier, 0xFF133596L, 0xFF8EB1FEL)
            val pGlacierField = GlacierGlanceColorPair(GlacierLightColors.GlacierField, GlacierDarkColors.GlacierField, 0xFF133596L, 0xFF133596L)
            val pOnGlacier = GlacierGlanceColorPair(GlacierLightColors.OnGlacier, GlacierDarkColors.OnGlacier, 0xFFFFFFFFL, 0xFFFFFFFFL)
            val pSignalCore = GlacierGlanceColorPair(GlacierLightColors.SignalCore, GlacierDarkColors.SignalCore, 0xFF45D5F3L, 0xFF27E3DEL)
            val pSignalInk = GlacierGlanceColorPair(GlacierLightColors.SignalInk, GlacierDarkColors.SignalInk, 0xFF066D82L, 0xFF149EB8L)
            val pSignalWash = GlacierGlanceColorPair(GlacierLightColors.SignalWash, GlacierDarkColors.SignalWash, 0xFFD3EFFAL, 0xFF0B2C36L)
            val pLagoonInk = GlacierGlanceColorPair(GlacierLightColors.LagoonInk, GlacierDarkColors.LagoonInk, 0xFF0E4725L, 0xFF92D48BL)
            val pLagoonMark = GlacierGlanceColorPair(GlacierLightColors.LagoonMark, GlacierDarkColors.LagoonMark, 0xFF038D68L, 0xFF259375L)
            val pLagoonWash = GlacierGlanceColorPair(GlacierLightColors.LagoonWash, GlacierDarkColors.LagoonWash, 0xFFE0F6E7L, 0xFF14291CL)
            val pEmberInk = GlacierGlanceColorPair(GlacierLightColors.EmberInk, GlacierDarkColors.EmberInk, 0xFF843003L, 0xFFFFAC7BL)
            val pEmberMark = GlacierGlanceColorPair(GlacierLightColors.EmberMark, GlacierDarkColors.EmberMark, 0xFFC7521AL, 0xFFFAA06EL)
            val pEmberWash = GlacierGlanceColorPair(GlacierLightColors.EmberWash, GlacierDarkColors.EmberWash, 0xFFFDE9DFL, 0xFF381D11L)
            val pSaffronInk = GlacierGlanceColorPair(GlacierLightColors.SaffronInk, GlacierDarkColors.SaffronInk, 0xFF614702L, 0xFFFCD066L)
            val pSaffronMark = GlacierGlanceColorPair(GlacierLightColors.SaffronMark, GlacierDarkColors.SaffronMark, 0xFFEDB529L, 0xFFFCD44BL)
            val pSaffronWash = GlacierGlanceColorPair(GlacierLightColors.SaffronWash, GlacierDarkColors.SaffronWash, 0xFFFDF1CCL, 0xFF30250EL)
            val pGarnetInk = GlacierGlanceColorPair(GlacierLightColors.GarnetInk, GlacierDarkColors.GarnetInk, 0xFF59031CL, 0xFFFB5376L)
            val pGarnetMark = GlacierGlanceColorPair(GlacierLightColors.GarnetMark, GlacierDarkColors.GarnetMark, 0xFF5D021EL, 0xFFFB5376L)
            val pGarnetWash = GlacierGlanceColorPair(GlacierLightColors.GarnetWash, GlacierDarkColors.GarnetWash, 0xFFFEE5E7L, 0xFF391118L)
            val pLilacInk = GlacierGlanceColorPair(GlacierLightColors.LilacInk, GlacierDarkColors.LilacInk, 0xFF63347DL, 0xFFD2ACEAL)
            val pLilacMark = GlacierGlanceColorPair(GlacierLightColors.LilacMark, GlacierDarkColors.LilacMark, 0xFF8A55ABL, 0xFFBA88DCL)
            val pLilacWash = GlacierGlanceColorPair(GlacierLightColors.LilacWash, GlacierDarkColors.LilacWash, 0xFFF2E8F9L, 0xFF2C1E34L)
            val pSlateMark = GlacierGlanceColorPair(GlacierLightColors.SlateMark, GlacierDarkColors.SlateMark, 0xFF646F7CL, 0xFF818E9BL)
            val pCvdGainMark = GlacierGlanceColorPair(GlacierLightColors.CvdGainMark, GlacierDarkColors.CvdGainMark, 0xFF05373CL, 0xFF137A89L)
            val pCvdLossMark = GlacierGlanceColorPair(GlacierLightColors.CvdLossMark, GlacierDarkColors.CvdLossMark, 0xFFBA691AL, 0xFFFBA272L)
            val pHairline = GlacierGlanceColorPair(GlacierLightColors.Hairline, GlacierDarkColors.Hairline, 0xFFD5CEC2L, 0xFF2E353FL)
            val pBrand = GlacierGlanceColorPair(GlacierLightColors.Brand, GlacierDarkColors.Brand, 0xFF133596L, 0xFF8EB1FEL)
            val pField = GlacierGlanceColorPair(GlacierLightColors.Field, GlacierDarkColors.Field, 0xFF133596L, 0xFF133596L)
            val pFieldInk = GlacierGlanceColorPair(GlacierLightColors.FieldInk, GlacierDarkColors.FieldInk, 0xFFFFFFFFL, 0xFFFFFFFFL)
            val pFieldDim = GlacierGlanceColorPair(GlacierLightColors.FieldDim, GlacierDarkColors.FieldDim, 0xFFCCDEFAL, 0xFFCCDEFAL)
            val pFieldStroke = GlacierGlanceColorPair(GlacierLightColors.FieldStroke, GlacierDarkColors.FieldStroke, 0xFF91B1E3L, 0xFF91B1E3L)
            val pArtSand = GlacierGlanceColorPair(GlacierLightColors.ArtSand, GlacierDarkColors.ArtSand, 0xFFEBDEC7L, 0xFFEBDEC7L)
            val pAction = GlacierGlanceColorPair(GlacierLightColors.Action, GlacierDarkColors.Action, 0xFF02105EL, 0xFFFDF9F2L)
            val pOnAction = GlacierGlanceColorPair(GlacierLightColors.OnAction, GlacierDarkColors.OnAction, 0xFFFFFFFFL, 0xFF0A0F16L)
            val pOnGlacierField = GlacierGlanceColorPair(GlacierLightColors.OnGlacierField, GlacierDarkColors.OnGlacierField, 0xFFFFFFFFL, 0xFFFFFFFFL)
            val pHclKeyword = GlacierGlanceColorPair(GlacierLightColors.HclKeyword, GlacierDarkColors.HclKeyword, 0xFF133596L, 0xFF8EB1FEL)
            val pAccentSystem = GlacierGlanceColorPair(GlacierLightColors.AccentSystem, GlacierDarkColors.AccentSystem, 0xFF133596L, 0xFF8EB1FEL)
            val pFocusLineWash = GlacierGlanceColorPair(GlacierLightColors.FocusLineWash, GlacierDarkColors.FocusLineWash, 0xFFD3EFFAL, 0xFF0B2C36L)
            val pCtaBg = GlacierGlanceColorPair(GlacierLightColors.CtaBg, GlacierDarkColors.CtaBg, 0xFF02105EL, 0xFFFDF9F2L)
            val pCtaFg = GlacierGlanceColorPair(GlacierLightColors.CtaFg, GlacierDarkColors.CtaFg, 0xFFFFFFFFL, 0xFF0A0F16L)
            val pOnSignal = GlacierGlanceColorPair(GlacierLightColors.OnSignal, GlacierDarkColors.OnSignal, 0xFF090F17L, 0xFF05080EL)
            val pRingHair = GlacierGlanceColorPair(GlacierLightColors.RingHair, GlacierDarkColors.RingHair, 0xFFD5CEC2L, 0xFF2E353FL)
            val pGainMark = GlacierGlanceColorPair(GlacierLightColors.GainMark, GlacierDarkColors.GainMark, 0xFF038D68L, 0xFF259375L)
            val pLossMark = GlacierGlanceColorPair(GlacierLightColors.LossMark, GlacierDarkColors.LossMark, 0xFFC7521AL, 0xFFFAA06EL)
            val pTtlNominal = GlacierGlanceColorPair(GlacierLightColors.TtlNominal, GlacierDarkColors.TtlNominal, 0xFF133596L, 0xFF8EB1FEL)
            val pTtlWarning = GlacierGlanceColorPair(GlacierLightColors.TtlWarning, GlacierDarkColors.TtlWarning, 0xFFEDB529L, 0xFFFCD44BL)
            val pPaper = GlacierGlanceColorPair(GlacierLightColors.Paper, GlacierDarkColors.Paper, 0xFFF7F0E2L, 0xFF0A0F16L)
            val pSheet = GlacierGlanceColorPair(GlacierLightColors.Sheet, GlacierDarkColors.Sheet, 0xFFFFFFFFL, 0xFF121720L)
            val pRule = GlacierGlanceColorPair(GlacierLightColors.Rule, GlacierDarkColors.Rule, 0xFFD5CEC2L, 0xFF2E353FL)
            val pSelectionBg = GlacierGlanceColorPair(GlacierLightColors.SelectionBg, GlacierDarkColors.SelectionBg, 0xFFD3EFFAL, 0xFF0B2C36L)
            val pFieldInk2 = GlacierGlanceColorPair(GlacierLightColors.FieldInk2, GlacierDarkColors.FieldInk2, 0xFFCCDEFAL, 0xFFCCDEFAL)
            val pFieldInk3 = GlacierGlanceColorPair(GlacierLightColors.FieldInk3, GlacierDarkColors.FieldInk3, 0xFFCCDEFAL, 0xFFCCDEFAL)
            val pFieldRule = GlacierGlanceColorPair(GlacierLightColors.FieldRule, GlacierDarkColors.FieldRule, 0xFF91B1E3L, 0xFF91B1E3L)
            val pFieldWash = GlacierGlanceColorPair(GlacierLightColors.FieldWash, GlacierDarkColors.FieldWash, 0xFF133596L, 0xFF133596L)
            val pFieldWarn = GlacierGlanceColorPair(GlacierLightColors.FieldWarn, GlacierDarkColors.FieldWarn, 0xFFFFFFFFL, 0xFFFFFFFFL)
            val pToneCobaltBg = GlacierGlanceColorPair(GlacierLightColors.ToneCobaltBg, GlacierDarkColors.ToneCobaltBg, 0xFFE3ECFEL, 0xFF152342L)
            val pToneCobaltBorder = GlacierGlanceColorPair(GlacierLightColors.ToneCobaltBorder, GlacierDarkColors.ToneCobaltBorder, 0xFF133596L, 0xFF8EB1FEL)
            val pToneCobaltFg = GlacierGlanceColorPair(GlacierLightColors.ToneCobaltFg, GlacierDarkColors.ToneCobaltFg, 0xFF133596L, 0xFF8EB1FEL)
            val pToneCobaltSolid = GlacierGlanceColorPair(GlacierLightColors.ToneCobaltSolid, GlacierDarkColors.ToneCobaltSolid, 0xFF133596L, 0xFF8EB1FEL)
            val pToneSignalBg = GlacierGlanceColorPair(GlacierLightColors.ToneSignalBg, GlacierDarkColors.ToneSignalBg, 0xFFD3EFFAL, 0xFF0B2C36L)
            val pToneSignalBorder = GlacierGlanceColorPair(GlacierLightColors.ToneSignalBorder, GlacierDarkColors.ToneSignalBorder, 0xFF066D82L, 0xFF149EB8L)
            val pToneSignalFg = GlacierGlanceColorPair(GlacierLightColors.ToneSignalFg, GlacierDarkColors.ToneSignalFg, 0xFF066D82L, 0xFF149EB8L)
            val pToneSignalSolid = GlacierGlanceColorPair(GlacierLightColors.ToneSignalSolid, GlacierDarkColors.ToneSignalSolid, 0xFF45D5F3L, 0xFF27E3DEL)
            val pToneLagoonBg = GlacierGlanceColorPair(GlacierLightColors.ToneLagoonBg, GlacierDarkColors.ToneLagoonBg, 0xFFE0F6E7L, 0xFF14291CL)
            val pToneLagoonBorder = GlacierGlanceColorPair(GlacierLightColors.ToneLagoonBorder, GlacierDarkColors.ToneLagoonBorder, 0xFF038D68L, 0xFF259375L)
            val pToneLagoonFg = GlacierGlanceColorPair(GlacierLightColors.ToneLagoonFg, GlacierDarkColors.ToneLagoonFg, 0xFF0E4725L, 0xFF92D48BL)
            val pToneLagoonSolid = GlacierGlanceColorPair(GlacierLightColors.ToneLagoonSolid, GlacierDarkColors.ToneLagoonSolid, 0xFF038D68L, 0xFF259375L)
            val pToneSaffronBg = GlacierGlanceColorPair(GlacierLightColors.ToneSaffronBg, GlacierDarkColors.ToneSaffronBg, 0xFFFDF1CCL, 0xFF30250EL)
            val pToneSaffronBorder = GlacierGlanceColorPair(GlacierLightColors.ToneSaffronBorder, GlacierDarkColors.ToneSaffronBorder, 0xFF614702L, 0xFFFCD066L)
            val pToneSaffronFg = GlacierGlanceColorPair(GlacierLightColors.ToneSaffronFg, GlacierDarkColors.ToneSaffronFg, 0xFF614702L, 0xFFFCD066L)
            val pToneSaffronSolid = GlacierGlanceColorPair(GlacierLightColors.ToneSaffronSolid, GlacierDarkColors.ToneSaffronSolid, 0xFFEDB529L, 0xFFFCD44BL)
            val pToneEmberBg = GlacierGlanceColorPair(GlacierLightColors.ToneEmberBg, GlacierDarkColors.ToneEmberBg, 0xFFFDE9DFL, 0xFF381D11L)
            val pToneEmberBorder = GlacierGlanceColorPair(GlacierLightColors.ToneEmberBorder, GlacierDarkColors.ToneEmberBorder, 0xFFC7521AL, 0xFFFAA06EL)
            val pToneEmberFg = GlacierGlanceColorPair(GlacierLightColors.ToneEmberFg, GlacierDarkColors.ToneEmberFg, 0xFF843003L, 0xFFFFAC7BL)
            val pToneEmberSolid = GlacierGlanceColorPair(GlacierLightColors.ToneEmberSolid, GlacierDarkColors.ToneEmberSolid, 0xFFC7521AL, 0xFFFAA06EL)
            val pToneGarnetBg = GlacierGlanceColorPair(GlacierLightColors.ToneGarnetBg, GlacierDarkColors.ToneGarnetBg, 0xFFFEE5E7L, 0xFF391118L)
            val pToneGarnetBorder = GlacierGlanceColorPair(GlacierLightColors.ToneGarnetBorder, GlacierDarkColors.ToneGarnetBorder, 0xFF59031CL, 0xFFFB5376L)
            val pToneGarnetFg = GlacierGlanceColorPair(GlacierLightColors.ToneGarnetFg, GlacierDarkColors.ToneGarnetFg, 0xFF59031CL, 0xFFFB5376L)
            val pToneGarnetSolid = GlacierGlanceColorPair(GlacierLightColors.ToneGarnetSolid, GlacierDarkColors.ToneGarnetSolid, 0xFF5D021EL, 0xFFFB5376L)
            val pToneSlateBg = GlacierGlanceColorPair(GlacierLightColors.ToneSlateBg, GlacierDarkColors.ToneSlateBg, 0xFFE8EDF3L, 0xFF21262DL)
            val pToneSlateBorder = GlacierGlanceColorPair(GlacierLightColors.ToneSlateBorder, GlacierDarkColors.ToneSlateBorder, 0xFF646F7CL, 0xFF818E9BL)
            val pToneSlateFg = GlacierGlanceColorPair(GlacierLightColors.ToneSlateFg, GlacierDarkColors.ToneSlateFg, 0xFF3D4550L, 0xFFB8C1CAL)
            val pToneSlateSolid = GlacierGlanceColorPair(GlacierLightColors.ToneSlateSolid, GlacierDarkColors.ToneSlateSolid, 0xFF646F7CL, 0xFF818E9BL)
            val pToneLilacBg = GlacierGlanceColorPair(GlacierLightColors.ToneLilacBg, GlacierDarkColors.ToneLilacBg, 0xFFF2E8F9L, 0xFF2C1E34L)
            val pToneLilacBorder = GlacierGlanceColorPair(GlacierLightColors.ToneLilacBorder, GlacierDarkColors.ToneLilacBorder, 0xFF8A55ABL, 0xFFBA88DCL)
            val pToneLilacFg = GlacierGlanceColorPair(GlacierLightColors.ToneLilacFg, GlacierDarkColors.ToneLilacFg, 0xFF63347DL, 0xFFD2ACEAL)
            val pToneLilacSolid = GlacierGlanceColorPair(GlacierLightColors.ToneLilacSolid, GlacierDarkColors.ToneLilacSolid, 0xFF8A55ABL, 0xFFBA88DCL)
            return GlacierGlancePalette(
                canvas = pCanvas,
                surface = pSurface,
                raised = pRaised,
                well = pWell,
                ink = pInk,
                ink2 = pInk2,
                ink3 = if (isHighContrast) pInk2 else if (isCvdPlus) pInk2 else pInk3,
                lineHair = if (isHighContrast) pInk2 else if (isCvdPlus) pLineControl else pLineHair,
                lineControl = if (isHighContrast) pInk2 else pLineControl,
                glacier = pGlacier,
                glacierField = pGlacierField,
                onGlacier = pOnGlacier,
                signalCore = pSignalCore,
                signalInk = if (isHighContrast) pInk else pSignalInk,
                signalWash = pSignalWash,
                lagoonInk = if (isHighContrast) pInk else pLagoonInk,
                lagoonMark = if (isCvdPlus) pCvdGainMark else pLagoonMark,
                lagoonWash = pLagoonWash,
                emberInk = if (isHighContrast) pInk else pEmberInk,
                emberMark = if (isCvdPlus) pCvdLossMark else pEmberMark,
                emberWash = pEmberWash,
                saffronInk = if (isHighContrast) pInk else pSaffronInk,
                saffronMark = pSaffronMark,
                saffronWash = pSaffronWash,
                garnetInk = if (isHighContrast) pInk else pGarnetInk,
                garnetMark = pGarnetMark,
                garnetWash = pGarnetWash,
                lilacInk = if (isHighContrast) pInk else pLilacInk,
                lilacMark = pLilacMark,
                lilacWash = pLilacWash,
                slateMark = pSlateMark,
                cvdGainMark = pCvdGainMark,
                cvdLossMark = pCvdLossMark,
                hairline = if (isHighContrast) pInk2 else if (isCvdPlus) pLineControl else pHairline,
                brand = pBrand,
                field = pField,
                fieldInk = pFieldInk,
                fieldDim = pFieldDim,
                fieldStroke = pFieldStroke,
                artSand = pArtSand,
                action = pAction,
                onAction = pOnAction,
                onGlacierField = pOnGlacierField,
                hclKeyword = pHclKeyword,
                accentSystem = pAccentSystem,
                focusLineWash = pFocusLineWash,
                ctaBg = pCtaBg,
                ctaFg = pCtaFg,
                onSignal = pOnSignal,
                ringHair = if (isHighContrast) pInk2 else if (isCvdPlus) pLineControl else pRingHair,
                gainMark = if (isCvdPlus) pCvdGainMark else pGainMark,
                lossMark = if (isCvdPlus) pCvdLossMark else pLossMark,
                ttlNominal = if (isCvdPlus) pInk else pTtlNominal,
                ttlWarning = if (isCvdPlus) pInk else pTtlWarning,
                paper = pPaper,
                sheet = pSheet,
                rule = if (isHighContrast) pInk2 else if (isCvdPlus) pLineControl else pRule,
                selectionBg = pSelectionBg,
                fieldInk2 = pFieldInk2,
                fieldInk3 = pFieldInk3,
                fieldRule = pFieldRule,
                fieldWash = pFieldWash,
                fieldWarn = pFieldWarn,
                toneCobaltBg = pToneCobaltBg,
                toneCobaltBorder = pToneCobaltBorder,
                toneCobaltFg = if (isHighContrast) pInk else pToneCobaltFg,
                toneCobaltSolid = pToneCobaltSolid,
                toneSignalBg = pToneSignalBg,
                toneSignalBorder = pToneSignalBorder,
                toneSignalFg = if (isHighContrast) pInk else pToneSignalFg,
                toneSignalSolid = pToneSignalSolid,
                toneLagoonBg = pToneLagoonBg,
                toneLagoonBorder = pToneLagoonBorder,
                toneLagoonFg = if (isHighContrast) pInk else pToneLagoonFg,
                toneLagoonSolid = pToneLagoonSolid,
                toneSaffronBg = pToneSaffronBg,
                toneSaffronBorder = pToneSaffronBorder,
                toneSaffronFg = if (isHighContrast) pInk else pToneSaffronFg,
                toneSaffronSolid = pToneSaffronSolid,
                toneEmberBg = pToneEmberBg,
                toneEmberBorder = pToneEmberBorder,
                toneEmberFg = if (isHighContrast) pInk else pToneEmberFg,
                toneEmberSolid = pToneEmberSolid,
                toneGarnetBg = pToneGarnetBg,
                toneGarnetBorder = pToneGarnetBorder,
                toneGarnetFg = if (isHighContrast) pInk else pToneGarnetFg,
                toneGarnetSolid = pToneGarnetSolid,
                toneSlateBg = pToneSlateBg,
                toneSlateBorder = pToneSlateBorder,
                toneSlateFg = if (isHighContrast) pInk else pToneSlateFg,
                toneSlateSolid = pToneSlateSolid,
                toneLilacBg = pToneLilacBg,
                toneLilacBorder = pToneLilacBorder,
                toneLilacFg = if (isHighContrast) pInk else pToneLilacFg,
                toneLilacSolid = pToneLilacSolid,
                ttlFillRest = if (isCvdPlus) pInk else pTtlNominal,
                ttlFillWarn = if (isCvdPlus) pInk else pTtlWarning,
                ttlFillExpired = pGarnetMark,
                cautionBorder = pToneSaffronBorder,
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
    const val SEAL_DRAW_MS: Int = 340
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
    val figureXl: TextStyle,
    val section: TextStyle,
    val control: TextStyle,
    val table: TextStyle,
    val editorial: TextStyle,
    val prose: TextStyle,
    val page: TextStyle,
    val verdictMobile: TextStyle,
    val pageMobile: TextStyle,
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
        brand = TextStyle(fontFamily = sansFamily, fontWeight = FontWeight(550), fontSize = 20.sp, lineHeight = 28.sp, letterSpacing = (-0.015).em, fontFeatureSettings = null),
        verdict = TextStyle(fontFamily = sansFamily, fontWeight = FontWeight(500), fontSize = 36.sp, lineHeight = 40.sp, letterSpacing = (-0.035).em, fontFeatureSettings = null),
        pageTitle = TextStyle(fontFamily = sansFamily, fontWeight = FontWeight(500), fontSize = 28.sp, lineHeight = 32.sp, letterSpacing = (-0.025).em, fontFeatureSettings = null),
        figure = TextStyle(fontFamily = sansFamily, fontWeight = FontWeight(500), fontSize = 28.sp, lineHeight = 36.sp, letterSpacing = (-0.02).em, fontFeatureSettings = "tnum, lnum"),
        title = TextStyle(fontFamily = sansFamily, fontWeight = FontWeight(550), fontSize = 16.sp, lineHeight = 24.sp, letterSpacing = (-0.01).em, fontFeatureSettings = null),
        bodyLg = TextStyle(fontFamily = sansFamily, fontWeight = FontWeight(400), fontSize = 17.sp, lineHeight = 28.sp, letterSpacing = (0).em, fontFeatureSettings = null),
        body = TextStyle(fontFamily = sansFamily, fontWeight = FontWeight(400), fontSize = 14.sp, lineHeight = 20.sp, letterSpacing = (0).em, fontFeatureSettings = null),
        label = TextStyle(fontFamily = sansFamily, fontWeight = FontWeight(500), fontSize = 12.sp, lineHeight = 16.sp, letterSpacing = (0).em, fontFeatureSettings = null),
        code = TextStyle(fontFamily = monoFamily, fontWeight = FontWeight(400), fontSize = 13.sp, lineHeight = 20.sp, letterSpacing = (0).em, fontFeatureSettings = "tnum, lnum"),
        hash = TextStyle(fontFamily = monoFamily, fontWeight = FontWeight(400), fontSize = 12.sp, lineHeight = 20.sp, letterSpacing = (0).em, fontFeatureSettings = "tnum, lnum"),
        axisTick = TextStyle(fontFamily = monoFamily, fontWeight = FontWeight(400), fontSize = 11.sp, lineHeight = 14.sp, letterSpacing = (0).em, fontFeatureSettings = "tnum, lnum"),
        figureXl = TextStyle(fontFamily = sansFamily, fontWeight = FontWeight(500), fontSize = 40.sp, lineHeight = 44.sp, letterSpacing = (-0.03).em, fontFeatureSettings = "tnum, lnum"),
        section = TextStyle(fontFamily = sansFamily, fontWeight = FontWeight(550), fontSize = 20.sp, lineHeight = 28.sp, letterSpacing = (-0.015).em, fontFeatureSettings = null),
        control = TextStyle(fontFamily = sansFamily, fontWeight = FontWeight(500), fontSize = 14.sp, lineHeight = 20.sp, letterSpacing = (-0.005).em, fontFeatureSettings = null),
        table = TextStyle(fontFamily = sansFamily, fontWeight = FontWeight(450), fontSize = 13.sp, lineHeight = 20.sp, letterSpacing = (0).em, fontFeatureSettings = "tnum, lnum"),
        editorial = TextStyle(fontFamily = displayFamily, fontWeight = FontWeight(400), fontStyle = androidx.compose.ui.text.font.FontStyle.Italic, fontSize = 52.sp, lineHeight = 56.sp, letterSpacing = (-0.025).em, fontFeatureSettings = null),
        prose = TextStyle(fontFamily = sansFamily, fontWeight = FontWeight(400), fontSize = 17.sp, lineHeight = 28.sp, letterSpacing = (0).em, fontFeatureSettings = null),
        page = TextStyle(fontFamily = sansFamily, fontWeight = FontWeight(500), fontSize = 28.sp, lineHeight = 32.sp, letterSpacing = (-0.025).em, fontFeatureSettings = null),
        verdictMobile = TextStyle(fontFamily = sansFamily, fontWeight = FontWeight(500), fontSize = 36.sp, lineHeight = 40.sp, letterSpacing = (-0.035).em, fontFeatureSettings = null),
        pageMobile = TextStyle(fontFamily = sansFamily, fontWeight = FontWeight(500), fontSize = 28.sp, lineHeight = 32.sp, letterSpacing = (-0.025).em, fontFeatureSettings = null),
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
    val Action: Dp = 2.dp
    val Control: Dp = 6.dp
    val Well: Dp = 8.dp
    val Sheet: Dp = 10.dp
    val Panel: Dp = 12.dp
    val Chip: Dp = 6.dp
    val Badge: Dp = 6.dp
    val Input: Dp = 6.dp
    val WebCard: Dp = 12.dp
    val Card: Dp = 12.dp
    val WatchCard: Dp = 12.dp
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
