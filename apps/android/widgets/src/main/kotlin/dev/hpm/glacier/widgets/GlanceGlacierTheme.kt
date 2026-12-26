package dev.hpm.glacier.widgets

import androidx.glance.color.ColorProvider
import androidx.glance.unit.ColorProvider as GlanceColorProvider
import dev.hpm.glacier.tokens.GlacierGlanceColorPair
import dev.hpm.glacier.tokens.GlacierGlancePalette

/**
 * Day/Night `ColorProvider` tokens for Jetpack Glance Home Screen widgets (`SPEC-16 §2.4.3`),
 * backed directly by the generated `GlacierGlancePalette.Default` from `GlacierTokens.generated.kt`.
 */
object GlanceGlacierColors {
    private val palette: GlacierGlancePalette = GlacierGlancePalette.Default

    private fun GlacierGlanceColorPair.toProvider(): GlanceColorProvider =
        ColorProvider(day = light, night = dark)

    val surface: GlanceColorProvider = palette.surface.toProvider()
    val well: GlanceColorProvider = palette.well.toProvider()
    val ink: GlanceColorProvider = palette.ink.toProvider()
    val ink2: GlanceColorProvider = palette.ink2.toProvider()
    val ink3: GlanceColorProvider = palette.ink3.toProvider()
    val lineHair: GlanceColorProvider = palette.lineHair.toProvider()
    val glacier: GlanceColorProvider = palette.glacier.toProvider()
    val glacierField: GlanceColorProvider = palette.glacierField.toProvider()
    val onGlacierField: GlanceColorProvider = palette.onGlacierField.toProvider()
    val action: GlanceColorProvider = palette.action.toProvider()
    val onAction: GlanceColorProvider = palette.onAction.toProvider()
    val accentSystem: GlanceColorProvider = palette.accentSystem.toProvider()
    val focusLineWash: GlanceColorProvider = palette.focusLineWash.toProvider()
    val lagoonInk: GlanceColorProvider = palette.lagoonInk.toProvider()
    val lagoonMark: GlanceColorProvider = palette.lagoonMark.toProvider()
    val lagoonWash: GlanceColorProvider = palette.lagoonWash.toProvider()
    val saffronInk: GlanceColorProvider = palette.saffronInk.toProvider()
    val saffronMark: GlanceColorProvider = palette.saffronMark.toProvider()
    val saffronWash: GlanceColorProvider = palette.saffronWash.toProvider()
    val garnetInk: GlanceColorProvider = palette.garnetInk.toProvider()
    val garnetMark: GlanceColorProvider = palette.garnetMark.toProvider()
    val garnetWash: GlanceColorProvider = palette.garnetWash.toProvider()
    val signalInk: GlanceColorProvider = palette.signalInk.toProvider()
}
