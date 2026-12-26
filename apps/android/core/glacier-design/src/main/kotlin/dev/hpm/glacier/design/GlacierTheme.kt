package dev.hpm.glacier.design

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialExpressiveTheme
import androidx.compose.material3.MotionScheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import dev.hpm.glacier.tokens.GlacierColorScheme as GeneratedGlacierColorScheme
import dev.hpm.glacier.tokens.GlacierRadius
import dev.hpm.glacier.tokens.LocalGlacierColors as GeneratedLocalGlacierColors
import dev.hpm.glacier.tokens.resolveGlacierColorScheme

/** Appearance override matching `TestHarnessConfig` (`HPM_TEST_THEME`). */
enum class GlacierAppearanceMode { SYSTEM, LIGHT, DARK }

/** Contrast override matching `TestHarnessConfig` (`HPM_TEST_CONTRAST=standard|more`). */
enum class GlacierContrastMode { STANDARD, MORE }

/** Color-vision-deficiency mode matching `TestHarnessConfig` (`HPM_TEST_CVD=off|plus` — `SPEC-16 §2.2`). */
enum class GlacierCvdMode { OFF, PLUS }

/**
 * Single-Glow Arbitration priority (`SPEC-16 §3.3`):
 * `ARMED_SIGN > LIVE_NODE > NOW_MARKER > ACTIVE_SELECTION`.
 * At most ONE luminous element per viewport.
 */
enum class GlacierGlowClaimant {
    NONE,
    ACTIVE_SELECTION,
    NOW_MARKER,
    LIVE_NODE,
    ARMED_SIGN;

    companion object {
        fun resolveHighest(vararg candidates: GlacierGlowClaimant): GlacierGlowClaimant =
            candidates.maxByOrNull { it.ordinal } ?: NONE
    }
}

/**
 * The generated palette resolves both schemes, increased contrast and CVD+.
 * Use [action] and [onAction] on neutral surfaces. Invert [glacierField] and
 * [onGlacierField] on the cobalt field. Cyan highlights live state.
 *
 * - **Garnet Authority Law:** `garnetWash`, `garnetInk`, and `garnetMark` are strictly
 *   reserved for `HazardSlab` (`blocks_approval == true`) and expired `SimulationCertificate`
 *   states. Generic errors/fees use `ember*` (`MaterialTheme.colorScheme.error = emberInk`).
 */
@Immutable
data class GlacierColorScheme(
    val tokens: GeneratedGlacierColorScheme,
    val canvas: Color = tokens.canvas,
    val surface: Color = tokens.surface,
    val raised: Color = tokens.raised,
    val well: Color = tokens.well,
    val ink: Color = tokens.ink,
    val ink2: Color = tokens.ink2,
    val ink3: Color = tokens.ink3,
    val lineHair: Color = tokens.lineHair,
    val lineControl: Color = tokens.lineControl,
    val glacier: Color = tokens.glacier,
    val glacierField: Color = tokens.glacierField,
    val onGlacier: Color = tokens.onGlacier,
    val onGlacierField: Color = tokens.onGlacierField,
    val action: Color = tokens.action,
    val onAction: Color = tokens.onAction,
    val hclKeyword: Color = tokens.hclKeyword,
    val accentSystem: Color = tokens.accentSystem,
    val focusLineWash: Color = tokens.focusLineWash,
    val ctaForeground: Color = tokens.onAction,
    val signalCore: Color = tokens.signalCore,
    val signalInk: Color = tokens.signalInk,
    val signalWash: Color = tokens.signalWash,
    val lagoonWash: Color = tokens.lagoonWash,
    val lagoonInk: Color = tokens.lagoonInk,
    val lagoonMark: Color = tokens.lagoonMark,
    val emberWash: Color = tokens.emberWash,
    val emberInk: Color = tokens.emberInk,
    val emberMark: Color = tokens.emberMark,
    val saffronWash: Color = tokens.saffronWash,
    val saffronInk: Color = tokens.saffronInk,
    val saffronMark: Color = tokens.saffronMark,
    val garnetWash: Color = tokens.garnetWash,
    val garnetInk: Color = tokens.garnetInk,
    val garnetMark: Color = tokens.garnetMark,
    val lilacWash: Color = tokens.lilacWash,
    val lilacInk: Color = tokens.lilacInk,
    val lilacMark: Color = tokens.lilacMark,
    val slateMark: Color = tokens.slateMark,
    val cvdGainMark: Color = tokens.cvdGainMark,
    val cvdLossMark: Color = tokens.cvdLossMark,
    // Derived Layer A chrome & graphic tones with opaque High-Contrast / CVD+ collapse
    val chromeBarContainer: Color = if (tokens.prefersOpaqueChrome) tokens.surface else tokens.well,
    val chromeDrawerContainer: Color = if (tokens.prefersOpaqueChrome) tokens.surface else tokens.well,
    val fieldInk: Color = tokens.fieldInk,
    val fieldInk2: Color = tokens.fieldDim,
    val fieldRule: Color = tokens.fieldStroke,
    val fieldWash: Color = tokens.fieldWash,
    val dotGridInk: Color = tokens.dotGridInk,
    val laneTintA: Color = tokens.laneTintA,
    val laneTintB: Color = tokens.laneTintB,
    val ttlFillRest: Color = tokens.ttlFillRest,
    val ttlFillWarn: Color = tokens.ttlFillWarn,
    val ttlFillExpired: Color = tokens.ttlFillExpired,
    val cautionBorder: Color = tokens.cautionBorder,
    /** Mandatory `1.5.dp` `saffronInk` stroke width on `saffronMark` shapes in Light mode. */
    val saffronOutlineWidth: Dp = if (!tokens.isDark) 1.5.dp else 0.dp,
    val controlBorderWidthDp: Float = tokens.controlBorder.value,
    val statusGlyphSizeDp: Float = tokens.statusGlyphSize.value,
    val forceCategoricalPatterns: Boolean = tokens.forceCategoricalPatterns,
    val isDark: Boolean = tokens.isDark,
    val isHostDark: Boolean = tokens.isDark,
    val isHighContrast: Boolean = tokens.isHighContrast,
    val isCvdPlus: Boolean = tokens.isCvdPlus,
    val prefersOpaqueChrome: Boolean = tokens.prefersOpaqueChrome,
    /** Automatically omits decorative WebP brand art under High Contrast / CVD+ / reduced transparency. */
    val showBrandArt: Boolean = !tokens.isHighContrast && !tokens.isCvdPlus && !tokens.prefersOpaqueChrome,
)

@Immutable
data class GlacierSpacing(
    val unit: Dp = 4.dp,
    val xs: Dp = 8.dp,
    val sm: Dp = 12.dp,
    val md: Dp = 16.dp,
    val lg: Dp = 24.dp,
    val xl: Dp = 32.dp,
    val section: Dp = 40.dp,
    val sectionLg: Dp = 48.dp,
    val minTouchTarget: Dp = 48.dp,
)

@Immutable
data class GlacierRadii(
    val leaf: Dp = 0.dp,
    val action: Dp = GlacierRadius.Action,
    val control: Dp = GlacierRadius.Control,
    val well: Dp = GlacierRadius.Well,
    val sheet: Dp = GlacierRadius.Sheet,
    val chip: Dp = GlacierRadius.Chip,
    val badge: Dp = GlacierRadius.Badge,
    val input: Dp = GlacierRadius.Input,
    val card: Dp = GlacierRadius.Card,
    val panel: Dp = GlacierRadius.Panel,
    val pill: Dp = GlacierRadius.Pill,
) {
    /** Concentric inner corner radius (`max(outer - inset, 4.dp)`). */
    fun concentricInner(outer: Dp, inset: Dp): Dp = (outer - inset).coerceAtLeast(4.dp)
}

/**
 * Factory bridging `GlacierTokens.generated.kt` directly to [GlacierColorScheme] and Material 3.
 */
object GlacierPaletteFactory {
    fun resolve(
        darkTheme: Boolean,
        highContrast: Boolean = false,
        cvdPlus: Boolean = false,
        reduceTransparency: Boolean = false,
    ): GlacierColorScheme {
        val generated = resolveGlacierColorScheme(
            isDark = darkTheme,
            isHighContrast = highContrast,
            isCvdPlus = cvdPlus,
            reduceTransparency = reduceTransparency,
        )
        return GlacierColorScheme(tokens = generated)
    }

    /**
     * Map actions to primary, cobalt to secondary and recoverable errors to Ember.
     */
    fun toMaterialColorScheme(scheme: GlacierColorScheme): ColorScheme =
        if (scheme.isDark) {
            darkColorScheme(
                primary = scheme.action,
                onPrimary = scheme.onAction,
                primaryContainer = scheme.glacierField,
                onPrimaryContainer = scheme.onGlacierField,
                secondary = scheme.accentSystem,
                onSecondary = scheme.well,
                secondaryContainer = scheme.signalWash,
                onSecondaryContainer = scheme.ink,
                tertiary = scheme.lagoonInk,
                onTertiary = scheme.well,
                tertiaryContainer = scheme.lagoonWash,
                onTertiaryContainer = scheme.lagoonInk,
                background = scheme.canvas,
                onBackground = scheme.ink,
                surface = scheme.canvas,
                onSurface = scheme.ink,
                surfaceVariant = scheme.well,
                onSurfaceVariant = scheme.ink2,
                surfaceContainerLowest = scheme.surface,
                surfaceContainerLow = scheme.well,
                surfaceContainer = scheme.chromeBarContainer,
                surfaceContainerHigh = scheme.raised,
                surfaceContainerHighest = scheme.raised,
                outline = scheme.lineControl,
                outlineVariant = scheme.lineHair,
                error = scheme.emberInk,
                onError = scheme.well,
                errorContainer = scheme.emberWash,
                onErrorContainer = scheme.emberInk,
            )
        } else {
            lightColorScheme(
                primary = scheme.action,
                onPrimary = scheme.onAction,
                primaryContainer = scheme.glacierField,
                onPrimaryContainer = scheme.onGlacierField,
                secondary = scheme.accentSystem,
                onSecondary = scheme.onGlacier,
                secondaryContainer = scheme.signalWash,
                onSecondaryContainer = scheme.ink,
                tertiary = scheme.lagoonInk,
                onTertiary = scheme.onGlacier,
                tertiaryContainer = scheme.lagoonWash,
                onTertiaryContainer = scheme.lagoonInk,
                background = scheme.canvas,
                onBackground = scheme.ink,
                surface = scheme.canvas,
                onSurface = scheme.ink,
                surfaceVariant = scheme.well,
                onSurfaceVariant = scheme.ink2,
                surfaceContainerLowest = scheme.surface,
                surfaceContainerLow = scheme.well,
                surfaceContainer = scheme.chromeBarContainer,
                surfaceContainerHigh = scheme.raised,
                surfaceContainerHighest = scheme.raised,
                outline = scheme.lineControl,
                outlineVariant = scheme.lineHair,
                error = scheme.emberInk,
                onError = scheme.onGlacier,
                errorContainer = scheme.emberWash,
                onErrorContainer = scheme.emberInk,
            )
        }
}

/**
 * Provide the inverse CTA and field-specific inks on the cobalt masthead.
 */
@Composable
fun ProvideDarkFieldGlacierColors(
    content: @Composable () -> Unit,
) {
    val current = LocalGlacierColors.current
    val darkResolved = remember(current) {
        GlacierPaletteFactory.resolve(
            darkTheme = true,
            highContrast = current.isHighContrast,
            cvdPlus = current.isCvdPlus,
            reduceTransparency = current.prefersOpaqueChrome,
        ).copy(
            glacierField = current.glacierField,
            onGlacierField = current.onGlacierField,
            ink = current.tokens.fieldInk,
            ink2 = current.tokens.fieldDim,
            ink3 = current.tokens.fieldDim,
            lineControl = current.tokens.fieldStroke,
            ctaForeground = current.glacierField,
            isHostDark = current.isHostDark,
            action = current.onGlacierField,
            onAction = current.glacierField,
        )
    }
    CompositionLocalProvider(LocalGlacierColors provides darkResolved, content = content)
}

val LocalGlacierColors = staticCompositionLocalOf { GlacierPaletteFactory.resolve(darkTheme = false) }
val LocalGlacierType = staticCompositionLocalOf { GlacierTypographyDefaults.create() }
val LocalGlacierSpacing = staticCompositionLocalOf { GlacierSpacing() }
val LocalGlacierRadii = staticCompositionLocalOf { GlacierRadii() }
val LocalGlacierMotionConfig = staticCompositionLocalOf { GlacierMotionConfig() }
val LocalGlacierGlowClaimant = staticCompositionLocalOf { GlacierGlowClaimant.NONE }
val LocalGlacierActiveGlowTarget = staticCompositionLocalOf<String?> { null }

/**
 * Root Glacier Ledger Material 3 Expressive adaptive theme (`SPEC-16 §2.4.3`, `§3.2`).
 *
 * Supplies both [LocalGlacierColors] and the raw generated `dev.hpm.glacier.tokens.LocalGlacierColors`,
 * enforces deterministic opaque-chrome collapse under High Contrast / `CVD+` / reduced transparency,
 * omits decorative WebP brand art when accessibility collapse is active, and configures
 * `MotionScheme.expressive()` (collapsed when `ANIMATOR_DURATION_SCALE == 0` or `disableMotion`).
 */
@Composable
fun GlacierTheme(
    appearance: GlacierAppearanceMode = GlacierAppearanceMode.SYSTEM,
    contrast: GlacierContrastMode = GlacierContrastMode.STANDARD,
    cvd: GlacierCvdMode = GlacierCvdMode.OFF,
    reduceTransparency: Boolean = false,
    disableMotion: Boolean = false,
    frozenMotionPhase: Float? = null,
    glowClaimant: GlacierGlowClaimant = GlacierGlowClaimant.NONE,
    activeGlowTarget: String? = null,
    fontFamilies: GlacierFontFamilies = GlacierFontFamilies(),
    content: @Composable () -> Unit,
) {
    val systemDark = isSystemInDarkTheme()
    val darkTheme = when (appearance) {
        GlacierAppearanceMode.SYSTEM -> systemDark
        GlacierAppearanceMode.LIGHT -> false
        GlacierAppearanceMode.DARK -> true
    }
    val highContrast = contrast == GlacierContrastMode.MORE
    val cvdPlus = cvd == GlacierCvdMode.PLUS

    val context = LocalContext.current
    val fontScale = LocalDensity.current.fontScale
    val systemReducedMotion = remember(context) { GlacierMotionSpecs.isSystemAnimatorDisabled(context) }
    val motionConfig = remember(disableMotion, systemReducedMotion, frozenMotionPhase) {
        GlacierMotionConfig(
            reducedMotion = disableMotion || systemReducedMotion,
            frozenPhase = frozenMotionPhase,
        )
    }

    val glacierColors = remember(darkTheme, highContrast, cvdPlus, reduceTransparency) {
        GlacierPaletteFactory.resolve(
            darkTheme = darkTheme,
            highContrast = highContrast,
            cvdPlus = cvdPlus,
            reduceTransparency = reduceTransparency,
        )
    }
    val typeScale = remember(fontFamilies, fontScale) {
        GlacierTypographyDefaults.create(fontFamilies, fontScale = fontScale)
    }
    val materialScheme = remember(glacierColors) {
        GlacierPaletteFactory.toMaterialColorScheme(glacierColors)
    }
    val spacing = remember { GlacierSpacing() }
    val radii = remember { GlacierRadii() }

    CompositionLocalProvider(
        GeneratedLocalGlacierColors provides glacierColors.tokens,
        LocalGlacierColors provides glacierColors,
        LocalGlacierType provides typeScale,
        LocalGlacierSpacing provides spacing,
        LocalGlacierRadii provides radii,
        LocalGlacierMotionConfig provides motionConfig,
        LocalGlacierGlowClaimant provides glowClaimant,
        LocalGlacierActiveGlowTarget provides activeGlowTarget,
    ) {
        MaterialExpressiveTheme(
            colorScheme = materialScheme,
            motionScheme = if (motionConfig.reducedMotion) MotionScheme.standard() else MotionScheme.expressive(),
            typography = typeScale.material,
            content = content,
        )
    }
}
