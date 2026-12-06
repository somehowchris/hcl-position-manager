package dev.hpm.glacier.bridge

import android.content.Intent
import kotlinx.serialization.Serializable

/**
 * Unified deterministic snapshot & CI test harness overrides (`ADR-031 §5`, `SPEC-16 §7.1`).
 *
 * Parses all 9 canonical `HPM_TEST_*` flags from Android `Intent` extras first, then JVM
 * system properties (`-DHPM_TEST_*`), then process environment variables.
 */
@Serializable
data class TestHarnessConfig(
    val frozenClockMs: Long? = null,
    val disableMotion: Boolean = false,
    val motionPhase: Float? = null,
    val theme: ThemePreference? = null,
    val contrast: ContrastPreference? = null,
    val cvd: CvdPreference? = null,
    val locale: String? = null,
    val dynamicType: String? = null,
    val fixtureMode: Boolean = false,
) {
    val dynamicTypeFontScaleOverride: Float?
        get() = when (dynamicType?.lowercase()) {
            "xsmall" -> 0.85f
            "default" -> 1.0f
            "ax3" -> 1.35f
            "ax5" -> 2.0f
            else -> null
        }

    /** Normalized animation phase in integer basis points (`0..=10_000`) matching Rust `hpm-app-core`. */
    val motionPhaseBps: Int?
        get() = motionPhase?.let { (it.coerceIn(0f, 1f) * 10_000f + 0.5f).toInt().coerceIn(0, 10_000) }

    /**
     * Encodes this configuration into the exact strict JSON schema accepted by
     * `dev.hpm.glacier.ffi.HpmCoreHandle.newFixtureDemo(configJson)` (`crates/hpm-app-core/src/test_hooks.rs`).
     */
    fun toRustCoreConfigJson(): String {
        val fields = mutableListOf<String>()
        frozenClockMs?.let { fields += "\"frozen_clock_ms\":$it" }
        fields += "\"motion\":\"${if (disableMotion) "disabled" else "enabled"}\""
        motionPhaseBps?.let { fields += "\"motion_phase_bps\":$it" }
        theme?.let { fields += "\"theme\":\"${it.name.lowercase()}\"" }
        cvd?.let { fields += "\"cvd\":\"${it.name.lowercase()}\"" }
        contrast?.let { fields += "\"contrast\":\"${it.name.lowercase()}\"" }
        dynamicType?.let { raw ->
            val mappedDt = when (raw.lowercase().replace("-", "_")) {
                "xsmall", "x_small" -> "x_small"
                "small" -> "small"
                "medium" -> "medium"
                "xlarge", "x_large" -> "x_large"
                "xxlarge", "xx_large", "x_x_large" -> "x_x_large"
                "ax1" -> "ax1"
                "ax2" -> "ax2"
                "ax3" -> "ax3"
                "ax4" -> "ax4"
                "ax5" -> "ax5"
                else -> "default"
            }
            fields += "\"dynamic_type\":\"$mappedDt\""
        }
        locale?.let { raw ->
            val mapped = when (raw.lowercase()) {
                "de-ch", "de_ch" -> "de-CH"
                "pseudo" -> "pseudo"
                else -> "en-US"
            }
            fields += "\"locale\":\"$mapped\""
        }
        fields += "\"fixture_mode\":$fixtureMode"
        return "{${fields.joinToString(",")}}"
    }

    companion object {
        const val KEY_FROZEN_CLOCK_MS = "HPM_TEST_FROZEN_CLOCK_MS"
        const val KEY_DISABLE_MOTION = "HPM_TEST_DISABLE_MOTION"
        const val KEY_MOTION_PHASE = "HPM_TEST_MOTION_PHASE"
        const val KEY_THEME = "HPM_TEST_THEME"
        const val KEY_CONTRAST = "HPM_TEST_CONTRAST"
        const val KEY_CVD = "HPM_TEST_CVD"
        const val KEY_LOCALE = "HPM_TEST_LOCALE"
        const val KEY_DYNAMIC_TYPE = "HPM_TEST_DYNAMIC_TYPE"
        const val KEY_FIXTURE_MODE = "HPM_TEST_FIXTURE_MODE"

        val ALL_KEYS: List<String> = listOf(
            KEY_FROZEN_CLOCK_MS,
            KEY_DISABLE_MOTION,
            KEY_MOTION_PHASE,
            KEY_THEME,
            KEY_CONTRAST,
            KEY_CVD,
            KEY_LOCALE,
            KEY_DYNAMIC_TYPE,
            KEY_FIXTURE_MODE,
        )

        /** Default frozen fixture clock matching `fixtures/ui/manifest.json` (`2026-11-28T14:30:00Z`). */
        const val DEFAULT_FIXTURE_CLOCK_MS: Long = 1_795_876_200_000L

        fun fromIntentAndSystem(intent: Intent?): TestHarnessConfig {
            val map = buildMap {
                for (key in ALL_KEYS) {
                    val value = readIntentExtra(intent, key)
                        ?: System.getProperty(key)?.takeIf { it.isNotBlank() }
                        ?: System.getenv(key)?.takeIf { it.isNotBlank() }
                    if (value != null) {
                        put(key, value)
                    }
                }
            }
            return fromMap(map)
        }

        fun fromMap(raw: Map<String, String>): TestHarnessConfig {
            val frozenClockMs = raw[KEY_FROZEN_CLOCK_MS]?.trim()?.toLongOrNull()
            val disableMotion = parseBoolFlag(raw[KEY_DISABLE_MOTION])
            val motionPhase = raw[KEY_MOTION_PHASE]?.trim()?.toFloatOrNull()?.coerceIn(0f, 1f)
            val theme = when (raw[KEY_THEME]?.trim()?.lowercase()) {
                "light" -> ThemePreference.LIGHT
                "dark" -> ThemePreference.DARK
                "system" -> ThemePreference.SYSTEM
                else -> null
            }
            val contrast = when (raw[KEY_CONTRAST]?.trim()?.lowercase()) {
                "more", "high" -> ContrastPreference.MORE
                "standard" -> ContrastPreference.STANDARD
                else -> null
            }
            val cvd = when (raw[KEY_CVD]?.trim()?.lowercase()) {
                "plus", "on", "true", "1" -> CvdPreference.PLUS
                "off", "false", "0" -> CvdPreference.OFF
                else -> null
            }
            val locale = raw[KEY_LOCALE]?.trim()?.takeIf { it.isNotEmpty() }
            val dynamicType = raw[KEY_DYNAMIC_TYPE]?.trim()?.takeIf { it.isNotEmpty() }
            val fixtureMode = parseBoolFlag(raw[KEY_FIXTURE_MODE])

            return TestHarnessConfig(
                frozenClockMs = frozenClockMs,
                disableMotion = disableMotion,
                motionPhase = motionPhase,
                theme = theme,
                contrast = contrast,
                cvd = cvd,
                locale = locale,
                dynamicType = dynamicType,
                fixtureMode = fixtureMode,
            )
        }

        private fun parseBoolFlag(value: String?): Boolean =
            when (value?.trim()?.lowercase()) {
                "1", "true", "yes", "on" -> true
                else -> false
            }

        private fun readIntentExtra(intent: Intent?, key: String): String? {
            val extras = intent?.extras ?: return null
            if (!extras.containsKey(key)) return null
            @Suppress("DEPRECATION")
            val anyVal = extras.get(key) ?: return null
            return anyVal.toString().takeIf { it.isNotBlank() }
        }
    }
}
