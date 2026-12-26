package dev.hpm.glacier.widgets

import kotlinx.serialization.Serializable

/**
 * Pre-projected, zero-PII, zero-float widget snapshot (`WidgetSnapshotV1`, `<= 32 KiB`).
 *
 * Defaults strictly to an **empty, masked, unconnected** state (zero fabricated balances or
 * timestamps before live backend hydration, `P0-01`, `P2-13`, `P2-14`).
 *
 * Read exclusively from Android `DataStore` by Jetpack Glance extensions — NEVER loads
 * `hpm-app-ffi` Rust runtime or raw wallet addresses (`SPEC-17 §3.2`, `INV-NAT-08`).
 */
@Serializable
data class GlacierWidgetSnapshot(
    val schemaVersion: Int = 3,
    val updatedAtUnixMs: Long = 0L,
    val staleAfterUnixMs: Long = 0L,
    val asOfLabel: String = "Not connected",
    val baseCurrency: String = "USDC",
    val netRealizableDisplay: String = "\u2014",
    val accountingMarkDisplay: String = "\u2014",
    val inTransitUsdcDisplay: String? = null,
    val awaitingWave1Display: String = "0.00 USDC",
    val delta24hDisplay: String = "\u2014",
    val exitGapBps: Int = 0,
    val minHealthFactorBps: Int? = null,
    val policyFloorBps: Int = 15_000,
    val liqDistanceLabel: String = "No borrow exposure",
    val sentinelSeverityLevel: Int = 0, // 0=Nominal, 1=Caution, 2=High, 3=Critical
    val sentinelLabel: String = "Not connected",
    val sentinelHeadline: String = "Connect local hpm serve",
    val sentinelChainSummary: String = "No active feeds",
    val pipelineHeartbeatHealthy: Boolean = false,
    val activeSagaCount: Int = 0,
    val nextSagaRouteLabel: String = "",
    val nextSagaEtaLabel: String = "",
    val parkedSagaDayLabel: String? = null,
    val blockPinLabel: String = "Offline",
    val privacyRedacted: Boolean = true,
    /** When `true`, app-wide Privacy Mode overrides any local widget reveal immediately (`P2-13`). */
    val globalPrivacyEnforced: Boolean = false,
    val isConnected: Boolean = false,
    val isDemoMode: Boolean = false,
    /** Unix epoch ms when a temporary widget reveal automatically re-hides (`+2 min`). */
    val privacyAutoRehideAtUnixMs: Long? = null,
) {
    /**
     * Returns true when financial values must be masked (global app privacy enforced, widget-local
     * privacy redacted, OR the 2-minute temporary reveal TTL expired).
     */
    fun isEffectivelyRedacted(nowUnixMs: Long): Boolean {
        if (globalPrivacyEnforced || privacyRedacted) return true
        val rehideAt = privacyAutoRehideAtUnixMs ?: return false
        return nowUnixMs >= rehideAt
    }

    /** Returns true when this widget snapshot is unconnected or past its declared freshness deadline. */
    fun isStale(nowUnixMs: Long): Boolean {
        if (!isConnected && !isDemoMode) return true
        return staleAfterUnixMs > 0L && nowUnixMs > staleAfterUnixMs
    }

    /** Computes an honest relative freshness label strictly from [updatedAtUnixMs] (`P2-14`). */
    fun honestFreshnessLabel(nowUnixMs: Long): String {
        if (!isConnected && !isDemoMode) return "Not connected"
        if (isDemoMode) return "Offline demo"
        if (updatedAtUnixMs <= 0L) return asOfLabel
        val ageSecs = ((nowUnixMs - updatedAtUnixMs) / 1_000L).coerceAtLeast(0L)
        return when {
            ageSecs < 60L -> "as of ${ageSecs}s ago"
            ageSecs < 3_600L -> "as of ${ageSecs / 60L}m ago"
            else -> "as of ${ageSecs / 3_600L}h ago"
        }
    }

    companion object {
        const val MAX_SERIALIZED_BYTES: Int = 32_768
        const val PRIVACY_MASK: String = "\u2022\u2022\u2022\u2022"
        /** Mandatory 2-minute auto-rehide TTL when a user reveals balances on `GlacierNavWidget`. */
        const val PRIVACY_AUTO_REHIDE_MS: Long = 120_000L
        /** Default freshness window (`5 min`) before widgets show muted `"as of ..."` state. */
        const val DEFAULT_STALE_WINDOW_MS: Long = 300_000L
    }
}
