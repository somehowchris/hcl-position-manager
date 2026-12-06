package dev.hpm.glacier.widgets

import kotlinx.serialization.Serializable

/**
 * Pre-projected, zero-PII, zero-float widget snapshot (`WidgetSnapshotV1`, `<= 32 KiB`).
 *
 * Read exclusively from Android `DataStore` by Jetpack Glance extensions — NEVER loads
 * `hpm-app-ffi` Rust runtime or raw wallet addresses (`SPEC-17 §3.2`, `INV-NAT-08`).
 */
@Serializable
data class GlacierWidgetSnapshot(
    val schemaVersion: Int = 2,
    val updatedAtUnixMs: Long = 1_795_876_200_000L,
    val staleAfterUnixMs: Long = 1_795_876_500_000L,
    val asOfLabel: String = "as of 12s ago",
    val baseCurrency: String = "USDC",
    val netRealizableDisplay: String = "428,910.40 USDC",
    val inTransitUsdcDisplay: String? = "49,988.60 USDC",
    val delta24hDisplay: String = "+1,240.40 USDC (+29 bps)",
    val exitGapBps: Int = 34,
    val minHealthFactorBps: Int? = 18_200,
    val policyFloorBps: Int = 15_000,
    val liqDistanceLabel: String = "+45% buffer",
    val sentinelSeverityLevel: Int = 1, // 0=Nominal, 1=Caution, 2=High, 3=Critical
    val sentinelLabel: String = "1 Caution",
    val sentinelChainSummary: String = "ETH \u00b7 Base \u00b7 OP \u00b7 Arb",
    val pipelineHeartbeatHealthy: Boolean = true,
    val activeSagaCount: Int = 2,
    val nextSagaRouteLabel: String = "ETH -> Base \u00b7 Across v3",
    val nextSagaEtaLabel: String = "00:12 \u00b7 4/6 Base",
    val parkedSagaDayLabel: String? = null,
    val blockPinLabel: String = "Base \u00b7 12s",
    val privacyRedacted: Boolean = false,
    /** Unix epoch ms when a temporary widget reveal automatically re-hides (`+2 min`). */
    val privacyAutoRehideAtUnixMs: Long? = null,
) {
    /** Returns true when financial values must be masked (explicitly redacted OR 2-min reveal expired). */
    fun isEffectivelyRedacted(nowUnixMs: Long): Boolean {
        if (privacyRedacted) return true
        val rehideAt = privacyAutoRehideAtUnixMs ?: return false
        return nowUnixMs >= rehideAt
    }

    /** Returns true when this widget snapshot has passed its declared freshness deadline. */
    fun isStale(nowUnixMs: Long): Boolean = staleAfterUnixMs > 0L && nowUnixMs > staleAfterUnixMs

    companion object {
        const val MAX_SERIALIZED_BYTES: Int = 32_768
        const val PRIVACY_MASK: String = "\u2022\u2022\u2022\u2022"
        /** Mandatory 2-minute auto-rehide TTL when a user reveals balances on `GlacierNavWidget`. */
        const val PRIVACY_AUTO_REHIDE_MS: Long = 120_000L
        /** Default freshness window (`5 min`) before widgets show muted `"as of ..."` state. */
        const val DEFAULT_STALE_WINDOW_MS: Long = 300_000L
    }
}
