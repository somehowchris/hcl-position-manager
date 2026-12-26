package dev.hpm.glacier.bridge

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/**
 * Strongly typed Kotlin facade aligned 1:1 with the UniFFI 0.31.2 bindings generated at
 * `integrations/hpm-app-ffi/generated/kotlin/dev/hpm/glacier/ffi/hpm_app_ffi.kt`
 * (`package dev.hpm.glacier.ffi`, cdylib `"hpm_app_ffi"`).
 *
 * Strictly zero business logic and zero private-key custody (`INV-CLI-06`).
 */
interface HpmCoreBridge : AutoCloseable {
    val abiVersion: String
    val watchSnapshotMaxBytes: Int

    fun currentRevision(): Long
    fun dispatchJson(commandJson: String): NativeDispatchOutput
    fun snapshotJson(): String
    fun snapshotIfChangedJson(sinceRevision: Long): String?
    fun sliceRevisionsJson(): String
    fun sliceJson(sliceName: String): String
    fun signGateJson(): String
    fun analyzeHclJson(source: String): String
    fun exportWatchSnapshotV1(): ByteArray
    fun subscribeRevisions(onRevision: (revision: Long, dirtyMask: Int, dirtySlicesJson: String) -> Unit): Long
    fun unsubscribeRevisions(subscriptionId: Long): Boolean

    fun openJournal(path: String): HpmJournalBridge

    /** Top-level UniFFI `derive_hpm_link_sas(initiator_pk, responder_pk, sas_salt) -> String`. */
    fun deriveHpmLinkSas(
        initiatorPk: ByteArray,
        responderPk: ByteArray,
        sasSalt: ByteArray,
    ): String = HpmLinkEnvelopeAuth.deriveVisualSas(initiatorPk, responderPk, sasSalt)

    fun verifyHpmLinkEnvelope(
        sharedKey: ByteArray,
        envelopeBytes: ByteArray,
        expectedDigestHex: String,
    ): HpmLinkVerifyResult

    fun validateZeroPiiPushJson(payloadJson: String): Result<String>

    /** Top-level UniFFI `log_exit_gap_position_bps(u32) -> u16`. */
    fun logExitGapPositionBps(gapBps: Int): Int

    /** Top-level UniFFI `classify_saga_horizon_json(u64, u64, u64) -> String`. */
    fun classifySagaHorizonJson(startedAtUnixMs: Long, nowUnixMs: Long, remainingEtaSecs: Long): String

    /** Top-level UniFFI `evaluate_pipeline_heartbeat_json(u64, u64, String?) -> String`. */
    fun evaluatePipelineHeartbeatJson(lastHeartbeatUnixMs: Long, nowUnixMs: Long, priorWarnedStageJson: String?): String

    /** Top-level UniFFI `overnight_summary_json(String, u64) -> String`. */
    fun overnightSummaryJson(eventsJson: String, generatedAtUnixMs: Long): String

    companion object {
        /** Exact 10 canonical `snake_case` slice names accepted by `HpmCoreHandle.sliceJson`. */
        val CANONICAL_SLICE_NAMES: List<String> = listOf(
            "review",
            "rail_map",
            "strata",
            "fleet",
            "history",
            "score",
            "sentinel",
            "saga",
            "signing_handoff",
            "shell",
        )

        const val WATCH_SNAPSHOT_MAX_BYTES: Int = 16_384
    }
}

/**
 * Strongly typed Kotlin facade mirroring `dev.hpm.glacier.ffi.HpmJournalHandle` (`NAT-004`).
 */
interface HpmJournalBridge : AutoCloseable {
    fun recordPreparedJson(recordJson: String): String
    fun recordHandoff(intentId: String, nowUnixMs: Long): String
    fun recordWalletRejected(intentId: String, nowUnixMs: Long, reason: String): String
    fun beginReconciliation(intentId: String, nowUnixMs: Long): String
    fun reconcileNonceObservationJson(intentId: String, observationJson: String): NativeReconciliationOutput
    fun markExpired(intentId: String, nowUnixMs: Long, reason: String): String
    fun assertSafeToRetry(intentId: String)
    fun getIntentJson(intentId: String): String?
    fun listPendingIntentsJson(): String
    fun listAllIntentsJson(): String
}

data class NativeDispatchOutput(
    val revision: Long,
    val dirtyMask: Int,
    val dirtySlicesJson: String,
    val effectsJson: String,
)

data class NativeReconciliationOutput(
    val recordJson: String,
    val outcomeJson: String,
    val allowsRetry: Boolean,
)

/**
 * [HpmCoreClient] backed by the real Rust UniFFI 0.31.2 [HpmCoreBridge] (`dev.hpm.glacier.ffi`).
 *
 * Activated when `hpm.enableUniFfiNative=true` and `hpm-app-ffi.aar` / `libhpm_app_ffi.so` is staged.
 * Preserves the operator's selected [ExternalWalletKind] independently of Rust's transport enum (`P0-10`).
 */
class UniFfiHpmCoreClient(
    private val bridge: HpmCoreBridge,
    private val fallbackDelegate: FixtureHpmCoreClient,
    private val json: Json = DefaultBridgeJson,
    @Suppress("UNUSED_PARAMETER")
    private val journalStore: SigningIntentJournalStore? = null,
) : HpmCoreClient, AutoCloseable {

    override val backendKind: String = "uniffi-native (${bridge.abiVersion})"

    /** Preserves concrete Android wallet app choice across Rust transport-only updates (`P0-10`). */
    @Volatile
    private var selectedWalletOverride: ExternalWalletKind? = null

    override fun snapshot(): ViewModelSnapshot {
        val raw = bridge.snapshotJson()
        return RustWireAdapter.decodeSnapshot(raw, json, selectedWalletOverride)
    }

    override fun snapshotIfChanged(sinceRevision: Long): ViewModelSnapshot? {
        val raw = bridge.snapshotIfChangedJson(sinceRevision) ?: return null
        return RustWireAdapter.decodeSnapshot(raw, json, selectedWalletOverride)
    }

    override fun dispatch(command: AppCommand): DispatchResult {
        when (command) {
            is AppCommand.SelectSigningWallet -> selectedWalletOverride = command.wallet
            is AppCommand.InitiateSigningHandoff -> selectedWalletOverride = command.wallet
            else -> Unit
        }
        val current = if (needsCurrentSnapshot(command)) snapshot() else null
        val cmdJson = RustWireAdapter.encodeCommand(command, current, json)
        val out = bridge.dispatchJson(cmdJson)
        val snap = snapshot()
        val effects = RustWireAdapter.decodeEffects(out.effectsJson, snap, json)
        // Two-phase durability (`P0-05`): `PersistSigningIntent` is returned in `effects` for
        // `HpmEffectCoordinator` to commit atomically via `journalStore` and acknowledge with
        // `SigningIntentPersisted` / `SigningIntentPersistFailed` BEFORE any wallet launch!
        return DispatchResult(
            revision = out.revision,
            sliceRevs = snap.sliceRevs,
            effects = effects,
        )
    }

    private fun needsCurrentSnapshot(command: AppCommand): Boolean = when (command) {
        AppCommand.ToggleHazardPreview,
        is AppCommand.UpdateFleetFilter,
        is AppCommand.InitiateSigningHandoff,
        is AppCommand.ReconcileSigningIntent,
        is AppCommand.RecordMultisigProgress,
        AppCommand.ClearSigningIntent,
        is AppCommand.ConfirmHpmLinkSas,
        -> true
        else -> false
    }

    override fun analyzeHcl(source: String): List<HclDiagnostic> {
        val raw = bridge.analyzeHclJson(source)
        return RustWireAdapter.decodeHclAnalysisDiagnostics(raw, json)
    }

    override fun deriveHpmLinkSas(
        initiatorPk: ByteArray,
        responderPk: ByteArray,
        sasSalt: ByteArray,
    ): String = bridge.deriveHpmLinkSas(initiatorPk, responderPk, sasSalt)

    override fun verifyHpmLinkEnvelope(
        sharedKey: ByteArray,
        envelopeBytes: ByteArray,
        expectedDigestHex: String,
    ): HpmLinkVerifyResult = bridge.verifyHpmLinkEnvelope(sharedKey, envelopeBytes, expectedDigestHex)

    override fun exportCompactSnapshotBytes(): ByteArray {
        return runCatching {
            bridge.exportWatchSnapshotV1()
        }.getOrElse {
            fallbackDelegate.exportCompactSnapshotBytes()
        }
    }

    override fun logExitGapPositionBps(gapBps: Int): Int {
        return runCatching {
            bridge.logExitGapPositionBps(gapBps.coerceAtLeast(0))
        }.getOrElse {
            fallbackDelegate.logExitGapPositionBps(gapBps)
        }
    }

    override fun classifySagaHorizon(
        startedAtUnixMs: Long,
        nowUnixMs: Long,
        remainingEtaSecs: Long,
    ): LiveActivityHorizon {
        return runCatching {
            val raw = bridge.classifySagaHorizonJson(startedAtUnixMs, nowUnixMs, remainingEtaSecs)
            json.decodeFromString<LiveActivityHorizon>(raw)
        }.getOrElse {
            fallbackDelegate.classifySagaHorizon(startedAtUnixMs, nowUnixMs, remainingEtaSecs)
        }
    }

    override fun evaluatePipelineHeartbeat(
        heartbeat: PipelineHeartbeat,
        nowUnixMs: Long,
    ): HeartbeatStatus {
        return runCatching {
            val priorJson = heartbeat.priorWarnedStage()?.let { json.encodeToString(it) }
            val raw = bridge.evaluatePipelineHeartbeatJson(heartbeat.lastHeartbeatUnixMs, nowUnixMs, priorJson)
            json.decodeFromString<HeartbeatStatus>(raw)
        }.getOrElse {
            fallbackDelegate.evaluatePipelineHeartbeat(heartbeat, nowUnixMs)
        }
    }

    override fun buildOvernightSummary(
        events: List<OvernightHandledEvent>,
        generatedAtUnixMs: Long,
    ): OvernightSummary {
        return runCatching {
            val raw = bridge.overnightSummaryJson(json.encodeToString(events), generatedAtUnixMs)
            json.decodeFromString<OvernightSummary>(raw)
        }.getOrElse {
            fallbackDelegate.buildOvernightSummary(events, generatedAtUnixMs)
        }
    }

    override fun close() {
        bridge.close()
    }

    companion object {
        fun tryCreate(
            config: TestHarnessConfig,
            journalStore: SigningIntentJournalStore,
            json: Json = DefaultBridgeJson,
        ): UniFfiHpmCoreClient? {
            if (!BuildConfig.UNIFFI_NATIVE_ENABLED) return null
            val bridge = HpmCoreBridgeFactory.tryOpen(config) ?: return null
            return UniFfiHpmCoreClient(
                bridge = bridge,
                fallbackDelegate = FixtureHpmCoreClient(config, journalStore),
                json = json,
                journalStore = journalStore,
            )
        }

        /** Opens a Rust `redb`-backed [UniFfiSigningIntentStore] when native UniFFI is enabled. */
        fun tryOpenNativeJournalStore(
            path: String,
            json: Json = DefaultBridgeJson,
        ): UniFfiSigningIntentStore? {
            if (!BuildConfig.UNIFFI_NATIVE_ENABLED) return null
            val bridge = HpmCoreBridgeFactory.tryOpenJournal(path) ?: return null
            return UniFfiSigningIntentStore(bridge, json)
        }
    }
}
