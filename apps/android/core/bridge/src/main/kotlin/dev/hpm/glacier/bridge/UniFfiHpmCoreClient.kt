package dev.hpm.glacier.bridge

import java.lang.ref.WeakReference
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

    /**
     * Single-lock atomic incremental fetch returning `{"revision","slice_revs","slices":{...}}`
     * containing only slices selected by [dirtyMask], or `null` when unsupported by a bridge mock.
     */
    fun dirtySlicesPayloadJson(dirtyMask: Int): String? = null

    /**
     * Single-lock atomic incremental poll returning `{"revision","slice_revs","slices":{...}}`
     * when revision differs from [sinceRevision], or `null` when unchanged or unsupported.
     */
    fun dirtySlicesIfChangedJson(sinceRevision: Long, sinceSliceRevsJson: String): String? = null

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

    private val stateLock = Any()

    /** Preserves concrete Android wallet app choice across Rust transport-only updates (`P0-10`). */
    @Volatile
    private var selectedWalletOverride: ExternalWalletKind? = null

    /** Cached snapshot kept fresh via incremental dirty-slice merges (full fetch only on bootstrap/gap). */
    private var cachedSnapshot: ViewModelSnapshot? = null
        set(value) {
            if (value?.fleet !== field?.fleet) retainedRows = null
            field = value
        }

    // Retain one complete table only across validated filter deltas. A fresh Fleet
    // slice (including a privacy change), reset, full fetch or close drops the index.
    // Larger indexes can serve adjacent taps, but must never keep hidden rows alive.
    private var transientRows: WeakReference<Map<String, FleetPositionRow>>? = null
    private var retainedRows: Map<String, FleetPositionRow>? = null
        get() = field ?: transientRows?.get()
        set(value) {
            if (value != null && value.size > MAX_RETAINED_ROWS) {
                field = null
                transientRows = WeakReference(value)
            } else {
                transientRows = null
                field = value
            }
        }

    /** Active native revision subscriptions cleaned up on [close]. */
    private val activeSubscriptions = mutableListOf<Long>()

    override fun snapshot(): ViewModelSnapshot = synchronized(stateLock) {
        val cached = cachedSnapshot ?: return@synchronized loadFullSnapshotLocked()
        val currentRev = bridge.currentRevision()
        when {
            currentRev == cached.revision -> applyWalletOverrideLocked(cached)
            currentRev == cached.revision + 1L -> syncIncrementalStepLocked(cached, currentRev)
            else -> loadFullSnapshotLocked()
        }
    }

    override fun snapshotIfChanged(sinceRevision: Long): ViewModelSnapshot? = synchronized(stateLock) {
        val currentRev = bridge.currentRevision()
        if (currentRev <= sinceRevision) return@synchronized null
        val cached = cachedSnapshot ?: return@synchronized loadFullSnapshotLocked()
        when {
            cached.revision == currentRev -> applyWalletOverrideLocked(cached)
            currentRev == cached.revision + 1L -> syncIncrementalStepLocked(cached, currentRev)
            else -> loadFullSnapshotLocked()
        }
    }

    override fun dispatch(command: AppCommand): DispatchResult = synchronized(stateLock) {
        when (command) {
            is AppCommand.SelectSigningWallet -> selectedWalletOverride = command.wallet
            is AppCommand.InitiateSigningHandoff -> selectedWalletOverride = command.wallet
            else -> Unit
        }
        // Eliminate redundant pre-dispatch `snapshotJson()` on the 7 delta commands by reading
        // directly from the incrementally maintained cache (bootstrapping only if uninitialized).
        val current = if (needsCurrentSnapshot(command)) {
            cachedSnapshot ?: loadFullSnapshotLocked()
        } else {
            null
        }
        val cmdJson = RustWireAdapter.encodeCommand(command, current, json)
        val out = bridge.dispatchJson(cmdJson)
        val snap = applyDispatchDeltaLocked(command, out)
        val effects = RustWireAdapter.decodeEffects(out.effectsJson, snap, json)
        // Two-phase durability (`P0-05`): `PersistSigningIntent` is returned in `effects` for
        // `HpmEffectCoordinator` to commit atomically via `journalStore` and acknowledge with
        // `SigningIntentPersisted` / `SigningIntentPersistFailed` BEFORE any wallet launch!
        DispatchResult(
            revision = out.revision,
            sliceRevs = snap.sliceRevs,
            effects = effects,
        )
    }

    /**
     * Observer wakeup refresh path: merges ONLY dirty slices into the cached [ViewModelSnapshot]
     * when [revision] advances contiguously, falling back to full `snapshotJson()` only on initial
     * bootstrap, revision gap, or revision reset.
     */
    fun refreshFromRevisionEvent(
        revision: Long,
        dirtyMask: Int,
        dirtySlicesJson: String,
    ): ViewModelSnapshot = synchronized(stateLock) {
        val prev = cachedSnapshot ?: return@synchronized loadFullSnapshotLocked()
        when {
            revision == prev.revision -> applyWalletOverrideLocked(prev)
            revision == prev.revision + 1L -> syncDirtySlicesLocked(prev, revision, dirtyMask, dirtySlicesJson)
            else -> loadFullSnapshotLocked()
        }
    }

    /**
     * Registers a native revision wakeup listener that delivers incrementally merged snapshots
     * without serializing unchanged slices across UniFFI.
     */
    fun observeRevisions(onSnapshot: (ViewModelSnapshot) -> Unit): AutoCloseable {
        val subId = bridge.subscribeRevisions { revision, dirtyMask, dirtySlicesJson ->
            val updated = refreshFromRevisionEvent(revision, dirtyMask, dirtySlicesJson)
            onSnapshot(updated)
        }
        synchronized(stateLock) {
            activeSubscriptions += subId
        }
        return AutoCloseable {
            synchronized(stateLock) {
                activeSubscriptions.remove(subId)
            }
            bridge.unsubscribeRevisions(subId)
        }
    }

    private fun loadFullSnapshotLocked(): ViewModelSnapshot {
        val raw = bridge.snapshotJson()
        val decoded = RustWireAdapter.decodeSnapshot(raw, json, selectedWalletOverride)
        cachedSnapshot = decoded
        return decoded
    }

    private fun applyWalletOverrideLocked(snapshot: ViewModelSnapshot): ViewModelSnapshot {
        val override = selectedWalletOverride ?: return snapshot
        if (snapshot.handoff.selectedWallet == override) return snapshot
        val updated = snapshot.copy(handoff = snapshot.handoff.copy(selectedWallet = override))
        cachedSnapshot = updated
        return updated
    }

    private fun applyDispatchDeltaLocked(command: AppCommand, out: NativeDispatchOutput): ViewModelSnapshot {
        val prev = cachedSnapshot ?: return loadFullSnapshotLocked()
        // Reuse `prev` immediately whenever the cache is already at `out.revision` — covering
        // both no-op dispatches (`dirtyMask == 0`) AND state-changing dispatches (`dirtyMask != 0`)
        // where a synchronous `observeRevisions()` callback already applied the incremental delta
        // before `bridge.dispatchJson()` returned.
        if (out.revision == prev.revision) {
            return applyWalletOverrideLocked(prev)
        }
        if (out.revision == prev.revision + 1L) {
            val filter = command as? AppCommand.UpdateFleetFilter
            return syncDirtySlicesLocked(prev, out.revision, out.dirtyMask, out.dirtySlicesJson, filter)
        }
        // Revision gap or reset: fall back cleanly to full snapshot resync.
        return loadFullSnapshotLocked()
    }

    internal fun indexFleetRows(fleet: FleetSlice): Map<String, FleetPositionRow>? {
        // Bound index construction even when we only keep a weak reference.
        if (fleet.rows.size != fleet.totalPositions || fleet.totalPositions !in 32..MAX_INDEXED_ROWS) return null
        // Preserve the 256 Ki character limit for strongly retained tables.
        val limit = if (fleet.totalPositions <= MAX_RETAINED_ROWS) MAX_RETAINED_ROWS else MAX_INDEXED_ROWS
        var remainingChars = 256L * limit
        val index = HashMap<String, FleetPositionRow>(fleet.totalPositions)
        for (row in fleet.rows) {
            remainingChars -= row.positionId.length.toLong() + row.label.length + row.protocol.length +
                row.chainLabel.length + row.holderShort.length + row.realizableDisplay.length +
                row.markDisplay.length + row.delta24hDisplay.length + row.glyphId.length +
                row.needsAttentionReason.orEmpty().length
            if (remainingChars < 0 || index.put(row.positionId, row) != null) return null
        }
        return index
    }

    private fun syncDirtySlicesLocked(
        prev: ViewModelSnapshot,
        expectedRevision: Long,
        dirtyMask: Int,
        dirtySlicesJson: String,
        filter: AppCommand.UpdateFleetFilter? = null,
    ): ViewModelSnapshot {
        val canFilter = filter != null && (filter.query != null || filter.chain != null) &&
            dirtyMask == (1 shl 3) && dirtySlicesJson == """["fleet"]""" &&
            prev.revision in 0 until Long.MAX_VALUE && prev.sliceRevs.fleetRev in 0 until Long.MAX_VALUE
        val allRows = if (canFilter) retainedRows ?: indexFleetRows(prev.fleet) else null
        val query = filter?.query
        val requestFilter = allRows != null || (canFilter && query != null && prev.fleet.rows.size >= 64 &&
            (query.startsWith(prev.fleet.searchQuery) || prev.fleet.searchQuery.startsWith(query)))
        val filterPoll = if (requestFilter) {
            runCatching {
                bridge.dirtySlicesIfChangedJson(
                    prev.revision,
                    RustWireAdapter.fleetFilterCursor(prev.sliceRevs, membership = allRows != null),
                )
            }.getOrNull()
        } else {
            null
        }
        val payloadRaw = filterPoll ?: runCatching { bridge.dirtySlicesPayloadJson(dirtyMask) }.getOrNull()
        if (payloadRaw != null) {
            var toRetain: Map<String, FleetPositionRow>? = null
            val merged = runCatching {
                RustWireAdapter.decodeDirtySlicesPayload(
                    rawJson = payloadRaw,
                    allowFleetFilter = filterPoll != null,
                    allRows = allRows,
                    retainRows = { toRetain = it },
                    base = prev,
                    json = json,
                    selectedWalletOverride = selectedWalletOverride,
                )
            }.getOrNull()
            if (merged != null &&
                merged.revision == expectedRevision &&
                RustWireAdapter.diffDirtySliceNames(prev.sliceRevs, merged.sliceRevs) != null
            ) {
                cachedSnapshot = merged
                if (toRetain != null) retainedRows = toRetain
                return merged
            }
            return loadFullSnapshotLocked()
        }

        // Standard UniFFI path: fetch `sliceRevisionsJson()` + ONLY dirty slices via `sliceJson(name)`.
        val sliceRevs = runCatching {
            RustWireAdapter.decodeSliceRevisionsJson(bridge.sliceRevisionsJson(), json)
        }.getOrNull() ?: return loadFullSnapshotLocked()

        val revDiffNames = RustWireAdapter.diffDirtySliceNames(prev.sliceRevs, sliceRevs)
            ?: return loadFullSnapshotLocked()

        val reportedNames = runCatching {
            RustWireAdapter.decodeDirtySliceNamesJson(dirtySlicesJson, json)
        }.getOrElse { RustWireAdapter.sliceNamesFromMask(dirtyMask) }

        val dirtyNames = LinkedHashSet<String>(reportedNames.size + revDiffNames.size)
        for (name in reportedNames) {
            if (name in HpmCoreBridge.CANONICAL_SLICE_NAMES) dirtyNames += name
        }
        for (name in revDiffNames) {
            dirtyNames += name
        }

        val fetchedByName = LinkedHashMap<String, String>(dirtyNames.size)
        for (sliceName in dirtyNames) {
            val rawSlice = runCatching { bridge.sliceJson(sliceName) }.getOrNull()
                ?: return loadFullSnapshotLocked()
            fetchedByName[sliceName] = rawSlice
        }

        val merged = runCatching {
            RustWireAdapter.mergeDirtySliceJsonMap(
                revision = expectedRevision,
                sliceRevs = sliceRevs,
                dirtySliceJsonByName = fetchedByName,
                base = prev,
                json = json,
                selectedWalletOverride = selectedWalletOverride,
            )
        }.getOrNull() ?: return loadFullSnapshotLocked()

        // Guard against concurrent mutation advancing the core while individual slices were fetched.
        if (bridge.currentRevision() != expectedRevision) {
            return loadFullSnapshotLocked()
        }
        cachedSnapshot = merged
        return merged
    }

    private fun syncIncrementalStepLocked(
        prev: ViewModelSnapshot,
        expectedRevision: Long,
    ): ViewModelSnapshot {
        val deltaRaw = runCatching {
            bridge.dirtySlicesIfChangedJson(
                sinceRevision = prev.revision,
                sinceSliceRevsJson = RustWireAdapter.encodeSliceRevisionsJson(prev.sliceRevs),
            )
        }.getOrNull()
        if (deltaRaw != null) {
            val merged = runCatching {
                RustWireAdapter.decodeDirtySlicesPayload(
                    rawJson = deltaRaw,
                    base = prev,
                    json = json,
                    selectedWalletOverride = selectedWalletOverride,
                )
            }.getOrNull()
            if (merged != null &&
                merged.revision == expectedRevision &&
                RustWireAdapter.diffDirtySliceNames(prev.sliceRevs, merged.sliceRevs) != null
            ) {
                cachedSnapshot = merged
                return merged
            }
            return loadFullSnapshotLocked()
        }

        val sliceRevs = runCatching {
            RustWireAdapter.decodeSliceRevisionsJson(bridge.sliceRevisionsJson(), json)
        }.getOrNull() ?: return loadFullSnapshotLocked()

        val dirtyNames = RustWireAdapter.diffDirtySliceNames(prev.sliceRevs, sliceRevs)
            ?: return loadFullSnapshotLocked()

        val fetchedByName = LinkedHashMap<String, String>(dirtyNames.size)
        for (sliceName in dirtyNames) {
            val rawSlice = runCatching { bridge.sliceJson(sliceName) }.getOrNull()
                ?: return loadFullSnapshotLocked()
            fetchedByName[sliceName] = rawSlice
        }

        val merged = runCatching {
            RustWireAdapter.mergeDirtySliceJsonMap(
                revision = expectedRevision,
                sliceRevs = sliceRevs,
                dirtySliceJsonByName = fetchedByName,
                base = prev,
                json = json,
                selectedWalletOverride = selectedWalletOverride,
            )
        }.getOrNull() ?: return loadFullSnapshotLocked()

        if (bridge.currentRevision() != expectedRevision) {
            return loadFullSnapshotLocked()
        }
        cachedSnapshot = merged
        return merged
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
        val subs = synchronized(stateLock) {
            val copy = activeSubscriptions.toList()
            activeSubscriptions.clear()
            cachedSnapshot = null
            copy
        }
        for (subId in subs) {
            runCatching { bridge.unsubscribeRevisions(subId) }
        }
        bridge.close()
    }

    companion object {
        private const val MAX_RETAINED_ROWS = 1_024
        private const val MAX_INDEXED_ROWS = 16_384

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
