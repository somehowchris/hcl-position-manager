package dev.hpm.glacier.bridge

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Unidirectional Coroutines repository bridging [HpmCoreClient] to Jetpack Compose (`ADR-031 §3.4`).
 *
 * Serializes every [dispatchSuspend] / [dispatchImmediate] call cleanly so concurrent UI clicks
 * and background effect completions never interleave slice publications (`P2-15`).
 *
 * Strictly zero `allowInteractiveDemoSigning`: default startup without a connected backend boots
 * fail-closed in [OperatingMode.OFFLINE_UNCONFIGURED] (`P0-01`).
 */
class HpmCoreRepository(
    val client: HpmCoreClient,
    val journalStore: SigningIntentJournalStore = InMemorySigningIntentStore(),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.Default,
    externalScope: CoroutineScope? = null,
) {
    private val scope = externalScope ?: CoroutineScope(SupervisorJob() + ioDispatcher)
    private val dispatchLock = Any()

    private val initial = client.snapshot()
    private val _snapshot = MutableStateFlow(initial)
    val snapshot: StateFlow<ViewModelSnapshot> = _snapshot.asStateFlow()

    private val _review = MutableStateFlow(initial.review)
    val review: StateFlow<ReviewSlice> = _review.asStateFlow()

    private val _railMap = MutableStateFlow(initial.railMap)
    val railMap: StateFlow<RailMapSlice> = _railMap.asStateFlow()

    private val _strata = MutableStateFlow(initial.strata)
    val strata: StateFlow<StrataSlice> = _strata.asStateFlow()

    private val _fleet = MutableStateFlow(initial.fleet)
    val fleet: StateFlow<FleetSlice> = _fleet.asStateFlow()

    private val _history = MutableStateFlow(initial.history)
    val history: StateFlow<HistorySlice> = _history.asStateFlow()

    private val _score = MutableStateFlow(initial.score)
    val score: StateFlow<ScoreSlice> = _score.asStateFlow()

    private val _sentinel = MutableStateFlow(initial.sentinel)
    val sentinel: StateFlow<SentinelSlice> = _sentinel.asStateFlow()

    private val _sagas = MutableStateFlow(initial.sagas)
    val sagas: StateFlow<SagaSlice> = _sagas.asStateFlow()

    private val _handoff = MutableStateFlow(initial.handoff)
    val handoff: StateFlow<SigningHandoffSlice> = _handoff.asStateFlow()

    private val _shell = MutableStateFlow(initial.shell)
    val shell: StateFlow<ShellSlice> = _shell.asStateFlow()

    private val _effects = MutableSharedFlow<AppEffect>(extraBufferCapacity = 64)
    val effects: SharedFlow<AppEffect> = _effects.asSharedFlow()

    private val _journalError = MutableStateFlow<String?>(null)
    val journalError: StateFlow<String?> = _journalError.asStateFlow()

    private var lastRevs: SliceRevisions = initial.sliceRevs

    val backendKind: String get() = client.backendKind

    /** Non-blocking dispatch suitable for UI click callbacks. */
    fun dispatch(command: AppCommand) {
        scope.launch {
            dispatchSuspend(command)
        }
    }

    /** Suspending dispatch returning exact [DispatchResult] after updating dirty slice flows. */
    suspend fun dispatchSuspend(command: AppCommand): DispatchResult = withContext(ioDispatcher) {
        dispatchImmediate(command)
    }

    /** Synchronous serialized dispatch helper for deterministic tests and lifecycle hydration. */
    fun dispatchImmediate(command: AppCommand): DispatchResult {
        val result: DispatchResult
        synchronized(dispatchLock) {
            val prevSnapshot = _snapshot.value
            val prevRevs = lastRevs
            result = client.dispatch(command)
            val revisionChanged =
                result.revision != prevSnapshot.revision || result.sliceRevs != prevRevs
            val walletOverrideCommand =
                command is AppCommand.SelectSigningWallet || command is AppCommand.InitiateSigningHandoff
            if (revisionChanged || walletOverrideCommand) {
                val next = if (result.revision > prevSnapshot.revision) {
                    client.snapshotIfChanged(prevSnapshot.revision)
                } else {
                    client.snapshot()
                }
                if (next != null) {
                    publishDirtySlicesLocked(prevRevs, next, forceHandoff = walletOverrideCommand)
                }
            }
        }
        for (effect in result.effects) {
            _effects.tryEmit(effect)
        }
        return result
    }

    /**
     * Cold-boot durable journal recovery (`P0-05`): reads unresolved pending signing intents
     * from [journalStore] and dispatches [AppCommand.RestorePendingIntents] (or records a
     * fail-closed [journalError] if the on-disk journal is corrupt).
     */
    fun restorePendingIntentsFromJournal() {
        try {
            val pending = journalStore.loadPending()
            _journalError.value = null
            if (pending.isNotEmpty()) {
                dispatchImmediate(AppCommand.RestorePendingIntents(pending))
            }
        } catch (err: SigningJournalException) {
            _journalError.value = err.message ?: "Durable signing journal failed to open."
        }
    }

    fun analyzeHclSync(source: String): List<HclDiagnostic> = client.analyzeHcl(source)

    fun deriveHpmLinkSas(
        initiatorPk: ByteArray,
        responderPk: ByteArray,
        sasSalt: ByteArray,
    ): String = client.deriveHpmLinkSas(initiatorPk, responderPk, sasSalt)

    fun verifyHpmLinkEnvelope(
        sharedKey: ByteArray,
        envelopeBytes: ByteArray,
        expectedDigestHex: String,
    ): HpmLinkVerifyResult = client.verifyHpmLinkEnvelope(sharedKey, envelopeBytes, expectedDigestHex)

    fun exportCompactSnapshotBytes(): ByteArray = client.exportCompactSnapshotBytes()

    fun logExitGapPositionBps(gapBps: Int): Int = client.logExitGapPositionBps(gapBps)

    fun classifySagaHorizon(startedAtUnixMs: Long, nowUnixMs: Long, remainingEtaSecs: Long): LiveActivityHorizon =
        client.classifySagaHorizon(startedAtUnixMs, nowUnixMs, remainingEtaSecs)

    fun evaluatePipelineHeartbeat(heartbeat: PipelineHeartbeat, nowUnixMs: Long): HeartbeatStatus =
        client.evaluatePipelineHeartbeat(heartbeat, nowUnixMs)

    fun buildOvernightSummary(events: List<OvernightHandledEvent>, generatedAtUnixMs: Long): OvernightSummary =
        client.buildOvernightSummary(events, generatedAtUnixMs)

    private fun publishDirtySlicesLocked(
        prev: SliceRevisions,
        next: ViewModelSnapshot,
        forceHandoff: Boolean = false,
    ) {
        val r = next.sliceRevs
        _snapshot.value = next
        if (r.reviewRev != prev.reviewRev) _review.value = next.review
        if (r.railMapRev != prev.railMapRev) _railMap.value = next.railMap
        if (r.strataRev != prev.strataRev) _strata.value = next.strata
        if (r.fleetRev != prev.fleetRev) _fleet.value = next.fleet
        if (r.historyRev != prev.historyRev) _history.value = next.history
        if (r.scoreRev != prev.scoreRev) _score.value = next.score
        if (r.sentinelRev != prev.sentinelRev) _sentinel.value = next.sentinel
        if (r.sagaRev != prev.sagaRev) _sagas.value = next.sagas
        if (forceHandoff || r.handoffRev != prev.handoffRev) _handoff.value = next.handoff
        if (r.shellRev != prev.shellRev) _shell.value = next.shell
        lastRevs = r
    }

    companion object {
        /**
         * Opens the durable signing journal (preferring Rust `redb` when native UniFFI is enabled,
         * falling back to fail-closed atomic `fsync` file persistence) and creates [HpmCoreRepository].
         *
         * Never boots into signing-enabled fixtures (`P0-01`).
         */
        fun create(
            config: TestHarnessConfig,
            journalStore: SigningIntentJournalStore,
            nativeJournalPath: String? = null,
            externalScope: CoroutineScope? = null,
        ): HpmCoreRepository {
            val effectiveJournal = if (!nativeJournalPath.isNullOrBlank()) {
                UniFfiHpmCoreClient.tryOpenNativeJournalStore(nativeJournalPath) ?: journalStore
            } else {
                journalStore
            }
            val client: HpmCoreClient = if (config.fixtureMode) {
                UniFfiHpmCoreClient.tryCreate(config, effectiveJournal)
                    ?: FixtureHpmCoreClient(config = config, journalStore = effectiveJournal)
            } else {
                UniFfiHpmCoreClient.tryCreate(config, effectiveJournal)
                    ?: FixtureHpmCoreClient(config = config, journalStore = effectiveJournal)
            }
            return HpmCoreRepository(
                client = client,
                journalStore = effectiveJournal,
                externalScope = externalScope,
            )
        }
    }
}
