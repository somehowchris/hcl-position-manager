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
 * Runs FFI calls off the main thread on [ioDispatcher] (`Dispatchers.Default`), publishes
 * both the full [snapshot] `StateFlow<ViewModelSnapshot>` and isolated per-slice `StateFlow`s
 * keyed by [SliceRevisions] so `200ms` Sentinel ticks or `1s` TTL countdowns never recompose
 * unrelated screens (preserving Android's `8.33ms` 120Hz frame budget).
 */
class HpmCoreRepository(
    val client: HpmCoreClient,
    val journalStore: SigningIntentJournalStore = InMemorySigningIntentStore(),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.Default,
    externalScope: CoroutineScope? = null,
) {
    private val scope = externalScope ?: CoroutineScope(SupervisorJob() + ioDispatcher)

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

    private val _effects = MutableSharedFlow<AppEffect>(extraBufferCapacity = 32)
    val effects: SharedFlow<AppEffect> = _effects.asSharedFlow()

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
        val prevRevs = lastRevs
        val result = client.dispatch(command)
        val next = client.snapshotIfChanged(_snapshot.value.revision) ?: client.snapshot()
        publishDirtySlices(prevRevs, next)
        for (effect in result.effects) {
            _effects.tryEmit(effect)
        }
        result
    }

    /** Synchronous dispatch helper for deterministic tests and lifecycle `ON_RESUME` hydration. */
    fun dispatchImmediate(command: AppCommand): DispatchResult {
        val prevRevs = lastRevs
        val result = client.dispatch(command)
        val next = client.snapshot()
        publishDirtySlices(prevRevs, next)
        for (effect in result.effects) {
            _effects.tryEmit(effect)
        }
        return result
    }

    fun analyzeHclSync(source: String): List<HclDiagnostic> = client.analyzeHcl(source)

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

    private fun publishDirtySlices(prev: SliceRevisions, next: ViewModelSnapshot) {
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
        if (r.handoffRev != prev.handoffRev) _handoff.value = next.handoff
        if (r.shellRev != prev.shellRev) _shell.value = next.shell
        lastRevs = r
    }

    companion object {
        fun create(
            config: TestHarnessConfig,
            journalStore: SigningIntentJournalStore,
            allowInteractiveDemoSigning: Boolean = true,
        ): HpmCoreRepository {
            val client: HpmCoreClient = if (config.fixtureMode) {
                FixtureHpmCoreClient(
                    config = config,
                    journalStore = journalStore,
                    allowInteractiveDemoSigning = allowInteractiveDemoSigning,
                )
            } else {
                UniFfiHpmCoreClient.tryCreate(config, journalStore)
                    ?: FixtureHpmCoreClient(
                        config = config,
                        journalStore = journalStore,
                        allowInteractiveDemoSigning = allowInteractiveDemoSigning,
                    )
            }
            return HpmCoreRepository(client = client, journalStore = journalStore)
        }
    }
}
