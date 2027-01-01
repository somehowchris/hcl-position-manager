package dev.hpm.glacier.runtime

import android.content.Context
import android.os.SystemClock
import dev.hpm.glacier.bridge.AppCommand
import dev.hpm.glacier.bridge.AppEffect
import dev.hpm.glacier.bridge.ConnectivityState
import dev.hpm.glacier.bridge.DefaultBridgeJson
import dev.hpm.glacier.bridge.GuardCheckRecord
import dev.hpm.glacier.bridge.HazardDetails
import dev.hpm.glacier.bridge.HistoryPointInput
import dev.hpm.glacier.bridge.HistoryQueryResultInput
import dev.hpm.glacier.bridge.HpmCoreRepository
import dev.hpm.glacier.bridge.LiveFleetRowInput
import dev.hpm.glacier.bridge.LiveSnapshotInput
import dev.hpm.glacier.bridge.NonceObservation
import dev.hpm.glacier.bridge.OperatingMode
import dev.hpm.glacier.bridge.PrivacyMode
import dev.hpm.glacier.bridge.SigningIntentStatus
import dev.hpm.glacier.bridge.SimulationCertificateInput
import dev.hpm.glacier.bridge.SimulationResultInput
import dev.hpm.glacier.bridge.TestHarnessConfig
import dev.hpm.glacier.bridge.VerifiedUnsignedExecution
import dev.hpm.glacier.bridge.Wave1ResimReceiptInput
import dev.hpm.glacier.notifications.LiveProgressNotifier
import dev.hpm.glacier.push.ZeroPiiPushReceiver
import dev.hpm.glacier.widgets.GlacierWidgetSnapshot
import dev.hpm.glacier.widgets.WidgetSnapshotStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.put
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URI
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Lifecycle-independent Application-scoped side-effect runtime (`P0-03`, `ADR-001`, `NAT-004`).
 *
 * Owned by [dev.hpm.glacier.GlacierApplication] so Activity rotations, configuration changes,
 * and external wallet switches NEVER drop in-flight journal commits, simulations, SSE streams,
 * or on-chain nonce reconciliations.
 *
 * Security invariants:
 * - Strictly RPC-only (`ADR-001`): every HTTP request targets ONLY the operator-configured
 *   self-hosted `hpm serve` base URL (`shell.apiBaseUrl`). Zero third-party indexers or cloud APIs.
 * - Zero new external Gradle dependencies: built solely on JDK [HttpURLConnection], coroutines,
 *   and `kotlinx.serialization.json`.
 * - Two-phase signing durability (`P0-05`): commits [AppEffect.PersistSigningIntent] via `fsync` /
 *   `redb` BEFORE dispatching [AppCommand.SigningIntentPersisted] (or fail-closed
 *   [AppCommand.SigningIntentPersistFailed]).
 */
class HpmEffectCoordinator(
    private val appContext: Context?,
    private val repository: HpmCoreRepository,
    private val testConfig: TestHarnessConfig,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val json: Json = DefaultBridgeJson,
    private val sseRefreshCoalesceMs: Long = DEFAULT_SSE_REFRESH_COALESCE_MS,
    private val sseReconnectInitialBackoffMs: Long = DEFAULT_SSE_RECONNECT_INITIAL_BACKOFF_MS,
    private val sseReadTimeoutMs: Long = DEFAULT_SSE_READ_TIMEOUT_MS,
) {
    private val scope = CoroutineScope(SupervisorJob() + ioDispatcher)
    private val started = AtomicBoolean(false)
    private val inFlightRequests = ConcurrentHashMap<Long, Job>()
    private class RefreshSignal(val backend: String, val arrivedMs: Long, val readsStarted: Long)
    private class InstalledRefresh(val backend: String, val sequence: Long, val fleetRev: Long)

    private val refreshStarts = AtomicLong()

    @Volatile
    private var installedRefresh: InstalledRefresh? = null
    private val sseRefreshSignals = Channel<RefreshSignal>(Channel.CONFLATED)
    private val lastSseEventIdByBackend = ConcurrentHashMap<String, String>()
    private val etagCache = ConcurrentHashMap<String, String>()
    @Volatile
    private var sseJob: Job? = null
    private var sseRefreshConsumerJob: Job? = null
    private var tickerJob: Job? = null

    internal fun currentLastEventId(baseUrl: String? = repository.shell.value.apiBaseUrl): String? {
        val key = baseUrl?.let(::normalizeBackendUrl)?.takeIf { it.isNotEmpty() } ?: return null
        return lastSseEventIdByBackend[key]
    }

    internal fun currentSseJob(): Job? = sseJob

    internal fun cachedEtagFor(url: String): String? = etagCache[url]

    fun start() {
        if (!started.compareAndSet(false, true)) return

        // 0. Dedicated coalesced SSE refresh consumer (UNDISPATCHED so channel receiver is armed
        // synchronously before start() returns; resumes on ioDispatcher on first signal).
        sseRefreshConsumerJob = scope.launch(start = CoroutineStart.UNDISPATCHED) {
            val pacer = SseRefreshPacer(sseRefreshCoalesceMs)
            for (signal in sseRefreshSignals) {
                delay(pacer.delayMs(signal.arrivedMs, SystemClock.elapsedRealtime()))
                // Only drain before starting a read. A later signal may refer to newer state.
                val last = sseRefreshSignals.tryReceive().getOrNull() ?: signal
                if (signal.backend == last.backend && supersededByBackendSwitch(last)) continue
                pacer.started(signal.arrivedMs, last.arrivedMs, SystemClock.elapsedRealtime())
                executeRefreshPortfolioSnapshot()
            }
        }

        // 1. Collect all repository effects in Application scope — UNDISPATCHED registers the
        // SharedFlow subscriber slot synchronously before start() returns so cold-start effects
        // dispatched immediately afterward (e.g. deep links or ConnectLiveBackend) are never
        // dropped before Dispatchers.IO spins up; emissions still execute on ioDispatcher.
        scope.launch(start = CoroutineStart.UNDISPATCHED) {
            repository.effects.collect { effect ->
                handleEffect(effect)
            }
        }

        // 2. Restore any unresolved durable signing intents after process kill (P0-05)
        scope.launch {
            repository.restorePendingIntentsFromJournal()
        }

        // 3. Start 1-second live clock ticker when not frozen by deterministic CI test harness
        if (testConfig.frozenClockMs == null) {
            tickerJob = scope.launch {
                while (isActive) {
                    delay(1_000L)
                    val shell = repository.shell.value
                    if (shell.operatingMode == OperatingMode.LIVE ||
                        repository.review.value.hasActiveTtl ||
                        repository.handoff.value.activeIntent != null
                    ) {
                        repository.dispatchSuspend(AppCommand.Tick(currentNowUnixMs()))
                    }
                }
            }
        }
    }

    // A delayed signal from A must not cause a second GET on B after B's connect
    // request installed its snapshot. Retain the follow-up if that read failed,
    // is still pending, or a signal from B itself arrived during the window.
    private fun supersededByBackendSwitch(signal: RefreshSignal): Boolean {
        val installed = installedRefresh ?: return false
        if (installed.backend == signal.backend || installed.sequence <= signal.readsStarted) return false
        if (installed.sequence != refreshStarts.get()) return false
        val current = repository.snapshot.value
        return current.shell.operatingMode == OperatingMode.LIVE &&
            current.shell.apiBaseUrl?.let(::normalizeBackendUrl) == installed.backend &&
            current.shell.connectivity == ConnectivityState.ONLINE &&
            current.sliceRevs.fleetRev == installed.fleetRev
    }

    /** Monotonic arrival and start times, owned only by the serial refresh consumer. */
    internal class SseRefreshPacer(private val intervalMs: Long) {
        private var previousStartMs: Long? = null
        private var previousSignalMs: Long? = null
        private var groupSpanMs = 0L
        private var isBurst = false
        private var missedBurstHint = false

        fun delayMs(signalMs: Long, nowMs: Long): Long {
            if (intervalMs <= 0L) return 0L
            val elapsedMs = previousStartMs?.let { nowMs - it } ?: intervalMs
            // Give a repeated pair time to arrive together. Discard the hint after a quiet
            // stream and count time already spent queued behind an in-flight read.
            val extraMs = if (!missedBurstHint && gapMs(signalMs) in intervalMs..SSE_GROUP_EXPIRY_MS) {
                (groupSpanMs - (nowMs - signalMs)).coerceAtLeast(0L)
            } else {
                0L
            }
            val batchMs = minOf(SSE_BURST_WINDOW_MS + extraMs, intervalMs)
            return maxOf(batchMs, intervalMs - elapsedMs)
        }

        fun started(firstSignalMs: Long, lastSignalMs: Long, startMs: Long) {
            val gap = gapMs(firstSignalMs)
            if (gap in 0L until intervalMs) {
                // A pair split across reads has one signal on each side.
                isBurst = isBurst || groupSpanMs > 0L || lastSignalMs > firstSignalMs
                if (isBurst) missedBurstHint = false
                groupSpanMs = gap
            } else {
                // Keep batching at the old cadence. If a burst's window closed before
                // a second signal arrived, don't predict another pair from that miss.
                missedBurstHint = isBurst && gap in intervalMs..SSE_GROUP_EXPIRY_MS && firstSignalMs == lastSignalMs
                isBurst = false
                groupSpanMs = (lastSignalMs - firstSignalMs).coerceAtLeast(0L)
            }
            previousSignalMs = lastSignalMs
            previousStartMs = startMs
        }

        private fun gapMs(signalMs: Long): Long = previousSignalMs?.let { signalMs - it } ?: Long.MAX_VALUE
    }

    fun stop() {
        sseJob?.cancel()
        sseRefreshConsumerJob?.cancel()
        sseRefreshSignals.close()
        tickerJob?.cancel()
        inFlightRequests.values.forEach { it.cancel() }
        inFlightRequests.clear()
        scope.cancel()
    }

    private fun currentNowUnixMs(): Long {
        val shell = repository.shell.value
        val serverAnchor = shell.clockAnchorServerMs
        val monoAnchor = shell.clockAnchorMonotonicMs
        return if (serverAnchor != null && monoAnchor != null) {
            val delta = (SystemClock.elapsedRealtime() - monoAnchor).coerceAtLeast(0L)
            serverAnchor + delta
        } else {
            System.currentTimeMillis()
        }
    }

    private fun handleEffect(effect: AppEffect) {
        when (effect) {
            is AppEffect.CancelRequest -> {
                inFlightRequests.remove(effect.requestSeq)?.cancel()
            }

            is AppEffect.PersistSigningIntent -> {
                scope.launch {
                    val intent = effect.intent
                    try {
                        repository.journalStore.saveIntent(intent)
                        if (intent.status == SigningIntentStatus.PREPARED) {
                            repository.dispatchSuspend(AppCommand.SigningIntentPersisted(intent.intentId))
                        }
                    } catch (err: Exception) {
                        val reason = err.message ?: "Durable journal storage I/O error"
                        if (intent.status == SigningIntentStatus.PREPARED) {
                            repository.dispatchSuspend(
                                AppCommand.SigningIntentPersistFailed(
                                    intentId = intent.intentId,
                                    detail = reason,
                                ),
                            )
                        }
                    }
                }
            }

            is AppEffect.SimulateStrategy -> {
                launchTracked(effect.requestSeq) {
                    executeSimulation(
                        requestSeq = effect.requestSeq,
                        body = buildJsonObject {
                            put("file_path", effect.filePath)
                            put("source_blake3_hex", effect.sourceBlake3Hex)
                            put("hcl_source", effect.hclSource)
                        }.toString(),
                    )
                }
            }

            is AppEffect.SimulateSentinelExit -> {
                launchTracked(effect.requestSeq) {
                    executeSimulation(
                        requestSeq = effect.requestSeq,
                        body = buildJsonObject {
                            put("kind", "sentinel_exit")
                            put("event_id", effect.eventId)
                            put("policy_id", effect.policyId)
                            put("chain_id", effect.chainId)
                        }.toString(),
                    )
                }
            }

            is AppEffect.RefreshPortfolioSnapshot -> {
                launchTracked(effect.requestSeq) {
                    val forceFresh = repository.shell.value.snapshotPin.isRefreshing
                    executeRefreshPortfolioSnapshot(useEtagCache = !forceFresh)
                }
            }

            is AppEffect.FetchHistoryAnalytics -> {
                launchTracked(effect.requestSeq) {
                    executeHistoryAnalytics(
                        requestSeq = effect.requestSeq,
                        address = effect.address,
                        windowDays = effect.windowDays,
                    )
                }
            }

            is AppEffect.ResyncSseStream -> {
                startSseStream(effect.lastEventId)
            }

            is AppEffect.RequestWave1Resimulation -> {
                scope.launch {
                    executeWave1Resimulation(effect)
                }
            }

            is AppEffect.PausePolicyRemote -> {
                scope.launch {
                    executePausePolicyRemote(effect)
                }
            }

            is AppEffect.ReconcileNonceOnChain -> {
                scope.launch {
                    executeReconcileNonce(effect)
                }
            }

            is AppEffect.RequestSameNonceReplacement -> {
                scope.launch {
                    executeSameNonceReplacement(effect)
                }
            }

            is AppEffect.UpdateLiveSigningChip -> {
                val ctx = appContext ?: return
                val redacted = repository.shell.value.privacyMode == PrivacyMode.REDACTED
                LiveProgressNotifier.postSigningCountdown(
                    context = ctx,
                    intent = effect.intent,
                    remainingSeconds = effect.remainingSeconds,
                    totalSeconds = repository.review.value.certificateTotalSeconds.coerceAtLeast(1L),
                    ttlBand = effect.ttlBand,
                    privacyRedacted = redacted,
                )
            }

            is AppEffect.DismissLiveSigningChip -> {
                val ctx = appContext ?: return
                LiveProgressNotifier.dismissSigningCountdown(ctx)
            }

            is AppEffect.UpdateLiveSagaChip -> {
                val ctx = appContext ?: return
                val redacted = repository.shell.value.privacyMode == PrivacyMode.REDACTED
                LiveProgressNotifier.postSagaProgress(
                    context = ctx,
                    saga = effect.saga,
                    nowUnixMs = repository.shell.value.nowUnixMs,
                    privacyRedacted = redacted,
                )
            }

            is AppEffect.UpdateLiveSentinelChip -> {
                val ctx = appContext ?: return
                val redacted = repository.shell.value.privacyMode == PrivacyMode.REDACTED
                LiveProgressNotifier.postSentinelAlert(
                    context = ctx,
                    alert = effect.alert,
                    privacyRedacted = redacted,
                )
            }

            AppEffect.PushWidgetSnapshot -> {
                scope.launch {
                    pushWidgetSnapshot()
                }
            }

            is AppEffect.SendLinkHandoff,
            is AppEffect.DisplayLinkPairingQr,
            is AppEffect.EmitCompanionHandoff,
            is AppEffect.LaunchExternalWallet,
            is AppEffect.TriggerHaptic,
            is AppEffect.ToastNotice,
            -> Unit // Handled by foreground Activity UI when present
        }
    }

    private fun launchTracked(requestSeq: Long, block: suspend () -> Unit) {
        inFlightRequests.remove(requestSeq)?.cancel()
        val job = scope.launch {
            try {
                block()
            } finally {
                inFlightRequests.remove(requestSeq)
            }
        }
        inFlightRequests[requestSeq] = job
    }

    private suspend fun executeSimulation(requestSeq: Long, body: String) {
        val baseUrl = repository.shell.value.apiBaseUrl
        if (baseUrl.isNullOrBlank()) {
            repository.dispatchSuspend(
                AppCommand.SimulationFailed(
                    requestSeq = requestSeq,
                    detail = "No self-hosted hpm serve URL configured.",
                ),
            )
            return
        }
        val resp = httpRequest("POST", "$baseUrl/v1/simulate", body)
        if (resp.statusCode !in 200..299 || resp.body == null) {
            if (resp.statusCode == 503 || resp.statusCode == 0) {
                repository.dispatchSuspend(AppCommand.SetConnectivity(ConnectivityState.OFFLINE_503))
            }
            repository.dispatchSuspend(
                AppCommand.SimulationFailed(
                    requestSeq = requestSeq,
                    detail = resp.errorMessage ?: "Simulation endpoint returned HTTP ${resp.statusCode}.",
                ),
            )
            return
        }
        try {
            val root = json.parseToJsonElement(resp.body) as? JsonObject
                ?: throw IllegalArgumentException("Expected JSON object from /v1/simulate")
            val parsed = parseSimulationResponse(requestSeq, root)
            repository.dispatchSuspend(AppCommand.SimulationCompleted(parsed))
        } catch (err: Exception) {
            repository.dispatchSuspend(
                AppCommand.SimulationFailed(
                    requestSeq = requestSeq,
                    detail = "Malformed simulation response: ${err.message}",
                ),
            )
        }
    }

    internal suspend fun executeRefreshPortfolioSnapshot(useEtagCache: Boolean = true) {
        val baseUrl = repository.shell.value.apiBaseUrl
            ?.let(::normalizeBackendUrl)
            ?.takeIf { it.isNotEmpty() }
            ?: return
        val positionsUrl = "$baseUrl/v1/positions"
        val sequence = refreshStarts.incrementAndGet()

        val resp = httpRequest(
            method = "GET",
            urlStr = positionsUrl,
            jsonBody = null,
            ifNoneMatch = if (useEtagCache) etagCache[positionsUrl] else null,
            // A failed positions fetch only updates connectivity. Its error text is unused.
            readErrorBody = false,
        )

        if (resp.notModified) {
            if (resp.etag != null) {
                etagCache[positionsUrl] = resp.etag
            }
            if (repository.shell.value.connectivity != ConnectivityState.ONLINE) {
                repository.dispatchSuspend(AppCommand.SetConnectivity(ConnectivityState.ONLINE))
            }
            return
        }

        if (resp.statusCode !in 200..299 || resp.body == null) {
            repository.dispatchSuspend(AppCommand.SetConnectivity(ConnectivityState.OFFLINE_503))
            return
        }

        if (resp.etag != null) {
            etagCache[positionsUrl] = resp.etag
        }

        try {
            val root = json.parseToJsonElement(resp.body) as? JsonObject ?: return
            val serverNowMs = root.optLong("server_now_unix_ms", System.currentTimeMillis())
            repository.dispatchSuspend(
                AppCommand.SyncClock(
                    serverNowUnixMs = serverNowMs,
                    monotonicElapsedMs = SystemClock.elapsedRealtime(),
                ),
            )
            val pinObj = root["block_pin"] as? JsonObject
            val rowsArr = (root["positions"] as? JsonArray) ?: (root["fleet_rows"] as? JsonArray) ?: JsonArray(emptyList())
            val fleetRows = rowsArr.mapNotNull { el ->
                val obj = el as? JsonObject ?: return@mapNotNull null
                LiveFleetRowInput(
                    id = obj.optStr("id", obj.optStr("position_id", "pos")),
                    label = obj.optStr("label", "Position"),
                    protocol = obj.optStr("protocol", "Protocol"),
                    chain = obj.optStr("chain", obj.optStr("chain_label", "base")),
                    firnMarkRaw = obj.optLong("firn_mark_raw", obj.optLong("mark_raw", 0L)),
                    iceRealizableRaw = obj.optLong("ice_realizable_raw", obj.optLong("realizable_raw", 0L)),
                    delta24hRaw = obj.optLong("delta_24h_raw", 0L),
                    exitGapBps = obj.optInt("exit_gap_bps", 0),
                    healthFactorBps = obj.optIntOrNull("health_factor_bps"),
                    needsAttention = obj.optBool("needs_attention", false),
                    attentionReason = obj.optStrOrNull("attention_reason"),
                )
            }
            val payload = LiveSnapshotInput(
                serverNowUnixMs = serverNowMs,
                chainId = pinObj?.optLong("chain_id", 8453L) ?: root.optLong("chain_id", 8453L),
                chainLabel = pinObj?.optStr("chain_label", "Base") ?: root.optStr("chain_label", "Base"),
                blockNumber = pinObj?.optLong("block_number", 0L) ?: root.optLong("block_number", 0L),
                blockHash = pinObj?.optStr("block_hash", "0x0") ?: root.optStr("block_hash", "0x0"),
                fleetRows = fleetRows,
            )
            val applied = repository.dispatchSuspend(AppCommand.HydrateLiveSnapshot(payload))
            installedRefresh = InstalledRefresh(baseUrl, sequence, applied.sliceRevs.fleetRev)
        } catch (_: Exception) {
            repository.dispatchSuspend(AppCommand.SetConnectivity(ConnectivityState.DEGRADED))
        }
    }

    private suspend fun executeHistoryAnalytics(
        requestSeq: Long,
        address: String,
        windowDays: Int,
    ) {
        val baseUrl = repository.shell.value.apiBaseUrl
        if (baseUrl.isNullOrBlank()) {
            repository.dispatchSuspend(
                AppCommand.HistoryQueryFailed(
                    requestSeq = requestSeq,
                    detail = "Connect your local hpm serve backend to query arbitrary-wallet history via eRPC.",
                ),
            )
            return
        }
        val body = buildJsonObject {
            put("address", address)
            put("window_days", windowDays)
        }.toString()
        val resp = httpRequest("POST", "$baseUrl/v1/analyze", body)
        if (resp.statusCode !in 200..299 || resp.body == null) {
            repository.dispatchSuspend(
                AppCommand.HistoryQueryFailed(
                    requestSeq = requestSeq,
                    detail = resp.errorMessage ?: "History endpoint returned HTTP ${resp.statusCode}.",
                ),
            )
            return
        }
        try {
            val root = json.parseToJsonElement(resp.body) as? JsonObject
                ?: throw IllegalArgumentException("Expected JSON object from /v1/analyze")
            val ptsArr = (root["points"] as? JsonArray) ?: JsonArray(emptyList())
            val points = ptsArr.mapNotNull { el ->
                val obj = el as? JsonObject ?: return@mapNotNull null
                HistoryPointInput(
                    timestampUnixMs = obj.optLong("timestamp_unix_ms", currentNowUnixMs()),
                    dateLabel = obj.optStr("date_label", ""),
                    markRaw = obj.optLongOrNull("mark_raw"),
                    realizableRaw = obj.optLongOrNull("realizable_raw"),
                    exitGapBps = obj.optIntOrNull("exit_gap_bps"),
                )
            }
            repository.dispatchSuspend(
                AppCommand.HistoryQueryCompleted(
                    HistoryQueryResultInput(
                        requestSeq = requestSeq,
                        address = root.optStr("address", address),
                        windowDays = root.optInt("window_days", windowDays),
                        twrBps = root.optLong("twr_bps", 0L),
                        mwrBps = root.optLong("mwr_bps", 0L),
                        snapshotPinLabel = root.optStr("snapshot_pin_label", ""),
                        points = points,
                    ),
                ),
            )
        } catch (err: Exception) {
            repository.dispatchSuspend(
                AppCommand.HistoryQueryFailed(
                    requestSeq = requestSeq,
                    detail = "Malformed history analytics payload: ${err.message}",
                ),
            )
        }
    }

    private suspend fun executeWave1Resimulation(effect: AppEffect.RequestWave1Resimulation) {
        val baseUrl = repository.shell.value.apiBaseUrl ?: return
        val body = buildJsonObject {
            put("kind", "saga_wave1")
            put("saga_id", effect.sagaId)
            put("dst_chain_id", effect.dstChainId)
            put("dst_block_hash", effect.dstBlockHash)
            put("actual_delivered_amount_raw", effect.actualDeliveredAmountRaw)
        }.toString()
        val resp = httpRequest("POST", "$baseUrl/v1/simulate", body)
        if (resp.statusCode !in 200..299 || resp.body == null) return
        runCatching {
            val root = json.parseToJsonElement(resp.body) as? JsonObject ?: return@runCatching
            val receipt = Wave1ResimReceiptInput(
                dstBlockNumber = root.optLong("dst_block_number", 0L),
                dstBlockHash = root.optStr("dst_block_hash", effect.dstBlockHash),
                simulatedInputAmountRaw = effect.actualDeliveredAmountRaw.toLongOrNull() ?: 0L,
                executionId = root.optStr("execution_id", ""),
                approvalDigest = root.optStr("approval_digest", ""),
                marketDriftBps = root.optLong("market_drift_bps", 0L),
                expiresAtUnixMs = root.optLong("expires_at_unix_ms", currentNowUnixMs() + 120_000L),
            )
            if (receipt.executionId.isNotBlank() && receipt.approvalDigest.isNotBlank()) {
                repository.dispatchSuspend(AppCommand.SagaRecordWave1Resim(effect.sagaId, receipt))
            }
        }
    }

    private suspend fun executePausePolicyRemote(effect: AppEffect.PausePolicyRemote) {
        val baseUrl = repository.shell.value.apiBaseUrl
        if (baseUrl.isNullOrBlank()) {
            repository.dispatchSuspend(
                AppCommand.PolicyPauseFailed(
                    policyId = effect.policyId,
                    positionId = effect.positionId,
                    reason = "No live hpm serve / guardian endpoint connected.",
                ),
            )
            return
        }
        val body = buildJsonObject {
            put("policy_id", effect.policyId)
            if (effect.positionId != null) put("position_id", effect.positionId) else put("position_id", JsonNull)
            put("pause_ttl_secs", effect.pauseTtlSecs)
        }.toString()
        val resp = httpRequest("POST", "$baseUrl/v1/sentinel/policies/${effect.policyId}/pause", body)
        if (resp.statusCode in 200..299) {
            val pausedUntil = resp.body?.let { raw ->
                runCatching {
                    (json.parseToJsonElement(raw) as? JsonObject)?.optLongOrNull("paused_until_unix_ms")
                }.getOrNull()
            } ?: (currentNowUnixMs() + effect.pauseTtlSecs * 1_000L)
            repository.dispatchSuspend(
                AppCommand.PolicyPauseConfirmed(
                    policyId = effect.policyId,
                    positionId = effect.positionId,
                    pausedUntilUnixMs = pausedUntil,
                ),
            )
        } else {
            repository.dispatchSuspend(
                AppCommand.PolicyPauseFailed(
                    policyId = effect.policyId,
                    positionId = effect.positionId,
                    reason = resp.errorMessage ?: "Guardian pause request rejected (HTTP ${resp.statusCode}).",
                ),
            )
        }
    }

    private suspend fun executeReconcileNonce(effect: AppEffect.ReconcileNonceOnChain) {
        val nowMs = currentNowUnixMs()
        val baseUrl = repository.shell.value.apiBaseUrl
        if (baseUrl.isNullOrBlank()) {
            // Fail-closed: NEVER fabricate "nonce unused" when RPC/node is unreachable (P0-04)!
            repository.dispatchSuspend(
                AppCommand.ReconcileSigningIntent(
                    intentId = effect.intentId,
                    observation = NonceObservation(
                        pendingNonceOnChain = effect.nonce,
                        nowUnixMs = nowMs,
                        rpcUnavailablePending = true,
                    ),
                ),
            )
            return
        }
        val body = buildJsonObject {
            put("intent_id", effect.intentId)
            put("chain_id", effect.chainId)
            put("submitter", effect.submitter)
            put("nonce", effect.nonce)
            if (effect.safeTxHash != null) put("safe_tx_hash", effect.safeTxHash) else put("safe_tx_hash", JsonNull)
        }.toString()
        val resp = httpRequest("POST", "$baseUrl/v1/reconcile-nonce", body)
        if (resp.statusCode !in 200..299 || resp.body == null) {
            repository.dispatchSuspend(
                AppCommand.ReconcileSigningIntent(
                    intentId = effect.intentId,
                    observation = NonceObservation(
                        pendingNonceOnChain = effect.nonce,
                        nowUnixMs = nowMs,
                        rpcUnavailablePending = true,
                    ),
                ),
            )
            return
        }
        val observation = try {
            val obj = json.parseToJsonElement(resp.body) as? JsonObject
                ?: throw IllegalArgumentException("Expected JSON object")
            NonceObservation(
                pendingNonceOnChain = obj.optLong("pending_nonce", effect.nonce),
                matchingTxHashFound = obj.optStrOrNull("matching_tx_hash"),
                observedCalldataKeccak = obj.optStrOrNull("observed_calldata_keccak"),
                conflictingTxHashAtNonce = obj.optStrOrNull("conflicting_tx_hash"),
                safeExecutionSuccessTxHash = obj.optStrOrNull("safe_execution_success_tx_hash"),
                nowUnixMs = obj.optLong("now_unix_ms", nowMs),
                walletExplicitlyRejected = obj.optBool("wallet_rejected", false),
                rpcUnavailablePending = obj.optBool("rpc_unavailable", false),
                stuckInMempool = obj.optBool("stuck_in_mempool", false),
                stuckStillSafe = obj.optBool("stuck_still_safe", true),
                multisigSignedCount = obj.optIntOrNull("multisig_signed_count"),
                multisigThreshold = obj.optIntOrNull("multisig_threshold"),
                multisigShelfLifeUnixMs = obj.optLongOrNull("multisig_shelf_life_unix_ms"),
                supersededAtNonceTxHash = obj.optStrOrNull("superseded_tx_hash"),
                rejectedOnChainTxHash = obj.optStrOrNull("rejected_on_chain_tx_hash"),
            )
        } catch (_: Exception) {
            NonceObservation(
                pendingNonceOnChain = effect.nonce,
                nowUnixMs = nowMs,
                rpcUnavailablePending = true,
            )
        }
        repository.dispatchSuspend(AppCommand.ReconcileSigningIntent(effect.intentId, observation))
    }

    private suspend fun executeSameNonceReplacement(effect: AppEffect.RequestSameNonceReplacement) {
        val baseUrl = repository.shell.value.apiBaseUrl ?: return
        val body = buildJsonObject {
            put("kind", "replace_same_nonce")
            put("intent_id", effect.intentId)
            put("chain_id", effect.chainId)
            put("submitter", effect.submitter)
            put("nonce", effect.nonce)
            put("reason", effect.reason)
        }.toString()
        httpRequest("POST", "$baseUrl/v1/plan", body)
    }

    internal fun startSseStream(lastEventId: String?) {
        sseJob?.cancel()
        val normalizedBaseUrl = repository.shell.value.apiBaseUrl
            ?.let(::normalizeBackendUrl)
            ?.takeIf { it.isNotEmpty() }
            ?: return
        if (!lastEventId.isNullOrBlank()) {
            lastSseEventIdByBackend[normalizedBaseUrl] = lastEventId
        }
        val resolvedSseReadTimeoutMs = sseReadTimeoutMs
            .coerceIn(1L, Int.MAX_VALUE.toLong())
            .toInt()
        sseJob = scope.launch {
            var backoffMs = sseReconnectInitialBackoffMs.coerceAtLeast(10L)
            while (
                isActive &&
                repository.shell.value.operatingMode == OperatingMode.LIVE &&
                repository.shell.value.apiBaseUrl?.let(::normalizeBackendUrl) == normalizedBaseUrl
            ) {
                val activeConnRef = AtomicReference<HttpURLConnection?>(null)
                // UNDISPATCHED child watching cancellation: immediately disconnects the active
                // HttpURLConnection when sseJob cancellation begins so blocking readLine()
                // unblocks right away instead of waiting for the 20s socket read timeout.
                val cancelWatcher = launch(start = CoroutineStart.UNDISPATCHED) {
                    try {
                        awaitCancellation()
                    } finally {
                        runCatching { activeConnRef.getAndSet(null)?.disconnect() }
                    }
                }
                try {
                    val sseUrl = "$normalizedBaseUrl/v1/events"
                    val url = URI(sseUrl).toURL()
                    val activeConn = (url.openConnection() as HttpURLConnection).apply {
                        requestMethod = "GET"
                        connectTimeout = CONNECT_TIMEOUT_MS
                        readTimeout = resolvedSseReadTimeoutMs
                        setRequestProperty("Accept", "text/event-stream")
                        setRequestProperty("Cache-Control", "no-cache")
                        val resumeId = lastSseEventIdByBackend[normalizedBaseUrl]
                        if (!resumeId.isNullOrBlank()) {
                            setRequestProperty("Last-Event-ID", resumeId)
                        }
                    }
                    activeConnRef.set(activeConn)
                    if (!isActive) {
                        runCatching { activeConnRef.getAndSet(null)?.disconnect() }
                        break
                    }
                    if (activeConn.responseCode in 200..299) {
                        BufferedReader(InputStreamReader(activeConn.inputStream, StandardCharsets.UTF_8)).use { reader ->
                            var pendingEventType: String? = null
                            val dataBuf = StringBuilder()
                            while (isActive) {
                                val line = reader.readLine() ?: break
                                backoffMs = sseReconnectInitialBackoffMs.coerceAtLeast(10L)
                                when {
                                    line.isEmpty() -> {
                                        if (dataBuf.isNotEmpty()) {
                                            handleSsePayload(dataBuf.toString(), pendingEventType, normalizedBaseUrl)
                                            dataBuf.setLength(0)
                                        }
                                        pendingEventType = null
                                    }
                                    line.startsWith(":") -> Unit
                                    line.startsWith("id:") -> {
                                        val parsedId = line.removePrefix("id:").trim()
                                        if (parsedId.isNotEmpty() && '\u0000' !in parsedId) {
                                            lastSseEventIdByBackend[normalizedBaseUrl] = parsedId
                                        }
                                    }
                                    line.startsWith("event:") -> {
                                        pendingEventType = line.removePrefix("event:").trim().ifEmpty { null }
                                    }
                                    line.startsWith("data:") -> {
                                        val chunk = line.removePrefix("data:").let {
                                            if (it.startsWith(" ")) it.substring(1) else it
                                        }
                                        if (dataBuf.isNotEmpty()) dataBuf.append('\n')
                                        dataBuf.append(chunk)
                                    }
                                }
                            }
                            if (dataBuf.isNotEmpty()) {
                                handleSsePayload(dataBuf.toString(), pendingEventType, normalizedBaseUrl)
                            }
                        }
                    } else {
                        repository.dispatchSuspend(AppCommand.SetConnectivity(ConnectivityState.DEGRADED))
                    }
                } catch (err: CancellationException) {
                    throw err
                } catch (_: Exception) {
                    if (isActive && repository.shell.value.operatingMode == OperatingMode.LIVE) {
                        repository.dispatchSuspend(AppCommand.SetConnectivity(ConnectivityState.DEGRADED))
                    }
                } finally {
                    cancelWatcher.cancel()
                    runCatching { activeConnRef.getAndSet(null)?.disconnect() }
                }
                if (!isActive) break
                delay(backoffMs)
                backoffMs = (backoffMs * 2L).coerceAtMost(MAX_SSE_RECONNECT_BACKOFF_MS)
            }
        }
    }

    private suspend fun handleSsePayload(
        data: String,
        eventName: String? = null,
        backendUrl: String,
    ) {
        if (data.isBlank()) return
        val obj = runCatching { json.parseToJsonElement(data) as? JsonObject }.getOrNull() ?: return
        if (!lastSseEventIdByBackend.containsKey(backendUrl)) {
            obj.optLongOrNull("seq")?.takeIf { it > 0L }?.let { seq ->
                lastSseEventIdByBackend.putIfAbsent(backendUrl, seq.toString())
            }
        }
        when (obj.optStr("type", obj.optStr("event", eventName.orEmpty()))) {
            "heartbeat" -> {
                val ts = obj.optLong("observed_at_unix_ms", obj.optLong("timestamp_unix_ms", currentNowUnixMs()))
                repository.dispatchSuspend(AppCommand.RecordHeartbeat(ts))
            }
            "block_head",
            "positions_updated",
            "portfolio.updated",
            "stream.resync_required",
            "bridge.arrival_poll",
            "boundary.resim_ready",
            -> {
                // Conflated non-blocking signal so high-cadence SSE streams never block reader.readLine().
                sseRefreshSignals.trySend(RefreshSignal(backendUrl, SystemClock.elapsedRealtime(), refreshStarts.get()))
            }
        }
    }

    private fun normalizeBackendUrl(url: String): String = url.trim().trimEnd('/')

    private suspend fun pushWidgetSnapshot() {
        val ctx = appContext ?: return
        val snap = repository.snapshot.value
        val shell = snap.shell
        val fleet = snap.fleet
        val sentinel = snap.sentinel
        val nowMs = shell.nowUnixMs
        val dataObservedMs = (nowMs - shell.snapshotPin.ageSeconds * 1_000L).coerceAtLeast(0L)
        val hbStatus = sentinel.heartbeatStatus ?: sentinel.pipelineHeartbeat.evaluate(nowMs)
        val globalRedacted = shell.privacyMode == PrivacyMode.REDACTED
        ctx.getSharedPreferences(ZeroPiiPushReceiver.PREFS_NAME, Context.MODE_PRIVATE)
            ?.edit()
            ?.putBoolean(ZeroPiiPushReceiver.KEY_PRIVACY_REDACTED, globalRedacted)
            ?.apply()
        val primarySaga = snap.sagas.activeSagas.firstOrNull()
        val parkedLabel = primarySaga?.let { s ->
            val h = s.horizon(nowMs)
            when (h) {
                is dev.hpm.glacier.bridge.LiveActivityHorizon.MultiDayWidget -> s.challengeWindowLabel ?: "${((s.etaSeconds + 86_399L) / 86_400L).coerceAtLeast(1L)}d remaining"
                is dev.hpm.glacier.bridge.LiveActivityHorizon.ParkBeforeCutoff -> "Parked (<7h30m rule)"
                dev.hpm.glacier.bridge.LiveActivityHorizon.ActiveIsland -> null
            }
        }
        val chainsSummary = sentinel.chainFeeds.map { it.chainLabel }.take(4).joinToString(" \u00b7 ")
            .ifBlank { shell.snapshotPin.chainLabel }
        val widgetSnap = GlacierWidgetSnapshot(
            updatedAtUnixMs = dataObservedMs,
            staleAfterUnixMs = dataObservedMs + GlacierWidgetSnapshot.DEFAULT_STALE_WINDOW_MS,
            asOfLabel = when (shell.operatingMode) {
                OperatingMode.LIVE -> "block #${shell.snapshotPin.blockNumber}"
                OperatingMode.DEMO_LOCKED -> "Offline demo"
                OperatingMode.WATCH_ONLY -> "Watch-only"
                OperatingMode.OFFLINE_UNCONFIGURED -> "Not connected"
            },
            baseCurrency = shell.baseCurrency,
            netRealizableDisplay = fleet.netRealizableDisplay,
            accountingMarkDisplay = fleet.accountingMarkDisplay,
            inTransitUsdcDisplay = snap.sagas.inTransitUsdcDisplay.takeIf { it != "0.00 USDC" },
            awaitingWave1Display = snap.sagas.awaitingWave1UsdcDisplay,
            delta24hDisplay = fleet.delta24hDisplay,
            exitGapBps = fleet.weightedExitGapBps,
            minHealthFactorBps = fleet.minHealthFactorBps,
            liqDistanceLabel = fleet.minHealthLiqDistanceText,
            sentinelSeverityLevel = sentinel.overallSeverity.level,
            sentinelLabel = sentinel.overallSeverity.label,
            sentinelHeadline = sentinel.summaryText,
            sentinelChainSummary = chainsSummary,
            pipelineHeartbeatHealthy = !hbStatus.isUnwatched,
            activeSagaCount = snap.sagas.activeSagas.size,
            nextSagaRouteLabel = primarySaga?.let { "${it.routeLabel} \u00b7 ${it.bridgeProtocol}" }.orEmpty(),
            nextSagaEtaLabel = primarySaga?.let { "${it.confirmationsCurrent}/${it.confirmationsTarget} ${it.confirmationsChain}" }.orEmpty(),
            parkedSagaDayLabel = parkedLabel,
            blockPinLabel = "${shell.snapshotPin.chainLabel} \u00b7 ${shell.snapshotPin.ageSeconds}s",
            privacyRedacted = globalRedacted,
            globalPrivacyEnforced = globalRedacted,
            isConnected = shell.operatingMode == OperatingMode.LIVE,
            isDemoMode = shell.operatingMode == OperatingMode.DEMO_LOCKED,
        )
        WidgetSnapshotStore.publish(ctx, widgetSnap, nowUnixMs = nowMs, forceImmediate = globalRedacted)
    }

    private fun parseSimulationResponse(requestSeq: Long, root: JsonObject): SimulationResultInput {
        val certObj = root["certificate"] as? JsonObject
        val execObj = (root["unsigned_execution"] as? JsonObject)
            ?: (certObj?.get("unsigned_execution") as? JsonObject)
        val unsignedExec = execObj?.let {
            runCatching { json.decodeFromJsonElement<VerifiedUnsignedExecution>(it) }.getOrNull()
        }
        val cert = certObj?.let { c ->
            SimulationCertificateInput(
                executionId = c.optStr("execution_id", unsignedExec?.executionId.orEmpty()),
                approvalDigest = c.optStr("approval_digest", unsignedExec?.approvalDigest.orEmpty()),
                expiresAtUnixMs = c.optLong("expires_at_unix_ms", currentNowUnixMs() + 120_000L),
                chainId = c.optLong("chain_id", unsignedExec?.chainId ?: 8453L),
                blockNumber = c.optLong("block_number", 0L),
                blockHash = c.optStr("block_hash", "0x0"),
                blockObservedAtUnixMs = c.optLong("block_observed_at_unix_ms", currentNowUnixMs()),
                guardVerified = c.optBool("guard_verified", false),
                sourceBlake3Hex = c.optStrOrNull("source_blake3_hex"),
                unsignedExecution = unsignedExec,
            )
        }
        val guards = ((root["guard_checks"] as? JsonArray) ?: JsonArray(emptyList())).mapNotNull { el ->
            val g = el as? JsonObject ?: return@mapNotNull null
            val status = g.optStr("status", "enforced_verified")
            val passed = status.startsWith("enforced") || status.startsWith("verified")
            GuardCheckRecord(
                code = status,
                label = g.optStr("label", "GuardV2"),
                passed = passed,
                blocksApproval = !passed,
                detail = g.optStr("detail", status),
            )
        }
        val hazards = ((root["hazards"] as? JsonArray) ?: JsonArray(emptyList())).mapNotNull { el ->
            val h = el as? JsonObject ?: return@mapNotNull null
            if (!h.optBool("blocks_approval", true)) return@mapNotNull null
            HazardDetails(
                guardCode = h.optStr("diag_code", "E7001"),
                headline = h.optStr("title", "Do not sign."),
                explanation = h.optStr("detail", "Post-condition guard rejected simulation."),
                decodedCall = h.optStr("decoded_call", ""),
                counterfactualLossDisplay = h.optStr("counterfactual_loss_display", ""),
                focusScoreLine = h.optInt("focus_line", 1),
            )
        }
        return SimulationResultInput(
            requestSeq = requestSeq,
            certificate = cert,
            guardChecks = guards,
            hazards = hazards,
            firnMarkRaw = root.optLong("firn_mark_raw", 0L),
            iceRealizableRaw = root.optLong("ice_realizable_raw", 0L),
            jointRealizableRaw = root.optLongOrNull("joint_realizable_raw"),
            gapBps = root.optInt("gap_bps", 0),
            gasCostRaw = root.optLong("gas_cost_raw", 0L),
            protocolExitFeesRaw = root.optLong("protocol_exit_fees_raw", 0L),
            slippageRaw = root.optLong("slippage_raw", 0L),
            unexplainedLeakRaw = root.optLong("unexplained_leak_raw", 0L),
        )
    }

    private data class HttpResponse(
        val statusCode: Int,
        val body: String?,
        val errorMessage: String? = null,
        val etag: String? = null,
        val notModified: Boolean = false,
    )

    private fun httpRequest(
        method: String,
        urlStr: String,
        jsonBody: String?,
        readTimeoutMs: Int = readTimeoutMsForRoute(urlStr),
        ifNoneMatch: String? = null,
        readErrorBody: Boolean = true,
    ): HttpResponse {
        var conn: HttpURLConnection? = null
        return try {
            val url = URI(urlStr).toURL()
            conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = method
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = readTimeoutMs
                setRequestProperty("Accept", "application/json")
                if (!ifNoneMatch.isNullOrBlank()) {
                    setRequestProperty("If-None-Match", ifNoneMatch)
                }
                if (jsonBody != null) {
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json; charset=utf-8")
                    outputStream.use { os ->
                        os.write(jsonBody.toByteArray(StandardCharsets.UTF_8))
                        os.flush()
                    }
                }
            }
            val code = conn.responseCode
            val responseEtag = conn.getHeaderField("ETag")?.trim()?.takeIf { it.isNotEmpty() }
            if (code == HttpURLConnection.HTTP_NOT_MODIFIED) {
                return HttpResponse(
                    statusCode = code,
                    body = null,
                    errorMessage = null,
                    etag = responseEtag ?: ifNoneMatch,
                    notModified = true,
                )
            }
            if (code !in 200..299 && !readErrorBody) {
                return HttpResponse(statusCode = code, body = null)
            }
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.bufferedReader(StandardCharsets.UTF_8)?.use { it.readText() }
            HttpResponse(
                statusCode = code,
                body = if (code in 200..299) text else null,
                errorMessage = if (code in 200..299) null else (text?.take(200) ?: "HTTP $code"),
                etag = responseEtag,
                notModified = false,
            )
        } catch (err: Exception) {
            HttpResponse(
                statusCode = 0,
                body = null,
                errorMessage = err.message ?: "Unable to reach local hpm serve backend.",
            )
        } finally {
            conn?.disconnect()
        }
    }

    companion object {
        const val CONNECT_TIMEOUT_MS: Int = 5_000
        const val DEFAULT_READ_TIMEOUT_MS: Int = 15_000
        const val LONG_OPERATION_READ_TIMEOUT_MS: Int = 120_000
        const val SSE_READ_TIMEOUT_MS: Int = 20_000
        const val DEFAULT_SSE_READ_TIMEOUT_MS: Long = 20_000L
        private const val SSE_BURST_WINDOW_MS: Long = 8L
        private const val SSE_GROUP_EXPIRY_MS: Long = 1_500L
        const val DEFAULT_SSE_REFRESH_COALESCE_MS: Long = 250L
        const val DEFAULT_SSE_RECONNECT_INITIAL_BACKOFF_MS: Long = 2_000L
        const val MAX_SSE_RECONNECT_BACKOFF_MS: Long = 30_000L

        /**
         * Resolves per-route HTTP read timeout in milliseconds:
         * - `/v1/events` (SSE): `20_000` (20s per-read socket idle timeout matching 15s server
         *   keepalives so active streams stay open indefinitely while half-open connections fail
         *   with `SocketTimeoutException` and reconnect)
         * - `/v1/analyze` & `/v1/simulate`: `120_000` (120s for archive RPC backfill & local REVM sims)
         * - Fast metadata / positions / health / reconcile routes: `15_000` (15s)
         */
        fun readTimeoutMsForRoute(urlStr: String): Int {
            val path = runCatching { URI(urlStr).path ?: urlStr }.getOrDefault(urlStr)
            return when {
                path.endsWith("/v1/events") || path.contains("/v1/events?") -> SSE_READ_TIMEOUT_MS
                path.endsWith("/v1/analyze") || path.contains("/v1/analyze?") -> LONG_OPERATION_READ_TIMEOUT_MS
                path.endsWith("/v1/simulate") || path.contains("/v1/simulate?") -> LONG_OPERATION_READ_TIMEOUT_MS
                else -> DEFAULT_READ_TIMEOUT_MS
            }
        }
    }

    private fun JsonObject.optStr(key: String, default: String): String =
        (this[key] as? JsonPrimitive)?.takeIf { it !is JsonNull }?.content ?: default

    private fun JsonObject.optStrOrNull(key: String): String? =
        (this[key] as? JsonPrimitive)?.takeIf { it !is JsonNull && it.isString }?.content

    private fun JsonObject.optLong(key: String, default: Long): Long =
        (this[key] as? JsonPrimitive)?.content?.toLongOrNull() ?: default

    private fun JsonObject.optLongOrNull(key: String): Long? =
        (this[key] as? JsonPrimitive)?.content?.toLongOrNull()

    private fun JsonObject.optInt(key: String, default: Int): Int =
        (this[key] as? JsonPrimitive)?.content?.toIntOrNull() ?: default

    private fun JsonObject.optIntOrNull(key: String): Int? =
        (this[key] as? JsonPrimitive)?.content?.toIntOrNull()

    private fun JsonObject.optBool(key: String, default: Boolean): Boolean =
        (this[key] as? JsonPrimitive)?.content?.toBooleanStrictOrNull() ?: default
}
