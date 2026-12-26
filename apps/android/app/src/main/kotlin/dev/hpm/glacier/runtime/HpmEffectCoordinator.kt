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
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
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
import java.net.URL
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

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
    private val appContext: Context,
    private val repository: HpmCoreRepository,
    private val testConfig: TestHarnessConfig,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val json: Json = DefaultBridgeJson,
) {
    private val scope = CoroutineScope(SupervisorJob() + ioDispatcher)
    private val started = AtomicBoolean(false)
    private val inFlightRequests = ConcurrentHashMap<Long, Job>()
    private var sseJob: Job? = null
    private var tickerJob: Job? = null

    fun start() {
        if (!started.compareAndSet(false, true)) return

        // 1. Collect all repository effects in Application scope
        scope.launch {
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

    fun stop() {
        sseJob?.cancel()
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
                    executeRefreshPortfolioSnapshot()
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
                val redacted = repository.shell.value.privacyMode == PrivacyMode.REDACTED
                LiveProgressNotifier.postSigningCountdown(
                    context = appContext,
                    intent = effect.intent,
                    remainingSeconds = effect.remainingSeconds,
                    totalSeconds = repository.review.value.certificateTotalSeconds.coerceAtLeast(1L),
                    ttlBand = effect.ttlBand,
                    privacyRedacted = redacted,
                )
            }

            is AppEffect.DismissLiveSigningChip -> {
                LiveProgressNotifier.dismissSigningCountdown(appContext)
            }

            is AppEffect.UpdateLiveSagaChip -> {
                val redacted = repository.shell.value.privacyMode == PrivacyMode.REDACTED
                LiveProgressNotifier.postSagaProgress(
                    context = appContext,
                    saga = effect.saga,
                    nowUnixMs = repository.shell.value.nowUnixMs,
                    privacyRedacted = redacted,
                )
            }

            is AppEffect.UpdateLiveSentinelChip -> {
                val redacted = repository.shell.value.privacyMode == PrivacyMode.REDACTED
                LiveProgressNotifier.postSentinelAlert(
                    context = appContext,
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

    private suspend fun executeRefreshPortfolioSnapshot() {
        val baseUrl = repository.shell.value.apiBaseUrl ?: return
        val resp = httpRequest("GET", "$baseUrl/v1/positions", null)
        if (resp.statusCode !in 200..299 || resp.body == null) {
            repository.dispatchSuspend(AppCommand.SetConnectivity(ConnectivityState.OFFLINE_503))
            return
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
            repository.dispatchSuspend(AppCommand.HydrateLiveSnapshot(payload))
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

    private fun startSseStream(lastEventId: String?) {
        sseJob?.cancel()
        val baseUrl = repository.shell.value.apiBaseUrl ?: return
        sseJob = scope.launch {
            var backoffMs = 2_000L
            while (isActive && repository.shell.value.operatingMode == OperatingMode.LIVE) {
                var conn: HttpURLConnection? = null
                try {
                    val url = URL("$baseUrl/v1/events")
                    conn = (url.openConnection() as HttpURLConnection).apply {
                        requestMethod = "GET"
                        connectTimeout = 5_000
                        readTimeout = 45_000
                        setRequestProperty("Accept", "text/event-stream")
                        if (!lastEventId.isNullOrBlank()) {
                            setRequestProperty("Last-Event-ID", lastEventId)
                        }
                    }
                    if (conn.responseCode in 200..299) {
                        backoffMs = 2_000L
                        BufferedReader(InputStreamReader(conn.inputStream, StandardCharsets.UTF_8)).use { reader ->
                            while (isActive) {
                                val line = reader.readLine() ?: break
                                if (line.startsWith("data:")) {
                                    val data = line.removePrefix("data:").trim()
                                    handleSsePayload(data)
                                }
                            }
                        }
                    } else {
                        repository.dispatchSuspend(AppCommand.SetConnectivity(ConnectivityState.DEGRADED))
                    }
                } catch (_: Exception) {
                    if (repository.shell.value.operatingMode == OperatingMode.LIVE) {
                        repository.dispatchSuspend(AppCommand.SetConnectivity(ConnectivityState.DEGRADED))
                    }
                } finally {
                    conn?.disconnect()
                }
                delay(backoffMs)
                backoffMs = (backoffMs * 2L).coerceAtMost(30_000L)
            }
        }
    }

    private suspend fun handleSsePayload(data: String) {
        if (data.isBlank()) return
        val obj = runCatching { json.parseToJsonElement(data) as? JsonObject }.getOrNull() ?: return
        when (obj.optStr("type", obj.optStr("event", ""))) {
            "heartbeat" -> {
                val ts = obj.optLong("observed_at_unix_ms", currentNowUnixMs())
                repository.dispatchSuspend(AppCommand.RecordHeartbeat(ts))
            }
            "block_head", "positions_updated" -> {
                executeRefreshPortfolioSnapshot()
            }
        }
    }

    private suspend fun pushWidgetSnapshot() {
        val snap = repository.snapshot.value
        val shell = snap.shell
        val fleet = snap.fleet
        val sentinel = snap.sentinel
        val nowMs = shell.nowUnixMs
        val dataObservedMs = (nowMs - shell.snapshotPin.ageSeconds * 1_000L).coerceAtLeast(0L)
        val hbStatus = sentinel.heartbeatStatus ?: sentinel.pipelineHeartbeat.evaluate(nowMs)
        val globalRedacted = shell.privacyMode == PrivacyMode.REDACTED
        appContext.getSharedPreferences(ZeroPiiPushReceiver.PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(ZeroPiiPushReceiver.KEY_PRIVACY_REDACTED, globalRedacted)
            .apply()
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
        WidgetSnapshotStore.publish(appContext, widgetSnap, nowUnixMs = nowMs, forceImmediate = globalRedacted)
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
    )

    private fun httpRequest(method: String, urlStr: String, jsonBody: String?): HttpResponse {
        var conn: HttpURLConnection? = null
        return try {
            val url = URL(urlStr)
            conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = method
                connectTimeout = 5_000
                readTimeout = 15_000
                setRequestProperty("Accept", "application/json")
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
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.bufferedReader(StandardCharsets.UTF_8)?.use { it.readText() }
            HttpResponse(
                statusCode = code,
                body = if (code in 200..299) text else null,
                errorMessage = if (code in 200..299) null else (text?.take(200) ?: "HTTP $code"),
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
