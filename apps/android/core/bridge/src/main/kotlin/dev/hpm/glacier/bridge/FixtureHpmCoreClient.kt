package dev.hpm.glacier.bridge

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.nio.charset.StandardCharsets

/**
 * Deterministic in-memory [HpmCoreClient] backed by realistic Glacier Ledger fixture data
 * for Compose `@Preview`s, JVM unit tests, and `HPM_TEST_FIXTURE_MODE=1` CI snapshots.
 *
 * Strictly uses synthetic truncated placeholder addresses (`0x7c4e…b4f2`, `0x1111…2222`,
 * zero 40-hex held-out benchmark addresses per `ADR-010`) and zero monetary floats.
 */
class FixtureHpmCoreClient(
    private val config: TestHarnessConfig = TestHarnessConfig(),
    private val journalStore: SigningIntentJournalStore = InMemorySigningIntentStore(),
    private val allowInteractiveDemoSigning: Boolean = true,
    private val json: Json = DefaultBridgeJson,
) : HpmCoreClient {

    override val backendKind: String = "fixture-deterministic"

    private val lock = Any()
    private var current: ViewModelSnapshot = buildInitialSnapshot(config, journalStore, allowInteractiveDemoSigning)
    private var intentSeq: Long = 1L

    override fun snapshot(): ViewModelSnapshot = synchronized(lock) { current }

    override fun dispatch(command: AppCommand): DispatchResult = synchronized(lock) {
        val prev = current
        var revs = prev.sliceRevs
        val effects = mutableListOf<AppEffect>()

        val updated = when (command) {
            is AppCommand.Navigate -> {
                revs = revs.copy(shellRev = revs.shellRev + 1L)
                effects += AppEffect.TriggerHaptic("tick")
                prev.copy(shell = prev.shell.copy(activeRoute = command.route))
            }

            is AppCommand.SetOnboardingStage -> {
                revs = revs.copy(shellRev = revs.shellRev + 1L)
                effects += AppEffect.TriggerHaptic("tick")
                val nextConn = if (command.stage == OnboardingStage.DEMO_PORTFOLIO ||
                    command.stage == OnboardingStage.PAIRED_READY
                ) {
                    ConnectivityState.ONLINE
                } else {
                    prev.shell.connectivity
                }
                prev.copy(
                    shell = prev.shell.copy(
                        onboardingStage = command.stage,
                        connectivity = nextConn,
                    ),
                )
            }

            is AppCommand.SetWatchOnlyAddress -> {
                revs = revs.copy(shellRev = revs.shellRev + 1L, historyRev = revs.historyRev + 1L)
                val cleaned = command.address.trim()
                val display = if (cleaned.length > 14 && cleaned.startsWith("0x", ignoreCase = true)) {
                    "${cleaned.take(6)}\u2026${cleaned.takeLast(4)}"
                } else {
                    cleaned.ifEmpty { prev.history.addressDisplay }
                }
                effects += AppEffect.ToastNotice("Watching $display (read-only via eRPC).")
                prev.copy(
                    shell = prev.shell.copy(
                        onboardingStage = OnboardingStage.DEMO_PORTFOLIO,
                        watchOnlyAddress = display,
                        activeRoute = AppRoute.FLEET,
                    ),
                    history = prev.history.copy(addressDisplay = display),
                )
            }

            is AppCommand.SetTheme -> {
                revs = revs.copy(shellRev = revs.shellRev + 1L)
                prev.copy(shell = prev.shell.copy(themeMode = command.theme))
            }

            is AppCommand.SetContrast -> {
                revs = revs.copy(shellRev = revs.shellRev + 1L)
                prev.copy(shell = prev.shell.copy(contrastMode = command.contrast))
            }

            is AppCommand.SetCvd -> {
                revs = revs.copy(shellRev = revs.shellRev + 1L)
                prev.copy(shell = prev.shell.copy(cvdMode = command.cvd))
            }

            AppCommand.TogglePrivacy -> {
                revs = revs.copy(shellRev = revs.shellRev + 1L)
                val nextMode = if (prev.shell.privacyMode == PrivacyMode.VISIBLE) {
                    PrivacyMode.REDACTED
                } else {
                    PrivacyMode.VISIBLE
                }
                effects += AppEffect.TriggerHaptic("tick")
                effects += AppEffect.PushWidgetSnapshot
                prev.copy(shell = prev.shell.copy(privacyMode = nextMode))
            }

            is AppCommand.SetLocale -> {
                revs = revs.copy(shellRev = revs.shellRev + 1L)
                prev.copy(shell = prev.shell.copy(localeTag = command.localeTag))
            }

            is AppCommand.SetConnectivity -> {
                revs = revs.copy(shellRev = revs.shellRev + 1L, reviewRev = revs.reviewRev + 1L)
                val newShell = prev.shell.copy(connectivity = command.connectivity)
                val nextReview = recomputeReviewGate(prev.review, newShell)
                prev.copy(shell = newShell, review = nextReview)
            }

            is AppCommand.Tick -> {
                if (config.frozenClockMs != null) {
                    return@synchronized DispatchResult(prev.revision, prev.sliceRevs, emptyList())
                }
                val elapsedSecs = ((command.nowUnixMs - prev.shell.nowUnixMs).coerceAtLeast(0L)) / 1000L
                val nextRem = (prev.review.certificateRemainingSeconds - elapsedSecs).coerceAtLeast(0L)
                val nextPinAge = prev.shell.snapshotPin.ageSeconds + elapsedSecs
                val nextShell = prev.shell.copy(
                    nowUnixMs = command.nowUnixMs,
                    snapshotPin = prev.shell.snapshotPin.copy(ageSeconds = nextPinAge),
                )
                val prevBand = SignGateEvaluator.ttlBandFor(prev.review.certificateRemainingSeconds)
                val nextBand = SignGateEvaluator.ttlBandFor(nextRem)
                if (prevBand == TtlBand.REST && nextBand == TtlBand.CAUTION) {
                    effects += AppEffect.TriggerHaptic("sentinel_warning")
                }
                val updatedReview = recomputeReviewGate(
                    prev.review.copy(certificateRemainingSeconds = nextRem),
                    nextShell,
                )
                prev.handoff.activeIntent?.let { intent ->
                    if (intent.status == SigningIntentStatus.HANDED_OFF_TO_EXTERNAL_WALLET) {
                        val intentRem = ((intent.expiresAtUnixMs - command.nowUnixMs).coerceAtLeast(0L)) / 1000L
                        effects += AppEffect.UpdateLiveSigningChip(
                            intent = intent,
                            remainingSeconds = intentRem,
                            ttlBand = SignGateEvaluator.ttlBandFor(intentRem),
                        )
                    }
                }
                revs = revs.copy(reviewRev = revs.reviewRev + 1L)
                prev.copy(shell = nextShell, review = updatedReview)
            }

            AppCommand.RefreshSnapshot -> {
                revs = revs.copy(shellRev = revs.shellRev + 1L, reviewRev = revs.reviewRev + 1L)
                val nextPin = prev.shell.snapshotPin.copy(
                    blockNumber = prev.shell.snapshotPin.blockNumber + 1L,
                    ageSeconds = 0L,
                    isRefreshing = false,
                )
                val nextShell = prev.shell.copy(snapshotPin = nextPin)
                effects += AppEffect.PushWidgetSnapshot
                effects += AppEffect.ToastNotice("Pinned block #${nextPin.blockNumber} verified.")
                prev.copy(shell = nextShell, review = recomputeReviewGate(prev.review, nextShell))
            }

            AppCommand.SimulateReview -> {
                revs = revs.copy(reviewRev = revs.reviewRev + 1L, shellRev = revs.shellRev + 1L)
                val refreshedPin = prev.shell.snapshotPin.copy(ageSeconds = 2L, isRefreshing = false)
                val nextShell = prev.shell.copy(snapshotPin = refreshedPin)
                val cleanReview = prev.review.copy(
                    verdictKind = VerdictKind.CLEAN,
                    verdictHeadline = "Ready to export.",
                    verdictSummary = "Net 49,980.32 USDC realizable after 0.82 USDC gas; 34 bps exit spread (Solo unwind).",
                    hazard = null,
                    hazardPreviewInjected = false,
                    cautionReasons = emptyList(),
                    sealEpoch = prev.review.sealEpoch + 1,
                    certificateRemainingSeconds = 120L,
                    certificateTotalSeconds = 120L,
                    certificateSealed = true,
                )
                effects += AppEffect.TriggerHaptic("approval_sealed")
                prev.copy(shell = nextShell, review = recomputeReviewGate(cleanReview, nextShell))
            }

            AppCommand.ToggleHazardPreview -> {
                revs = revs.copy(reviewRev = revs.reviewRev + 1L)
                val enableHazard = !prev.review.hazardPreviewInjected
                val nextReview = if (enableHazard) {
                    effects += AppEffect.TriggerHaptic("urgent_threat")
                    prev.review.copy(
                        verdictKind = VerdictKind.HAZARD,
                        verdictHeadline = "Do not sign.",
                        verdictSummary = "Post-condition guard detected a recipient redirect draining realizable exit value.",
                        hazardPreviewInjected = true,
                        hazard = SAMPLE_HAZARD,
                    )
                } else {
                    effects += AppEffect.TriggerHaptic("tick")
                    prev.review.copy(
                        verdictKind = VerdictKind.CLEAN,
                        verdictHeadline = "Ready to export.",
                        verdictSummary = "Net 49,980.32 USDC realizable after 0.82 USDC gas; 34 bps exit spread (Solo unwind).",
                        hazardPreviewInjected = false,
                        hazard = null,
                        sealEpoch = prev.review.sealEpoch + 1,
                    )
                }
                prev.copy(review = recomputeReviewGate(nextReview, prev.shell))
            }

            is AppCommand.UpdateDigestInput -> {
                revs = revs.copy(reviewRev = revs.reviewRev + 1L)
                val clean = command.typedHex.trim().removePrefix("0x").lowercase().take(6)
                val expected = prev.review.unsignedTx.digestFingerprint6.lowercase()
                val msg = when {
                    clean.isEmpty() -> null
                    clean.length < 6 -> "Enter all 6 hex characters (paste enabled)."
                    clean == expected -> {
                        effects += AppEffect.TriggerHaptic("confirm")
                        "Digest $expected verified."
                    }
                    else -> "Digest mismatch — verify against certified plan."
                }
                prev.copy(
                    review = prev.review.copy(
                        typedDigestInput = clean,
                        digestCheckMessage = msg,
                    ),
                )
            }

            is AppCommand.SelectRailStep -> {
                revs = revs.copy(railMapRev = revs.railMapRev + 1L)
                effects += AppEffect.TriggerHaptic("tick")
                prev.copy(railMap = prev.railMap.copy(selectedStepId = command.stepId))
            }

            is AppCommand.ToggleStrataNode -> {
                revs = revs.copy(strataRev = revs.strataRev + 1L)
                val nextNodes = prev.strata.nodes.map { node ->
                    if (node.positionId == command.positionId) node.copy(expanded = !node.expanded) else node
                }
                prev.copy(strata = prev.strata.copy(nodes = nextNodes))
            }

            is AppCommand.UpdateFleetFilter -> {
                revs = revs.copy(fleetRev = revs.fleetRev + 1L)
                prev.copy(
                    fleet = prev.fleet.copy(
                        searchQuery = command.query ?: prev.fleet.searchQuery,
                        selectedChainFilter = command.chain ?: prev.fleet.selectedChainFilter,
                        sortKey = command.sortKey ?: prev.fleet.sortKey,
                    ),
                )
            }

            is AppCommand.ToggleFleetPin -> {
                revs = revs.copy(fleetRev = revs.fleetRev + 1L)
                effects += AppEffect.TriggerHaptic("tick")
                val rows = prev.fleet.rows.map { row ->
                    if (row.positionId == command.positionId) row.copy(pinned = !row.pinned) else row
                }
                prev.copy(fleet = prev.fleet.copy(rows = rows))
            }

            is AppCommand.SelectHistoryPoint -> {
                revs = revs.copy(historyRev = revs.historyRev + 1L)
                val clamped = command.index.coerceIn(0, (prev.history.points.size - 1).coerceAtLeast(0))
                effects += AppEffect.TriggerHaptic("tick")
                prev.copy(history = prev.history.copy(selectedPointIndex = clamped))
            }

            is AppCommand.QueryHistoryAddress -> {
                revs = revs.copy(historyRev = revs.historyRev + 1L)
                val label = command.address.trim().ifEmpty { prev.history.addressDisplay }
                prev.copy(history = prev.history.copy(addressDisplay = label))
            }

            is AppCommand.FocusScoreLine -> {
                revs = revs.copy(scoreRev = revs.scoreRev + 1L, shellRev = revs.shellRev + 1L)
                prev.copy(
                    score = prev.score.copy(focusLine = command.line),
                    shell = prev.shell.copy(activeRoute = AppRoute.SCORE),
                )
            }

            is AppCommand.AcknowledgeSentinelAlert -> {
                revs = revs.copy(sentinelRev = revs.sentinelRev + 1L, shellRev = revs.shellRev + 1L)
                effects += AppEffect.TriggerHaptic("confirm")
                val alerts = prev.sentinel.alerts.map { a ->
                    if (a.alertId == command.alertId) a.copy(acknowledged = true) else a
                }
                val unread = alerts.count { !it.acknowledged }
                prev.copy(
                    sentinel = prev.sentinel.copy(alerts = alerts),
                    shell = prev.shell.copy(unreadSentinelCount = unread),
                )
            }

            is AppCommand.SilenceSentinelAlert -> {
                revs = revs.copy(sentinelRev = revs.sentinelRev + 1L)
                effects += AppEffect.TriggerHaptic("confirm")
                val alerts = prev.sentinel.alerts.map { a ->
                    if (a.alertId == command.alertId) {
                        a.copy(silencedLabel = "Silenced ${command.durationMinutes}m", acknowledged = true)
                    } else {
                        a
                    }
                }
                prev.copy(sentinel = prev.sentinel.copy(alerts = alerts))
            }

            is AppCommand.PauseSentinelPolicy -> {
                revs = revs.copy(sentinelRev = revs.sentinelRev + 1L)
                effects += AppEffect.TriggerHaptic("confirm")
                val scopeLabel = command.positionId.ifBlank { "1 position" }
                effects += AppEffect.ToastNotice("Paused $scopeLabel for 1h (auto-resumes). In-flight rescues are not cancelled.")
                val alerts = prev.sentinel.alerts.map { a ->
                    val matchPos = command.positionId.isBlank() || a.positionId == command.positionId
                    if (a.policyId == command.policyId && matchPos) a.copy(policyPaused = true) else a
                }
                prev.copy(sentinel = prev.sentinel.copy(alerts = alerts))
            }

            AppCommand.ToggleWakeOnHandledGuardian -> {
                revs = revs.copy(sentinelRev = revs.sentinelRev + 1L)
                effects += AppEffect.TriggerHaptic("tick")
                prev.copy(
                    sentinel = prev.sentinel.copy(
                        wakeOnHandledGuardian = !prev.sentinel.wakeOnHandledGuardian,
                    ),
                )
            }

            is AppCommand.SimulateHeartbeatSilence -> {
                revs = revs.copy(sentinelRev = revs.sentinelRev + 1L)
                val nextHb = if (command.silenceSeconds <= 0L) {
                    PipelineHeartbeat(lastHeartbeatUnixMs = prev.shell.nowUnixMs - 5_000L)
                } else {
                    PipelineHeartbeat(
                        lastHeartbeatUnixMs = prev.shell.nowUnixMs - command.silenceSeconds * 1_000L,
                    )
                }
                if (command.silenceSeconds >= PipelineHeartbeat.INITIAL_SILENCE_SECS) {
                    effects += AppEffect.TriggerHaptic("sentinel_warning")
                }
                effects += AppEffect.PushWidgetSnapshot
                prev.copy(sentinel = prev.sentinel.copy(pipelineHeartbeat = nextHb))
            }

            is AppCommand.AdvanceSagaDemo -> {
                revs = revs.copy(sagaRev = revs.sagaRev + 1L)
                val nextActive = prev.sagas.activeSagas.map { saga ->
                    if (saga.sagaId != command.sagaId) {
                        saga
                    } else {
                        val advanced = when (saga.phase) {
                            SagaPhase.WAVE0_PENDING -> saga.copy(
                                phase = SagaPhase.SOURCE_CONFIRMED,
                                confirmationsCurrent = 2,
                                etaSeconds = 28L,
                                reorgNotice = null,
                            )
                            SagaPhase.SOURCE_CONFIRMED -> saga.copy(
                                phase = SagaPhase.DEST_OBSERVED_UNFINALIZED,
                                confirmationsCurrent = 4,
                                etaSeconds = 12L,
                                destBlockHashShort = "0x91e4\u2026c07d",
                                reorgNotice = null,
                            )
                            SagaPhase.DEST_OBSERVED_UNFINALIZED -> saga.copy(
                                phase = SagaPhase.SETTLED_RESERVED,
                                confirmationsCurrent = saga.confirmationsTarget,
                                etaSeconds = 0L,
                                actualDeliveredDisplay = "49,981.14 USDC",
                                wave1ResimVerified = false,
                                reorgNotice = null,
                            )
                            SagaPhase.SETTLED_RESERVED -> saga.copy(
                                phase = SagaPhase.WAVE1_RESIM_REQUIRED,
                                actualDeliveredDisplay = saga.actualDeliveredDisplay ?: "49,981.14 USDC",
                            )
                            SagaPhase.WAVE1_RESIM_REQUIRED -> {
                                if (!saga.wave1ResimVerified) {
                                    effects += AppEffect.ToastNotice("Run fresh Wave 1 re-simulation on actual delivered amount first (NAT-006).")
                                    saga
                                } else {
                                    saga.copy(phase = SagaPhase.WAVE1_APPROVED)
                                }
                            }
                            SagaPhase.WAVE1_APPROVED -> {
                                effects += AppEffect.TriggerHaptic("settlement_complete")
                                saga.copy(phase = SagaPhase.COMPLETED)
                            }
                            SagaPhase.COMPLETED,
                            SagaPhase.RECOVERABLE_CUSTODY_HOLD,
                            -> saga
                        }
                        effects += AppEffect.UpdateLiveSagaChip(advanced)
                        advanced
                    }
                }
                prev.copy(sagas = prev.sagas.copy(activeSagas = nextActive))
            }

            is AppCommand.SimulateSagaReorg -> {
                revs = revs.copy(sagaRev = revs.sagaRev + 1L)
                effects += AppEffect.TriggerHaptic("sentinel_warning")
                val nextActive = prev.sagas.activeSagas.map { saga ->
                    if (saga.sagaId == command.sagaId && saga.phase == SagaPhase.DEST_OBSERVED_UNFINALIZED) {
                        val rolledBack = saga.copy(
                            phase = SagaPhase.SOURCE_CONFIRMED,
                            confirmationsCurrent = 0,
                            reorgCount = saga.reorgCount + 1,
                            destBlockHashShort = null,
                            reorgNotice = "Destination reorg detected \u2014 awaiting canonical fill (zero double-bridge).",
                        )
                        effects += AppEffect.UpdateLiveSagaChip(rolledBack)
                        rolledBack
                    } else {
                        saga
                    }
                }
                prev.copy(sagas = prev.sagas.copy(activeSagas = nextActive))
            }

            is AppCommand.ResimulateSagaWave1 -> {
                revs = revs.copy(sagaRev = revs.sagaRev + 1L)
                effects += AppEffect.TriggerHaptic("approval_sealed")
                val nextActive = prev.sagas.activeSagas.map { saga ->
                    if (saga.sagaId == command.sagaId) {
                        saga.copy(
                            phase = SagaPhase.WAVE1_RESIM_REQUIRED,
                            actualDeliveredDisplay = saga.actualDeliveredDisplay ?: "49,981.14 USDC",
                            wave1ResimVerified = true,
                            reorgNotice = null,
                        )
                    } else {
                        saga
                    }
                }
                prev.copy(sagas = prev.sagas.copy(activeSagas = nextActive))
            }

            is AppCommand.TransitionOpStackPhase -> {
                revs = revs.copy(sagaRev = revs.sagaRev + 1L)
                val nextActive = prev.sagas.activeSagas.map { saga ->
                    if (saga.sagaId != command.sagaId || saga.opStackPhase == null) {
                        saga
                    } else {
                        val isInvalidated = command.nextPhase == OpStackWithdrawalPhase.PROOF_INVALIDATED
                        val isFinal = command.nextPhase == OpStackWithdrawalPhase.FINALIZE
                        if (isInvalidated) {
                            effects += AppEffect.TriggerHaptic("sentinel_warning")
                        } else if (isFinal) {
                            effects += AppEffect.TriggerHaptic("settlement_complete")
                        } else {
                            effects += AppEffect.TriggerHaptic("confirm")
                        }
                        saga.copy(
                            opStackPhase = command.nextPhase,
                            phase = when (command.nextPhase) {
                                OpStackWithdrawalPhase.INITIATE -> SagaPhase.SOURCE_CONFIRMED
                                OpStackWithdrawalPhase.PROVE -> SagaPhase.DEST_OBSERVED_UNFINALIZED
                                OpStackWithdrawalPhase.PROOF_INVALIDATED -> SagaPhase.RECOVERABLE_CUSTODY_HOLD
                                OpStackWithdrawalPhase.FINALIZE -> SagaPhase.SETTLED_RESERVED
                            },
                            etaSeconds = when (command.nextPhase) {
                                OpStackWithdrawalPhase.INITIATE -> 604_800L
                                OpStackWithdrawalPhase.PROVE -> 604_800L
                                OpStackWithdrawalPhase.PROOF_INVALIDATED -> 3_600L
                                OpStackWithdrawalPhase.FINALIZE -> 0L
                            },
                            reorgNotice = if (isInvalidated) {
                                "Fault-dispute game invalidated the proven output root. Re-submit Prove (Signature 2) against the new canonical root."
                            } else {
                                null
                            },
                        )
                    }
                }
                prev.copy(sagas = prev.sagas.copy(activeSagas = nextActive))
            }

            is AppCommand.SelectSigningWallet -> {
                revs = revs.copy(handoffRev = revs.handoffRev + 1L)
                val tx = prev.review.unsignedTx
                val nextVerification = buildWalletVerification(command.wallet, command.transport, tx)
                prev.copy(
                    handoff = prev.handoff.copy(
                        selectedWallet = command.wallet,
                        selectedTransport = command.transport,
                        walletVerification = nextVerification,
                    ),
                )
            }

            is AppCommand.InitiateSigningHandoff -> {
                val gate = prev.review.signGate
                val existing = prev.handoff.activeIntent
                // Fail-closed NAT-004: refuse second export while existing intent is un-reconciled!
                if (existing != null &&
                    existing.status == SigningIntentStatus.HANDED_OFF_TO_EXTERNAL_WALLET
                ) {
                    effects += AppEffect.ToastNotice("Reconcile active intent ${existing.intentId} on-chain before starting another handoff.")
                    return@synchronized DispatchResult(prev.revision, prev.sliceRevs, effects)
                }
                if (!gate.isArmed) {
                    effects += AppEffect.ToastNotice(gate.lockReason ?: "Signing gate is locked.")
                    return@synchronized DispatchResult(prev.revision, prev.sliceRevs, effects)
                }
                revs = revs.copy(handoffRev = revs.handoffRev + 1L)
                val tx = prev.review.unsignedTx
                val id = "intent_${intentSeq++}_${tx.digestFingerprint6}"
                val expiresAt = prev.shell.nowUnixMs + prev.review.certificateRemainingSeconds * 1000L
                val wcUri = "wc:${tx.digestFingerprint6}9a2e4c80@2?relay-protocol=irn&symKey=fixture_local_only"
                val urPayload = "UR:ETH-SIGN-REQUEST/OEADTPDAGD${tx.digestFingerprint6.uppercase()}0042"
                val intent = SigningIntent(
                    intentId = id,
                    executionId = prev.review.executionId,
                    approvalDigestHex = tx.approvalDigestHex,
                    digestFingerprint6 = tx.digestFingerprint6,
                    chainId = tx.chainId,
                    chainLabel = tx.chainLabel,
                    submitterShort = tx.fromDisplay,
                    nonce = tx.nonce,
                    safeTxHashShort = if (tx.isSafeBatch) "0x5f9c\u2026${tx.digestFingerprint6}" else null,
                    expectedCalldataKeccak = tx.signingHashShort,
                    exportedAtBlock = prev.shell.snapshotPin.blockNumber,
                    expiresAtUnixMs = expiresAt,
                    wallet = command.wallet,
                    transport = command.transport,
                    wcUri = if (command.transport == SigningTransportKind.WALLET_CONNECT_V2) wcUri else null,
                    erc4527UrPayload = if (command.transport == SigningTransportKind.ERC4527_AIRGAP_QR) urPayload else null,
                    status = SigningIntentStatus.HANDED_OFF_TO_EXTERNAL_WALLET,
                    signedCount = 0,
                    signatureThreshold = if (tx.isSafeBatch && command.wallet == ExternalWalletKind.SAFE_MOBILE) 2 else 1,
                    shelfLifeUnixMs = if (tx.isSafeBatch) prev.shell.nowUnixMs + 86_400_000L else null,
                    note = "Journaled BEFORE external wallet context switch (NAT-004).",
                )
                // ACID write-ahead commit before emitting launch effect
                journalStore.saveIntent(intent)

                val deepLink = buildExternalWalletUri(command.wallet, command.transport, id, wcUri)
                effects += AppEffect.TriggerHaptic("confirm")
                effects += AppEffect.UpdateLiveSigningChip(
                    intent = intent,
                    remainingSeconds = prev.review.certificateRemainingSeconds,
                    ttlBand = SignGateEvaluator.ttlBandFor(prev.review.certificateRemainingSeconds),
                )
                if (command.transport != SigningTransportKind.ERC4527_AIRGAP_QR) {
                    effects += AppEffect.LaunchExternalWallet(intent = intent, deepLinkUri = deepLink)
                }
                prev.copy(
                    handoff = prev.handoff.copy(
                        activeIntent = intent,
                        journalHistory = listOf(intent) + prev.handoff.journalHistory.filterNot { it.intentId == id },
                        lastReconciliationMessage = "Durable intent $id written before wallet switch.",
                    ),
                )
            }

            is AppCommand.WalletReturnCallback -> {
                revs = revs.copy(handoffRev = revs.handoffRev + 1L)
                val target = prev.handoff.activeIntent?.takeIf { it.intentId == command.intentId }
                    ?: journalStore.loadIntent(command.intentId)
                    ?: return@synchronized DispatchResult(prev.revision, prev.sliceRevs, emptyList())

                val nextStatus = when {
                    command.returnedTxHash != null -> SigningIntentStatus.RECONCILING_ON_CHAIN
                    command.rejected -> SigningIntentStatus.WALLET_REJECTED
                    else -> SigningIntentStatus.RECONCILING_ON_CHAIN
                }
                val updatedIntent = target.copy(
                    status = nextStatus,
                    observedTxHash = command.returnedTxHash ?: target.observedTxHash,
                    note = if (command.rejected) {
                        "Wallet returned rejection (4001). Verify nonce #${target.nonce} via eRPC before retrying."
                    } else {
                        "Returned to Glacier. Verifying nonce #${target.nonce} via eRPC."
                    },
                )
                journalStore.saveIntent(updatedIntent)
                prev.copy(
                    handoff = prev.handoff.copy(
                        activeIntent = updatedIntent,
                        journalHistory = prev.handoff.journalHistory.map {
                            if (it.intentId == updatedIntent.intentId) updatedIntent else it
                        },
                        lastReconciliationMessage = updatedIntent.note,
                    ),
                )
            }

            is AppCommand.ReconcileSigningIntent -> {
                revs = revs.copy(handoffRev = revs.handoffRev + 1L)
                val target = prev.handoff.activeIntent?.takeIf { it.intentId == command.intentId }
                    ?: journalStore.loadIntent(command.intentId)
                    ?: return@synchronized DispatchResult(prev.revision, prev.sliceRevs, emptyList())

                val reconciled = SigningReconciler.reconcileNonceObservation(target, command.observation)
                journalStore.saveIntent(reconciled)

                when (reconciled.status) {
                    SigningIntentStatus.BROADCAST_CONFIRMED -> {
                        effects += AppEffect.TriggerHaptic("settlement_complete")
                        effects += AppEffect.DismissLiveSigningChip(reconciled.intentId)
                    }
                    SigningIntentStatus.EXPIRED,
                    SigningIntentStatus.NONCE_CONSUMED_MISMATCH,
                    -> {
                        effects += AppEffect.TriggerHaptic("sentinel_warning")
                    }
                    else -> Unit
                }
                prev.copy(
                    handoff = prev.handoff.copy(
                        activeIntent = reconciled,
                        journalHistory = prev.handoff.journalHistory.map {
                            if (it.intentId == reconciled.intentId) reconciled else it
                        },
                        lastReconciliationMessage = reconciled.note,
                    ),
                )
            }

            is AppCommand.RecordMultisigProgress -> {
                revs = revs.copy(handoffRev = revs.handoffRev + 1L)
                val target = prev.handoff.activeIntent?.takeIf { it.intentId == command.intentId }
                    ?: return@synchronized DispatchResult(prev.revision, prev.sliceRevs, emptyList())
                val safeThreshold = command.threshold.coerceAtLeast(1)
                val safeSigned = command.signedCount.coerceIn(0, safeThreshold)
                val shelfLife = target.shelfLifeUnixMs ?: (prev.shell.nowUnixMs + 86_400_000L)
                val nextStatus = if (safeSigned >= safeThreshold) {
                    effects += AppEffect.TriggerHaptic("settlement_complete")
                    SigningIntentStatus.THRESHOLD_MET
                } else {
                    effects += AppEffect.TriggerHaptic("confirm")
                    SigningIntentStatus.COLLECTING_SIGNATURES
                }
                val updatedIntent = target.copy(
                    status = nextStatus,
                    signedCount = safeSigned,
                    signatureThreshold = safeThreshold,
                    shelfLifeUnixMs = shelfLife,
                    note = if (safeSigned >= safeThreshold) {
                        "$safeSigned of $safeThreshold co-signers signed. Threshold met — execute in Safe."
                    } else {
                        "$safeSigned of $safeThreshold Safe signatures collected. Share co-signer brief below."
                    },
                )
                journalStore.saveIntent(updatedIntent)
                val chip = SignerSignatureChip(
                    label = command.signerLabel,
                    signerShort = command.signerShort,
                    signedAtUnixMs = prev.shell.nowUnixMs,
                )
                val chips = (prev.handoff.signerChips.filterNot { it.signerShort == chip.signerShort } + chip).take(safeSigned)
                prev.copy(
                    handoff = prev.handoff.copy(
                        activeIntent = updatedIntent,
                        signerChips = chips,
                        journalHistory = prev.handoff.journalHistory.map {
                            if (it.intentId == updatedIntent.intentId) updatedIntent else it
                        },
                        lastReconciliationMessage = updatedIntent.note,
                    ),
                )
            }

            is AppCommand.ReplaceAtSameNonce -> {
                revs = revs.copy(handoffRev = revs.handoffRev + 1L, reviewRev = revs.reviewRev + 1L)
                val target = prev.handoff.activeIntent?.takeIf { it.intentId == command.intentId }
                    ?: return@synchronized DispatchResult(prev.revision, prev.sliceRevs, emptyList())
                if (!target.status.allowsSameNonceReplacement()) {
                    effects += AppEffect.ToastNotice("Same-nonce replacement only allowed while pending or collecting signatures.")
                    return@synchronized DispatchResult(prev.revision, prev.sliceRevs, effects)
                }
                val superseded = target.copy(
                    status = SigningIntentStatus.SUPERSEDED_AT_NONCE,
                    note = "Prepared replacement plan at fixed nonce #${target.nonce}. Earlier signatures will be invalidated once executed.",
                )
                journalStore.saveIntent(superseded)
                effects += AppEffect.TriggerHaptic("confirm")
                effects += AppEffect.ToastNotice("Replacing at fixed nonce #${target.nonce}.")
                prev.copy(
                    handoff = prev.handoff.copy(
                        activeIntent = superseded,
                        signerChips = emptyList(),
                        journalHistory = prev.handoff.journalHistory.map {
                            if (it.intentId == superseded.intentId) superseded else it
                        },
                        lastReconciliationMessage = superseded.note,
                    ),
                    review = prev.review.copy(
                        sealEpoch = prev.review.sealEpoch + 1,
                        certificateRemainingSeconds = 120L,
                    ),
                )
            }

            AppCommand.ClearSigningIntent -> {
                revs = revs.copy(handoffRev = revs.handoffRev + 1L)
                val prevId = prev.handoff.activeIntent?.intentId
                if (prevId != null) {
                    effects += AppEffect.DismissLiveSigningChip(prevId)
                }
                prev.copy(handoff = prev.handoff.copy(activeIntent = null))
            }

            is AppCommand.RegisterHpmLinkPeer -> {
                revs = revs.copy(shellRev = revs.shellRev + 1L)
                val id = "link_${command.host}:${command.port}"
                val session = HpmLinkSession(
                    sessionId = id,
                    peerDeviceName = command.peerName,
                    peerPlatform = command.platform,
                    transportLabel = "LAN mDNS (_hpm-link._tcp)",
                    serviceHost = command.host,
                    servicePort = command.port,
                    sasCode6 = command.sasCode6.lowercase().take(6),
                    sasVerified = false,
                    status = HpmLinkStatus.AWAITING_SAS,
                )
                val merged = listOf(session) + prev.shell.hpmLinkSessions.filterNot { it.sessionId == id }
                prev.copy(shell = prev.shell.copy(hpmLinkSessions = merged))
            }

            is AppCommand.ConfirmHpmLinkSas -> {
                revs = revs.copy(shellRev = revs.shellRev + 1L)
                effects += AppEffect.TriggerHaptic("confirm")
                val sessions = prev.shell.hpmLinkSessions.map { s ->
                    if (s.sessionId == command.sessionId) {
                        s.copy(sasVerified = true, status = HpmLinkStatus.PAIRED_LAN, lastErrorCode = null)
                    } else {
                        s
                    }
                }
                prev.copy(shell = prev.shell.copy(hpmLinkSessions = sessions))
            }

            is AppCommand.RejectHpmLinkTamper -> {
                revs = revs.copy(shellRev = revs.shellRev + 1L)
                effects += AppEffect.TriggerHaptic("urgent_threat")
                val sessions = prev.shell.hpmLinkSessions.map { s ->
                    if (s.sessionId == command.sessionId) {
                        s.copy(status = HpmLinkStatus.TAMPER_REJECTED, lastErrorCode = command.errorCode)
                    } else {
                        s
                    }
                }
                prev.copy(shell = prev.shell.copy(hpmLinkSessions = sessions))
            }
        }

        val nextRev = prev.revision + 1L
        current = updated.copy(revision = nextRev, sliceRevs = revs)
        DispatchResult(revision = nextRev, sliceRevs = revs, effects = effects)
    }

    override fun analyzeHcl(source: String): List<HclDiagnostic> {
        val out = mutableListOf<HclDiagnostic>()
        val lines = source.lines()
        lines.forEachIndexed { idx, line ->
            val trimmed = line.trim()
            if (trimmed.contains("private_key") || trimmed.contains("mnemonic")) {
                out += HclDiagnostic(
                    code = "E4012",
                    severity = DiagnosticSeverity.ERROR,
                    line = idx + 1,
                    column = 1,
                    message = "Signer custody attributes are forbidden in HCL strategies (INV-CLI-06).",
                )
            }
            if (trimmed.startsWith("slippage_bps") && trimmed.contains("500")) {
                out += HclDiagnostic(
                    code = "W2104",
                    severity = DiagnosticSeverity.WARNING,
                    line = idx + 1,
                    column = 1,
                    message = "Slippage ceiling 500 bps exceeds default institutional band (<= 100 bps).",
                    quickFixLabel = "Lower to 50 bps",
                )
            }
        }
        return out
    }

    override fun verifyHpmLinkEnvelope(
        sharedKey: ByteArray,
        envelopeBytes: ByteArray,
        expectedDigestHex: String,
    ): HpmLinkVerifyResult = HpmLinkEnvelopeAuth.verify(sharedKey, envelopeBytes, expectedDigestHex)

    override fun exportCompactSnapshotBytes(): ByteArray {
        val snap = snapshot()
        val payload = mapOf(
            "schema_version" to "1",
            "net_realizable" to if (snap.shell.privacyMode == PrivacyMode.REDACTED) "\u2022\u2022\u2022\u2022" else snap.fleet.netRealizableDisplay,
            "delta_24h" to if (snap.shell.privacyMode == PrivacyMode.REDACTED) "\u2022\u2022\u2022\u2022" else snap.fleet.delta24hDisplay,
            "exit_gap_bps" to snap.fleet.weightedExitGapBps.toString(),
            "sentinel" to snap.sentinel.overallSeverity.label,
            "active_sagas" to snap.sagas.activeSagas.size.toString(),
        )
        return json.encodeToString(payload).toByteArray(StandardCharsets.UTF_8)
    }

    override fun logExitGapPositionBps(gapBps: Int): Int {
        if (gapBps <= 1) return 0
        if (gapBps >= 10_000) return 10_000
        val decade: Int
        val mantissa: Long
        when {
            gapBps < 10 -> {
                decade = 0
                mantissa = gapBps.toLong() * 1_000L
            }
            gapBps < 100 -> {
                decade = 1
                mantissa = gapBps.toLong() * 100L
            }
            gapBps < 1_000 -> {
                decade = 2
                mantissa = gapBps.toLong() * 10L
            }
            else -> {
                decade = 3
                mantissa = gapBps.toLong()
            }
        }
        val k = (mantissa / 100L).toInt()
        val rem = (mantissa % 100L).toInt()
        val idx = (k - 10).coerceIn(0, 89)
        val lo = LOG10_MANTISSA_2500[idx]
        val hi = LOG10_MANTISSA_2500[idx + 1]
        val interp = lo + ((hi - lo) * rem + 50) / 100
        return (decade * 2_500 + interp).coerceIn(0, 10_000)
    }

    private fun recomputeReviewGate(review: ReviewSlice, shell: ShellSlice): ReviewSlice {
        val demoLocked = config.fixtureMode && !allowInteractiveDemoSigning
        val gate = SignGateEvaluator.evaluate(
            connectivity = shell.connectivity,
            isDemoLocked = demoLocked,
            isSimulating = false,
            hasBlockingHazard = review.hazard != null,
            hazardGuardCode = review.hazard?.guardCode.orEmpty(),
            hazardReasons = review.hazard?.let { listOf(it.explanation) } ?: emptyList(),
            pinAgeSeconds = shell.snapshotPin.ageSeconds,
            executionId = review.executionId,
            approvalDigestHex = review.unsignedTx.approvalDigestHex,
            expiresAtUnixMs = shell.nowUnixMs + review.certificateRemainingSeconds * 1000L,
            nowUnixMs = shell.nowUnixMs,
            requiresDigestEntry = review.verdictKind == VerdictKind.CAUTION,
            digestVerified = review.typedDigestInput.equals(review.unsignedTx.digestFingerprint6, ignoreCase = true),
        )
        return review.copy(signGate = gate)
    }

    companion object {
        private val LOG10_MANTISSA_2500: IntArray = intArrayOf(
            0, 103, 198, 285, 365, 440, 510, 576, 638, 697, 753, 806, 856, 904, 951, 995, 1037, 1078, 1118,
            1156, 1193, 1228, 1263, 1296, 1329, 1360, 1391, 1421, 1449, 1478, 1505, 1532, 1558, 1584, 1609,
            1633, 1657, 1680, 1703, 1725, 1747, 1769, 1790, 1811, 1831, 1851, 1870, 1890, 1909, 1927, 1945,
            1963, 1981, 1998, 2015, 2032, 2049, 2065, 2081, 2097, 2113, 2128, 2143, 2158, 2173, 2188, 2202,
            2216, 2230, 2244, 2258, 2271, 2285, 2298, 2311, 2324, 2336, 2349, 2361, 2373, 2386, 2398, 2409,
            2421, 2433, 2444, 2456, 2467, 2478, 2489, 2500,
        )

        fun buildWalletVerification(
            wallet: ExternalWalletKind,
            transport: SigningTransportKind,
            tx: UnsignedTxPreview,
        ): WalletVerificationView = when {
            transport == SigningTransportKind.PASSKEY_SAFE_COSIGNER -> WalletVerificationView.Passkey(
                rpId = "glacier.local",
                challengeShort = "0x5f9c\u2026${tx.digestFingerprint6}",
            )
            wallet == ExternalWalletKind.SAFE_MOBILE || tx.isSafeBatch && wallet == ExternalWalletKind.LEDGER_LIVE ->
                WalletVerificationView.Safe(
                    safeTxHash = tx.safeTxHash ?: "0x5f9c81d4e70a\u2026${tx.digestFingerprint6}",
                    toShort = tx.toDisplay,
                    nonce = tx.nonce,
                    operationLabel = "DelegateCall (MultiSend)",
                )
            else -> WalletVerificationView.Eoa(
                toShort = tx.toDisplay,
                nonce = tx.nonce,
                valueDisplay = tx.valueDisplay,
                methodLabel = tx.methodLabel,
            )
        }

        fun buildExternalWalletUri(
            wallet: ExternalWalletKind,
            transport: SigningTransportKind,
            intentId: String,
            wcUri: String,
        ): String {
            if (transport == SigningTransportKind.WALLET_CONNECT_V2 && wallet.supportsWalletConnect) {
                return "${wallet.deepLinkScheme}://wc?uri=$wcUri&callback=hpm://sign-return?intent=$intentId"
            }
            return "${wallet.deepLinkScheme}://sign?intent=$intentId&callback=hpm://sign-return?intent=$intentId"
        }

        private val SAMPLE_HAZARD = HazardDetails(
            guardCode = "E7041",
            headline = "Do not sign.",
            explanation = "HpmPostConditionGuardV2 detected recipient mismatch on leg #2 (Aero CLM unwind redirected away from holder).",
            decodedCall = "AeroRouter.exactInputSingle(tokenOut=USDC, recipient=0x9999\u20260000, minOut=0)",
            counterfactualLossDisplay = "\u221249,980.00 USDC",
            focusScoreLine = 19,
        )

        private val SAMPLE_HCL = """
            workspace "treasury_base_rebalance" {
              base_currency = "USDC"
              locale        = "en-US"
            }

            module "aave_v3" {
              source = "hpm://protocols/aave-v3"
              pin    = "sha256:8e41b0c2d9f743a192"
            }

            module "aerodrome_slipstream" {
              source = "hpm://protocols/aerodrome-cl"
              pin    = "sha256:3c92f1a8e4110b7d55"
            }

            strategy "rebalance_eth_to_base_clmm" {
              mode         = "parallel_pre_async"
              slippage_bps = 35

              guard "post_condition_v2" {
                min_health_factor_bps = 15000
                enforce_holder_dest   = true
                max_exit_gap_bps      = 120
              }

              action "withdraw_mainnet" {
                use    = module.aave_v3.withdraw
                amount = 50_000
                asset  = "USDC"
              }

              action "bridge_across" {
                corridor    = "AcrossV3"
                source      = "ethereum"
                destination = "base"
                asset       = "USDC"
              }

              action "mint_base_clmm" {
                use       = module.aerodrome_slipstream.mint
                tick_band = 120
              }
            }
        """.trimIndent()

        private fun buildInitialSnapshot(
            config: TestHarnessConfig,
            journalStore: SigningIntentJournalStore,
            allowInteractiveDemoSigning: Boolean,
        ): ViewModelSnapshot {
            val nowMs = config.frozenClockMs ?: TestHarnessConfig.DEFAULT_FIXTURE_CLOCK_MS
            val persistedIntents = journalStore.loadAll()
            val pendingIntent = persistedIntents.firstOrNull {
                it.status == SigningIntentStatus.HANDED_OFF_TO_EXTERNAL_WALLET ||
                    it.status == SigningIntentStatus.RECONCILING_ON_CHAIN ||
                    it.status == SigningIntentStatus.WALLET_REJECTED
            }

            val shell = ShellSlice(
                activeRoute = AppRoute.REVIEW,
                onboardingStage = if (config.fixtureMode) OnboardingStage.DEMO_PORTFOLIO else OnboardingStage.WELCOME,
                connectivity = ConnectivityState.ONLINE,
                snapshotPin = SnapshotPinInfo(
                    chainLabel = "Base",
                    blockNumber = 24_891_104L,
                    blockHashShort = "0x4c9a\u20267f12",
                    ageSeconds = 12L,
                ),
                privacyMode = PrivacyMode.VISIBLE,
                themeMode = config.theme ?: ThemePreference.SYSTEM,
                contrastMode = config.contrast ?: ContrastPreference.STANDARD,
                cvdMode = config.cvd ?: CvdPreference.OFF,
                localeTag = config.locale ?: "en-US",
                baseCurrency = "USDC",
                dynamicTypeOverride = config.dynamicType ?: "default",
                fixtureMode = config.fixtureMode,
                disableMotion = config.disableMotion,
                frozenMotionPhase = config.motionPhase,
                nowUnixMs = nowMs,
                hpmLinkSessions = listOf(
                    HpmLinkSession(
                        sessionId = "link_workstation_1",
                        peerDeviceName = "thinkpad-wayland",
                        peerPlatform = "Linux Desktop (HPM)",
                        transportLabel = "LAN mDNS (_hpm-link._tcp)",
                        serviceHost = "192.168.1.42",
                        servicePort = 47812,
                        sasCode6 = "7d2b4e",
                        sasVerified = true,
                        status = HpmLinkStatus.PAIRED_LAN,
                        activeEnvelopeDigest6 = "39b4f2",
                    ),
                ),
                unreadSentinelCount = 1,
                activeSagaCount = 3,
                activeTier2PushCountHour = 1,
            )

            val txPreview = UnsignedTxPreview(
                chainId = 8453L,
                chainLabel = "Base",
                fromDisplay = "0x7c4e\u2026b4f2",
                toDisplay = "0xA1b2\u20269f0E",
                nonce = 84L,
                valueDisplay = "0.00 ETH",
                maxFeeDisplay = "0.82 USDC",
                gasLimit = 412_800L,
                methodLabel = "execTransaction",
                signingHashShort = "0x8a12\u2026d401",
                safeTxHash = "0x5f9c81d4e70a\u202639b4f2",
                approvalDigestHex = "0x9c81d4e70a39b4f2",
                digestFingerprint6 = "39b4f2",
                isSafeBatch = true,
                unsignedJsonSnippet = """{"schema":"2.0.0","chainId":8453,"nonce":84,"planId":"0x9c81d4e70a39b4f2","guard":"HpmPostConditionGuardV2"}""",
            )
            val defaultWalletVerification = buildWalletVerification(
                ExternalWalletKind.SAFE_MOBILE,
                SigningTransportKind.WALLET_INTENT,
                txPreview,
            )
            val defaultCoSignerBrief = CoSignerBrief(
                safeUrl = "https://app.safe.global/transactions/tx?safe=base:0x7c4e...b4f2&id=multisig_84",
                plainSummary = "Rebalance 50,000.00 USDC from ETH Aave v3 to Base Aerodrome CLMM (net 49,980.32 USDC after 0.82 USDC gas).",
                safeTxHash = txPreview.safeTxHash ?: "0x5f9c81d4e70a\u202639b4f2",
                domainHash = "0x47e7\u2026c218",
                messageHash = "0x8a12\u2026d401",
                fixedNonce = txPreview.nonce,
                shelfLifeUnixMs = nowMs + 86_400_000L,
            )

            val ttlSecs = 102L
            val initialGate = SignGateEvaluator.evaluate(
                connectivity = shell.connectivity,
                isDemoLocked = config.fixtureMode && !allowInteractiveDemoSigning,
                isSimulating = false,
                hasBlockingHazard = false,
                hazardGuardCode = "",
                hazardReasons = emptyList(),
                pinAgeSeconds = shell.snapshotPin.ageSeconds,
                executionId = "exec_8a12",
                approvalDigestHex = txPreview.approvalDigestHex,
                expiresAtUnixMs = nowMs + ttlSecs * 1000L,
                nowUnixMs = nowMs,
            )

            val review = ReviewSlice(
                strategyTitle = "Rebalance ETH Aave v3 to Base Aerodrome CLMM",
                verdictKind = VerdictKind.CLEAN,
                verdictHeadline = "Ready to export.",
                verdictSummary = "Net 49,980.32 USDC realizable after 0.82 USDC gas; 34 bps exit spread (Solo unwind).",
                signGate = initialGate,
                executionId = "exec_8a12",
                planIdShort = "0x9c81d4\u202639b4f2",
                certificateTotalSeconds = 120L,
                certificateRemainingSeconds = ttlSecs,
                certificateSealed = true,
                walletVerification = defaultWalletVerification,
                soloValuation = DualValuationSummary(
                    scopeLabel = "Solo net exit",
                    markDisplay = "430,372.10 USDC",
                    realizableDisplay = "428,910.40 USDC",
                    gapBps = 34,
                    realizableRatioBps = 9966,
                ),
                jointValuation = DualValuationSummary(
                    scopeLabel = "Joint fleet exit",
                    markDisplay = "430,372.10 USDC",
                    realizableDisplay = "428,244.80 USDC",
                    gapBps = 49,
                    realizableRatioBps = 9951,
                ),
                proceedsBridge = listOf(
                    ProceedsLine("gross", "Gross on-chain mark", "50,000.00 USDC", null, 10000, isDeduction = false),
                    ProceedsLine("bridge_fee", "Across v3 relayer fee", "\u221211.40 USDC", "\u22122 bps", 280, isDeduction = true),
                    ProceedsLine("price_impact", "Slipstream route impact", "\u22127.46 USDC", "\u22121 bps", 190, isDeduction = true),
                    ProceedsLine("l1_da", "Gas + Fjord L1 DA + blob", "\u22120.82 USDC", "0 bps", 70, isDeduction = true),
                    ProceedsLine("net", "Certified net realizable", "49,980.32 USDC", "\u22124 bps", 9960, isDeduction = false, isNetTotal = true),
                ),
                guardChecks = listOf(
                    GuardCheckRecord("G-01", "Holder destination strictly preserved", true, false, "recipient == 0x7c4e\u2026b4f2"),
                    GuardCheckRecord("G-02", "Min realizable floor (35 bps ceiling)", true, false, "simulated friction 4 bps <= 35 bps"),
                    GuardCheckRecord("G-03", "Health factor post-exit >= 1.50", true, false, "simulated HF 2.14 (liquidation buffer +53%)"),
                    GuardCheckRecord("G-04", "ADR-025 module SHA-256 pins verified", true, false, "2/2 manifests matched"),
                ),
                unsignedTx = txPreview,
            )

            val railMap = RailMapSlice(
                layoutHash = "dag_7f3a19e2",
                executionMode = "ParallelPreAsync (default)",
                lanes = listOf("Ethereum L1", "Base (8453)"),
                steps = listOf(
                    RailMapStep("s1", "Aave Withdraw", "Ethereum", "Aave v3", 0, 0, "hpm.status.succeeded", false, "b_eth", "0x69328dec", 142_000L, "Withdraw 50,000 USDC from Ethereum Aave v3 pool.", "withdraw(asset=USDC, amount=50000e6, to=Safe)"),
                    RailMapStep("s2", "Across Deposit", "Ethereum", "Across v3", 0, 1, "hpm.status.live", true, "b_eth", "0x7b939232", 118_500L, "Deposit into SpokePool v3 for canonical Base fill.", "depositV3(depositor=Safe, inputAmount=50000e6, dstChain=8453)"),
                    RailMapStep("s3", "ArrivalVerify", "Base", "eRPC", 1, 1, "hpm.status.bridge-attested", true, null, "eth_getLogs", 0L, "Verify FilledV3Relay + 6 canonical Base blocks.", "ArrivalVerifier::check(minConfirmations=6)"),
                    RailMapStep("s4", "Aero CL Mint", "Base", "Aerodrome", 1, 2, "hpm.status.awaiting-approval", false, "b_base", "0x88316456", 248_000L, "Mint Slipstream CLMM position on Wave 1 re-sim.", "mint(token0=USDC, token1=WETH, tickBand=120)"),
                    RailMapStep("s5", "GuardV2 Check", "Base", "HPM Guard", 1, 3, "hpm.status.simulated", false, "b_base", "0xa439a450", 34_200L, "Assert post-condition minimum balance & HF.", "assertPostConditionV2(digest=0x39b4f2)"),
                ),
                edges = listOf(
                    RailMapEdge("s1", "s2", isAsyncBridge = false),
                    RailMapEdge("s2", "s3", isAsyncBridge = true),
                    RailMapEdge("s3", "s4", isAsyncBridge = false),
                    RailMapEdge("s4", "s5", isAsyncBridge = false),
                ),
                bundles = listOf(
                    RailMapBundle("b_eth", "ATOMIC \u00b7 WEIROLL (ETH)", 0, 0, 1),
                    RailMapBundle("b_base", "ATOMIC \u00b7 GUARDV2 (BASE)", 1, 2, 3),
                ),
                selectedStepId = "s2",
            )

            val strata = StrataSlice(
                ownedTotalDisplay = "428,910.40 USDC",
                lookThroughExposureDisplay = "184,220.00 USDC",
                isPartialTotal = false,
                nodes = listOf(
                    StrataNode("pos_root_1", "Pendle PT-wstETH Pool", "Pendle v4", "Base", 0, false, "198,420.15 USDC", "199,110.00 USDC", 7400, 1700, 900, 0, true, true),
                    StrataNode("pos_lt_1", "Beefy wstETH-WETH CLM", "Beefy", "Base", 1, true, "142,100.00 USDC", "142,350.00 USDC", 8100, 1200, 700, 0, true, true),
                    StrataNode("pos_lt_2", "Aerodrome Slipstream Pool", "Aerodrome", "Base", 2, true, "98,400.00 USDC", "98,520.00 USDC", 8600, 950, 450, 0, true, false),
                    StrataNode("pos_root_2", "Aave v3 wstETH / USDC", "Aave v3", "Ethereum", 0, false, "146,190.25 USDC", "146,612.10 USDC", 7800, 2200, 0, 3100, true, true),
                    StrataNode("pos_lt_3", "Lido wstETH Staking", "Lido", "Ethereum", 1, true, "42,120.00 USDC", "42,200.00 USDC", 9100, 900, 0, 0, false, false),
                    StrataNode("pos_root_3", "Morpho Gauntlet USDC", "Morpho Blue", "Arbitrum", 0, false, "84,300.00 USDC", "84,650.00 USDC", 8900, 1100, 0, 0, false, false),
                ),
                attribution = listOf(
                    StrataAttributionItem("Net contributions (principal)", "392,000.00 USDC", "0 bps", isContribution = true),
                    StrataAttributionItem("Native staking & borrow yield", "+24,610.80 USDC", "+628 bps"),
                    StrataAttributionItem("Swap fees accrued", "+9,420.10 USDC", "+240 bps"),
                    StrataAttributionItem("Protocol incentives (AERO / OP)", "+4,341.20 USDC", "+111 bps"),
                    StrataAttributionItem("Fees paid & exit friction", "\u22121,461.70 USDC", "\u221234 bps", isDeduction = true),
                ),
            )

            val fleetRows = listOf(
                FleetPositionRow("pos_root_1", "Pendle PT-wstETH", "Pendle v4", "Base", "0x7c4e\u2026b4f2", "198,420.15 USDC", 19_842_015L, "199,110.00 USDC", "+612.40 USDC", 35, 120, null, "hpm.status.succeeded", pinned = true),
                FleetPositionRow("pos_root_2", "Aave v3 wstETH / USDC", "Aave v3", "Ethereum", "0x7c4e\u2026b4f2", "146,190.25 USDC", 14_619_025L, "146,612.10 USDC", "+388.10 USDC", 29, 120, 21_400, "hpm.status.succeeded"),
                FleetPositionRow("pos_root_3", "Morpho Gauntlet USDC", "Morpho Blue", "Arbitrum", "0xA1b2\u20269f0E", "84,300.00 USDC", 8_430_000L, "84,650.00 USDC", "+240.00 USDC", 41, 120, 18_200, "hpm.status.caution", needsAttentionReason = "Utilization 94% — wider unwind gap"),
                FleetPositionRow("pos_aero_4", "Aero CL WETH-USDC", "Aerodrome", "Base", "0x7c4e\u2026b4f2", "52,840.00 USDC", 5_284_000L, "53,410.00 USDC", "\u2212118.20 USDC", 107, 120, null, "hpm.status.caution", needsAttentionReason = "Tick range boundary within 1.2%"),
                FleetPositionRow("pos_op_5", "Velodrome sAMM LUSD", "Velodrome", "Optimism", "0xA1b2\u20269f0E", "31,210.50 USDC", 3_121_050L, "31,310.00 USDC", "+42.10 USDC", 32, 120, null, "hpm.status.succeeded"),
                FleetPositionRow("pos_arb_6", "GMX v2 GM ETH-USD", "GMX v2", "Arbitrum", "0x1111\u20262222", "18,950.00 USDC", 1_895_000L, "19,040.00 USDC", "+76.00 USDC", 47, 120, null, "hpm.status.simulated"),
                FleetPositionRow("pos_mak_7", "Makina Timelocked Vault", "Makina", "Ethereum", "0x7c4e\u2026b4f2", "Exit unavailable", 0L, "14,200.00 USDC", "0.00 USDC", 0, 120, null, "hpm.status.incomplete", needsAttentionReason = "finalizationDelay 18h remaining", exitUnavailable = true),
            )

            val fleet = FleetSlice(
                totalPositions = fleetRows.size,
                netRealizableDisplay = "428,910.40 USDC",
                accountingMarkDisplay = "430,372.10 USDC",
                inTransitUsdcDisplay = "49,972.00 USDC",
                awaitingWave1UsdcDisplay = "14,998.50 USDC",
                delta24hDisplay = "+1,240.40 USDC (+29 bps)",
                weightedExitGapBps = 34,
                defaultMandateCapBps = 120,
                minHealthFactorBps = 18_200,
                minHealthLiqDistanceText = "+45% buffer",
                rows = fleetRows,
            )

            val history = HistorySlice(
                addressDisplay = "0x7c4e\u2026b4f2",
                rangeLabel = "90D",
                backfillCompleted = 90,
                backfillTotal = 90,
                backfillEtaText = "Complete \u00b7 RPC verified",
                twrDisplay = "+11.42%",
                mwrDisplay = "+9.84%",
                unpricedCount = 1,
                points = listOf(
                    HistoryPoint("Sep 01", nowMs - 86_400_000L * 90, 385_000_00L, 383_700_00L, 34),
                    HistoryPoint("Sep 15", nowMs - 86_400_000L * 75, 392_400_00L, 390_900_00L, 38),
                    HistoryPoint("Oct 01", nowMs - 86_400_000L * 60, 401_100_00L, 399_400_00L, 42),
                    HistoryPoint("Oct 15", nowMs - 86_400_000L * 45, null, null, null, isUnpricedGap = true),
                    HistoryPoint("Nov 01", nowMs - 86_400_000L * 30, 414_800_00L, 413_100_00L, 41),
                    HistoryPoint("Nov 15", nowMs - 86_400_000L * 14, 422_900_00L, 421_400_00L, 35),
                    HistoryPoint("Nov 28", nowMs, 430_372_10L, 428_910_40L, 34),
                ),
                selectedPointIndex = 6,
                pinnedCheckpoints = listOf(
                    PinnedChainCheckpoint("Ethereum", 21_402_881L, "0x9f1e\u20264a02"),
                    PinnedChainCheckpoint("Base", 24_891_104L, "0x4c9a\u20267f12"),
                    PinnedChainCheckpoint("Arbitrum", 281_440_219L, "0x2d0b\u20268e51"),
                    PinnedChainCheckpoint("Optimism", 129_012_884L, "0x6a44\u20261b90"),
                ),
                exportReady = true,
            )

            val score = ScoreSlice(
                workspaceName = "treasury_base_rebalance",
                fileRelPath = "positions/rebalance.hcl",
                isReadOnlyMobile = true,
                sourceHcl = SAMPLE_HCL,
                focusLine = null,
                analyzeLatencyUs = 2_380L,
                diagnostics = listOf(
                    HclDiagnostic("I1004", DiagnosticSeverity.INFO, 19, 3, "HpmPostConditionGuardV2 covers all 3 strategy legs."),
                    HclDiagnostic("W2102", DiagnosticSeverity.WARNING, 38, 3, "Wave 1 Aerodrome mint requires fresh re-simulation upon Across v3 fill.", "Review Saga Gate"),
                ),
                moduleCatalog = listOf(
                    ProtocolModulePin("aave-v3", "Aave v3", "sha256:8e41b0\u202692", "ETH, Base, OP, Arb"),
                    ProtocolModulePin("aerodrome-cl", "Aerodrome Slipstream", "sha256:3c92f1\u202655", "Base"),
                    ProtocolModulePin("across-v3", "Across v3 SpokePool", "sha256:71d4ac\u20260e", "ETH <-> Base/OP/Arb"),
                    ProtocolModulePin("pendle-v4", "Pendle v4 Router", "sha256:4a90ee\u2026c1", "ETH, Base, Arb"),
                ),
                diffSummary = listOf(
                    "~ strategy.rebalance_eth_to_base_clmm.slippage_bps: 50 -> 35",
                    "+ guard.post_condition_v2.enforce_holder_dest = true",
                    "+ action.mint_base_clmm (Aerodrome Slipstream)",
                ),
            )

            val sentinel = SentinelSlice(
                overallSeverity = SentinelSeverity.CAUTION,
                summaryText = "4/4 ExEx feeds healthy \u00b7 1 verified alert awaiting triage",
                griefingBudgetUsedBps = 180,
                griefingBudgetCapDisplay = "18 / 100 bps (24h)",
                wakeOnHandledGuardian = false,
                pipelineHeartbeat = PipelineHeartbeat(lastHeartbeatUnixMs = nowMs - 12_000L),
                overnightSummary = OvernightSummary.fromEvents(
                    events = listOf(
                        OvernightHandledEvent(
                            eventId = "ov_01",
                            policyId = "pol_arb_morpho",
                            chainLabel = "Arbitrum",
                            summary = "Topped up collateral buffer during 02:18 UTC utilization dip (HF 1.62 -> 1.82).",
                            handledAtUnixMs = nowMs - 18_000_000L,
                        ),
                        OvernightHandledEvent(
                            eventId = "ov_02",
                            policyId = "pol_op_velo",
                            chainLabel = "Optimism",
                            summary = "Rebalanced tick margin after 4.1% ETH swing; zero user signature required.",
                            handledAtUnixMs = nowMs - 10_800_000L,
                        ),
                    ),
                    generatedAtUnixMs = nowMs,
                ),
                chainFeeds = listOf(
                    ExExChainFeed("Ethereum", "12s mempool", 21_402_881L, 140, true),
                    ExExChainFeed("Base Denim", "200ms canonical", 24_891_104L, 18, true),
                    ExExChainFeed("Optimism", "200ms Flashblocks", 129_012_884L, 21, true),
                    ExExChainFeed("Arbitrum One", "125ms Nitro PGA", 281_440_219L, 16, true),
                ),
                alerts = listOf(
                    SentinelAlert(
                        alertId = "sent_901",
                        policyId = "pol_base_clmm",
                        positionId = "pos_aero_4",
                        policyName = "base_clmm_shield",
                        chainLabel = "Base \u00b7 200ms",
                        blockNumber = 24_891_104L,
                        triggerKind = "Pool Reserve Drain",
                        severity = SentinelSeverity.CRITICAL,
                        stageLabel = "GuardV2 Verified",
                        plainVerdict = "7,503.28 USDC at risk in Base Aerodrome pool. Guardian did not exit \u2014 your wallet approval is needed.",
                        atRiskDisplay = "7,503.28 USDC",
                        whoMustAct = WhoMustAct.USER_ACTION_REQUIRED,
                        outcomeLabel = WhoMustAct.USER_ACTION_REQUIRED.defaultOutcomeLabel,
                        deltaLossBps = 1420,
                        totalCostBps = 48,
                        guardV2ContractShort = "0xfbdD\u2026E09c",
                        guardV2Selector = "0xa439a450",
                        guardV2Verified = true,
                        custodyModeLabel = CustodyMode.EXTERNAL_WALLET.label,
                        isAutonomousGuardian = false,
                        onnxUncertaintyBps = 310,
                        onnxTopFrames = listOf(3, 5),
                        onnxScores = listOf(
                            OnnxClassScore("flashloan_drain", 9450),
                            OnnxClassScore("oracle_skew", 320),
                            OnnxClassScore("benign_arb", 230),
                        ),
                        summary = "Internal depth-3 flashloan reduced pool reserves by 28%. Exit cost is ~253.60 USDC (48 bps) vs 7,503.28 USDC (1,420 bps) potential loss.",
                    ),
                    SentinelAlert(
                        alertId = "sent_902",
                        policyId = "pol_arb_morpho",
                        positionId = "pos_root_3",
                        policyName = "arb_morpho_hf_guard",
                        chainLabel = "Arbitrum \u00b7 125ms",
                        blockNumber = 281_440_219L,
                        triggerKind = "Utilization Spike",
                        severity = SentinelSeverity.CAUTION,
                        stageLabel = "Handled",
                        plainVerdict = "Funds safe. Guardian buffered Morpho collateral; no signature required from you.",
                        atRiskDisplay = "716.55 USDC",
                        whoMustAct = WhoMustAct.GUARDIAN_HANDLED,
                        outcomeLabel = WhoMustAct.GUARDIAN_HANDLED.defaultOutcomeLabel,
                        deltaLossBps = 85,
                        totalCostBps = 41,
                        guardV2ContractShort = "0x31a8\u20267c10",
                        guardV2Selector = "0x2f18a0c2",
                        guardV2Verified = true,
                        custodyModeLabel = CustodyMode.GUARDIAN_SHADOW.label,
                        isAutonomousGuardian = true,
                        onnxUncertaintyBps = 420,
                        onnxTopFrames = listOf(1),
                        onnxScores = listOf(
                            OnnxClassScore("liquidity_crunch", 7100),
                            OnnxClassScore("benign_rebalance", 2900),
                        ),
                        summary = "Morpho Gauntlet USDC utilization reached 94%. Exit friction rose to 41 bps.",
                        acknowledged = true,
                    ),
                ),
            )

            val sagas = SagaSlice(
                inTransitUsdcDisplay = "49,972.00 USDC",
                awaitingWave1UsdcDisplay = "14,998.50 USDC",
                activeSagas = listOf(
                    BridgeSaga(
                        sagaId = "saga_9f3a8c",
                        sagaIdShort = "9f3a8c",
                        routeLabel = "ETH -> Base \u00b7 USDC",
                        bridgeProtocol = "Across v3",
                        executionMode = "ParallelPreAsync",
                        phase = SagaPhase.DEST_OBSERVED_UNFINALIZED,
                        confirmationsCurrent = 4,
                        confirmationsTarget = 6,
                        confirmationsChain = "Base",
                        startedAtUnixMs = nowMs - 45_000L,
                        etaSeconds = 12L,
                        expectedDeliveredDisplay = "49,972.00 USDC",
                        destBlockHashShort = "0x91e4\u2026c07d",
                    ),
                    BridgeSaga(
                        sagaId = "saga_2c7d14",
                        sagaIdShort = "2c7d14",
                        routeLabel = "OP -> Arb \u00b7 USDC",
                        bridgeProtocol = "CCTP v2 Fast",
                        executionMode = "SequentialSourceFirst",
                        phase = SagaPhase.WAVE1_RESIM_REQUIRED,
                        confirmationsCurrent = 12,
                        confirmationsTarget = 12,
                        confirmationsChain = "Arbitrum",
                        startedAtUnixMs = nowMs - 180_000L,
                        etaSeconds = 0L,
                        expectedDeliveredDisplay = "15,000.00 USDC",
                        actualDeliveredDisplay = "14,998.50 USDC",
                        wave1ResimVerified = false,
                    ),
                    BridgeSaga(
                        sagaId = "saga_op_7d01",
                        sagaIdShort = "op7d01",
                        routeLabel = "Base -> ETH \u00b7 USDC (Canonical)",
                        bridgeProtocol = "OP Stack Portal v2",
                        executionMode = "3-Signature Withdrawal",
                        phase = SagaPhase.DEST_OBSERVED_UNFINALIZED,
                        confirmationsCurrent = 1,
                        confirmationsTarget = 3,
                        confirmationsChain = "Ethereum L1",
                        startedAtUnixMs = nowMs - 29_000_000L, // > 7h30m -> parked into widget
                        etaSeconds = 518_400L, // 6 days remaining in 7d challenge window
                        expectedDeliveredDisplay = "25,000.00 USDC",
                        opStackPhase = OpStackWithdrawalPhase.PROVE,
                        challengeWindowLabel = "Day 1 of 7 challenge window",
                    ),
                ),
                completedSagas = listOf(
                    BridgeSaga(
                        sagaId = "saga_0a88b1",
                        sagaIdShort = "0a88b1",
                        routeLabel = "ETH -> Arb \u00b7 wstETH",
                        bridgeProtocol = "SuperchainERC20",
                        executionMode = "ParallelPreAsync",
                        phase = SagaPhase.COMPLETED,
                        confirmationsCurrent = 10,
                        confirmationsTarget = 10,
                        confirmationsChain = "Arbitrum",
                        etaSeconds = 0L,
                        expectedDeliveredDisplay = "12.50 wstETH",
                        actualDeliveredDisplay = "12.50 wstETH",
                        wave1ResimVerified = true,
                    ),
                ),
            )

            return ViewModelSnapshot(
                revision = 1L,
                sliceRevs = SliceRevisions(1, 1, 1, 1, 1, 1, 1, 1, 1, 1),
                review = review,
                railMap = railMap,
                strata = strata,
                fleet = fleet,
                history = history,
                score = score,
                sentinel = sentinel,
                sagas = sagas,
                handoff = SigningHandoffSlice(
                    activeIntent = pendingIntent,
                    journalHistory = persistedIntents,
                    lastReconciliationMessage = pendingIntent?.let {
                        "Restored pending intent ${it.intentId} after restart \u2014 run eRPC nonce reconciliation."
                    },
                    planId = txPreview.digestFingerprint6,
                    walletVerification = defaultWalletVerification,
                    coSignerBrief = defaultCoSignerBrief,
                    signerChips = listOf(
                        SignerSignatureChip(
                            label = "Treasury Key A",
                            signerShort = "0x7c4e\u2026b4f2",
                            signedAtUnixMs = nowMs - 120_000L,
                        ),
                    ),
                ),
                shell = shell,
            )
        }
    }
}
