package dev.hpm.glacier.bridge

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.nio.charset.StandardCharsets

/**
 * Deterministic in-memory [HpmCoreClient] used for Compose `@Preview`s, JVM unit tests,
 * `HPM_TEST_FIXTURE_MODE=1`, and offline/stub builds when `hpm-app-ffi.aar` is not staged.
 *
 * Security & correctness invariants:
 * - Zero `allowInteractiveDemoSigning`: [OperatingMode.DEMO_LOCKED], [OperatingMode.OFFLINE_UNCONFIGURED],
 *   and [OperatingMode.WATCH_ONLY] permanently lock signing, export, and QR reveal (`P0-01`).
 * - Strictly two-phase durable journal (`InitiateSigningHandoff` emits ONLY `PersistSigningIntent`;
 *   launch/QR unlock strictly on `SigningIntentPersisted`, `P0-05`).
 * - Strictly synthetic placeholder addresses (`0x1111…`, `0x2222…`, `0x3333…` — zero held-out
 *   benchmark addresses per `ADR-010`) and zero monetary floats.
 */
class FixtureHpmCoreClient(
    private val config: TestHarnessConfig = TestHarnessConfig(),
    private val journalStore: SigningIntentJournalStore = InMemorySigningIntentStore(),
    private val json: Json = DefaultBridgeJson,
) : HpmCoreClient {

    override val backendKind: String = "fixture-deterministic"

    private val lock = Any()
    private var current: ViewModelSnapshot = buildInitialSnapshot(config)
    private var intentSeq: Long = 1L
    private var requestSeq: Long = 1L
    private var activeSimRequestSeq: Long? = null
    private var activeHistoryRequestSeq: Long? = null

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
                prev.copy(shell = prev.shell.copy(onboardingStage = command.stage))
            }

            is AppCommand.ConnectLiveBackend -> {
                val url = command.apiBaseUrl.trim().trimEnd('/')
                if (!url.startsWith("http://") && !url.startsWith("https://")) {
                    revs = revs.copy(shellRev = revs.shellRev + 1L)
                    effects += AppEffect.ToastNotice("Enter a valid http:// or https:// self-hosted hpm serve URL.")
                    prev.copy(
                        shell = prev.shell.copy(
                            statusBanner = "Invalid backend URL — expected http:// or https://.",
                        ),
                    )
                } else {
                    val seq = requestSeq++
                    revs = revs.copy(shellRev = revs.shellRev + 1L, reviewRev = revs.reviewRev + 1L)
                    val nextShell = prev.shell.copy(
                        operatingMode = OperatingMode.LIVE,
                        onboardingStage = OnboardingStage.PAIRED_READY,
                        connectivity = ConnectivityState.ONLINE,
                        apiBaseUrl = url,
                        backendEndpointLabel = url,
                        fixtureMode = false,
                        statusBanner = null,
                    )
                    effects += AppEffect.RefreshPortfolioSnapshot(requestSeq = seq)
                    effects += AppEffect.ResyncSseStream(lastEventId = prev.shell.lastEventId)
                    prev.copy(
                        shell = nextShell,
                        review = recomputeReviewAuth(prev.review, nextShell, prev.handoff),
                    )
                }
            }

            is AppCommand.DisconnectBackend -> {
                revs = revs.copy(shellRev = revs.shellRev + 1L, reviewRev = revs.reviewRev + 1L)
                val nextShell = prev.shell.copy(
                    operatingMode = OperatingMode.OFFLINE_UNCONFIGURED,
                    connectivity = ConnectivityState.OFFLINE_503,
                    apiBaseUrl = null,
                    backendEndpointLabel = "Not connected",
                    statusBanner = command.reason.ifBlank { "Backend disconnected — signing locked." },
                )
                prev.copy(
                    shell = nextShell,
                    review = recomputeReviewAuth(prev.review, nextShell, prev.handoff),
                )
            }

            AppCommand.EnterDemoMode -> {
                val demoSnap = buildDemoSnapshot(
                    config = config.copy(fixtureMode = true),
                    nowMs = prev.shell.nowUnixMs,
                )
                revs = SliceRevisions(
                    reviewRev = revs.reviewRev + 1L,
                    railMapRev = revs.railMapRev + 1L,
                    strataRev = revs.strataRev + 1L,
                    fleetRev = revs.fleetRev + 1L,
                    historyRev = revs.historyRev + 1L,
                    scoreRev = revs.scoreRev + 1L,
                    sentinelRev = revs.sentinelRev + 1L,
                    sagaRev = revs.sagaRev + 1L,
                    handoffRev = revs.handoffRev + 1L,
                    shellRev = revs.shellRev + 1L,
                )
                effects += AppEffect.TriggerHaptic("tick")
                demoSnap.copy(
                    handoff = demoSnap.handoff.copy(
                        activeIntent = prev.handoff.activeIntent,
                        journalHistory = prev.handoff.journalHistory,
                        pendingRecoveryCount = prev.handoff.pendingRecoveryCount,
                    ),
                )
            }

            AppCommand.ExitDemoMode -> {
                val clean = buildUnconfiguredSnapshot(config.copy(fixtureMode = false), prev.shell.nowUnixMs)
                revs = SliceRevisions(
                    reviewRev = revs.reviewRev + 1L,
                    railMapRev = revs.railMapRev + 1L,
                    strataRev = revs.strataRev + 1L,
                    fleetRev = revs.fleetRev + 1L,
                    historyRev = revs.historyRev + 1L,
                    scoreRev = revs.scoreRev + 1L,
                    sentinelRev = revs.sentinelRev + 1L,
                    sagaRev = revs.sagaRev + 1L,
                    handoffRev = revs.handoffRev + 1L,
                    shellRev = revs.shellRev + 1L,
                )
                clean.copy(
                    handoff = clean.handoff.copy(
                        activeIntent = prev.handoff.activeIntent,
                        journalHistory = prev.handoff.journalHistory,
                        pendingRecoveryCount = prev.handoff.pendingRecoveryCount,
                    ),
                )
            }

            is AppCommand.HydrateLiveSnapshot -> {
                val p = command.payload
                revs = revs.copy(
                    shellRev = revs.shellRev + 1L,
                    fleetRev = revs.fleetRev + 1L,
                    reviewRev = revs.reviewRev + 1L,
                )
                val nextRows = ArrayList<FleetPositionRow>(p.fleetRows.size)
                var totalMark = 0L
                var totalReal = 0L
                var totalDelta = 0L
                var minHealthFactorBps: Int? = null
                for (r in p.fleetRows) {
                    totalMark += r.firnMarkRaw
                    totalReal += r.iceRealizableRaw
                    totalDelta += r.delta24hRaw
                    val hf = r.healthFactorBps
                    if (hf != null && (minHealthFactorBps == null || hf < minHealthFactorBps)) {
                        minHealthFactorBps = hf
                    }
                    nextRows.add(
                        FleetPositionRow(
                            positionId = r.id,
                            label = r.label,
                            protocol = r.protocol,
                            chainLabel = r.chain,
                            holderShort = "",
                            realizableDisplay = formatMicroUsdc(r.iceRealizableRaw),
                            realizableMinor = r.iceRealizableRaw,
                            markDisplay = formatMicroUsdc(r.firnMarkRaw),
                            delta24hDisplay = formatSignedMicroUsdc(r.delta24hRaw),
                            exitGapBps = r.exitGapBps,
                            healthFactorBps = hf,
                            glyphId = if (r.needsAttention) "hpm.status.caution" else "hpm.status.succeeded",
                            needsAttentionReason = r.attentionReason,
                        ),
                    )
                }
                val weightedGap = if (totalMark > 0L) {
                    (((totalMark - totalReal).coerceAtLeast(0L) * 10_000L) / totalMark).toInt()
                } else {
                    0
                }
                val nextShell = prev.shell.copy(
                    nowUnixMs = p.serverNowUnixMs,
                    connectivity = ConnectivityState.ONLINE,
                    snapshotPin = SnapshotPinInfo(
                        chainLabel = p.chainLabel,
                        blockNumber = p.blockNumber,
                        blockHashShort = EvmFormatValidator.abbreviateHex(p.blockHash),
                        ageSeconds = 0L,
                        isRefreshing = false,
                    ),
                )
                val nextFleet = prev.fleet.copy(
                    totalPositions = nextRows.size,
                    netRealizableDisplay = formatMicroUsdc(totalReal),
                    accountingMarkDisplay = formatMicroUsdc(totalMark),
                    delta24hDisplay = formatSignedMicroUsdc(totalDelta),
                    weightedExitGapBps = weightedGap,
                    minHealthFactorBps = minHealthFactorBps,
                    rows = nextRows,
                )
                effects += AppEffect.PushWidgetSnapshot
                prev.copy(
                    shell = nextShell,
                    fleet = nextFleet,
                    review = recomputeReviewAuth(prev.review, nextShell, prev.handoff),
                )
            }

            is AppCommand.SetWatchOnlyAddress -> {
                val cleaned = command.address.trim()
                if (!EvmFormatValidator.isValidAddress(cleaned)) {
                    revs = revs.copy(shellRev = revs.shellRev + 1L)
                    effects += AppEffect.ToastNotice("Enter a valid 0x + 40-hex EVM address.")
                    prev.copy(
                        shell = prev.shell.copy(
                            statusBanner = "Invalid EVM address — expected 0x followed by 40 hex characters.",
                        ),
                    )
                } else {
                    val seq = requestSeq++
                    activeHistoryRequestSeq = seq
                    revs = revs.copy(
                        shellRev = revs.shellRev + 1L,
                        historyRev = revs.historyRev + 1L,
                        reviewRev = revs.reviewRev + 1L,
                    )
                    val display = EvmFormatValidator.abbreviateHex(cleaned)
                    val nextShell = prev.shell.copy(
                        operatingMode = OperatingMode.WATCH_ONLY,
                        onboardingStage = OnboardingStage.WATCH_ONLY_ADDRESS,
                        watchOnlyAddress = cleaned,
                        activeRoute = AppRoute.HISTORY,
                        backendEndpointLabel = "Watch-only (read-only)",
                        statusBanner = null,
                    )
                    effects += AppEffect.FetchHistoryAnalytics(
                        requestSeq = seq,
                        address = cleaned,
                        windowDays = 90,
                    )
                    effects += AppEffect.ToastNotice("Watching $display (read-only; signing locked).")
                    prev.copy(
                        shell = nextShell,
                        history = prev.history.copy(
                            addressDisplay = cleaned,
                            completedAddress = null,
                            queryStatus = HistoryQueryStatus.Loading,
                            isFixtureData = false,
                            points = emptyList(),
                            exportReady = false,
                        ),
                        review = recomputeReviewAuth(prev.review, nextShell, prev.handoff),
                    )
                }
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
                prev.copy(
                    shell = newShell,
                    review = recomputeReviewAuth(prev.review, newShell, prev.handoff),
                )
            }

            AppCommand.ClearStatusBanner -> {
                revs = revs.copy(shellRev = revs.shellRev + 1L)
                prev.copy(shell = prev.shell.copy(statusBanner = null))
            }

            is AppCommand.SyncClock -> {
                revs = revs.copy(shellRev = revs.shellRev + 1L, reviewRev = revs.reviewRev + 1L)
                val nextShell = prev.shell.copy(
                    nowUnixMs = command.serverNowUnixMs,
                    clockAnchorServerMs = command.serverNowUnixMs,
                    clockAnchorMonotonicMs = command.monotonicElapsedMs,
                )
                prev.copy(
                    shell = nextShell,
                    review = recomputeReviewAuth(prev.review, nextShell, prev.handoff),
                )
            }

            is AppCommand.Tick -> {
                if (config.frozenClockMs != null) {
                    return@synchronized DispatchResult(prev.revision, prev.sliceRevs, emptyList())
                }
                val elapsedSecs = ((command.nowUnixMs - prev.shell.nowUnixMs).coerceAtLeast(0L)) / 1_000L
                val nextRem = if (prev.review.hasActiveTtl) {
                    (prev.review.certificateRemainingSeconds - elapsedSecs).coerceAtLeast(0L)
                } else {
                    prev.review.certificateRemainingSeconds
                }
                val nextPinAge = if (prev.shell.snapshotPin.blockNumber > 0L) {
                    prev.shell.snapshotPin.ageSeconds + elapsedSecs
                } else {
                    prev.shell.snapshotPin.ageSeconds
                }
                val nextPin = if (nextPinAge != prev.shell.snapshotPin.ageSeconds) {
                    prev.shell.snapshotPin.copy(ageSeconds = nextPinAge)
                } else {
                    prev.shell.snapshotPin
                }
                val nextShell = if (command.nowUnixMs != prev.shell.nowUnixMs || nextPin !== prev.shell.snapshotPin) {
                    prev.shell.copy(
                        nowUnixMs = command.nowUnixMs,
                        snapshotPin = nextPin,
                    )
                } else {
                    prev.shell
                }
                val prevBand = SignGateEvaluator.ttlBandFor(prev.review.certificateRemainingSeconds)
                val nextBand = SignGateEvaluator.ttlBandFor(nextRem)
                if (prev.review.hasActiveTtl && prevBand == TtlBand.REST && nextBand == TtlBand.CAUTION) {
                    effects += AppEffect.TriggerHaptic("sentinel_warning")
                }
                val canSkipReviewAuth = !prev.review.hasActiveTtl &&
                    nextRem == prev.review.certificateRemainingSeconds &&
                    prev.shell.connectivity != ConnectivityState.OFFLINE_503 &&
                    (
                        prev.review.signGate is SignGateState.MissingCertificate ||
                            prev.review.signGate is SignGateState.BlockedByHazard ||
                            prev.review.signGate is SignGateState.SimulationPending
                        )
                val updatedReview = if (canSkipReviewAuth) {
                    prev.review
                } else {
                    val reviewInput = if (nextRem != prev.review.certificateRemainingSeconds) {
                        prev.review.copy(certificateRemainingSeconds = nextRem)
                    } else {
                        prev.review
                    }
                    val recomputed = recomputeReviewAuth(reviewInput, nextShell, prev.handoff)
                    if (recomputed == prev.review) prev.review else recomputed
                }
                val reviewChanged = updatedReview !== prev.review

                // Evaluate alert silence & policy pause expiry + heartbeat status without cloning
                // the alerts list on every 1 Hz tick when nothing expired.
                val hbStatus = prev.sentinel.pipelineHeartbeat.evaluate(command.nowUnixMs)
                val prevAlerts = prev.sentinel.alerts
                var hasExpiredAlert = false
                for (a in prevAlerts) {
                    if ((a.pausedUntilUnixMs != null && command.nowUnixMs >= a.pausedUntilUnixMs) ||
                        (a.silencedUntilUnixMs != null && command.nowUnixMs >= a.silencedUntilUnixMs)
                    ) {
                        hasExpiredAlert = true
                        break
                    }
                }
                val updatedAlerts = if (!hasExpiredAlert) {
                    prevAlerts
                } else {
                    prevAlerts.map { a ->
                        val expiredPause = a.pausedUntilUnixMs != null && command.nowUnixMs >= a.pausedUntilUnixMs
                        val expiredSilence = a.silencedUntilUnixMs != null && command.nowUnixMs >= a.silencedUntilUnixMs
                        if (!expiredPause && !expiredSilence) {
                            a
                        } else {
                            a.copy(
                                policyPaused = if (expiredPause) false else a.policyPaused,
                                pauseState = if (expiredPause) PolicyPauseState.Active else a.pauseState,
                                pausedUntilUnixMs = if (expiredPause) null else a.pausedUntilUnixMs,
                                silencedUntilUnixMs = if (expiredSilence) null else a.silencedUntilUnixMs,
                                silencedLabel = if (expiredSilence) null else a.silencedLabel,
                            )
                        }
                    }
                }
                val sentinelChanged = updatedAlerts !== prevAlerts || hbStatus != prev.sentinel.heartbeatStatus
                val updatedSentinel = if (sentinelChanged) {
                    prev.sentinel.copy(
                        alerts = updatedAlerts,
                        heartbeatStatus = hbStatus,
                    )
                } else {
                    prev.sentinel
                }

                prev.handoff.activeIntent?.let { intent ->
                    if (intent.status == SigningIntentStatus.HANDED_OFF_TO_EXTERNAL_WALLET) {
                        val intentRem = ((intent.expiresAtUnixMs - command.nowUnixMs).coerceAtLeast(0L)) / 1_000L
                        effects += AppEffect.UpdateLiveSigningChip(
                            intent = intent,
                            remainingSeconds = intentRem,
                            ttlBand = SignGateEvaluator.ttlBandFor(intentRem),
                        )
                    }
                }
                if (reviewChanged || sentinelChanged) {
                    revs = revs.copy(
                        reviewRev = if (reviewChanged) revs.reviewRev + 1L else revs.reviewRev,
                        sentinelRev = if (sentinelChanged) revs.sentinelRev + 1L else revs.sentinelRev,
                    )
                }
                prev.copy(
                    shell = nextShell,
                    review = updatedReview,
                    sentinel = updatedSentinel,
                )
            }

            AppCommand.RefreshSnapshot -> {
                if (prev.shell.operatingMode == OperatingMode.LIVE) {
                    val seq = requestSeq++
                    revs = revs.copy(shellRev = revs.shellRev + 1L)
                    effects += AppEffect.RefreshPortfolioSnapshot(requestSeq = seq)
                    prev.copy(
                        shell = prev.shell.copy(
                            snapshotPin = prev.shell.snapshotPin.copy(isRefreshing = true),
                        ),
                    )
                } else {
                    revs = revs.copy(shellRev = revs.shellRev + 1L)
                    effects += AppEffect.ToastNotice(
                        prev.shell.operatingMode.lockReason ?: "Connect local hpm serve to refresh live state.",
                    )
                    prev
                }
            }

            AppCommand.SimulateReview -> {
                if (prev.shell.operatingMode != OperatingMode.LIVE) {
                    revs = revs.copy(shellRev = revs.shellRev + 1L)
                    effects += AppEffect.ToastNotice(
                        prev.shell.operatingMode.lockReason ?: "Connect local hpm serve to simulate live strategies.",
                    )
                    prev
                } else {
                    activeSimRequestSeq?.let { effects += AppEffect.CancelRequest(it) }
                    val seq = requestSeq++
                    activeSimRequestSeq = seq
                    revs = revs.copy(reviewRev = revs.reviewRev + 1L)
                    val sourceHash = Blake3.hashHex(prev.score.sourceHcl)
                    effects += AppEffect.SimulateStrategy(
                        requestSeq = seq,
                        filePath = prev.score.fileRelPath,
                        sourceBlake3Hex = sourceHash,
                        hclSource = prev.score.sourceHcl,
                    )
                    val pendingReview = prev.review.copy(
                        signGate = SignGateState.SimulationPending("review_sim"),
                        certificateSealed = false,
                        hasActiveTtl = false,
                        unsignedExecution = null,
                        exportAuthorization = ExportAuthorization(
                            canExportUnsignedJson = false,
                            canLaunchWallet = false,
                            canDisplayQr = false,
                            lockReason = "Local REVM simulation in progress.",
                        ),
                    )
                    prev.copy(review = pendingReview)
                }
            }

            is AppCommand.SimulationCompleted -> {
                val p = command.payload
                if (activeSimRequestSeq != null && p.requestSeq < activeSimRequestSeq!!) {
                    return@synchronized DispatchResult(prev.revision, prev.sliceRevs, emptyList())
                }
                activeSimRequestSeq = null
                revs = revs.copy(reviewRev = revs.reviewRev + 1L, handoffRev = revs.handoffRev + 1L, shellRev = revs.shellRev + 1L)
                val cert = p.certificate
                val exec = cert?.unsignedExecution
                val blockingHazard = p.hazards.firstOrNull()
                val remainingSecs = cert?.let {
                    ((it.expiresAtUnixMs - prev.shell.nowUnixMs).coerceAtLeast(0L) + 999L) / 1_000L
                } ?: 0L
                val nextShell = if (cert != null) {
                    prev.shell.copy(
                        snapshotPin = SnapshotPinInfo(
                            chainLabel = chainLabelForId(cert.chainId),
                            blockNumber = cert.blockNumber,
                            blockHashShort = EvmFormatValidator.abbreviateHex(cert.blockHash),
                            ageSeconds = ((prev.shell.nowUnixMs - cert.blockObservedAtUnixMs).coerceAtLeast(0L)) / 1_000L,
                            isRefreshing = false,
                        ),
                    )
                } else {
                    prev.shell
                }
                val firnDisplay = formatMicroUsdc(p.firnMarkRaw)
                val iceDisplay = formatMicroUsdc(p.iceRealizableRaw)
                val gapAmountDisplay = formatMicroUsdc((p.firnMarkRaw - p.iceRealizableRaw).coerceAtLeast(0L))
                val nextTx = if (exec != null) {
                    UnsignedTxPreview(
                        chainId = exec.chainId,
                        chainLabel = chainLabelForId(exec.chainId),
                        fromDisplay = EvmFormatValidator.abbreviateHex(exec.submitter),
                        toDisplay = EvmFormatValidator.abbreviateHex(exec.to),
                        nonce = exec.nonce,
                        valueDisplay = exec.valueDisplay,
                        maxFeeDisplay = formatMicroUsdc(p.gasCostRaw),
                        gasLimit = exec.gasCeiling,
                        methodLabel = exec.methodLabel,
                        signingHashShort = exec.safeTxHash ?: EvmFormatValidator.abbreviateHex(exec.calldataKeccak),
                        safeTxHash = exec.safeTxHash,
                        approvalDigestHex = exec.approvalDigest,
                        digestFingerprint6 = exec.approvalDigest.removePrefix("0x").lowercase().takeLast(6),
                        isSafeBatch = exec.safeTxHash != null,
                        unsignedJsonSnippet = exec.unsignedPayloadJson,
                    )
                } else {
                    prev.review.unsignedTx.copy(unsignedJsonSnippet = "")
                }
                val nextWalletVer = exec?.deriveWalletVerification(prev.handoff.selectedTransport)
                val nextJoint = p.jointRealizableRaw?.let { jointRaw ->
                    val jGap = (p.firnMarkRaw - jointRaw).coerceAtLeast(0L)
                    val jGapBps = if (p.firnMarkRaw > 0L) ((jGap * 10_000L) / p.firnMarkRaw).toInt() else 0
                    DualValuationSummary(
                        scopeLabel = "Joint exit estimate (aggregate)",
                        markDisplay = firnDisplay,
                        realizableDisplay = formatMicroUsdc(jointRaw),
                        gapBps = jGapBps,
                        realizableRatioBps = (10_000 - jGapBps).coerceIn(0, 10_000),
                        gapAmountDisplay = formatMicroUsdc(jGap),
                        aggregateFrictionDisplay = formatMicroUsdc(jGap),
                    )
                }
                val rawReview = prev.review.copy(
                    verdictKind = if (blockingHazard != null) VerdictKind.HAZARD else VerdictKind.CLEAN,
                    verdictHeadline = if (blockingHazard != null) "Do not sign." else "Ready to export.",
                    verdictSummary = if (blockingHazard != null) {
                        blockingHazard.explanation
                    } else {
                        "Net $iceDisplay realizable; ${p.gapBps} bps exit gap."
                    },
                    signGate = SignGateState.MissingCertificate(demoMode = false),
                    hazard = blockingHazard,
                    hazardPreviewInjected = blockingHazard != null,
                    executionId = exec?.executionId ?: cert?.executionId.orEmpty(),
                    planIdShort = exec?.planId?.let(EvmFormatValidator::abbreviateHex) ?: prev.review.planIdShort,
                    sealEpoch = prev.review.sealEpoch + 1,
                    certificateTotalSeconds = remainingSecs.coerceAtLeast(120L),
                    certificateRemainingSeconds = remainingSecs,
                    certificateSealed = cert != null && blockingHazard == null,
                    hasActiveTtl = cert != null && blockingHazard == null,
                    sourceStale = false,
                    soloValuation = DualValuationSummary(
                        scopeLabel = "Solo Exit",
                        markDisplay = firnDisplay,
                        realizableDisplay = iceDisplay,
                        gapBps = p.gapBps,
                        realizableRatioBps = (10_000 - p.gapBps).coerceIn(0, 10_000),
                        gapAmountDisplay = gapAmountDisplay,
                    ),
                    jointValuation = nextJoint,
                    guardChecks = p.guardChecks.ifEmpty { prev.review.guardChecks },
                    unsignedTx = nextTx,
                    unsignedExecution = exec,
                    walletVerification = nextWalletVer,
                    typedDigestInput = "",
                    digestCheckMessage = null,
                )
                val nextHandoff = prev.handoff.copy(
                    planId = exec?.planId ?: prev.handoff.planId,
                    approvalDigest = exec?.approvalDigest ?: cert?.approvalDigest,
                    walletVerification = nextWalletVer,
                )
                val finalReview = recomputeReviewAuth(rawReview, nextShell, nextHandoff)
                effects += AppEffect.TriggerHaptic(if (blockingHazard != null) "urgent_threat" else "approval_sealed")
                prev.copy(shell = nextShell, review = finalReview, handoff = nextHandoff)
            }

            is AppCommand.SimulationFailed -> {
                if (activeSimRequestSeq != null && command.requestSeq < activeSimRequestSeq!!) {
                    return@synchronized DispatchResult(prev.revision, prev.sliceRevs, emptyList())
                }
                activeSimRequestSeq = null
                revs = revs.copy(reviewRev = revs.reviewRev + 1L, shellRev = revs.shellRev + 1L)
                val failedReview = prev.review.copy(
                    verdictKind = VerdictKind.CAUTION,
                    verdictHeadline = "Simulation failed.",
                    verdictSummary = command.detail,
                    signGate = SignGateState.MissingCertificate(demoMode = false, detail = command.detail),
                    exportAuthorization = ExportAuthorization(
                        canExportUnsignedJson = false,
                        canLaunchWallet = false,
                        canDisplayQr = false,
                        lockReason = command.detail,
                    ),
                    certificateSealed = false,
                    hasActiveTtl = false,
                    unsignedExecution = null,
                )
                prev.copy(
                    review = failedReview,
                    shell = prev.shell.copy(statusBanner = command.detail),
                )
            }

            AppCommand.ToggleHazardPreview -> {
                if (prev.shell.operatingMode != OperatingMode.DEMO_LOCKED) {
                    effects += AppEffect.ToastNotice("Hazard preview toggle is only available in offline demo mode.")
                    return@synchronized DispatchResult(prev.revision, prev.sliceRevs, effects)
                }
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
                        hasActiveTtl = false,
                    )
                } else {
                    effects += AppEffect.TriggerHaptic("tick")
                    prev.review.copy(
                        verdictKind = VerdictKind.CLEAN,
                        verdictHeadline = "Demo preview \u2014 export locked.",
                        verdictSummary = "Net 42,630.50 USDC realizable after 175.50 USDC friction; 41 bps Solo unwind (Joint 27 bps).",
                        hazardPreviewInjected = false,
                        hazard = null,
                        hasActiveTtl = false,
                        sealEpoch = prev.review.sealEpoch + 1,
                    )
                }
                prev.copy(review = recomputeReviewAuth(nextReview, prev.shell, prev.handoff))
            }

            is AppCommand.UpdateDigestInput -> {
                revs = revs.copy(reviewRev = revs.reviewRev + 1L)
                val clean = command.typedHex.trim().removePrefix("0x").removePrefix("0X").lowercase().take(6)
                val expected = prev.review.unsignedTx.digestFingerprint6.lowercase()
                val msg = when {
                    clean.isEmpty() -> null
                    clean.length < 6 -> "Enter all 6 hex characters (paste enabled)."
                    clean == expected -> {
                        effects += AppEffect.TriggerHaptic("confirm")
                        "Digest $expected verified."
                    }
                    else -> "Digest mismatch \u2014 verify against certified plan."
                }
                val updatedReview = prev.review.copy(
                    typedDigestInput = clean,
                    digestCheckMessage = msg,
                )
                prev.copy(review = recomputeReviewAuth(updatedReview, prev.shell, prev.handoff))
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

            is AppCommand.SelectStrataNode -> {
                revs = revs.copy(strataRev = revs.strataRev + 1L)
                prev.copy(strata = prev.strata.copy(selectedNodeId = command.positionId))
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
                val cleaned = command.address.trim()
                if (!EvmFormatValidator.isValidAddress(cleaned)) {
                    revs = revs.copy(historyRev = revs.historyRev + 1L)
                    prev.copy(
                        history = prev.history.copy(
                            queryStatus = HistoryQueryStatus.Error("Invalid EVM address \u2014 expected 0x + 40 hex characters."),
                            exportReady = false,
                        ),
                    )
                } else {
                    activeHistoryRequestSeq?.let { effects += AppEffect.CancelRequest(it) }
                    val seq = requestSeq++
                    activeHistoryRequestSeq = seq
                    revs = revs.copy(historyRev = revs.historyRev + 1L)
                    effects += AppEffect.FetchHistoryAnalytics(
                        requestSeq = seq,
                        address = cleaned,
                        windowDays = command.windowDays,
                    )
                    prev.copy(
                        history = prev.history.copy(
                            addressDisplay = cleaned,
                            completedAddress = null,
                            queryStatus = HistoryQueryStatus.Loading,
                            isFixtureData = false,
                            points = emptyList(),
                            selectedPointIndex = 0,
                            exportReady = false,
                        ),
                    )
                }
            }

            is AppCommand.HistoryQueryCompleted -> {
                val p = command.payload
                if (activeHistoryRequestSeq != null && p.requestSeq < activeHistoryRequestSeq!!) {
                    return@synchronized DispatchResult(prev.revision, prev.sliceRevs, emptyList())
                }
                activeHistoryRequestSeq = null
                revs = revs.copy(historyRev = revs.historyRev + 1L)
                val pts = p.points.map { pt ->
                    HistoryPoint(
                        label = pt.dateLabel,
                        timestampUnixMs = pt.timestampUnixMs,
                        markMinor = pt.markRaw,
                        realizableMinor = pt.realizableRaw,
                        markDisplay = pt.markRaw?.let(::formatMicroUsdc) ?: "Unpriced",
                        realizableDisplay = pt.realizableRaw?.let(::formatMicroUsdc) ?: "Unpriced",
                        exitGapBps = pt.exitGapBps,
                        isUnpricedGap = pt.markRaw == null || pt.realizableRaw == null,
                    )
                }
                prev.copy(
                    history = prev.history.copy(
                        addressDisplay = p.address,
                        completedAddress = p.address,
                        queryStatus = HistoryQueryStatus.Loaded,
                        isFixtureData = false,
                        rangeLabel = "${p.windowDays}D",
                        backfillCompleted = pts.size,
                        backfillTotal = pts.size,
                        backfillEtaText = "Complete \u00b7 RPC verified",
                        twrDisplay = formatSignedBpsPercent(p.twrBps),
                        mwrDisplay = formatSignedBpsPercent(p.mwrBps),
                        unpricedCount = pts.count { it.isUnpricedGap },
                        points = pts,
                        selectedPointIndex = (pts.size - 1).coerceAtLeast(0),
                        exportReady = pts.isNotEmpty(),
                    ),
                )
            }

            is AppCommand.HistoryQueryFailed -> {
                if (activeHistoryRequestSeq != null && command.requestSeq < activeHistoryRequestSeq!!) {
                    return@synchronized DispatchResult(prev.revision, prev.sliceRevs, emptyList())
                }
                activeHistoryRequestSeq = null
                revs = revs.copy(historyRev = revs.historyRev + 1L)
                prev.copy(
                    history = prev.history.copy(
                        queryStatus = HistoryQueryStatus.Error(command.detail),
                        exportReady = false,
                    ),
                )
            }

            is AppCommand.EditHclBuffer -> {
                revs = revs.copy(scoreRev = revs.scoreRev + 1L, reviewRev = revs.reviewRev + 1L)
                val diags = analyzeHcl(command.buffer)
                val invalidatedReview = recomputeReviewAuth(
                    prev.review.copy(
                        sourceStale = true,
                        certificateSealed = false,
                        hasActiveTtl = false,
                        unsignedExecution = null,
                    ),
                    prev.shell,
                    prev.handoff,
                )
                prev.copy(
                    score = prev.score.copy(
                        sourceHcl = command.buffer,
                        diagnostics = diags,
                    ),
                    review = invalidatedReview,
                )
            }

            is AppCommand.FocusScoreLine -> {
                revs = revs.copy(scoreRev = revs.scoreRev + 1L, shellRev = revs.shellRev + 1L)
                prev.copy(
                    score = prev.score.copy(focusLine = command.line),
                    shell = prev.shell.copy(activeRoute = AppRoute.SCORE),
                )
            }

            is AppCommand.PrepareSentinelExit -> {
                val alert = prev.sentinel.alerts.firstOrNull { it.alertId == command.eventId }
                    ?: return@synchronized DispatchResult(prev.revision, prev.sliceRevs, emptyList())
                revs = revs.copy(reviewRev = revs.reviewRev + 1L, shellRev = revs.shellRev + 1L)
                val origin = ReviewOrigin.SentinelExit(
                    eventId = alert.alertId,
                    policyId = alert.policyId,
                    chainId = alert.chainId,
                )
                val boundReview = prev.review.copy(
                    strategyTitle = "Emergency exit: ${alert.policyName}",
                    reviewOrigin = origin,
                    certificateSealed = false,
                    hasActiveTtl = false,
                    unsignedExecution = null,
                    verdictHeadline = if (prev.shell.operatingMode == OperatingMode.LIVE) {
                        "Simulating Sentinel emergency exit\u2026"
                    } else {
                        "Connect local hpm serve to simulate emergency exit."
                    },
                    verdictSummary = "Incident ${alert.alertId} (${alert.triggerKind}) on ${alert.chainLabel}.",
                )
                if (prev.shell.operatingMode == OperatingMode.LIVE) {
                    activeSimRequestSeq?.let { effects += AppEffect.CancelRequest(it) }
                    val seq = requestSeq++
                    activeSimRequestSeq = seq
                    effects += AppEffect.SimulateSentinelExit(
                        requestSeq = seq,
                        eventId = alert.alertId,
                        policyId = alert.policyId,
                        chainId = alert.chainId,
                    )
                }
                prev.copy(
                    review = recomputeReviewAuth(boundReview, prev.shell, prev.handoff),
                    shell = prev.shell.copy(activeRoute = AppRoute.REVIEW),
                )
            }

            is AppCommand.AcknowledgeSentinelAlert -> {
                revs = revs.copy(sentinelRev = revs.sentinelRev + 1L)
                effects += AppEffect.TriggerHaptic("confirm")
                val alerts = prev.sentinel.alerts.map { a ->
                    if (a.alertId == command.alertId) a.copy(acknowledged = true) else a
                }
                // P1-16: Acknowledging NEVER clears unresolved risk or overall severity!
                prev.copy(sentinel = prev.sentinel.copy(alerts = alerts))
            }

            is AppCommand.ResolveSentinelAlert -> {
                revs = revs.copy(sentinelRev = revs.sentinelRev + 1L, shellRev = revs.shellRev + 1L)
                effects += AppEffect.TriggerHaptic("settlement_complete")
                val alerts = prev.sentinel.alerts.map { a ->
                    if (a.alertId == command.eventId) a.copy(resolved = true, acknowledged = true) else a
                }
                val unresolved = alerts.filter { !it.resolved }
                val highest = unresolved.maxByOrNull { it.severity.level }?.severity ?: SentinelSeverity.NOMINAL
                prev.copy(
                    sentinel = prev.sentinel.copy(
                        overallSeverity = highest,
                        unresolvedCount = unresolved.size,
                        alerts = alerts,
                    ),
                    shell = prev.shell.copy(unreadSentinelCount = unresolved.size),
                )
            }

            is AppCommand.SilenceSentinelAlert -> {
                val target = prev.sentinel.alerts.firstOrNull { it.alertId == command.alertId }
                if (target != null && target.severity == SentinelSeverity.CRITICAL && !target.resolved) {
                    effects += AppEffect.ToastNotice("Unresolved Critical threats cannot be silenced \u2014 prepare exit or verify resolution.")
                    return@synchronized DispatchResult(prev.revision, prev.sliceRevs, effects)
                }
                revs = revs.copy(sentinelRev = revs.sentinelRev + 1L)
                effects += AppEffect.TriggerHaptic("confirm")
                val untilMs = prev.shell.nowUnixMs + command.durationMinutes.coerceAtLeast(1).toLong() * 60_000L
                val alerts = prev.sentinel.alerts.map { a ->
                    if (a.alertId == command.alertId) {
                        a.copy(
                            silencedUntilUnixMs = untilMs,
                            silencedLabel = "Silenced ${command.durationMinutes}m",
                            acknowledged = true,
                        )
                    } else {
                        a
                    }
                }
                prev.copy(sentinel = prev.sentinel.copy(alerts = alerts))
            }

            is AppCommand.PauseSentinelPolicy -> {
                revs = revs.copy(sentinelRev = revs.sentinelRev + 1L)
                effects += AppEffect.TriggerHaptic("confirm")
                val posScope = command.positionId.trim().takeIf { it.isNotEmpty() }
                // P0-08: Enter PendingConfirmation until guardian daemon confirms remote pause!
                val alerts = prev.sentinel.alerts.map { a ->
                    val matchPos = posScope == null || a.positionId == posScope
                    if (a.policyId == command.policyId && matchPos) {
                        a.copy(
                            policyPaused = false,
                            pauseState = PolicyPauseState.PendingConfirmation,
                        )
                    } else {
                        a
                    }
                }
                effects += AppEffect.PausePolicyRemote(
                    policyId = command.policyId,
                    positionId = posScope,
                    pauseTtlSecs = SentinelAlert.DEFAULT_PAUSE_DURATION_SECS,
                )
                prev.copy(sentinel = prev.sentinel.copy(alerts = alerts))
            }

            is AppCommand.PolicyPauseConfirmed -> {
                revs = revs.copy(sentinelRev = revs.sentinelRev + 1L)
                effects += AppEffect.TriggerHaptic("confirm")
                val alerts = prev.sentinel.alerts.map { a ->
                    val matchPos = command.positionId.isNullOrBlank() || a.positionId == command.positionId
                    if (a.policyId == command.policyId && matchPos) {
                        a.copy(
                            policyPaused = true,
                            pauseState = PolicyPauseState.PausedConfirmed,
                            pausedUntilUnixMs = command.pausedUntilUnixMs,
                        )
                    } else {
                        a
                    }
                }
                prev.copy(sentinel = prev.sentinel.copy(alerts = alerts))
            }

            is AppCommand.PolicyPauseFailed -> {
                revs = revs.copy(sentinelRev = revs.sentinelRev + 1L)
                effects += AppEffect.TriggerHaptic("sentinel_warning")
                val alerts = prev.sentinel.alerts.map { a ->
                    val matchPos = command.positionId.isNullOrBlank() || a.positionId == command.positionId
                    if (a.policyId == command.policyId && matchPos) {
                        a.copy(
                            policyPaused = false,
                            pauseState = PolicyPauseState.Failed(command.reason),
                        )
                    } else {
                        a
                    }
                }
                prev.copy(sentinel = prev.sentinel.copy(alerts = alerts))
            }

            is AppCommand.RecordHeartbeat -> {
                revs = revs.copy(sentinelRev = revs.sentinelRev + 1L)
                val hb = PipelineHeartbeat(lastHeartbeatUnixMs = command.observedAtUnixMs)
                prev.copy(
                    sentinel = prev.sentinel.copy(
                        pipelineHeartbeat = hb,
                        heartbeatStatus = hb.evaluate(prev.shell.nowUnixMs),
                    ),
                )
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
                if (prev.shell.operatingMode != OperatingMode.DEMO_LOCKED) {
                    effects += AppEffect.ToastNotice("Heartbeat silence simulation is only available in offline demo mode.")
                    return@synchronized DispatchResult(prev.revision, prev.sliceRevs, effects)
                }
                revs = revs.copy(sentinelRev = revs.sentinelRev + 1L)
                val nextHb = if (command.silenceSeconds <= 0L) {
                    PipelineHeartbeat(lastHeartbeatUnixMs = prev.shell.nowUnixMs - 5_000L)
                } else {
                    PipelineHeartbeat(
                        lastHeartbeatUnixMs = prev.shell.nowUnixMs - command.silenceSeconds * 1_000L,
                    )
                }
                val status = nextHb.evaluate(prev.shell.nowUnixMs)
                if (status.isUnwatched) {
                    effects += AppEffect.TriggerHaptic("sentinel_warning")
                }
                effects += AppEffect.PushWidgetSnapshot
                prev.copy(
                    sentinel = prev.sentinel.copy(
                        pipelineHeartbeat = nextHb,
                        heartbeatStatus = status,
                    ),
                )
            }

            is AppCommand.AdvanceSagaDemo -> {
                if (prev.shell.operatingMode != OperatingMode.DEMO_LOCKED) {
                    effects += AppEffect.ToastNotice("Demo saga progression is disabled outside offline demo mode.")
                    return@synchronized DispatchResult(prev.revision, prev.sliceRevs, effects)
                }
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
                                destBlockHashFull = "0x91e400000000000000000000000000000000000000000000000000000000c07d",
                                reorgNotice = null,
                            )
                            SagaPhase.DEST_OBSERVED_UNFINALIZED -> saga.copy(
                                phase = SagaPhase.SETTLED_RESERVED,
                                confirmationsCurrent = saga.confirmationsTarget,
                                etaSeconds = 0L,
                                actualDeliveredDisplay = "49,981.14 USDC",
                                actualDeliveredAmountRaw = "49981140000",
                                wave1ResimVerified = false,
                                reorgNotice = null,
                            )
                            SagaPhase.SETTLED_RESERVED -> saga.copy(
                                phase = SagaPhase.WAVE1_RESIM_REQUIRED,
                                actualDeliveredDisplay = saga.actualDeliveredDisplay ?: "49,981.14 USDC",
                                actualDeliveredAmountRaw = saga.actualDeliveredAmountRaw ?: "49981140000",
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
                            destBlockHashFull = null,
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
                val target = prev.sagas.activeSagas.firstOrNull { it.sagaId == command.sagaId }
                    ?: return@synchronized DispatchResult(prev.revision, prev.sliceRevs, emptyList())
                revs = revs.copy(sagaRev = revs.sagaRev + 1L)
                if (prev.shell.operatingMode == OperatingMode.LIVE) {
                    effects += AppEffect.RequestWave1Resimulation(
                        sagaId = target.sagaId,
                        dstChainId = target.dstChainId,
                        dstBlockHash = target.destBlockHashFull.orEmpty(),
                        actualDeliveredAmountRaw = target.actualDeliveredAmountRaw ?: "0",
                    )
                    prev
                } else {
                    effects += AppEffect.TriggerHaptic("approval_sealed")
                    val nextActive = prev.sagas.activeSagas.map { saga ->
                        if (saga.sagaId == command.sagaId) {
                            saga.copy(
                                phase = SagaPhase.WAVE1_RESIM_REQUIRED,
                                actualDeliveredDisplay = saga.actualDeliveredDisplay ?: "14,998.50 USDC",
                                actualDeliveredAmountRaw = saga.actualDeliveredAmountRaw ?: "14998500000",
                                wave1ResimVerified = true,
                                reorgNotice = null,
                            )
                        } else {
                            saga
                        }
                    }
                    prev.copy(sagas = prev.sagas.copy(activeSagas = nextActive))
                }
            }

            is AppCommand.PrepareSagaWave1Review -> {
                val saga = prev.sagas.activeSagas.firstOrNull { it.sagaId == command.sagaId }
                    ?: return@synchronized DispatchResult(prev.revision, prev.sliceRevs, emptyList())
                revs = revs.copy(reviewRev = revs.reviewRev + 1L, shellRev = revs.shellRev + 1L)
                val origin = ReviewOrigin.SagaWave1(
                    sagaId = saga.sagaId,
                    dstChainId = saga.dstChainId,
                    dstBlockHash = saga.destBlockHashFull ?: saga.destBlockHashShort.orEmpty(),
                    actualDeliveredAmountRaw = saga.actualDeliveredAmountRaw ?: "0",
                )
                val boundReview = prev.review.copy(
                    strategyTitle = "Wave 1 destination: ${saga.routeLabel}",
                    reviewOrigin = origin,
                    certificateSealed = false,
                    hasActiveTtl = false,
                    unsignedExecution = null,
                    verdictHeadline = if (saga.wave1ResimVerified) {
                        "Wave 1 re-simulation bound to ${saga.actualDeliveredDisplay ?: saga.expectedDeliveredDisplay}."
                    } else {
                        "Re-simulating Wave 1 on arrived destination amount\u2026"
                    },
                    verdictSummary = "Saga ${saga.sagaIdShort} via ${saga.bridgeProtocol}.",
                )
                if (prev.shell.operatingMode == OperatingMode.LIVE && !saga.wave1ResimVerified) {
                    effects += AppEffect.RequestWave1Resimulation(
                        sagaId = saga.sagaId,
                        dstChainId = saga.dstChainId,
                        dstBlockHash = saga.destBlockHashFull.orEmpty(),
                        actualDeliveredAmountRaw = saga.actualDeliveredAmountRaw ?: "0",
                    )
                }
                prev.copy(
                    review = recomputeReviewAuth(boundReview, prev.shell, prev.handoff),
                    shell = prev.shell.copy(activeRoute = AppRoute.REVIEW),
                )
            }

            is AppCommand.SagaRecordWave1Resim -> {
                revs = revs.copy(sagaRev = revs.sagaRev + 1L)
                val nextActive = prev.sagas.activeSagas.map { saga ->
                    if (saga.sagaId == command.sagaId) {
                        saga.copy(
                            phase = SagaPhase.WAVE1_RESIM_REQUIRED,
                            wave1ResimVerified = true,
                            wave1ApprovalDigest = command.receipt.approvalDigest,
                            destBlockHashFull = command.receipt.dstBlockHash,
                            destBlockHashShort = EvmFormatValidator.abbreviateHex(command.receipt.dstBlockHash),
                            actualDeliveredAmountRaw = command.receipt.simulatedInputAmountRaw.toString(),
                            actualDeliveredDisplay = formatMicroUsdc(command.receipt.simulatedInputAmountRaw),
                        )
                    } else {
                        saga
                    }
                }
                prev.copy(sagas = prev.sagas.copy(activeSagas = nextActive))
            }

            is AppCommand.SagaApproveWave1 -> {
                revs = revs.copy(sagaRev = revs.sagaRev + 1L)
                val nextActive = prev.sagas.activeSagas.map { saga ->
                    if (saga.sagaId == command.sagaId && saga.wave1ResimVerified) {
                        saga.copy(
                            phase = SagaPhase.WAVE1_APPROVED,
                            wave1ApprovalDigest = command.approvalDigest,
                        )
                    } else {
                        saga
                    }
                }
                prev.copy(sagas = prev.sagas.copy(activeSagas = nextActive))
            }

            is AppCommand.SelectSaga -> {
                revs = revs.copy(sagaRev = revs.sagaRev + 1L)
                prev.copy(sagas = prev.sagas.copy(selectedSagaId = command.sagaId))
            }

            is AppCommand.TransitionOpStackPhase -> {
                revs = revs.copy(sagaRev = revs.sagaRev + 1L)
                val nextActive = prev.sagas.activeSagas.map { saga ->
                    if (saga.sagaId != command.sagaId || saga.opStackPhase == null) {
                        saga
                    } else {
                        val needsEvidence = prev.shell.operatingMode == OperatingMode.LIVE &&
                            command.nextPhase != OpStackWithdrawalPhase.PROOF_INVALIDATED
                        if (needsEvidence && (command.txHash.isNullOrBlank() || !EvmFormatValidator.isValidB256Hex(command.txHash))) {
                            effects += AppEffect.ToastNotice("OP Stack phase transition requires a verified on-chain tx hash.")
                            return@map saga
                        }
                        if (prev.shell.operatingMode == OperatingMode.LIVE &&
                            command.nextPhase == OpStackWithdrawalPhase.FINALIZE &&
                            saga.opStackProvenAtUnixMs != null &&
                            prev.shell.nowUnixMs < saga.opStackProvenAtUnixMs + SagaHorizonClassifier.OP_STACK_CHALLENGE_WINDOW_SECS * 1_000L
                        ) {
                            effects += AppEffect.ToastNotice("7-day OP Stack challenge window has not elapsed yet.")
                            return@map saga
                        }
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
                            opStackProvenAtUnixMs = if (command.nextPhase == OpStackWithdrawalPhase.PROVE) {
                                prev.shell.nowUnixMs
                            } else {
                                saga.opStackProvenAtUnixMs
                            },
                            opStackInitiateTxHash = if (command.nextPhase == OpStackWithdrawalPhase.INITIATE) command.txHash ?: saga.opStackInitiateTxHash else saga.opStackInitiateTxHash,
                            opStackProveTxHash = if (command.nextPhase == OpStackWithdrawalPhase.PROVE) command.txHash ?: saga.opStackProveTxHash else saga.opStackProveTxHash,
                            opStackFinalizeTxHash = if (command.nextPhase == OpStackWithdrawalPhase.FINALIZE) command.txHash ?: saga.opStackFinalizeTxHash else saga.opStackFinalizeTxHash,
                            etaSeconds = when (command.nextPhase) {
                                OpStackWithdrawalPhase.INITIATE -> SagaHorizonClassifier.OP_STACK_CHALLENGE_WINDOW_SECS
                                OpStackWithdrawalPhase.PROVE -> SagaHorizonClassifier.OP_STACK_CHALLENGE_WINDOW_SECS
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

            is AppCommand.SetSigningSheetVisibility -> {
                revs = revs.copy(handoffRev = revs.handoffRev + 1L)
                prev.copy(handoff = prev.handoff.copy(sheetVisible = command.open))
            }

            is AppCommand.SelectSigningWallet -> {
                revs = revs.copy(handoffRev = revs.handoffRev + 1L)
                val exec = prev.review.unsignedExecution
                val nextVerification = exec?.deriveWalletVerification(command.transport)
                prev.copy(
                    handoff = prev.handoff.copy(
                        selectedWallet = command.wallet,
                        selectedTransport = command.transport,
                        walletVerification = nextVerification,
                    ),
                )
            }

            is AppCommand.InitiateSigningHandoff -> {
                val auth = prev.review.exportAuthorization
                val existing = prev.handoff.activeIntent
                if (existing != null && existing.status.blocksNewExport()) {
                    effects += AppEffect.ToastNotice("Reconcile active intent ${existing.intentId} on-chain before starting another handoff.")
                    return@synchronized DispatchResult(prev.revision, prev.sliceRevs, effects)
                }
                if (!auth.canLaunchWallet) {
                    effects += AppEffect.ToastNotice(auth.lockReason ?: prev.review.signGate.lockReason ?: "Signing gate is locked.")
                    return@synchronized DispatchResult(prev.revision, prev.sliceRevs, effects)
                }
                val exec = prev.review.unsignedExecution
                if (exec == null || !exec.isCompleteAndValid()) {
                    effects += AppEffect.ToastNotice("Verified unsigned execution artifact is missing \u2014 re-simulate via hpm serve.")
                    return@synchronized DispatchResult(prev.revision, prev.sliceRevs, effects)
                }
                revs = revs.copy(handoffRev = revs.handoffRev + 1L, reviewRev = revs.reviewRev + 1L)
                val tail6 = exec.approvalDigest.removePrefix("0x").lowercase().takeLast(6)
                val id = "intent_${intentSeq++}_$tail6"
                val expiresAt = prev.shell.nowUnixMs + prev.review.certificateRemainingSeconds * 1_000L
                val wcUri = "wc:${tail6}9a2e4c80@2"
                val intent = SigningIntent(
                    intentId = id,
                    runId = "run_$id",
                    executionId = exec.executionId,
                    approvalDigestHex = exec.approvalDigest,
                    digestFingerprint6 = tail6,
                    chainId = exec.chainId,
                    chainLabel = chainLabelForId(exec.chainId),
                    holderFull = exec.holder,
                    submitterShort = EvmFormatValidator.abbreviateHex(exec.submitter),
                    submitterFull = exec.submitter,
                    nonce = exec.nonce,
                    safeTxHashShort = exec.safeTxHash?.let(EvmFormatValidator::abbreviateHex),
                    safeTxHashFull = exec.safeTxHash,
                    expectedCalldataKeccak = exec.calldataKeccak,
                    maxFeeCeilingWei = exec.maxFeeCeilingWei,
                    gasCeiling = exec.gasCeiling,
                    exportedAtBlock = prev.shell.snapshotPin.blockNumber,
                    createdAtUnixMs = prev.shell.nowUnixMs,
                    updatedAtUnixMs = prev.shell.nowUnixMs,
                    expiresAtUnixMs = expiresAt,
                    wallet = command.wallet,
                    transport = command.transport,
                    wcUri = if (command.transport == SigningTransportKind.WALLET_CONNECT_V2) wcUri else null,
                    erc4527UrPayload = if (command.transport == SigningTransportKind.ERC4527_AIRGAP_QR) exec.unsignedPayloadJson else null,
                    status = SigningIntentStatus.PREPARED,
                    signedCount = 0,
                    signatureThreshold = if (exec.safeTxHash != null && command.wallet == ExternalWalletKind.SAFE_MOBILE) 2 else 1,
                    shelfLifeUnixMs = if (exec.safeTxHash != null) prev.shell.nowUnixMs + 86_400_000L else null,
                    note = "Writing durable signing intent before external wallet switch (NAT-004)\u2026",
                )
                // Two-phase durability (P0-05): emit ONLY PersistSigningIntent — NEVER launch wallet or reveal QR yet!
                effects += AppEffect.PersistSigningIntent(intent = intent)
                val nextHandoff = prev.handoff.copy(
                    activeIntent = intent,
                    selectedWallet = command.wallet,
                    selectedTransport = command.transport,
                    journalHistory = listOf(intent) + prev.handoff.journalHistory.filterNot { it.intentId == id },
                    lastReconciliationMessage = intent.note,
                    canRetry = false,
                    canReplace = false,
                    canDismiss = false,
                    retryBlockReason = "Persisting durable intent before wallet launch.",
                    journalCommitted = false,
                )
                prev.copy(
                    handoff = nextHandoff,
                    review = recomputeReviewAuth(prev.review, prev.shell, nextHandoff),
                )
            }

            is AppCommand.SigningIntentPersisted -> {
                val target = prev.handoff.activeIntent?.takeIf { it.intentId == command.intentId }
                    ?: return@synchronized DispatchResult(prev.revision, prev.sliceRevs, emptyList())
                revs = revs.copy(handoffRev = revs.handoffRev + 1L, reviewRev = revs.reviewRev + 1L)
                val handedOff = target.copy(
                    status = SigningIntentStatus.HANDED_OFF_TO_EXTERNAL_WALLET,
                    updatedAtUnixMs = prev.shell.nowUnixMs,
                    note = "Durable intent ${target.intentId} committed before wallet switch.",
                )
                val wcUri = handedOff.wcUri ?: "wc:${handedOff.digestFingerprint6}@2"
                val deepLink = buildExternalWalletUri(handedOff.wallet, handedOff.transport, handedOff.intentId, wcUri)
                effects += AppEffect.TriggerHaptic("confirm")
                effects += AppEffect.UpdateLiveSigningChip(
                    intent = handedOff,
                    remainingSeconds = ((handedOff.expiresAtUnixMs - prev.shell.nowUnixMs).coerceAtLeast(0L) + 999L) / 1_000L,
                    ttlBand = SignGateEvaluator.ttlBandFor(((handedOff.expiresAtUnixMs - prev.shell.nowUnixMs).coerceAtLeast(0L) + 999L) / 1_000L),
                )
                if (handedOff.transport != SigningTransportKind.ERC4527_AIRGAP_QR) {
                    effects += AppEffect.LaunchExternalWallet(intent = handedOff, deepLinkUri = deepLink)
                }
                val nextHandoff = prev.handoff.copy(
                    activeIntent = handedOff,
                    journalHistory = prev.handoff.journalHistory.map { if (it.intentId == handedOff.intentId) handedOff else it },
                    lastReconciliationMessage = handedOff.note,
                    canRetry = false,
                    canReplace = false,
                    canDismiss = false,
                    retryBlockReason = "Check wallet status on-chain before retrying or dismissing.",
                    journalCommitted = true,
                )
                prev.copy(
                    handoff = nextHandoff,
                    review = recomputeReviewAuth(prev.review, prev.shell, nextHandoff),
                )
            }

            is AppCommand.SigningIntentPersistFailed -> {
                revs = revs.copy(handoffRev = revs.handoffRev + 1L, reviewRev = revs.reviewRev + 1L)
                effects += AppEffect.TriggerHaptic("urgent_threat")
                effects += AppEffect.ToastNotice("Signing aborted: durable journal write failed (${command.detail}).")
                val nextHandoff = prev.handoff.copy(
                    activeIntent = null,
                    journalHistory = prev.handoff.journalHistory.filterNot { it.intentId == command.intentId },
                    lastReconciliationMessage = "Durable journal persist failed (${command.detail}). Wallet launch aborted.",
                    canRetry = true,
                    canReplace = false,
                    canDismiss = true,
                    retryBlockReason = null,
                    journalCommitted = false,
                )
                prev.copy(
                    handoff = nextHandoff,
                    review = recomputeReviewAuth(prev.review, prev.shell, nextHandoff),
                )
            }

            is AppCommand.WalletLaunchFailed -> {
                val target = prev.handoff.activeIntent?.takeIf { it.intentId == command.intentId }
                    ?: return@synchronized DispatchResult(prev.revision, prev.sliceRevs, emptyList())
                revs = revs.copy(handoffRev = revs.handoffRev + 1L, reviewRev = revs.reviewRev + 1L)
                val recovered = target.copy(
                    status = SigningIntentStatus.ABANDONED_SAFE_TO_RETRY,
                    updatedAtUnixMs = prev.shell.nowUnixMs,
                    note = "External wallet could not be opened (${command.reason}). Nonce #${target.nonce} was not sent.",
                )
                effects += AppEffect.PersistSigningIntent(recovered)
                effects += AppEffect.DismissLiveSigningChip(recovered.intentId)
                effects += AppEffect.TriggerHaptic("sentinel_warning")
                val nextHandoff = prev.handoff.copy(
                    activeIntent = recovered,
                    journalHistory = prev.handoff.journalHistory.map { if (it.intentId == recovered.intentId) recovered else it },
                    lastReconciliationMessage = recovered.note,
                    canRetry = true,
                    canReplace = false,
                    canDismiss = true,
                    retryBlockReason = null,
                    journalCommitted = true,
                )
                prev.copy(
                    handoff = nextHandoff,
                    review = recomputeReviewAuth(prev.review, prev.shell, nextHandoff),
                )
            }

            is AppCommand.RestorePendingIntents -> {
                val pending = command.intents.filter { it.status.blocksNewExport() }
                val latest = pending.lastOrNull()
                revs = revs.copy(handoffRev = revs.handoffRev + 1L, reviewRev = revs.reviewRev + 1L)
                if (latest != null) {
                    effects += AppEffect.ReconcileNonceOnChain(
                        intentId = latest.intentId,
                        chainId = latest.chainId,
                        submitter = latest.submitterFull.ifBlank { latest.submitterShort },
                        nonce = latest.nonce,
                        safeTxHash = latest.safeTxHashFull ?: latest.safeTxHashShort,
                    )
                }
                val nextHandoff = prev.handoff.copy(
                    activeIntent = latest,
                    journalHistory = command.intents,
                    lastReconciliationMessage = latest?.let {
                        "Restored unresolved intent ${it.intentId} after restart \u2014 checking wallet status on-chain."
                    } ?: prev.handoff.lastReconciliationMessage,
                    canRetry = latest == null,
                    canReplace = latest?.status?.allowsSameNonceReplacement() == true,
                    canDismiss = latest == null,
                    retryBlockReason = latest?.let { "Unresolved signing intent restored from durable journal." },
                    journalCommitted = latest != null,
                    pendingRecoveryCount = pending.size,
                )
                prev.copy(
                    handoff = nextHandoff,
                    review = recomputeReviewAuth(prev.review, prev.shell, nextHandoff),
                )
            }

            is AppCommand.RequestSigningReconciliation -> {
                val target = prev.handoff.activeIntent?.takeIf { it.intentId == command.intentId }
                    ?: return@synchronized DispatchResult(prev.revision, prev.sliceRevs, emptyList())
                revs = revs.copy(handoffRev = revs.handoffRev + 1L)
                val checking = target.copy(
                    status = SigningIntentStatus.RECONCILING_ON_CHAIN,
                    updatedAtUnixMs = prev.shell.nowUnixMs,
                    note = "Checking nonce #${target.nonce} on-chain via eRPC\u2026",
                )
                effects += AppEffect.ReconcileNonceOnChain(
                    intentId = checking.intentId,
                    chainId = checking.chainId,
                    submitter = checking.submitterFull.ifBlank { checking.submitterShort },
                    nonce = checking.nonce,
                    safeTxHash = checking.safeTxHashFull ?: checking.safeTxHashShort,
                )
                prev.copy(
                    handoff = prev.handoff.copy(
                        activeIntent = checking,
                        journalHistory = prev.handoff.journalHistory.map { if (it.intentId == checking.intentId) checking else it },
                        lastReconciliationMessage = checking.note,
                        canRetry = false,
                        canDismiss = false,
                        retryBlockReason = "Waiting for on-chain nonce check via eRPC.",
                    ),
                )
            }

            is AppCommand.WalletReturnCallback -> {
                revs = revs.copy(handoffRev = revs.handoffRev + 1L)
                val target = prev.handoff.activeIntent?.takeIf { it.intentId == command.intentId }
                    ?: return@synchronized DispatchResult(prev.revision, prev.sliceRevs, emptyList())
                val nextStatus = when {
                    command.returnedTxHash != null -> SigningIntentStatus.RECONCILING_ON_CHAIN
                    command.rejected -> SigningIntentStatus.WALLET_REJECTED
                    else -> SigningIntentStatus.RECONCILING_ON_CHAIN
                }
                val updatedIntent = target.copy(
                    status = nextStatus,
                    updatedAtUnixMs = prev.shell.nowUnixMs,
                    observedTxHash = command.returnedTxHash ?: target.observedTxHash,
                    note = if (command.rejected) {
                        "Wallet returned rejection (4001). Checking nonce #${target.nonce} via eRPC before retrying."
                    } else {
                        "Returned to Glacier. Checking nonce #${target.nonce} via eRPC."
                    },
                )
                effects += AppEffect.PersistSigningIntent(updatedIntent)
                effects += AppEffect.ReconcileNonceOnChain(
                    intentId = updatedIntent.intentId,
                    chainId = updatedIntent.chainId,
                    submitter = updatedIntent.submitterFull.ifBlank { updatedIntent.submitterShort },
                    nonce = updatedIntent.nonce,
                    safeTxHash = updatedIntent.safeTxHashFull ?: updatedIntent.safeTxHashShort,
                )
                prev.copy(
                    handoff = prev.handoff.copy(
                        activeIntent = updatedIntent,
                        journalHistory = prev.handoff.journalHistory.map {
                            if (it.intentId == updatedIntent.intentId) updatedIntent else it
                        },
                        lastReconciliationMessage = updatedIntent.note,
                        canRetry = false,
                        canDismiss = false,
                        retryBlockReason = "Nonce verification required before retry.",
                    ),
                )
            }

            is AppCommand.ReconcileSigningIntent -> {
                revs = revs.copy(handoffRev = revs.handoffRev + 1L, reviewRev = revs.reviewRev + 1L)
                val target = prev.handoff.activeIntent?.takeIf { it.intentId == command.intentId }
                    ?: prev.handoff.journalHistory.firstOrNull { it.intentId == command.intentId }
                    ?: return@synchronized DispatchResult(prev.revision, prev.sliceRevs, emptyList())

                val reconciled = SigningReconciler.reconcileNonceObservation(target, command.observation)
                    .copy(updatedAtUnixMs = prev.shell.nowUnixMs)
                effects += AppEffect.PersistSigningIntent(reconciled)

                when (reconciled.status) {
                    SigningIntentStatus.BROADCAST_CONFIRMED -> {
                        effects += AppEffect.TriggerHaptic("settlement_complete")
                        effects += AppEffect.DismissLiveSigningChip(reconciled.intentId)
                    }
                    SigningIntentStatus.EXPIRED,
                    SigningIntentStatus.NONCE_CONSUMED_MISMATCH,
                    SigningIntentStatus.NONCE_CONSUMED_BY_EXTERNAL_TX,
                    -> {
                        effects += AppEffect.TriggerHaptic("sentinel_warning")
                    }
                    else -> Unit
                }
                val canRetry = SigningReconciler.canSafelyRetry(reconciled)
                val canReplace = SigningReconciler.canReplaceAtSameNonce(reconciled)
                val canDismiss = !reconciled.status.blocksNewExport()
                val nextHandoff = prev.handoff.copy(
                    activeIntent = reconciled,
                    journalHistory = prev.handoff.journalHistory.map {
                        if (it.intentId == reconciled.intentId) reconciled else it
                    },
                    lastReconciliationMessage = reconciled.note,
                    canRetry = canRetry,
                    canReplace = canReplace,
                    canDismiss = canDismiss,
                    retryBlockReason = if (canRetry) null else reconciled.note,
                )
                prev.copy(
                    handoff = nextHandoff,
                    review = recomputeReviewAuth(prev.review, prev.shell, nextHandoff),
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
                    updatedAtUnixMs = prev.shell.nowUnixMs,
                    note = if (safeSigned >= safeThreshold) {
                        "$safeSigned of $safeThreshold co-signers signed. Threshold met \u2014 execute in Safe."
                    } else {
                        "$safeSigned of $safeThreshold Safe signatures collected. Share co-signer brief below."
                    },
                )
                effects += AppEffect.PersistSigningIntent(updatedIntent)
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
                        canRetry = false,
                        canReplace = updatedIntent.status.allowsSameNonceReplacement(),
                        canDismiss = false,
                        retryBlockReason = updatedIntent.note,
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
                    updatedAtUnixMs = prev.shell.nowUnixMs,
                    note = "Prepared replacement plan at fixed nonce #${target.nonce}. Earlier signatures will be invalidated once executed.",
                )
                effects += AppEffect.PersistSigningIntent(superseded)
                effects += AppEffect.RequestSameNonceReplacement(
                    intentId = target.intentId,
                    chainId = target.chainId,
                    submitter = target.submitterFull.ifBlank { target.submitterShort },
                    nonce = target.nonce,
                    reason = command.reason,
                )
                effects += AppEffect.TriggerHaptic("confirm")
                val nextHandoff = prev.handoff.copy(
                    activeIntent = superseded,
                    signerChips = emptyList(),
                    journalHistory = prev.handoff.journalHistory.map {
                        if (it.intentId == superseded.intentId) superseded else it
                    },
                    lastReconciliationMessage = superseded.note,
                    canRetry = false,
                    canReplace = false,
                    canDismiss = true,
                    retryBlockReason = null,
                )
                prev.copy(
                    handoff = nextHandoff,
                    review = recomputeReviewAuth(prev.review, prev.shell, nextHandoff),
                )
            }

            AppCommand.ClearSigningIntent -> {
                val active = prev.handoff.activeIntent
                if (active != null && active.status.blocksNewExport()) {
                    effects += AppEffect.ToastNotice(
                        prev.handoff.retryBlockReason
                            ?: "Cannot dismiss while nonce #${active.nonce} is unresolved \u2014 check wallet status first.",
                    )
                    return@synchronized DispatchResult(prev.revision, prev.sliceRevs, effects)
                }
                revs = revs.copy(handoffRev = revs.handoffRev + 1L, reviewRev = revs.reviewRev + 1L)
                if (active != null) {
                    effects += AppEffect.DismissLiveSigningChip(active.intentId)
                }
                val nextHandoff = prev.handoff.copy(
                    activeIntent = null,
                    canRetry = true,
                    canReplace = false,
                    canDismiss = true,
                    retryBlockReason = null,
                    journalCommitted = false,
                )
                prev.copy(
                    handoff = nextHandoff,
                    review = recomputeReviewAuth(prev.review, prev.shell, nextHandoff),
                )
            }

            is AppCommand.RegisterHpmLinkPeer -> {
                revs = revs.copy(shellRev = revs.shellRev + 1L)
                var derivedSas = command.sasCode6.lowercase().take(6)
                var peerLabel = command.peerName
                var peerPlatform = command.platform
                var sessionId = "link_${command.host}:${command.port}"
                var transportLabel = "LAN mDNS (_hpm-link._tcp.local)"
                if (!command.qrJson.isNullOrBlank()) {
                    val qrObj = runCatching {
                        json.parseToJsonElement(command.qrJson) as? JsonObject
                    }.getOrNull()
                    if (qrObj != null) {
                        val proto = (qrObj["proto"] as? JsonPrimitive)?.content
                        if (proto != "hpm-link/1") {
                            effects += AppEffect.ToastNotice("Invalid HPM-LINK/1 pairing payload.")
                            return@synchronized DispatchResult(prev.revision, prev.sliceRevs, effects)
                        }
                        val initPkHex = (qrObj["ephemeral_pk_hex"] as? JsonPrimitive)?.content.orEmpty()
                        val saltHex = (qrObj["sas_salt_hex"] as? JsonPrimitive)?.content.orEmpty()
                        val initPk = Blake3.decodeHexExact(initPkHex, 32)
                        val respPk = Blake3.decodeHexExact(command.responderPkHex, 32)
                        val salt = Blake3.decodeHexExact(saltHex, 16)
                        if (initPk != null && respPk != null && salt != null) {
                            derivedSas = Blake3.deriveVisualSas(initPk, respPk, salt)
                        }
                        peerLabel = (qrObj["device_label"] as? JsonPrimitive)?.content ?: peerLabel
                        peerPlatform = (qrObj["platform"] as? JsonPrimitive)?.content ?: peerPlatform
                        sessionId = (qrObj["session_id"] as? JsonPrimitive)?.content
                            ?: (qrObj["device_id"] as? JsonPrimitive)?.content
                            ?: sessionId
                        val relayUrl = (qrObj["self_hosted_relay_url"] as? JsonPrimitive)?.content
                        if (!relayUrl.isNullOrBlank()) {
                            transportLabel = "Self-hosted relay ($relayUrl)"
                        }
                    }
                }
                val session = HpmLinkSession(
                    sessionId = sessionId,
                    peerDeviceName = peerLabel,
                    peerPlatform = peerPlatform,
                    transportLabel = transportLabel,
                    serviceHost = command.host,
                    servicePort = command.port,
                    sasCode6 = derivedSas,
                    sasVerified = false,
                    status = if (derivedSas.length == 6) HpmLinkStatus.AWAITING_SAS else HpmLinkStatus.DISCOVERING,
                )
                val merged = listOf(session) + prev.shell.hpmLinkSessions.filterNot { it.sessionId == sessionId }
                prev.copy(shell = prev.shell.copy(hpmLinkSessions = merged))
            }

            is AppCommand.ConfirmHpmLinkSas -> {
                revs = revs.copy(shellRev = revs.shellRev + 1L)
                effects += AppEffect.TriggerHaptic("confirm")
                val sessions = prev.shell.hpmLinkSessions.map { s ->
                    if (s.sessionId == command.sessionId && s.sasCode6.length == 6) {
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
        var nextPriv = source.indexOf("private_key")
        var nextMnem = source.indexOf("mnemonic")
        var nextSlip = source.indexOf("slippage_bps")
        if (nextPriv < 0 && nextMnem < 0 && nextSlip < 0) return emptyList()

        val out = ArrayList<HclDiagnostic>(4)
        val len = source.length
        val firstCr = source.indexOf('\r')
        val hasCr = firstCr >= 0
        var nextNl = if (hasCr) source.indexOf('\n') else -1
        var nextCr = firstCr
        var next500 = -2
        var lineStart = 0
        var lineNo = 1

        while (true) {
            var target = Int.MAX_VALUE
            if (nextPriv in 0 until target) target = nextPriv
            if (nextMnem in 0 until target) target = nextMnem
            if (nextSlip in 0 until target) target = nextSlip
            if (target == Int.MAX_VALUE) break

            val lineEnd: Int
            val nextLineStart: Int
            if (!hasCr) {
                while (true) {
                    val nl = source.indexOf('\n', lineStart)
                    if (nl < 0 || nl >= target) {
                        lineEnd = if (nl < 0) len else nl
                        nextLineStart = if (nl < 0) len else nl + 1
                        break
                    }
                    lineStart = nl + 1
                    lineNo++
                }
            } else {
                while (true) {
                    if (nextNl in 0 until lineStart) nextNl = source.indexOf('\n', lineStart)
                    if (nextCr in 0 until lineStart) nextCr = source.indexOf('\r', lineStart)
                    val br = when {
                        nextNl < 0 && nextCr < 0 -> -1
                        nextNl < 0 -> nextCr
                        nextCr < 0 -> nextNl
                        nextCr < nextNl -> nextCr
                        else -> nextNl
                    }
                    if (br < 0 || br >= target) {
                        lineEnd = if (br < 0) len else br
                        nextLineStart = when {
                            br < 0 -> len
                            source[br] == '\r' && br + 1 < len && source[br + 1] == '\n' -> br + 2
                            else -> br + 1
                        }
                        break
                    }
                    lineStart = if (source[br] == '\r' && br + 1 < len && source[br + 1] == '\n') br + 2 else br + 1
                    lineNo++
                }
            }

            if (nextPriv in lineStart until lineEnd || nextMnem in lineStart until lineEnd) {
                out.add(
                    HclDiagnostic(
                        code = "E4012",
                        severity = DiagnosticSeverity.ERROR,
                        line = lineNo,
                        column = 1,
                        message = "Signer custody attributes are forbidden in HCL strategies (INV-CLI-06).",
                    ),
                )
            }
            if (nextSlip in lineStart until lineEnd) {
                var firstNonWs = lineStart
                while (firstNonWs < lineEnd && source[firstNonWs].isWhitespace()) {
                    firstNonWs++
                }
                if (nextSlip == firstNonWs) {
                    val search500From = nextSlip + 12
                    if (next500 == -2 || (next500 >= 0 && next500 < search500From)) {
                        next500 = source.indexOf("500", search500From)
                    }
                    if (next500 in search500From until lineEnd) {
                        out.add(
                            HclDiagnostic(
                                code = "W2104",
                                severity = DiagnosticSeverity.WARNING,
                                line = lineNo,
                                column = 1,
                                message = "Slippage ceiling 500 bps exceeds default institutional band (<= 100 bps).",
                                quickFixLabel = "Lower to 50 bps",
                            ),
                        )
                    }
                }
            }

            if (lineEnd >= len) break
            if (nextPriv in 0 until nextLineStart) nextPriv = source.indexOf("private_key", nextLineStart)
            if (nextMnem in 0 until nextLineStart) nextMnem = source.indexOf("mnemonic", nextLineStart)
            if (nextSlip in 0 until nextLineStart) nextSlip = source.indexOf("slippage_bps", nextLineStart)
            lineStart = nextLineStart
            lineNo++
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
            "operating_mode" to snap.shell.operatingMode.name.lowercase(),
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

    private fun recomputeReviewAuth(
        review: ReviewSlice,
        shell: ShellSlice,
        handoff: SigningHandoffSlice,
    ): ReviewSlice {
        val hasValidExec = review.unsignedExecution?.isCompleteAndValid() == true
        val requiresCaution = review.cautionReasons.isNotEmpty()
        val digestVerified = review.typedDigestInput.isNotEmpty() &&
            review.typedDigestInput.equals(review.unsignedTx.digestFingerprint6, ignoreCase = true)
        val gate = SignGateEvaluator.evaluate(
            connectivity = shell.connectivity,
            isDemoLocked = shell.operatingMode == OperatingMode.DEMO_LOCKED,
            isSimulating = review.signGate is SignGateState.SimulationPending,
            hasBlockingHazard = review.hazard != null,
            hazardGuardCode = review.hazard?.guardCode.orEmpty(),
            hazardReasons = review.hazard?.let { listOf(it.explanation) } ?: emptyList(),
            pinAgeSeconds = shell.snapshotPin.ageSeconds,
            executionId = if (review.certificateSealed) review.executionId.ifBlank { null } else null,
            approvalDigestHex = if (review.certificateSealed) review.unsignedTx.approvalDigestHex.ifBlank { null } else null,
            expiresAtUnixMs = if (review.certificateSealed && review.hasActiveTtl) {
                shell.nowUnixMs + review.certificateRemainingSeconds * 1_000L
            } else {
                null
            },
            nowUnixMs = shell.nowUnixMs,
            requiresDigestEntry = requiresCaution,
            digestVerified = digestVerified,
            operatingMode = shell.operatingMode,
        )
        val hasBlockingIntent = handoff.activeIntent?.status?.blocksNewExport() == true
        val auth = ExportAuthorizationEvaluator.evaluate(
            operatingMode = shell.operatingMode,
            gate = gate,
            hasVerifiedUnsignedExecution = hasValidExec && !review.sourceStale,
            requiresCautionConfirmation = requiresCaution,
            cautionConfirmed = digestVerified,
            hasBlockingActiveIntent = hasBlockingIntent,
            journalCommittedForQr = handoff.journalCommitted,
        )
        return review.copy(
            signGate = gate,
            exportAuthorization = auth,
        )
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

        private fun chainLabelForId(chainId: Long): String = when (chainId) {
            1L -> "Ethereum"
            8453L -> "Base"
            10L -> "Optimism"
            42161L -> "Arbitrum"
            else -> "Chain $chainId"
        }

        /** Formats signed 6-decimal micro-USDC integer cleanly without floats (truncating to 2 dp). */
        fun formatMicroUsdc(microUnits: Long, explicitPlus: Boolean = false): String {
            val isNeg = microUnits < 0L
            val absVal = if (microUnits == Long.MIN_VALUE) Long.MAX_VALUE else if (isNeg) -microUnits else microUnits
            val whole = absVal / 1_000_000L
            val cents = ((absVal % 1_000_000L) / 10_000L).toInt()
            val buf = CharArray(32)
            var pos = 32
            buf[--pos] = 'C'
            buf[--pos] = 'D'
            buf[--pos] = 'S'
            buf[--pos] = 'U'
            buf[--pos] = ' '
            buf[--pos] = ('0'.code + (cents % 10)).toChar()
            buf[--pos] = ('0'.code + (cents / 10)).toChar()
            buf[--pos] = '.'
            var w = whole
            if (w == 0L) {
                buf[--pos] = '0'
            } else {
                var groupDigits = 0
                while (w > 0L) {
                    if (groupDigits == 3) {
                        buf[--pos] = ','
                        groupDigits = 0
                    }
                    buf[--pos] = ('0'.code + (w % 10L).toInt()).toChar()
                    w /= 10L
                    groupDigits++
                }
            }
            if (isNeg) {
                buf[--pos] = '\u2212'
            } else if (explicitPlus && absVal > 0L) {
                buf[--pos] = '+'
            }
            return String(buf, pos, 32 - pos)
        }

        private fun formatSignedMicroUsdc(microUnits: Long): String =
            formatMicroUsdc(microUnits, explicitPlus = true)

        private fun formatSignedBpsPercent(bps: Long): String {
            val isNeg = bps < 0L
            val abs = if (isNeg) -bps else bps
            val whole = abs / 100L
            val frac = abs % 100L
            val sign = if (isNeg) "\u2212" else "+"
            return "$sign$whole.${frac.toString().padStart(2, '0')}%"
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
            counterfactualLossDisplay = "\u221242,630.50 USDC",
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

        private fun buildInitialSnapshot(config: TestHarnessConfig): ViewModelSnapshot {
            val nowMs = config.frozenClockMs ?: TestHarnessConfig.DEFAULT_FIXTURE_CLOCK_MS
            return if (config.fixtureMode) {
                buildDemoSnapshot(config, nowMs)
            } else {
                buildUnconfiguredSnapshot(config, nowMs)
            }
        }

        /**
         * Clean fail-closed startup state (`P0-01`) when no live `hpm serve` backend is configured
         * and `fixtureMode == false`. Contains zero synthetic portfolio balances and permanently
         * locks signing/export/QR until connected and freshly simulated.
         */
        private fun buildUnconfiguredSnapshot(
            config: TestHarnessConfig,
            nowMs: Long,
        ): ViewModelSnapshot {
            val lockReason = OperatingMode.OFFLINE_UNCONFIGURED.lockReason!!
            val emptyTx = UnsignedTxPreview(
                chainId = 0L,
                chainLabel = "Not connected",
                fromDisplay = "\u2014",
                toDisplay = "\u2014",
                nonce = 0L,
                valueDisplay = "\u2014",
                maxFeeDisplay = "\u2014",
                gasLimit = 0L,
                methodLabel = "\u2014",
                signingHashShort = "",
                safeTxHash = null,
                approvalDigestHex = "",
                digestFingerprint6 = "",
                isSafeBatch = false,
                unsignedJsonSnippet = "",
            )
            return ViewModelSnapshot(
                revision = 1L,
                sliceRevs = SliceRevisions(1, 1, 1, 1, 1, 1, 1, 1, 1, 1),
                review = ReviewSlice(
                    strategyTitle = "No live strategy loaded",
                    verdictKind = VerdictKind.CAUTION,
                    verdictHeadline = "Connect local hpm serve.",
                    verdictSummary = lockReason,
                    signGate = SignGateState.MissingCertificate(demoMode = false, detail = lockReason),
                    exportAuthorization = ExportAuthorization(
                        canExportUnsignedJson = false,
                        canLaunchWallet = false,
                        canDisplayQr = false,
                        lockReason = lockReason,
                    ),
                    reviewOrigin = ReviewOrigin.Strategy(),
                    executionId = "",
                    planIdShort = "",
                    certificateTotalSeconds = 0L,
                    certificateRemainingSeconds = 0L,
                    certificateSealed = false,
                    hasActiveTtl = false,
                    soloValuation = DualValuationSummary("Solo Exit", "0.00 USDC", "0.00 USDC", 0, 10_000),
                    jointValuation = null,
                    proceedsBridge = emptyList(),
                    guardChecks = emptyList(),
                    unsignedTx = emptyTx,
                    unsignedExecution = null,
                    walletVerification = null,
                ),
                railMap = RailMapSlice(
                    layoutHash = "",
                    executionMode = "idle",
                    lanes = emptyList(),
                    steps = emptyList(),
                    edges = emptyList(),
                    bundles = emptyList(),
                    selectedStepId = "",
                ),
                strata = StrataSlice(
                    ownedTotalDisplay = "0.00 USDC",
                    lookThroughExposureDisplay = "0.00 USDC",
                    isPartialTotal = false,
                    nodes = emptyList(),
                    attribution = emptyList(),
                ),
                fleet = FleetSlice(
                    totalPositions = 0,
                    netRealizableDisplay = "0.00 USDC",
                    accountingMarkDisplay = "0.00 USDC",
                    inTransitUsdcDisplay = "0.00 USDC",
                    awaitingWave1UsdcDisplay = "0.00 USDC",
                    delta24hDisplay = "0.00 USDC",
                    weightedExitGapBps = 0,
                    rows = emptyList(),
                ),
                history = HistorySlice(
                    addressDisplay = "",
                    completedAddress = null,
                    queryStatus = HistoryQueryStatus.Idle,
                    isFixtureData = false,
                    rangeLabel = "90D",
                    backfillCompleted = 0,
                    backfillTotal = 0,
                    backfillEtaText = "Not queried",
                    twrDisplay = "\u2014",
                    mwrDisplay = "\u2014",
                    unpricedCount = 0,
                    points = emptyList(),
                    selectedPointIndex = 0,
                    pinnedCheckpoints = emptyList(),
                    exportReady = false,
                ),
                score = ScoreSlice(
                    workspaceName = "local",
                    fileRelPath = "positions/strategy.hcl",
                    isReadOnlyMobile = true,
                    sourceHcl = "",
                    analyzeLatencyUs = 0L,
                    diagnostics = emptyList(),
                    moduleCatalog = emptyList(),
                    diffSummary = emptyList(),
                ),
                sentinel = SentinelSlice(
                    overallSeverity = SentinelSeverity.NOMINAL,
                    summaryText = "Not connected to local ExEx Sentinel feed.",
                    griefingBudgetUsedBps = 0,
                    griefingBudgetCapDisplay = "100 bps / 24h",
                    unresolvedCount = 0,
                    pipelineHeartbeat = PipelineHeartbeat(lastHeartbeatUnixMs = nowMs),
                    chainFeeds = emptyList(),
                    alerts = emptyList(),
                ),
                sagas = SagaSlice(
                    inTransitUsdcDisplay = "0.00 USDC",
                    awaitingWave1UsdcDisplay = "0.00 USDC",
                    activeSagas = emptyList(),
                    completedSagas = emptyList(),
                ),
                handoff = SigningHandoffSlice(
                    activeIntent = null,
                    journalHistory = emptyList(),
                    planId = "",
                    approvalDigest = null,
                    walletVerification = null,
                    canRetry = true,
                    canReplace = false,
                    canDismiss = true,
                    journalCommitted = false,
                ),
                shell = ShellSlice(
                    activeRoute = AppRoute.REVIEW,
                    onboardingStage = OnboardingStage.WELCOME,
                    operatingMode = OperatingMode.OFFLINE_UNCONFIGURED,
                    apiBaseUrl = null,
                    connectivity = ConnectivityState.OFFLINE_503,
                    snapshotPin = SnapshotPinInfo("Not connected", 0L, "\u2014", 0L),
                    privacyMode = PrivacyMode.VISIBLE,
                    themeMode = config.theme ?: ThemePreference.SYSTEM,
                    contrastMode = config.contrast ?: ContrastPreference.STANDARD,
                    cvdMode = config.cvd ?: CvdPreference.OFF,
                    localeTag = config.locale ?: "en-US",
                    baseCurrency = "USDC",
                    dynamicTypeOverride = config.dynamicType ?: "default",
                    fixtureMode = false,
                    disableMotion = config.disableMotion,
                    frozenMotionPhase = config.motionPhase,
                    nowUnixMs = nowMs,
                    hpmLinkSessions = emptyList(),
                    unreadSentinelCount = 0,
                    activeSagaCount = 0,
                    backendEndpointLabel = "Not connected",
                ),
            )
        }

        /**
         * Deterministic read-only demo dataset (`OperatingMode.DEMO_LOCKED`, signing permanently locked).
         */
        private fun buildDemoSnapshot(
            config: TestHarnessConfig,
            nowMs: Long,
        ): ViewModelSnapshot {
            val demoLockReason = OperatingMode.DEMO_LOCKED.lockReason!!
            val shell = ShellSlice(
                activeRoute = AppRoute.REVIEW,
                onboardingStage = OnboardingStage.DEMO_PORTFOLIO,
                operatingMode = OperatingMode.DEMO_LOCKED,
                apiBaseUrl = null,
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
                fixtureMode = true,
                disableMotion = config.disableMotion,
                frozenMotionPhase = config.motionPhase,
                nowUnixMs = nowMs,
                hpmLinkSessions = emptyList(),
                unreadSentinelCount = 1,
                activeSagaCount = 3,
                activeTier2PushCountHour = 0,
                backendEndpointLabel = "Offline Demo (signing locked)",
            )

            // Distinct synthetic addresses (zero held-out benchmark addresses per ADR-010)
            val holderAddr = "0x1111111111111111111111111111111111111111"
            val safeAddr = "0x2222222222222222222222222222222222222222"
            val routerAddr = "0x3333333333333333333333333333333333333333"
            val execId = "0x" + "8a12".repeat(16)
            val approvalDigest = "0x9c81d4e70a00000000000000000000000000000000000000000000000039b4f2"
            val planId = "0x7711223344556677889900aabbccddeeff00112233445566778899aabbccddee"
            val safeTxHash = "0x5f9c81d4e70a000000000000000000000000000000000000000000000039b4f2"
            val calldataKeccak = "0x445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233"

            val unsignedExec = VerifiedUnsignedExecution(
                executionId = execId,
                approvalDigest = approvalDigest,
                planId = planId,
                chainId = 8453L,
                holder = holderAddr,
                submitter = safeAddr,
                to = routerAddr,
                nonce = 84L,
                valueWei = "0",
                valueDisplay = "0.00 ETH",
                gasCeiling = 412_800L,
                maxFeeCeilingWei = "1200000000000000",
                calldataKeccak = calldataKeccak,
                methodLabel = "execTransaction",
                operationLabel = "DelegateCall (MultiSend)",
                safeTxHash = safeTxHash,
                eip712DomainHash = "0x47e700000000000000000000000000000000000000000000000000000000c218",
                eip712MessageHash = "0x8a1200000000000000000000000000000000000000000000000000000000d401",
                passkeyRpId = "glacier.local",
                unsignedPayloadJson = """{"type":"safe_tx_v1","chainId":8453,"safe":"$safeAddr","to":"$routerAddr","nonce":84,"value":"0","operation":1,"safeTxGas":412800,"safeTxHash":"$safeTxHash"}""",
            )

            val txPreview = UnsignedTxPreview(
                chainId = unsignedExec.chainId,
                chainLabel = "Base",
                fromDisplay = EvmFormatValidator.abbreviateHex(unsignedExec.submitter),
                toDisplay = EvmFormatValidator.abbreviateHex(unsignedExec.to),
                nonce = unsignedExec.nonce,
                valueDisplay = unsignedExec.valueDisplay,
                maxFeeDisplay = "12.00 USDC",
                gasLimit = unsignedExec.gasCeiling,
                methodLabel = unsignedExec.methodLabel,
                signingHashShort = safeTxHash,
                safeTxHash = safeTxHash,
                approvalDigestHex = approvalDigest,
                digestFingerprint6 = "39b4f2",
                isSafeBatch = true,
                unsignedJsonSnippet = unsignedExec.unsignedPayloadJson,
            )
            val defaultWalletVerification = unsignedExec.deriveWalletVerification(SigningTransportKind.WALLET_INTENT)
            val defaultCoSignerBrief = CoSignerBrief(
                safeUrl = "https://app.safe.global/transactions/tx?safe=base:0x2222...2222&id=multisig_84",
                plainSummary = "Rebalance Base Aave v3 + Aerodrome CLMM (net 42,630.50 USDC realizable; 41 bps Solo unwind).",
                safeTxHash = safeTxHash,
                domainHash = unsignedExec.eip712DomainHash!!,
                messageHash = unsignedExec.eip712MessageHash!!,
                fixedNonce = unsignedExec.nonce,
                shelfLifeUnixMs = nowMs + 86_400_000L,
            )

            val demoGate = SignGateState.MissingCertificate(demoMode = true, detail = demoLockReason)
            val demoAuth = ExportAuthorization(
                canExportUnsignedJson = false,
                canLaunchWallet = false,
                canDisplayQr = false,
                requiresCautionConfirmation = false,
                cautionConfirmed = false,
                lockReason = demoLockReason,
            )

            val review = ReviewSlice(
                strategyTitle = "Rebalance ETH Aave v3 to Base Aerodrome CLMM",
                verdictKind = VerdictKind.CLEAN,
                verdictHeadline = "Demo preview \u2014 export locked.",
                verdictSummary = "Net 42,630.50 USDC realizable after 175.50 USDC friction; 41 bps Solo unwind (Joint 27 bps).",
                signGate = demoGate,
                exportAuthorization = demoAuth,
                reviewOrigin = ReviewOrigin.Strategy("positions/rebalance.hcl", Blake3.hashHex(SAMPLE_HCL)),
                executionId = execId,
                planIdShort = EvmFormatValidator.abbreviateHex(planId),
                certificateTotalSeconds = 120L,
                certificateRemainingSeconds = 0L,
                certificateSealed = false,
                hasActiveTtl = false,
                walletVerification = defaultWalletVerification,
                soloValuation = DualValuationSummary(
                    scopeLabel = "Solo Exit",
                    markDisplay = "42,806.00 USDC",
                    realizableDisplay = "42,630.50 USDC",
                    gapBps = 41,
                    realizableRatioBps = 9959,
                    gapAmountDisplay = "175.50 USDC",
                ),
                jointValuation = DualValuationSummary(
                    scopeLabel = "Joint exit estimate (aggregate)",
                    markDisplay = "42,806.00 USDC",
                    realizableDisplay = "42,690.42 USDC",
                    gapBps = 27,
                    realizableRatioBps = 9973,
                    gapAmountDisplay = "115.58 USDC",
                    aggregateFrictionDisplay = "115.58 USDC",
                ),
                proceedsBridge = listOf(
                    ProceedsLine("gross", "Accounting Mark (Firn)", "42,806.00 USDC", null, 10_000, isDeduction = false),
                    ProceedsLine("gas", "Execution + L1 gas", "\u221212.00 USDC", "\u22123 bps", 3, isDeduction = true),
                    ProceedsLine("fees", "Protocol exit fees", "\u221263.50 USDC", "\u221215 bps", 15, isDeduction = true),
                    ProceedsLine("slippage", "Routing slippage", "\u2212100.00 USDC", "\u221223 bps", 23, isDeduction = true),
                    ProceedsLine("net", "Realizable Exit (Ice)", "42,630.50 USDC", "41 bps", 9959, isDeduction = false, isNetTotal = true),
                ),
                guardChecks = listOf(
                    GuardCheckRecord("G-01", "Holder destination strictly preserved", true, false, "recipient == 0x1111\u20261111"),
                    GuardCheckRecord("G-02", "Min realizable floor (120 bps ceiling)", true, false, "simulated friction 41 bps <= 120 bps"),
                    GuardCheckRecord("G-03", "Health factor post-exit >= 1.50", true, false, "simulated HF 2.14 (liquidation buffer +53%)"),
                    GuardCheckRecord("G-04", "ADR-025 module SHA-256 pins verified", true, false, "2/2 manifests matched"),
                ),
                unsignedTx = txPreview,
                unsignedExecution = unsignedExec,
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

            // P1-12: Explicit parentId hierarchy + look-through mark strictly separate from owned total
            val strata = StrataSlice(
                ownedTotalDisplay = "428,910.40 USDC",
                lookThroughExposureDisplay = "184,220.00 USDC",
                isPartialTotal = false,
                excludedLookThroughCount = 3,
                selectedNodeId = "pos_root_1",
                nodes = listOf(
                    StrataNode("pos_root_1", null, "Pendle PT-wstETH Pool", "Pendle v4", "Base", 0, false, "198,420.15 USDC", "199,110.00 USDC", 7400, 1700, 900, 0, true, true),
                    StrataNode("pos_lt_1", "pos_root_1", "Beefy wstETH-WETH CLM", "Beefy", "Base", 1, true, "142,100.00 USDC", "142,350.00 USDC", 8100, 1200, 700, 0, true, true),
                    StrataNode("pos_lt_2", "pos_lt_1", "Aerodrome Slipstream Pool", "Aerodrome", "Base", 2, true, "98,400.00 USDC", "98,520.00 USDC", 8600, 950, 450, 0, true, false),
                    StrataNode("pos_root_2", null, "Aave v3 wstETH / USDC", "Aave v3", "Ethereum", 0, false, "146,190.25 USDC", "146,612.10 USDC", 7800, 2200, 0, 3100, true, true),
                    StrataNode("pos_lt_3", "pos_root_2", "Lido wstETH Staking", "Lido", "Ethereum", 1, true, "42,120.00 USDC", "42,200.00 USDC", 9100, 900, 0, 0, false, false),
                    StrataNode("pos_root_3", null, "Morpho Gauntlet USDC", "Morpho Blue", "Arbitrum", 0, false, "84,300.00 USDC", "84,650.00 USDC", 8900, 1100, 0, 0, false, false),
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
                FleetPositionRow("pos_root_1", "Pendle PT-wstETH", "Pendle v4", "Base", "0x1111\u20261111", "198,420.15 USDC", 198_420_150_000L, "199,110.00 USDC", "+612.40 USDC", 35, 120, null, "hpm.status.succeeded", pinned = true),
                FleetPositionRow("pos_root_2", "Aave v3 wstETH / USDC", "Aave v3", "Ethereum", "0x1111\u20261111", "146,190.25 USDC", 146_190_250_000L, "146,612.10 USDC", "+388.10 USDC", 29, 120, 21_400, "hpm.status.succeeded"),
                FleetPositionRow("pos_root_3", "Morpho Gauntlet USDC", "Morpho Blue", "Arbitrum", "0x2222\u20262222", "84,300.00 USDC", 84_300_000_000L, "84,650.00 USDC", "+240.00 USDC", 41, 120, 18_200, "hpm.status.caution", needsAttentionReason = "Utilization 94% \u2014 wider unwind gap"),
                FleetPositionRow("pos_aero_4", "Aero CL WETH-USDC", "Aerodrome", "Base", "0x1111\u20261111", "52,840.00 USDC", 52_840_000_000L, "53,410.00 USDC", "\u2212118.20 USDC", 107, 120, null, "hpm.status.caution", needsAttentionReason = "Tick range boundary within 1.2%"),
                FleetPositionRow("pos_op_5", "Velodrome sAMM LUSD", "Velodrome", "Optimism", "0x2222\u20262222", "31,210.50 USDC", 31_210_500_000L, "31,310.00 USDC", "+42.10 USDC", 32, 120, null, "hpm.status.succeeded"),
                FleetPositionRow("pos_arb_6", "GMX v2 GM ETH-USD", "GMX v2", "Arbitrum", "0x3333\u20263333", "18,950.00 USDC", 18_950_000_000L, "19,040.00 USDC", "+76.00 USDC", 47, 120, null, "hpm.status.simulated"),
                FleetPositionRow("pos_mak_7", "Makina Timelocked Vault", "Makina", "Ethereum", "0x1111\u20261111", "Exit unavailable", 0L, "14,200.00 USDC", "0.00 USDC", 0, 120, null, "hpm.status.incomplete", needsAttentionReason = "finalizationDelay 18h remaining", exitUnavailable = true),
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

            // P1-09: Canonical 6-decimal USDC raw units + preformatted displays (zero 10,000x inflation!)
            val history = HistorySlice(
                addressDisplay = "0x1111\u20261111",
                completedAddress = holderAddr,
                queryStatus = HistoryQueryStatus.Loaded,
                isFixtureData = true,
                rangeLabel = "90D",
                backfillCompleted = 90,
                backfillTotal = 90,
                backfillEtaText = "Offline Demo Data",
                twrDisplay = "+11.42%",
                mwrDisplay = "+9.84%",
                unpricedCount = 1,
                points = listOf(
                    HistoryPoint("Sep 01", nowMs - 86_400_000L * 90, 385_000_000_000L, 383_700_000_000L, "385,000.00 USDC", "383,700.00 USDC", 34),
                    HistoryPoint("Sep 15", nowMs - 86_400_000L * 75, 392_400_000_000L, 390_900_000_000L, "392,400.00 USDC", "390,900.00 USDC", 38),
                    HistoryPoint("Oct 01", nowMs - 86_400_000L * 60, 401_100_000_000L, 399_400_000_000L, "401,100.00 USDC", "399,400.00 USDC", 42),
                    HistoryPoint("Oct 15", nowMs - 86_400_000L * 45, null, null, "Unpriced", "Unpriced", null, isUnpricedGap = true),
                    HistoryPoint("Nov 01", nowMs - 86_400_000L * 30, 414_800_000_000L, 413_100_000_000L, "414,800.00 USDC", "413,100.00 USDC", 41),
                    HistoryPoint("Nov 15", nowMs - 86_400_000L * 14, 422_900_000_000L, 421_400_000_000L, "422,900.00 USDC", "421,400.00 USDC", 35),
                    HistoryPoint("Nov 28", nowMs, 430_372_100_000L, 428_910_400_000L, "430,372.10 USDC", "428,910.40 USDC", 34),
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

            val hb = PipelineHeartbeat(lastHeartbeatUnixMs = nowMs - 12_000L)
            val sentinel = SentinelSlice(
                overallSeverity = SentinelSeverity.CRITICAL,
                summaryText = "4/4 ExEx feeds healthy \u00b7 1 unresolved threat awaiting action",
                griefingBudgetUsedBps = 18,
                griefingBudgetCapDisplay = "18 / 100 bps (24h)",
                unresolvedCount = 1,
                wakeOnHandledGuardian = false,
                pipelineHeartbeat = hb,
                heartbeatStatus = hb.evaluate(nowMs),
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
                        chainId = 8453L,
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
                        acknowledged = false,
                        resolved = false,
                    ),
                    SentinelAlert(
                        alertId = "sent_902",
                        policyId = "pol_arb_morpho",
                        positionId = "pos_root_3",
                        policyName = "arb_morpho_hf_guard",
                        chainLabel = "Arbitrum \u00b7 125ms",
                        chainId = 42161L,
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
                        resolved = true,
                    ),
                ),
            )

            val sagas = SagaSlice(
                inTransitUsdcDisplay = "49,972.00 USDC",
                awaitingWave1UsdcDisplay = "14,998.50 USDC",
                selectedSagaId = "saga_9f3a8c",
                activeSagas = listOf(
                    BridgeSaga(
                        sagaId = "saga_9f3a8c",
                        sagaIdShort = "9f3a8c",
                        routeLabel = "ETH -> Base \u00b7 USDC",
                        bridgeProtocol = "Across v3",
                        executionMode = "ParallelPreAsync",
                        phase = SagaPhase.DEST_OBSERVED_UNFINALIZED,
                        srcChainId = 1L,
                        dstChainId = 8453L,
                        confirmationsCurrent = 4,
                        confirmationsTarget = 6,
                        confirmationsChain = "Base",
                        startedAtUnixMs = nowMs - 45_000L,
                        etaSeconds = 12L,
                        expectedDeliveredDisplay = "49,972.00 USDC",
                        destBlockHashShort = "0x91e4\u2026c07d",
                        destBlockHashFull = "0x91e400000000000000000000000000000000000000000000000000000000c07d",
                    ),
                    BridgeSaga(
                        sagaId = "saga_2c7d14",
                        sagaIdShort = "2c7d14",
                        routeLabel = "OP -> Arb \u00b7 USDC",
                        bridgeProtocol = "CCTP v2 Fast",
                        executionMode = "SequentialSourceFirst",
                        phase = SagaPhase.WAVE1_RESIM_REQUIRED,
                        srcChainId = 10L,
                        dstChainId = 42161L,
                        confirmationsCurrent = 12,
                        confirmationsTarget = 12,
                        confirmationsChain = "Arbitrum",
                        startedAtUnixMs = nowMs - 180_000L,
                        etaSeconds = 0L,
                        expectedDeliveredDisplay = "15,000.00 USDC",
                        actualDeliveredDisplay = "14,998.50 USDC",
                        actualDeliveredAmountRaw = "14998500000",
                        destBlockHashShort = "0x3c11\u2026a901",
                        destBlockHashFull = "0x3c1100000000000000000000000000000000000000000000000000000000a901",
                        wave1ResimVerified = false,
                    ),
                    BridgeSaga(
                        sagaId = "saga_op_7d01",
                        sagaIdShort = "op7d01",
                        routeLabel = "Base -> ETH \u00b7 USDC (Canonical)",
                        bridgeProtocol = "OP Stack Portal v2",
                        executionMode = "3-Signature Withdrawal",
                        phase = SagaPhase.DEST_OBSERVED_UNFINALIZED,
                        srcChainId = 8453L,
                        dstChainId = 1L,
                        confirmationsCurrent = 1,
                        confirmationsTarget = 3,
                        confirmationsChain = "Ethereum L1",
                        startedAtUnixMs = nowMs - 29_000_000L,
                        etaSeconds = 518_400L,
                        expectedDeliveredDisplay = "25,000.00 USDC",
                        opStackPhase = OpStackWithdrawalPhase.PROVE,
                        opStackProvenAtUnixMs = nowMs - 86_400_000L,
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
                        srcChainId = 1L,
                        dstChainId = 42161L,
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
                    activeIntent = null,
                    journalHistory = emptyList(),
                    planId = EvmFormatValidator.abbreviateHex(planId),
                    approvalDigest = approvalDigest,
                    walletVerification = defaultWalletVerification,
                    coSignerBrief = defaultCoSignerBrief,
                    signerChips = listOf(
                        SignerSignatureChip(
                            label = "Treasury Key A",
                            signerShort = "0x1111\u20261111",
                            signedAtUnixMs = nowMs - 120_000L,
                        ),
                    ),
                    canRetry = true,
                    canReplace = false,
                    canDismiss = true,
                    journalCommitted = false,
                ),
                shell = shell,
            )
        }
    }
}
