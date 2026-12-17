package dev.hpm.glacier

import dev.hpm.glacier.bridge.AppCommand
import dev.hpm.glacier.bridge.AppEffect
import dev.hpm.glacier.bridge.AppRoute
import dev.hpm.glacier.bridge.AtomicFileSigningIntentStore
import dev.hpm.glacier.bridge.ExternalWalletKind
import dev.hpm.glacier.bridge.FixtureHpmCoreClient
import dev.hpm.glacier.bridge.GuardCheckRecord
import dev.hpm.glacier.bridge.HeartbeatSilenceStage
import dev.hpm.glacier.bridge.HeartbeatStatus
import dev.hpm.glacier.bridge.HpmCoreRepository
import dev.hpm.glacier.bridge.HpmLinkEnvelopeAuth
import dev.hpm.glacier.bridge.HpmLinkVerifyResult
import dev.hpm.glacier.bridge.InMemorySigningIntentStore
import dev.hpm.glacier.bridge.LiveActivityHorizon
import dev.hpm.glacier.bridge.NonceObservation
import dev.hpm.glacier.bridge.OnboardingStage
import dev.hpm.glacier.bridge.OpStackWithdrawalPhase
import dev.hpm.glacier.bridge.OperatingMode
import dev.hpm.glacier.bridge.PipelineHeartbeat
import dev.hpm.glacier.bridge.ReviewOrigin
import dev.hpm.glacier.bridge.SagaHorizonClassifier
import dev.hpm.glacier.bridge.SagaPhase
import dev.hpm.glacier.bridge.SigningIntentJournalStore
import dev.hpm.glacier.bridge.SigningIntentStatus
import dev.hpm.glacier.bridge.SigningJournalCorruptionException
import dev.hpm.glacier.bridge.SigningReconciler
import dev.hpm.glacier.bridge.SigningTransportKind
import dev.hpm.glacier.bridge.SimulationCertificateInput
import dev.hpm.glacier.bridge.SimulationResultInput
import dev.hpm.glacier.bridge.StrataNode
import dev.hpm.glacier.bridge.TestHarnessConfig
import dev.hpm.glacier.bridge.VerifiedUnsignedExecution
import dev.hpm.glacier.design.LogExitGapScale
import dev.hpm.glacier.design.StillWaterListState
import dev.hpm.glacier.ui.screens.filterVisibleStrataNodes
import dev.hpm.glacier.widgets.GlacierWidgetSnapshot
import dev.hpm.glacier.widgets.WidgetSnapshotStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets

/**
 * Unit tests verifying:
 * - `P0-01`: Default startup boots fail-closed in `OFFLINE_UNCONFIGURED`; `DEMO_LOCKED` permanently locks signing.
 * - `P0-05` / `NAT-004`: Two-phase write-ahead journal persistence (`PREPARED -> PersistSigningIntent ->
 *   SigningIntentPersisted -> HANDED_OFF`), corruption fail-closed exception, and process-death recovery.
 * - `P0-07`: Incident-bound Sentinel exit & Saga Wave-1 Review Desk origin binding.
 * - `NAT-006`: Cross-chain saga destination reorg rollback & mandatory Wave-1 re-simulation gate.
 * - `NAT-009`: `HPM-LINK/1` envelope verification failing closed with `E8100` on 1-byte tamper.
 * - `P1-12` & `P2-14`: Strata collapsed descendant filtering & unconnected masked widget defaults.
 */
class SigningReconciliationTest {

    private val baseNowMs = TestHarnessConfig.DEFAULT_FIXTURE_CLOCK_MS

    private fun createLiveSignedRepo(
        store: SigningIntentJournalStore = InMemorySigningIntentStore(),
    ): HpmCoreRepository {
        val cfg = TestHarnessConfig(fixtureMode = false, frozenClockMs = baseNowMs)
        val repo = HpmCoreRepository(
            client = FixtureHpmCoreClient(cfg, store),
            journalStore = store,
        )
        repo.dispatchImmediate(AppCommand.ConnectLiveBackend("http://127.0.0.1:8787"))
        val execId = "0x" + "8a12".repeat(16)
        val digest = "0x" + "9c81d4e70a39b4f2".repeat(4)
        val calldata = "0x" + "cc44".repeat(16)
        val safeHash = "0x" + "5f9c".repeat(16)
        val unsigned = VerifiedUnsignedExecution(
            executionId = execId,
            approvalDigest = digest,
            planId = digest,
            chainId = 8453L,
            holder = "0x1111111111111111111111111111111111111111",
            submitter = "0x2222222222222222222222222222222222222222",
            to = "0x3333333333333333333333333333333333333333",
            nonce = 42L,
            valueWei = "0",
            valueDisplay = "0.00 ETH",
            methodLabel = "execTransaction",
            operationLabel = "Call",
            calldataKeccak = calldata,
            maxFeeCeilingWei = "1000000000000000",
            gasCeiling = 250_000L,
            safeTxHash = safeHash,
            unsignedPayloadJson = """{"chainId":8453,"to":"0x3333333333333333333333333333333333333333","nonce":42,"data":"0x"}""",
        )
        val simResult = SimulationResultInput(
            requestSeq = 1L,
            certificate = SimulationCertificateInput(
                executionId = execId,
                approvalDigest = digest,
                expiresAtUnixMs = baseNowMs + 120_000L,
                chainId = 8453L,
                blockNumber = 54_218_400L,
                blockHash = "0x" + "8f4c".repeat(16),
                blockObservedAtUnixMs = baseNowMs - 4_000L,
                guardVerified = true,
                unsignedExecution = unsigned,
            ),
            guardChecks = listOf(
                GuardCheckRecord(
                    code = "enforced_verified",
                    label = "HpmPostConditionGuardV2",
                    passed = true,
                    blocksApproval = false,
                    detail = "All bounds verified",
                ),
            ),
            firnMarkRaw = 42_806_000_000L,
            iceRealizableRaw = 42_630_500_000L,
            jointRealizableRaw = 42_690_400_000L,
            gapBps = 41,
        )
        repo.dispatchImmediate(AppCommand.SimulationCompleted(simResult))
        return repo
    }

    @Test
    fun defaultBootIsOfflineUnconfiguredAndDemoPermanentlyLocksSigning() {
        val coldRepo = HpmCoreRepository(FixtureHpmCoreClient(TestHarnessConfig(fixtureMode = false)))
        assertEquals(OperatingMode.OFFLINE_UNCONFIGURED, coldRepo.shell.value.operatingMode)
        assertEquals(OnboardingStage.WELCOME, coldRepo.shell.value.onboardingStage)
        assertFalse(coldRepo.review.value.exportAuthorization.canLaunchWallet)
        assertFalse(coldRepo.review.value.exportAuthorization.canExportUnsignedJson)
        assertFalse(coldRepo.review.value.exportAuthorization.canDisplayQr)

        // Entering demo mode locks signing permanently (zero allowInteractiveDemoSigning bypass!)
        coldRepo.dispatchImmediate(AppCommand.EnterDemoMode)
        assertEquals(OperatingMode.DEMO_LOCKED, coldRepo.shell.value.operatingMode)
        assertFalse(coldRepo.review.value.exportAuthorization.canLaunchWallet)
        assertFalse(coldRepo.review.value.exportAuthorization.canExportUnsignedJson)
        assertFalse(coldRepo.review.value.exportAuthorization.canDisplayQr)

        val res = coldRepo.dispatchImmediate(
            AppCommand.InitiateSigningHandoff(ExternalWalletKind.SAFE_MOBILE, SigningTransportKind.WALLET_INTENT),
        )
        assertTrue(res.effects.none { it is AppEffect.LaunchExternalWallet })
        assertTrue(coldRepo.handoff.value.activeIntent == null)
    }

    @Test
    fun durableIntentSurvivesSimulatedProcessDeathAndPreventsDoubleBroadcast() {
        val tempFile = File.createTempFile("hpm_journal_test_", ".json")
        tempFile.delete()
        try {
            val store1 = AtomicFileSigningIntentStore(tempFile)
            val repo1 = createLiveSignedRepo(store1)

            // 1. Phase 1: InitiateSigningHandoff emits PersistSigningIntent with PREPARED (no wallet launch yet!)
            val phase1 = repo1.dispatchImmediate(
                AppCommand.InitiateSigningHandoff(
                    wallet = ExternalWalletKind.RABBY,
                    transport = SigningTransportKind.WALLET_CONNECT_V2,
                ),
            )
            val persistEffect = phase1.effects.filterIsInstance<AppEffect.PersistSigningIntent>().firstOrNull()
            assertNotNull("Phase 1 MUST emit PersistSigningIntent before launching wallet", persistEffect)
            assertTrue("Phase 1 MUST NOT launch wallet before fsync commit", phase1.effects.none { it is AppEffect.LaunchExternalWallet })
            val prepared = repo1.handoff.value.activeIntent!!
            assertEquals(SigningIntentStatus.PREPARED, prepared.status)
            assertFalse(repo1.handoff.value.journalCommitted)

            // 2. Phase 2: Atomic fsync persistence -> SigningIntentPersisted -> HANDED_OFF + LaunchExternalWallet
            store1.saveIntent(persistEffect!!.intent)
            val phase2 = repo1.dispatchImmediate(AppCommand.SigningIntentPersisted(prepared.intentId))
            assertTrue(phase2.effects.any { it is AppEffect.LaunchExternalWallet })
            val created = repo1.handoff.value.activeIntent!!
            assertEquals(SigningIntentStatus.HANDED_OFF_TO_EXTERNAL_WALLET, created.status)
            assertTrue(repo1.handoff.value.journalCommitted)
            // Persist updated HANDED_OFF state as coordinator does
            phase2.effects.filterIsInstance<AppEffect.PersistSigningIntent>().forEach { store1.saveIntent(it.intent) }

            // 3. Second launch attempt BEFORE reconciliation MUST be refused (zero double-broadcast!)
            val secondAttempt = repo1.dispatchImmediate(
                AppCommand.InitiateSigningHandoff(
                    wallet = ExternalWalletKind.METAMASK,
                    transport = SigningTransportKind.WALLET_INTENT,
                ),
            )
            assertTrue(secondAttempt.effects.none { it is AppEffect.LaunchExternalWallet })
            assertEquals(created.intentId, repo1.handoff.value.activeIntent!!.intentId)

            // 4. Simulate Android OOM process kill & fresh cold restart reading same journal file
            val store2 = AtomicFileSigningIntentStore(tempFile)
            val repo2 = HpmCoreRepository(
                client = FixtureHpmCoreClient(TestHarnessConfig(fixtureMode = false, frozenClockMs = baseNowMs), store2),
                journalStore = store2,
            )
            repo2.restorePendingIntentsFromJournal()
            val restored = repo2.handoff.value.activeIntent
            assertNotNull(restored)
            assertEquals(created.intentId, restored!!.intentId)

            // 5. Case A: Wallet actually broadcast before user killed app -> attaches cleanly without retry!
            repo2.dispatchImmediate(
                AppCommand.ReconcileSigningIntent(
                    intentId = restored.intentId,
                    observation = NonceObservation(
                        pendingNonceOnChain = restored.nonce + 1L,
                        matchingTxHashFound = "0x92a4\u202639b4f2",
                        nowUnixMs = restored.expiresAtUnixMs - 10_000L,
                    ),
                ),
            )
            val confirmed = repo2.handoff.value.activeIntent!!
            assertEquals(SigningIntentStatus.BROADCAST_CONFIRMED, confirmed.status)
            assertFalse(SigningReconciler.canSafelyRetry(confirmed))

            // 6. Corrupt journal file MUST fail closed with SigningJournalCorruptionException
            tempFile.writeText("{corrupt_json", StandardCharsets.UTF_8)
            try {
                AtomicFileSigningIntentStore(tempFile).loadAll()
                fail("Expected SigningJournalCorruptionException on corrupted journal")
            } catch (_: SigningJournalCorruptionException) {
                // Expected fail-closed behavior
            }
        } finally {
            tempFile.delete()
        }
    }

    @Test
    fun signingIntentPersistFailedAbortsHandoffWithoutLaunchingWallet() {
        val repo = createLiveSignedRepo()
        val phase1 = repo.dispatchImmediate(
            AppCommand.InitiateSigningHandoff(ExternalWalletKind.SAFE_MOBILE, SigningTransportKind.WALLET_INTENT),
        )
        val intentId = repo.handoff.value.activeIntent!!.intentId
        assertTrue(phase1.effects.any { it is AppEffect.PersistSigningIntent })

        val failed = repo.dispatchImmediate(AppCommand.SigningIntentPersistFailed(intentId, "ENOSPC: disk full"))
        assertTrue(failed.effects.none { it is AppEffect.LaunchExternalWallet })
        assertTrue(repo.handoff.value.activeIntent == null)
        assertFalse(repo.handoff.value.journalCommitted)
    }

    @Test
    fun walletRejectionWithUnusedNonceAllowsCleanRetryAndConflictingNonceAborts() {
        val repo = createLiveSignedRepo()
        repo.dispatchImmediate(
            AppCommand.InitiateSigningHandoff(
                wallet = ExternalWalletKind.SAFE_MOBILE,
                transport = SigningTransportKind.WALLET_INTENT,
            ),
        )
        val intent = repo.handoff.value.activeIntent!!
        repo.dispatchImmediate(AppCommand.SigningIntentPersisted(intent.intentId))

        val unused = SigningReconciler.reconcileNonceObservation(
            intent,
            NonceObservation(
                pendingNonceOnChain = intent.nonce,
                nowUnixMs = intent.expiresAtUnixMs - 5_000L,
                walletExplicitlyRejected = true,
            ),
        )
        assertEquals(SigningIntentStatus.ABANDONED_SAFE_TO_RETRY, unused.status)
        assertTrue(SigningReconciler.canSafelyRetry(unused))

        val conflict = SigningReconciler.reconcileNonceObservation(
            intent,
            NonceObservation(
                pendingNonceOnChain = intent.nonce + 1L,
                conflictingTxHashAtNonce = "0xdead\u2026beef",
                nowUnixMs = intent.expiresAtUnixMs - 5_000L,
            ),
        )
        assertEquals(SigningIntentStatus.NONCE_CONSUMED_MISMATCH, conflict.status)
        assertFalse(SigningReconciler.canSafelyRetry(conflict))

        val expired = SigningReconciler.reconcileNonceObservation(
            intent,
            NonceObservation(
                pendingNonceOnChain = intent.nonce,
                nowUnixMs = intent.expiresAtUnixMs + 1_000L,
            ),
        )
        assertEquals(SigningIntentStatus.EXPIRED, expired.status)
        assertFalse(SigningReconciler.canSafelyRetry(expired))
    }

    @Test
    fun hpmLinkEnvelopeRejectsSingleByteTamperWithE8100() {
        val key = "hpm-link-test-session-key-32byte".toByteArray(StandardCharsets.UTF_8)
        val digest = "0x9c81d4e70a39b4f2"
        val payload = """{"execution_id":"exec_8a12","approval_digest":"$digest"}"""
        val sealed = HpmLinkEnvelopeAuth.seal(key, payload)

        val ok = HpmLinkEnvelopeAuth.verify(key, sealed, digest)
        assertTrue(ok is HpmLinkVerifyResult.Verified)
        assertEquals("39b4f2", (ok as HpmLinkVerifyResult.Verified).digestFingerprint6)

        val tampered = sealed.copyOf().also {
            it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0x01).toByte()
        }
        val rejected = HpmLinkEnvelopeAuth.verify(key, tampered, digest)
        assertTrue(rejected is HpmLinkVerifyResult.Rejected)
        assertEquals("E8100", (rejected as HpmLinkVerifyResult.Rejected).errorCode)

        val wrongDigest = HpmLinkEnvelopeAuth.verify(key, sealed, "0xdeadbeef0011")
        assertTrue(wrongDigest is HpmLinkVerifyResult.Rejected)
        assertEquals("E8100", (wrongDigest as HpmLinkVerifyResult.Rejected).errorCode)

        val sas1 = HpmLinkEnvelopeAuth.deriveSas6("handshake-hash".toByteArray(StandardCharsets.UTF_8))
        val sas2 = HpmLinkEnvelopeAuth.deriveSas6("handshake-hash".toByteArray(StandardCharsets.UTF_8))
        assertEquals(6, sas1.length)
        assertEquals(sas1, sas2)
    }

    @Test
    fun incidentBoundSentinelExitAndSagaWave1BindReviewOrigin() {
        val repo = HpmCoreRepository(FixtureHpmCoreClient(TestHarnessConfig(fixtureMode = true, frozenClockMs = baseNowMs)))
        val alertId = repo.sentinel.value.alerts.first().alertId
        repo.dispatchImmediate(AppCommand.PrepareSentinelExit(alertId))
        assertEquals(AppRoute.REVIEW, repo.shell.value.activeRoute)
        val sentinelOrigin = repo.review.value.reviewOrigin
        assertTrue(sentinelOrigin is ReviewOrigin.SentinelExit)
        assertEquals(alertId, (sentinelOrigin as ReviewOrigin.SentinelExit).eventId)

        val sagaId = repo.sagas.value.activeSagas.first().sagaId
        repo.dispatchImmediate(AppCommand.PrepareSagaWave1Review(sagaId))
        assertEquals(AppRoute.REVIEW, repo.shell.value.activeRoute)
        val sagaOrigin = repo.review.value.reviewOrigin
        assertTrue(sagaOrigin is ReviewOrigin.SagaWave1)
        assertEquals(sagaId, (sagaOrigin as ReviewOrigin.SagaWave1).sagaId)
    }

    @Test
    fun sagaReorgRollsBackToSourceConfirmedAndWave1RequiresFreshResim() {
        val repo = HpmCoreRepository(FixtureHpmCoreClient(TestHarnessConfig(fixtureMode = true, frozenClockMs = baseNowMs)))
        val saga1 = "saga_9f3a8c" // Starts at DEST_OBSERVED_UNFINALIZED
        repo.dispatchImmediate(AppCommand.SimulateSagaReorg(saga1))
        val rolledBack = repo.sagas.value.activeSagas.first { it.sagaId == saga1 }
        assertEquals(SagaPhase.SOURCE_CONFIRMED, rolledBack.phase)
        assertEquals(1, rolledBack.reorgCount)
        assertNotNull(rolledBack.reorgNotice)

        val saga2 = "saga_2c7d14" // Starts at WAVE1_RESIM_REQUIRED with wave1ResimVerified=false
        repo.dispatchImmediate(AppCommand.AdvanceSagaDemo(saga2))
        assertEquals(
            SagaPhase.WAVE1_RESIM_REQUIRED,
            repo.sagas.value.activeSagas.first { it.sagaId == saga2 }.phase,
        )
        repo.dispatchImmediate(AppCommand.ResimulateSagaWave1(saga2))
        repo.dispatchImmediate(AppCommand.AdvanceSagaDemo(saga2))
        assertEquals(
            SagaPhase.WAVE1_APPROVED,
            repo.sagas.value.activeSagas.first { it.sagaId == saga2 }.phase,
        )
    }

    @Test
    fun sliceRevisionsIsolateIndependentCommands() {
        val repo = HpmCoreRepository(FixtureHpmCoreClient(TestHarnessConfig(fixtureMode = true, frozenClockMs = baseNowMs)))
        val r0 = repo.snapshot.value.sliceRevs
        repo.dispatchImmediate(AppCommand.SelectRailStep("s4"))
        val r1 = repo.snapshot.value.sliceRevs
        assertEquals(r0.railMapRev + 1L, r1.railMapRev)
        assertEquals(r0.reviewRev, r1.reviewRev)
        assertEquals(r0.fleetRev, r1.fleetRev)
        assertEquals(r0.sentinelRev, r1.sentinelRev)
    }

    @Test
    fun multisigCollectingSignaturesAmbiguousStatesAndSameNonceReplacement() {
        val repo = createLiveSignedRepo()
        repo.dispatchImmediate(
            AppCommand.InitiateSigningHandoff(
                wallet = ExternalWalletKind.SAFE_MOBILE,
                transport = SigningTransportKind.WALLET_INTENT,
            ),
        )
        val intent = repo.handoff.value.activeIntent!!
        repo.dispatchImmediate(AppCommand.SigningIntentPersisted(intent.intentId))

        // Plain-English ambiguous state: "Can't tell yet"
        val unknown = SigningReconciler.reconcileNonceObservation(
            intent,
            NonceObservation(pendingNonceOnChain = intent.nonce, nowUnixMs = intent.expiresAtUnixMs - 10_000L, rpcUnavailablePending = true),
        )
        assertEquals(SigningIntentStatus.OUTCOME_UNKNOWN_PENDING_RPC, unknown.status)
        assertEquals("Can't tell yet", unknown.status.label)
        assertFalse(SigningReconciler.canSafelyRetry(unknown))

        // Plain-English ambiguous state: "Stuck in mempool" (allows same-nonce replacement)
        val stuck = SigningReconciler.reconcileNonceObservation(
            intent,
            NonceObservation(pendingNonceOnChain = intent.nonce, nowUnixMs = intent.expiresAtUnixMs - 10_000L, stuckInMempool = true, stuckStillSafe = true),
        )
        assertEquals(SigningIntentStatus.BROADCAST_STUCK_IN_MEMPOOL, stuck.status)
        assertTrue(SigningReconciler.canReplaceAtSameNonce(stuck))

        // Multi-sig 1 of 2 CollectingSignatures -> same-nonce replacement
        repo.dispatchImmediate(AppCommand.RecordMultisigProgress(intent.intentId, 1, 2, "Key A", "0x7c4e\u2026b4f2"))
        val collecting = repo.handoff.value.activeIntent!!
        assertEquals(SigningIntentStatus.COLLECTING_SIGNATURES, collecting.status)
        assertEquals(1, collecting.signedCount)
        assertEquals(2, collecting.signatureThreshold)

        repo.dispatchImmediate(AppCommand.ReplaceAtSameNonce(intent.intentId))
        assertEquals(SigningIntentStatus.SUPERSEDED_AT_NONCE, repo.handoff.value.activeIntent!!.status)
    }

    @Test
    fun longHorizonParkingOpStackThreeStepAndHeartbeatSilence() {
        val t0 = 1_795_876_200_000L
        assertTrue(SagaHorizonClassifier.classify(t0, t0 + 60_000L, 120L) is LiveActivityHorizon.ActiveIsland)
        assertTrue(SagaHorizonClassifier.classify(t0, t0 + 1_000L, 28_000L) is LiveActivityHorizon.ParkBeforeCutoff)
        assertTrue(SagaHorizonClassifier.classify(t0, t0 + 1_000L, 172_800L) is LiveActivityHorizon.MultiDayWidget)

        val repo = HpmCoreRepository(FixtureHpmCoreClient(TestHarnessConfig(fixtureMode = true, frozenClockMs = t0)))
        val opId = "saga_op_7d01"
        repo.dispatchImmediate(AppCommand.TransitionOpStackPhase(opId, OpStackWithdrawalPhase.PROOF_INVALIDATED))
        val invalidated = repo.sagas.value.activeSagas.first { it.sagaId == opId }
        assertEquals(OpStackWithdrawalPhase.PROOF_INVALIDATED, invalidated.opStackPhase)
        assertNotNull(invalidated.reorgNotice)
        repo.dispatchImmediate(AppCommand.TransitionOpStackPhase(opId, OpStackWithdrawalPhase.PROVE))
        repo.dispatchImmediate(AppCommand.TransitionOpStackPhase(opId, OpStackWithdrawalPhase.FINALIZE))
        assertEquals(OpStackWithdrawalPhase.FINALIZE, repo.sagas.value.activeSagas.first { it.sagaId == opId }.opStackPhase)

        // Alert-pipeline heartbeat: "Not being watched" at 10m (600s) and 24h (86_400s)
        val hb = PipelineHeartbeat(lastHeartbeatUnixMs = t0)
        assertTrue(hb.evaluate(t0 + 599_000L) is HeartbeatStatus.Healthy)
        val emit10m = hb.evaluate(t0 + 600_000L) as HeartbeatStatus.EmitAlert
        assertEquals("Not being watched", emit10m.label)
        assertEquals(HeartbeatSilenceStage.TEN_MINUTES, emit10m.stage)
        val dedup10m = hb.copy(warned10mAtMs = t0 + 600_000L).evaluate(t0 + 900_000L)
        assertTrue(dedup10m is HeartbeatStatus.SilentUnwatched)
        val emit24h = hb.copy(warned10mAtMs = t0 + 600_000L).evaluate(t0 + 86_400_000L) as HeartbeatStatus.EmitAlert
        assertEquals(HeartbeatSilenceStage.TWENTY_FOUR_HOURS, emit24h.stage)
    }

    @Test
    fun strataCollapseFilterLogRulerStillWaterAndWidgetAutoRehide() {
        val client = FixtureHpmCoreClient(TestHarnessConfig(fixtureMode = true, frozenClockMs = baseNowMs))
        val landmarks = listOf(1 to 0, 10 to 2_500, 100 to 5_000, 1_000 to 7_500, 10_000 to 10_000)
        for ((bps, expected) in landmarks) {
            assertEquals(expected, LogExitGapScale.positionBps(bps))
            assertEquals(expected, client.logExitGapPositionBps(bps))
        }
        assertEquals(LogExitGapScale.positionBps(34), client.logExitGapPositionBps(34))
        assertEquals(LogExitGapScale.positionBps(250), client.logExitGapPositionBps(250))

        // P1-12: Collapsing parent hides descendants cleanly
        val parent = StrataNode(
            positionId = "p1",
            parentId = null,
            label = "Vault",
            protocol = "Morpho",
            chainLabel = "Base",
            depth = 0,
            isLookThroughOnly = false,
            realizableDisplay = "99 USDC",
            markDisplay = "100 USDC",
            principalBps = 10_000,
            yieldBps = 0,
            incentivesBps = 0,
            debtBps = 0,
            expanded = false,
            hasChildren = true,
        )
        val child = StrataNode(
            positionId = "c1",
            parentId = "p1",
            label = "Pool",
            protocol = "Aave",
            chainLabel = "Base",
            depth = 1,
            isLookThroughOnly = true,
            realizableDisplay = "99 USDC",
            markDisplay = "100 USDC",
            principalBps = 10_000,
            yieldBps = 0,
            incentivesBps = 0,
            debtBps = 0,
            expanded = false,
            hasChildren = false,
        )
        assertEquals(listOf("p1"), filterVisibleStrataNodes(listOf(parent, child)).map { it.positionId })
        assertEquals(listOf("p1", "c1"), filterVisibleStrataNodes(listOf(parent.copy(expanded = true), child)).map { it.positionId })

        // Still Water freezes order while preserving fresh values & counting moves
        val sw = StillWaterListState()
        sw.beginInteraction(listOf("a", "b", "c"))
        val displayed = sw.resolveDisplayedRows(listOf("b" to 2, "a" to 1, "c" to 3)) { it.first }
        assertEquals(listOf("a", "b", "c"), displayed.map { it.first })
        assertEquals(1, sw.pendingMoveCount)
        sw.settleNow(listOf("b", "a", "c"))
        assertEquals(0, sw.pendingMoveCount)

        // P2-14: Default widget snapshot is empty, masked, unconnected (zero fabricated NAV!)
        val defaultWidget = GlacierWidgetSnapshot()
        assertFalse(defaultWidget.isConnected)
        assertTrue(defaultWidget.privacyRedacted)
        assertEquals("\u2014", defaultWidget.netRealizableDisplay)
        assertEquals("Not connected", defaultWidget.honestFreshnessLabel(baseNowMs))

        // GlacierNavWidget 2-minute auto-rehide privacy metadata
        val t0 = 1_795_876_200_000L
        val rehideAt = WidgetSnapshotStore.computeAutoRehideDeadlineMs(t0, isRedacted = false)!!
        assertEquals(t0 + 120_000L, rehideAt)
        val snap = GlacierWidgetSnapshot(
            isConnected = true,
            privacyRedacted = false,
            globalPrivacyEnforced = false,
            privacyAutoRehideAtUnixMs = rehideAt,
        )
        assertFalse(snap.isEffectivelyRedacted(t0 + 119_999L))
        assertTrue(snap.isEffectivelyRedacted(t0 + 120_000L))
    }
}
