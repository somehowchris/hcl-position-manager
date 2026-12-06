package dev.hpm.glacier

import dev.hpm.glacier.bridge.AppCommand
import dev.hpm.glacier.bridge.AtomicFileSigningIntentStore
import dev.hpm.glacier.bridge.ExternalWalletKind
import dev.hpm.glacier.bridge.FixtureHpmCoreClient
import dev.hpm.glacier.bridge.HeartbeatSilenceStage
import dev.hpm.glacier.bridge.HeartbeatStatus
import dev.hpm.glacier.bridge.HpmCoreRepository
import dev.hpm.glacier.bridge.HpmLinkEnvelopeAuth
import dev.hpm.glacier.bridge.HpmLinkVerifyResult
import dev.hpm.glacier.bridge.LiveActivityHorizon
import dev.hpm.glacier.bridge.NonceObservation
import dev.hpm.glacier.bridge.OnboardingStage
import dev.hpm.glacier.bridge.OpStackWithdrawalPhase
import dev.hpm.glacier.bridge.PipelineHeartbeat
import dev.hpm.glacier.bridge.SagaHorizonClassifier
import dev.hpm.glacier.bridge.SagaPhase
import dev.hpm.glacier.bridge.SigningIntentStatus
import dev.hpm.glacier.bridge.SigningReconciler
import dev.hpm.glacier.bridge.SigningTransportKind
import dev.hpm.glacier.bridge.TestHarnessConfig
import dev.hpm.glacier.design.LogExitGapScale
import dev.hpm.glacier.design.StillWaterListState
import dev.hpm.glacier.widgets.GlacierWidgetSnapshot
import dev.hpm.glacier.widgets.WidgetSnapshotStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets

/**
 * Unit tests verifying:
 * - `NAT-004` zero double-broadcast signing journal persistence across simulated process death.
 * - `NAT-006` cross-chain saga destination reorg rollback & mandatory Wave-1 re-simulation gate.
 * - `NAT-009` `HPM-LINK/1` envelope verification failing closed with `E8100` on 1-byte tamper.
 * - `NAT-003` coarse `SliceRevisions` isolation across independent commands.
 */
class SigningReconciliationTest {

    @Test
    fun durableIntentSurvivesSimulatedProcessDeathAndPreventsDoubleBroadcast() {
        val tempFile = File.createTempFile("hpm_journal_test_", ".json")
        tempFile.delete()
        try {
            val store1 = AtomicFileSigningIntentStore(tempFile)
            val repo1 = HpmCoreRepository(
                client = FixtureHpmCoreClient(TestHarnessConfig(), store1),
                journalStore = store1,
            )

            // 1. Write-ahead journal commit before external wallet launch
            repo1.dispatchImmediate(
                AppCommand.InitiateSigningHandoff(
                    wallet = ExternalWalletKind.RABBY,
                    transport = SigningTransportKind.WALLET_CONNECT_V2,
                ),
            )
            val created = repo1.handoff.value.activeIntent
            assertNotNull(created)
            assertEquals(SigningIntentStatus.HANDED_OFF_TO_EXTERNAL_WALLET, created!!.status)

            // 2. Second launch attempt BEFORE reconciliation MUST be refused (zero double-broadcast!)
            val revBefore = repo1.snapshot.value.revision
            repo1.dispatchImmediate(
                AppCommand.InitiateSigningHandoff(
                    wallet = ExternalWalletKind.METAMASK,
                    transport = SigningTransportKind.WALLET_INTENT,
                ),
            )
            assertEquals(revBefore, repo1.snapshot.value.revision)
            assertEquals(created.intentId, repo1.handoff.value.activeIntent!!.intentId)

            // 3. Simulate Android OOM process kill & fresh cold restart reading same journal file
            val store2 = AtomicFileSigningIntentStore(tempFile)
            val repo2 = HpmCoreRepository(
                client = FixtureHpmCoreClient(TestHarnessConfig(), store2),
                journalStore = store2,
            )
            val restored = repo2.handoff.value.activeIntent
            assertNotNull(restored)
            assertEquals(created.intentId, restored!!.intentId)

            // 4. Case A: Wallet actually broadcast before user killed app -> attaches cleanly without retry!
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
        } finally {
            tempFile.delete()
        }
    }

    @Test
    fun walletRejectionWithUnusedNonceAllowsCleanRetryAndConflictingNonceAborts() {
        val repo = HpmCoreRepository(FixtureHpmCoreClient())
        repo.dispatchImmediate(
            AppCommand.InitiateSigningHandoff(
                wallet = ExternalWalletKind.SAFE_MOBILE,
                transport = SigningTransportKind.WALLET_INTENT,
            ),
        )
        val intent = repo.handoff.value.activeIntent!!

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
    fun sagaReorgRollsBackToSourceConfirmedAndWave1RequiresFreshResim() {
        val repo = HpmCoreRepository(FixtureHpmCoreClient())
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
        val repo = HpmCoreRepository(FixtureHpmCoreClient())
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
        val repo = HpmCoreRepository(FixtureHpmCoreClient())
        repo.dispatchImmediate(
            AppCommand.InitiateSigningHandoff(
                wallet = ExternalWalletKind.SAFE_MOBILE,
                transport = SigningTransportKind.WALLET_INTENT,
            ),
        )
        val intent = repo.handoff.value.activeIntent!!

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

        val repo = HpmCoreRepository(FixtureHpmCoreClient())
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
    fun logExitGapRulerStillWaterOnboardingAndWidgetAutoRehide() {
        val client = FixtureHpmCoreClient()
        val landmarks = listOf(1 to 0, 10 to 2_500, 100 to 5_000, 1_000 to 7_500, 10_000 to 10_000)
        for ((bps, expected) in landmarks) {
            assertEquals(expected, LogExitGapScale.positionBps(bps))
            assertEquals(expected, client.logExitGapPositionBps(bps))
        }
        assertEquals(LogExitGapScale.positionBps(34), client.logExitGapPositionBps(34))
        assertEquals(LogExitGapScale.positionBps(250), client.logExitGapPositionBps(250))

        // Still Water freezes order while preserving fresh values & counting moves
        val sw = StillWaterListState()
        sw.beginInteraction(listOf("a", "b", "c"))
        val displayed = sw.resolveDisplayedRows(listOf("b" to 2, "a" to 1, "c" to 3)) { it.first }
        assertEquals(listOf("a", "b", "c"), displayed.map { it.first })
        assertEquals(1, sw.pendingMoveCount)
        sw.settleNow(listOf("b", "a", "c"))
        assertEquals(0, sw.pendingMoveCount)

        // Onboarding starts cleanly in Welcome when fixtureMode=false (never offline wall)
        val firstRun = FixtureHpmCoreClient(TestHarnessConfig(fixtureMode = false))
        assertEquals(OnboardingStage.WELCOME, firstRun.snapshot().shell.onboardingStage)

        // GlacierNavWidget 2-minute auto-rehide privacy metadata
        val t0 = 1_795_876_200_000L
        val rehideAt = WidgetSnapshotStore.computeAutoRehideDeadlineMs(t0, isRedacted = false)!!
        assertEquals(t0 + 120_000L, rehideAt)
        val snap = GlacierWidgetSnapshot(privacyRedacted = false, privacyAutoRehideAtUnixMs = rehideAt)
        assertFalse(snap.isEffectivelyRedacted(t0 + 119_999L))
        assertTrue(snap.isEffectivelyRedacted(t0 + 120_000L))
    }
}
