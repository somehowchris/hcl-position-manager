package dev.hpm.glacier.notifications

import androidx.core.app.NotificationManagerCompat
import dev.hpm.glacier.bridge.BridgeSaga
import dev.hpm.glacier.bridge.ExternalWalletKind
import dev.hpm.glacier.bridge.SagaPhase
import dev.hpm.glacier.bridge.SentinelAlert
import dev.hpm.glacier.bridge.SentinelSeverity
import dev.hpm.glacier.bridge.SigningIntent
import dev.hpm.glacier.bridge.SigningIntentStatus
import dev.hpm.glacier.bridge.SigningTransportKind
import dev.hpm.glacier.bridge.TtlBand
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Pure-JVM unit tests verifying [LiveProgressNotifier] Binder IPC fingerprint deduplication,
 * 5-second `TtlBand.REST` quantization, strict 1Hz `TtlBand.CAUTION` & immediate `TtlBand.EXPIRED`
 * delivery, dismissal cache invalidation, and zero-intermediate segment builders.
 */
class LiveProgressNotifierDedupTest {

    private val baseNowMs = 1_795_876_200_000L

    @Before
    fun resetNotifierState() {
        LiveProgressNotifier.resetDedupCacheForTest()
    }

    @Test
    fun signingCountdownQuantizesRestTo5sBucketsPreservesCaution1HzAndImmediateExpired() {
        val intent = sampleSigningIntent()
        val notifId = LiveProgressNotifier.signingNotificationId(intent.intentId)

        var postedRest = 0
        var postedCaution = 0
        var postedExpired = 0

        for (rem in 120L downTo 0L) {
            val band = when {
                rem <= 0L -> TtlBand.EXPIRED
                rem <= 20L -> TtlBand.CAUTION
                else -> TtlBand.REST
            }
            val q = LiveProgressNotifier.quantizeSigningRemainingSeconds(rem, band)
            val fp = LiveProgressNotifier.computeSigningFingerprint(
                intent = intent,
                quantizedRemainingSeconds = q,
                progressMax = 120,
                ttlBand = band,
                privacyRedacted = false,
            )
            if (!LiveProgressNotifier.shouldSkipPosted(notifId, fp)) {
                LiveProgressNotifier.recordPosted(notifId, fp)
                when (band) {
                    TtlBand.REST -> postedRest += 1
                    TtlBand.CAUTION -> postedCaution += 1
                    TtlBand.EXPIRED -> postedExpired += 1
                }
            }
        }

        // 120 -> 21 in 5s buckets = 21 posts (120, 115, ..., 25, 20), 20..1 = 20 posts, 0 = 1 post
        assertEquals(21, postedRest)
        assertEquals(20, postedCaution)
        assertEquals(1, postedExpired)
        assertEquals(42, postedRest + postedCaution + postedExpired)
    }

    @Test
    fun permissionDeniedNeverPoisonsFingerprintAndDismissInvalidatesCache() {
        val intent = sampleSigningIntent()
        val notifId = LiveProgressNotifier.signingNotificationId(intent.intentId)
        val fp = LiveProgressNotifier.computeSigningFingerprint(
            intent = intent,
            quantizedRemainingSeconds = 60L,
            progressMax = 120,
            ttlBand = TtlBand.REST,
            privacyRedacted = false,
        )

        // When permission is denied, recordPosted is never invoked -> next attempt MUST NOT skip
        assertFalse(LiveProgressNotifier.shouldSkipPosted(notifId, fp))
        assertFalse(LiveProgressNotifier.shouldSkipPosted(notifId, fp))

        // After permission is granted & notify succeeds, recordPosted suppresses steady re-emits
        LiveProgressNotifier.recordPosted(notifId, fp)
        assertTrue(LiveProgressNotifier.shouldSkipPosted(notifId, fp))

        // Dismissal invalidates the cached fingerprint so subsequent re-post is always delivered
        LiveProgressNotifier.invalidatePosted(notifId)
        assertFalse(LiveProgressNotifier.shouldSkipPosted(notifId, fp))
    }

    @Test
    fun steadyStateSagaTxAndSentinelReemitsDeduplicateWhileChangesImmediatelyRepost() {
        val saga = sampleSaga()
        val sagaId = LiveProgressNotifier.sagaNotificationId(saga.sagaId)
        val sagaFp1 = LiveProgressNotifier.computeSagaFingerprint(saga, isParkedLongHorizon = false, privacyRedacted = false)

        var sagaPosts = 0
        repeat(500) {
            if (!LiveProgressNotifier.shouldSkipPosted(sagaId, sagaFp1)) {
                LiveProgressNotifier.recordPosted(sagaId, sagaFp1)
                sagaPosts += 1
            }
        }
        assertEquals(1, sagaPosts)

        // Confirmations advance -> fingerprint changes -> posts immediately
        val sagaFp2 = LiveProgressNotifier.computeSagaFingerprint(
            saga.copy(confirmationsCurrent = saga.confirmationsCurrent + 1),
            isParkedLongHorizon = false,
            privacyRedacted = false,
        )
        assertNotEquals(sagaFp1, sagaFp2)
        assertFalse(LiveProgressNotifier.shouldSkipPosted(sagaId, sagaFp2))

        // Privacy toggle -> fingerprint changes -> posts immediately
        val sagaFpPrivacy = LiveProgressNotifier.computeSagaFingerprint(saga, isParkedLongHorizon = false, privacyRedacted = true)
        assertNotEquals(sagaFp1, sagaFpPrivacy)

        // Pending TX dedup & state transition
        val txId = LiveProgressNotifier.pendingTxNotificationId("0xabcd…1234")
        val txFp1 = LiveProgressNotifier.computePendingTxFingerprint("Base", "0xabcd…1234", 42L, 1, 6, "#54,218,400")
        assertFalse(LiveProgressNotifier.shouldSkipPosted(txId, txFp1))
        LiveProgressNotifier.recordPosted(txId, txFp1)
        assertTrue(LiveProgressNotifier.shouldSkipPosted(txId, txFp1))
        val txFp2 = LiveProgressNotifier.computePendingTxFingerprint("Base", "0xabcd…1234", 42L, 2, 6, "#54,218,401")
        assertFalse(LiveProgressNotifier.shouldSkipPosted(txId, txFp2))

        // Sentinel alert dedup & acknowledge/privacy change
        val alert = sampleAlert()
        val alertId = LiveProgressNotifier.sentinelNotificationId(alert.alertId)
        val alertFp1 = LiveProgressNotifier.computeSentinelFingerprint(alert, privacyRedacted = false)
        LiveProgressNotifier.recordPosted(alertId, alertFp1)
        assertTrue(LiveProgressNotifier.shouldSkipPosted(alertId, alertFp1))
        val alertFpAck = LiveProgressNotifier.computeSentinelFingerprint(alert.copy(acknowledged = true), privacyRedacted = false)
        assertFalse(LiveProgressNotifier.shouldSkipPosted(alertId, alertFpAck))
        val alertFpRedacted = LiveProgressNotifier.computeSentinelFingerprint(alert, privacyRedacted = true)
        assertFalse(LiveProgressNotifier.shouldSkipPosted(alertId, alertFpRedacted))
    }

    @Test
    fun primitiveSegmentBuildersPreserveExactLengthsAndPhaseColors() {
        assertArrayEquals(intArrayOf(40, 80), LiveProgressNotifier.buildTwoSegmentLengths(40, 120))
        // Zero/exhausted values clamp to >= 1 to keep Android ProgressStyle segments valid
        assertArrayEquals(intArrayOf(1, 120), LiveProgressNotifier.buildTwoSegmentLengths(0, 120))
        assertArrayEquals(intArrayOf(120, 1), LiveProgressNotifier.buildTwoSegmentLengths(120, 120))

        val accent = 0xFF112233.toInt()
        val phase2Colors = LiveProgressNotifier.buildSagaSegmentColors(phaseIdx = 2, accentArgb = accent)
        assertEquals(4, phase2Colors.size)
        assertEquals(phase2Colors[0], phase2Colors[1]) // completed phases (< 2) share lagoon color
        assertEquals(accent, phase2Colors[2]) // active phase uses accent
        assertNotEquals(accent, phase2Colors[3]) // remaining phase uses well color

        val sentinelColors = LiveProgressNotifier.buildSentinelSegmentColors(accent)
        assertEquals(4, sentinelColors.size)
        assertEquals(accent, sentinelColors[0])
    }

    @Test
    fun blockedChannelImportanceNoneNeverCachesAndDeliversImmediatelyAfterUnblock() {
        val alert = sampleAlert()
        val alertId = LiveProgressNotifier.sentinelNotificationId(alert.alertId)
        val alertFp = LiveProgressNotifier.computeSentinelFingerprint(alert, privacyRedacted = false)

        var channelImportance = NotificationManagerCompat.IMPORTANCE_NONE
        var delivered = 0

        // Channel is disabled (IMPORTANCE_NONE) while app notifications stay enabled:
        // notify() must be skipped AND the fingerprint must NOT be cached.
        repeat(5) {
            val posted = LiveProgressNotifier.deliverIfChanged(
                notifId = alertId,
                fingerprint = alertFp,
                canDeliver = {
                    LiveProgressNotifier.isChannelDeliverable(
                        appNotificationsEnabled = true,
                        channelImportance = channelImportance,
                        channelGroupBlocked = false,
                    )
                },
            ) {
                delivered += 1
            }
            assertFalse(posted)
        }
        assertEquals(0, delivered)
        assertFalse(LiveProgressNotifier.shouldSkipPosted(alertId, alertFp))

        // User re-enables the Sentinel channel in System Settings: identical alert delivers immediately.
        channelImportance = NotificationManagerCompat.IMPORTANCE_HIGH
        val deliveredAfterUnblock = LiveProgressNotifier.deliverIfChanged(
            notifId = alertId,
            fingerprint = alertFp,
            canDeliver = {
                LiveProgressNotifier.isChannelDeliverable(
                    appNotificationsEnabled = true,
                    channelImportance = channelImportance,
                    channelGroupBlocked = false,
                )
            },
        ) {
            delivered += 1
        }
        assertTrue(deliveredAfterUnblock)
        assertEquals(1, delivered)

        // Subsequent unchanged ticks deduplicate with zero Binder IPCs.
        val skippedSteady = LiveProgressNotifier.deliverIfChanged(
            notifId = alertId,
            fingerprint = alertFp,
            canDeliver = { throw AssertionError("Steady-state dedup hit must not query channel state") },
        ) {
            delivered += 1
        }
        assertFalse(skippedSteady)
        assertEquals(1, delivered)
    }

    @Test
    fun blockedChannelGroupNeverCachesAndDeliversImmediatelyAfterGroupUnblock() {
        val saga = sampleSaga()
        val sagaId = LiveProgressNotifier.sagaNotificationId(saga.sagaId)
        val sagaFp = LiveProgressNotifier.computeSagaFingerprint(saga, isParkedLongHorizon = false, privacyRedacted = false)

        var groupBlocked = true
        var delivered = 0

        val blockedAttempt = LiveProgressNotifier.deliverIfChanged(
            notifId = sagaId,
            fingerprint = sagaFp,
            canDeliver = {
                LiveProgressNotifier.isChannelDeliverable(
                    appNotificationsEnabled = true,
                    channelImportance = NotificationManagerCompat.IMPORTANCE_DEFAULT,
                    channelGroupBlocked = groupBlocked,
                )
            },
        ) {
            delivered += 1
        }
        assertFalse(blockedAttempt)
        assertEquals(0, delivered)
        assertFalse(LiveProgressNotifier.shouldSkipPosted(sagaId, sagaFp))

        groupBlocked = false
        val unblockedAttempt = LiveProgressNotifier.deliverIfChanged(
            notifId = sagaId,
            fingerprint = sagaFp,
            canDeliver = {
                LiveProgressNotifier.isChannelDeliverable(
                    appNotificationsEnabled = true,
                    channelImportance = NotificationManagerCompat.IMPORTANCE_DEFAULT,
                    channelGroupBlocked = groupBlocked,
                )
            },
        ) {
            delivered += 1
        }
        assertTrue(unblockedAttempt)
        assertEquals(1, delivered)
    }

    @Test
    fun blockStateBroadcastInvalidatesGenerationAndRedeliversAllNotificationTypes() {
        val alert = sampleAlert()
        val alertId = LiveProgressNotifier.sentinelNotificationId(alert.alertId)
        val alertFp = LiveProgressNotifier.computeSentinelFingerprint(alert, privacyRedacted = false)

        val intent = sampleSigningIntent()
        val signingId = LiveProgressNotifier.signingNotificationId(intent.intentId)
        val signingFp = LiveProgressNotifier.computeSigningFingerprint(intent, 60L, 120, TtlBand.REST, false)

        val saga = sampleSaga()
        val sagaId = LiveProgressNotifier.sagaNotificationId(saga.sagaId)
        val sagaFp = LiveProgressNotifier.computeSagaFingerprint(saga, isParkedLongHorizon = false, privacyRedacted = false)

        val txId = LiveProgressNotifier.pendingTxNotificationId("0xabcd…1234")
        val txFp = LiveProgressNotifier.computePendingTxFingerprint("Base", "0xabcd…1234", 42L, 1, 6, "#54,218,400")

        val initialGen = LiveProgressNotifier.currentBlockStateGeneration()
        val entries = listOf(
            alertId to alertFp,
            signingId to signingFp,
            sagaId to sagaFp,
            txId to txFp,
        )

        var delivered = 0
        for ((id, fp) in entries) {
            assertTrue(LiveProgressNotifier.deliverIfChanged(id, fp, canDeliver = { true }) { delivered += 1 })
            assertTrue(LiveProgressNotifier.shouldSkipPosted(id, fp))
        }
        assertEquals(4, delivered)

        // User toggles notification channel / group / app off and back on in System Settings
        LiveProgressNotifier.onNotificationBlockStateChanged()
        assertEquals(initialGen + 1L, LiveProgressNotifier.currentBlockStateGeneration())

        // A stale in-flight recordPosted from the prior generation MUST NOT poison the new generation
        LiveProgressNotifier.recordPosted(alertId, alertFp, generation = initialGen)
        assertFalse(LiveProgressNotifier.shouldSkipPosted(alertId, alertFp))

        // Every identical alert / signing / saga / tx notification re-delivers immediately
        for ((id, fp) in entries) {
            assertTrue(LiveProgressNotifier.deliverIfChanged(id, fp, canDeliver = { true }) { delivered += 1 })
        }
        assertEquals(8, delivered)

        // If a channel becomes blocked before broadcast arrives and a changed fingerprint hits it,
        // the prior cached entry is evicted so reverting to the prior alert after unblock still posts.
        val changedAlertFp = LiveProgressNotifier.computeSentinelFingerprint(alert.copy(deltaLossBps = 500), privacyRedacted = false)
        assertFalse(LiveProgressNotifier.deliverIfChanged(alertId, changedAlertFp, canDeliver = { false }) { delivered += 1 })
        assertFalse(LiveProgressNotifier.shouldSkipPosted(alertId, alertFp))
        assertTrue(LiveProgressNotifier.deliverIfChanged(alertId, alertFp, canDeliver = { true }) { delivered += 1 })
        assertEquals(9, delivered)
    }

    @Test
    fun steadyStateDedupPreserves38xBinderIpcReduction() {
        val intent = sampleSigningIntent()
        val signingId = LiveProgressNotifier.signingNotificationId(intent.intentId)
        val saga = sampleSaga()
        val sagaId = LiveProgressNotifier.sagaNotificationId(saga.sagaId)
        val sagaFp = LiveProgressNotifier.computeSagaFingerprint(saga, isParkedLongHorizon = false, privacyRedacted = false)
        val txId = LiveProgressNotifier.pendingTxNotificationId("0xabcd…1234")
        val txFp = LiveProgressNotifier.computePendingTxFingerprint("Base", "0xabcd…1234", 42L, 1, 6, "#54,218,400")
        val alert = sampleAlert()
        val alertId = LiveProgressNotifier.sentinelNotificationId(alert.alertId)
        val alertFp = LiveProgressNotifier.computeSentinelFingerprint(alert, privacyRedacted = false)

        // Pre-seed steady-state saga, tx, and sentinel chips (already visible on device)
        LiveProgressNotifier.recordPosted(sagaId, sagaFp)
        LiveProgressNotifier.recordPosted(txId, txFp)
        LiveProgressNotifier.recordPosted(alertId, alertFp)

        var totalCalls = 0
        var deliveredPosts = 0
        var channelChecks = 0

        for (rem in 120L downTo 0L) {
            totalCalls += 1
            val band = when {
                rem <= 0L -> TtlBand.EXPIRED
                rem <= 20L -> TtlBand.CAUTION
                else -> TtlBand.REST
            }
            val q = LiveProgressNotifier.quantizeSigningRemainingSeconds(rem, band)
            val fp = LiveProgressNotifier.computeSigningFingerprint(intent, q, 120, band, false)
            LiveProgressNotifier.deliverIfChanged(
                notifId = signingId,
                fingerprint = fp,
                canDeliver = {
                    channelChecks += 1
                    true
                },
            ) {
                deliveredPosts += 1
            }
        }
        repeat(500) {
            totalCalls += 3
            LiveProgressNotifier.deliverIfChanged(sagaId, sagaFp, canDeliver = { channelChecks += 1; true }) { deliveredPosts += 1 }
            LiveProgressNotifier.deliverIfChanged(txId, txFp, canDeliver = { channelChecks += 1; true }) { deliveredPosts += 1 }
            LiveProgressNotifier.deliverIfChanged(alertId, alertFp, canDeliver = { channelChecks += 1; true }) { deliveredPosts += 1 }
        }

        // 1,621 calls x 3 baseline Binder IPCs = 4,863 -> 42 delivered posts x 3 = 126 (38.6x cut)
        assertEquals(1_621, totalCalls)
        assertEquals(42, deliveredPosts)
        assertEquals(42, channelChecks)
        assertEquals(4_863, totalCalls * 3)
        assertEquals(126, deliveredPosts * 3)
    }

    private fun sampleSigningIntent(): SigningIntent = SigningIntent(
        intentId = "intent_dedup_01",
        executionId = "exec_8a12",
        approvalDigestHex = "0x9c81d4e70a39b4f2",
        digestFingerprint6 = "39b4f2",
        chainId = 8453L,
        chainLabel = "Base",
        submitterShort = "0x2222…2222",
        nonce = 42L,
        expectedCalldataKeccak = "0xabcdef",
        exportedAtBlock = 54_218_400L,
        expiresAtUnixMs = baseNowMs + 120_000L,
        wallet = ExternalWalletKind.RABBY,
        transport = SigningTransportKind.WALLET_CONNECT_V2,
        status = SigningIntentStatus.HANDED_OFF_TO_EXTERNAL_WALLET,
    )

    private fun sampleSaga(): BridgeSaga = BridgeSaga(
        sagaId = "saga_dedup_01",
        sagaIdShort = "dup_01",
        routeLabel = "OP \u2192 ETH",
        bridgeProtocol = "Across",
        executionMode = "async_bridge",
        phase = SagaPhase.SOURCE_CONFIRMED,
        confirmationsCurrent = 2,
        confirmationsTarget = 6,
        confirmationsChain = "ETH",
        startedAtUnixMs = baseNowMs,
        etaSeconds = 180L,
        expectedDeliveredDisplay = "5,000.00 USDC",
    )

    private fun sampleAlert(): SentinelAlert = SentinelAlert(
        alertId = "alert_dedup_01",
        policyId = "pol_01",
        policyName = "Base Depeg Shield",
        chainLabel = "Base",
        blockNumber = 54_218_400L,
        triggerKind = "Depeg",
        severity = SentinelSeverity.CRITICAL,
        stageLabel = "Guard Ready",
        deltaLossBps = 240,
        totalCostBps = 18,
        guardV2ContractShort = "HpmPostConditionGuardV2",
        guardV2Selector = "0x12345678",
        guardV2Verified = true,
        custodyModeLabel = "External wallet",
        isAutonomousGuardian = false,
        onnxUncertaintyBps = 0,
        onnxTopFrames = emptyList(),
        onnxScores = emptyList(),
        summary = "Pool imbalance detected",
    )
}
