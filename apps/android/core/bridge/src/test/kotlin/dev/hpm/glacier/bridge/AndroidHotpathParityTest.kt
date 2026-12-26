package dev.hpm.glacier.bridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets

/**
 * Unit and bit-exact parity tests for the Android core bridge hotpaths:
 * - Zero-alloc [Blake3] across all single-chunk and multi-chunk Merkle boundaries (`0 B`..`256 KiB`).
 * - Stat-validated cached [AtomicFileSigningIntentStore] hits + external modification/corruption/deletion invalidation.
 * - [FixtureHpmCoreClient] `AppCommand.Tick` zero-clone alert preservation + exact pause/silence expiry transitions.
 */
class AndroidHotpathParityTest {

    private fun blake3Pattern(length: Int): ByteArray =
        ByteArray(length) { idx -> (idx % 251).toByte() }

    private fun sampleIntent(
        intentId: String,
        nonce: Long = 42L,
        status: SigningIntentStatus = SigningIntentStatus.PREPARED,
        updatedAtUnixMs: Long = 1_795_876_200_000L,
    ): SigningIntent = SigningIntent(
        intentId = intentId,
        runId = "run_$intentId",
        executionId = "0x" + "8a12".repeat(16),
        approvalDigestHex = "0x" + "9c81d4e70a39b4f2".repeat(4),
        digestFingerprint6 = "39b4f2",
        chainId = 8453L,
        chainLabel = "Base",
        holderFull = "0x1111111111111111111111111111111111111111",
        submitterShort = "0x2222\u20262222",
        submitterFull = "0x2222222222222222222222222222222222222222",
        nonce = nonce,
        expectedCalldataKeccak = "0x" + "cc44".repeat(16),
        maxFeeCeilingWei = "1000000000000000",
        gasCeiling = 250_000L,
        exportedAtBlock = 54_218_400L,
        createdAtUnixMs = updatedAtUnixMs - 1_000L,
        updatedAtUnixMs = updatedAtUnixMs,
        expiresAtUnixMs = updatedAtUnixMs + 120_000L,
        wallet = ExternalWalletKind.RABBY,
        transport = SigningTransportKind.WALLET_CONNECT_V2,
        status = status,
    )

    @Test
    fun blake3ZeroAllocMatchesCanonicalVectorsAcrossAllChunkBoundaries() {
        // Canonical BLAKE3 test suite vectors (input[i] = i % 251) plus UTF-8 "abc".
        assertEquals(
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            Blake3.hashHex(ByteArray(0)),
        )
        assertEquals(
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
            Blake3.hashHex("abc"),
        )
        assertEquals(
            "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
            Blake3.hashHex(blake3Pattern(64)),
        )
        assertEquals(
            "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
            Blake3.hashHex(blake3Pattern(1024)),
        )
        assertEquals(
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
            Blake3.hashHex(blake3Pattern(1025)),
        )
        assertEquals(
            "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030",
            Blake3.hashHex(blake3Pattern(2049)),
        )
        assertEquals(
            "68d647e619a930e7b1082f74f334b0c65a315725569bdc123f0ee11881717bfe",
            Blake3.hashHex(blake3Pattern(65536)),
        )
        assertEquals(
            "d57dc906e20d3fd326ffaa85535500486f46a0979f5a323f028dcabfd381fd4a",
            Blake3.hashHex(blake3Pattern(262144)),
        )

        // HPM-LINK/1 canonical visual SAS derivation parity
        val sas = Blake3.deriveVisualSas(
            initiatorPk = ByteArray(32) { 0x11 },
            responderPk = ByteArray(32) { 0x22 },
            sasSalt = ByteArray(16) { 0x33 },
        )
        assertEquals("a8a221", sas)
    }

    @Test
    fun atomicFileSigningIntentStoreCachesReadsAndInvalidatesOnExternalChanges() {
        val tempFile = File.createTempFile("hpm_store_cache_test_", ".json")
        tempFile.delete()
        try {
            val storeA = AtomicFileSigningIntentStore(tempFile)
            val storeB = AtomicFileSigningIntentStore(tempFile)

            // Missing journal returns empty cleanly
            assertTrue(storeA.loadAll().isEmpty())
            assertNull(storeA.loadIntent("intent_1"))

            // Write-through populates cache and returns identical snapshot across repeated reads
            val intent1 = sampleIntent("intent_1", nonce = 41L)
            val intent2 = sampleIntent("intent_2", nonce = 42L)
            storeA.saveIntent(intent1)
            storeA.saveIntent(intent2)

            val list1 = storeA.loadAll()
            val list2 = storeA.loadAll()
            assertSame("Cache hit must return the same immutable list snapshot", list1, list2)
            assertEquals(listOf(intent1, intent2), list1)
            assertEquals(intent2, storeA.loadIntent("intent_2"))

            // External atomic update from another store instance invalidates storeA immediately
            val updated2 = intent2.copy(
                status = SigningIntentStatus.HANDED_OFF_TO_EXTERNAL_WALLET,
                updatedAtUnixMs = intent2.updatedAtUnixMs + 5_000L,
            )
            storeB.saveIntent(updated2)
            val reloaded = storeA.loadIntent("intent_2")
            assertNotNull(reloaded)
            assertEquals(SigningIntentStatus.HANDED_OFF_TO_EXTERNAL_WALLET, reloaded!!.status)

            // External corruption fails closed on both reads and writes and is never cached
            tempFile.writeText("{corrupt_json", StandardCharsets.UTF_8)
            try {
                storeA.loadAll()
                fail("Expected SigningJournalCorruptionException on external corruption")
            } catch (_: SigningJournalCorruptionException) {
                // Expected fail-closed behavior
            }
            try {
                storeB.saveIntent(intent1)
                fail("Expected SigningJournalCorruptionException when saving over a corrupt journal")
            } catch (_: SigningJournalCorruptionException) {
                // Expected fail-closed behavior (never silently wipes a corrupt journal)
            }

            // Removing the corrupt journal allows clean recovery without stale corruption state
            assertTrue(tempFile.delete())
            storeB.saveIntent(intent1)
            assertEquals(1, storeA.loadAll().size)
            assertEquals(intent1, storeA.loadIntent("intent_1"))

            // Delete persists cleanly and updates cache
            storeA.deleteIntent("intent_1")
            assertTrue(storeA.loadAll().isEmpty())
            assertNull(storeA.loadIntent("intent_1"))

            // External file deletion is detected immediately
            storeB.saveIntent(intent2)
            assertEquals(1, storeA.loadAll().size)
            assertTrue(tempFile.delete())
            assertTrue(storeA.loadAll().isEmpty())
            assertNull(storeA.loadIntent("intent_2"))
        } finally {
            tempFile.delete()
            File(tempFile.parentFile, "${tempFile.name}.tmp").delete()
        }
    }

    @Test
    fun fixtureClientTickReusesUnchangedAlertListAndExpiresPauseAndSilence() {
        val client = FixtureHpmCoreClient(TestHarnessConfig(fixtureMode = true, frozenClockMs = null))
        val snap0 = client.snapshot()
        val t0 = snap0.shell.nowUnixMs
        val alerts0 = snap0.sentinel.alerts
        assertTrue(alerts0.size >= 2)

        // Sub-second tick: heartbeat silenceSecs unchanged, no expiry -> sentinel & review unchanged
        val subSecRes = client.dispatch(AppCommand.Tick(t0 + 100L))
        val snapSub = client.snapshot()
        assertSame("Idle sub-second tick must reuse alerts list", alerts0, snapSub.sentinel.alerts)
        assertSame("Idle sub-second tick must reuse SentinelSlice", snap0.sentinel, snapSub.sentinel)
        assertEquals(snap0.sliceRevs.sentinelRev, subSecRes.sliceRevs.sentinelRev)
        assertEquals(snap0.sliceRevs.reviewRev, subSecRes.sliceRevs.reviewRev)

        // 1-second idle tick: heartbeat silenceSecs advances, alerts list MUST still be reused (0 clones!)
        val idleRes = client.dispatch(AppCommand.Tick(t0 + 1_000L))
        val snapIdle = client.snapshot()
        assertSame("Idle 1 Hz tick must not clone alerts when nothing expired", alerts0, snapIdle.sentinel.alerts)
        assertEquals(snap0.sliceRevs.reviewRev, idleRes.sliceRevs.reviewRev)
        assertEquals(snap0.sliceRevs.sentinelRev + 1L, idleRes.sliceRevs.sentinelRev)

        // Silence alert sent_902 (non-critical/resolved) and confirm pause on sent_901, then expire both via Tick
        client.dispatch(AppCommand.SilenceSentinelAlert(alertId = "sent_902", durationMinutes = 1))
        val pauseUntilMs = t0 + 10_000L
        client.dispatch(
            AppCommand.PolicyPauseConfirmed(
                policyId = "pol_base_clmm",
                positionId = "pos_aero_4",
                pausedUntilUnixMs = pauseUntilMs,
            ),
        )
        val snapArmed = client.snapshot()
        val armed901 = snapArmed.sentinel.alerts.first { it.alertId == "sent_901" }
        val armed902 = snapArmed.sentinel.alerts.first { it.alertId == "sent_902" }
        assertTrue(armed901.policyPaused)
        assertEquals(PolicyPauseState.PausedConfirmed, armed901.pauseState)
        assertNotNull(armed902.silencedUntilUnixMs)

        // Tick at pauseUntilMs: ONLY sent_901 pause expires; sent_902 stays untouched by reference!
        client.dispatch(AppCommand.Tick(pauseUntilMs))
        val snapAfterPause = client.snapshot()
        assertNotSame(snapArmed.sentinel.alerts, snapAfterPause.sentinel.alerts)
        val after901 = snapAfterPause.sentinel.alerts.first { it.alertId == "sent_901" }
        val after902 = snapAfterPause.sentinel.alerts.first { it.alertId == "sent_902" }
        assertFalse(after901.policyPaused)
        assertEquals(PolicyPauseState.Active, after901.pauseState)
        assertNull(after901.pausedUntilUnixMs)
        assertSame("Non-expired alert must not be cloned on selective expiry tick", armed902, after902)

        // Tick past sent_902 silence expiry: sent_902 clears silence, sent_901 stays untouched by reference!
        client.dispatch(AppCommand.Tick(armed902.silencedUntilUnixMs!!))
        val snapAfterSilence = client.snapshot()
        val final901 = snapAfterSilence.sentinel.alerts.first { it.alertId == "sent_901" }
        val final902 = snapAfterSilence.sentinel.alerts.first { it.alertId == "sent_902" }
        assertSame(after901, final901)
        assertNull(final902.silencedUntilUnixMs)
        assertNull(final902.silencedLabel)
    }
}
