package dev.hpm.glacier

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import dev.hpm.glacier.bridge.AppCommand
import dev.hpm.glacier.bridge.AppRoute
import dev.hpm.glacier.bridge.DispatchResult
import dev.hpm.glacier.bridge.ExternalWalletKind
import dev.hpm.glacier.bridge.FixtureHpmCoreClient
import dev.hpm.glacier.bridge.HclDiagnostic
import dev.hpm.glacier.bridge.HpmCoreClient
import dev.hpm.glacier.bridge.HpmCoreRepository
import dev.hpm.glacier.bridge.HpmLinkVerifyResult
import dev.hpm.glacier.bridge.OperatingMode
import dev.hpm.glacier.bridge.SigningTransportKind
import dev.hpm.glacier.bridge.TestHarnessConfig
import dev.hpm.glacier.bridge.ViewModelSnapshot
import dev.hpm.glacier.push.PushFatigueLimiter
import dev.hpm.glacier.widgets.GlacierWidgetSnapshot
import dev.hpm.glacier.widgets.WidgetSnapshotStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

/**
 * Unit and parity tests covering:
 * - [HpmCoreRepository.dispatchImmediate]: zero redundant `snapshot()` / `snapshotIfChanged()`
 *   decodes on unchanged ticks while preserving immediate emission on every state change and
 *   wallet override command.
 * - [PushFatigueLimiter]: exact window-suppression parity against a reference limiter across
 *   monotonic and out-of-order timestamps, automatic expiry pruning, and hard memory cap under
 *   100k unique collapse IDs.
 * - [WidgetSnapshotStore]: redundant DataStore write suppression, debounced pending-push flush,
 *   global privacy escalation bypass, and UTF-8 byte-ceiling enforcement.
 */
class AndroidRepoPushWidgetParityTest {

    private class CountingHpmCoreClient(
        private val delegate: FixtureHpmCoreClient,
    ) : HpmCoreClient {
        val snapshotCalls = AtomicInteger(0)
        val snapshotIfChangedCalls = AtomicInteger(0)

        override val backendKind: String get() = delegate.backendKind

        override fun snapshot(): ViewModelSnapshot {
            snapshotCalls.incrementAndGet()
            return delegate.snapshot()
        }

        override fun snapshotIfChanged(sinceRevision: Long): ViewModelSnapshot? {
            snapshotIfChangedCalls.incrementAndGet()
            val cur = delegate.snapshot()
            return if (cur.revision > sinceRevision) cur else null
        }

        override fun dispatch(command: AppCommand): DispatchResult = delegate.dispatch(command)

        override fun analyzeHcl(source: String): List<HclDiagnostic> = delegate.analyzeHcl(source)

        override fun verifyHpmLinkEnvelope(
            sharedKey: ByteArray,
            envelopeBytes: ByteArray,
            expectedDigestHex: String,
        ): HpmLinkVerifyResult =
            delegate.verifyHpmLinkEnvelope(sharedKey, envelopeBytes, expectedDigestHex)

        override fun exportCompactSnapshotBytes(): ByteArray = delegate.exportCompactSnapshotBytes()

        override fun logExitGapPositionBps(gapBps: Int): Int = delegate.logExitGapPositionBps(gapBps)
    }

    private class CountingPreferencesDataStore : DataStore<Preferences> {
        private val state = MutableStateFlow(emptyPreferences())
        val writeCount = AtomicInteger(0)

        override val data: Flow<Preferences> = state

        override suspend fun updateData(transform: suspend (t: Preferences) -> Preferences): Preferences {
            writeCount.incrementAndGet()
            val updated = transform(state.value)
            state.value = updated
            return updated
        }
    }

    @Test
    fun repositorySkipsSnapshotDecodeOnUnchangedTicksAndEmitsImmediatelyOnStateChanges() {
        val baseNowMs = TestHarnessConfig.DEFAULT_FIXTURE_CLOCK_MS
        val cfg = TestHarnessConfig(fixtureMode = false, frozenClockMs = baseNowMs)
        val client = CountingHpmCoreClient(FixtureHpmCoreClient(cfg))
        val repo = HpmCoreRepository(client = client)

        // Constructor pulls the initial snapshot once.
        assertEquals(1, client.snapshotCalls.get())
        assertEquals(0, client.snapshotIfChangedCalls.get())

        // 600 unchanged 1 Hz ticks (frozen clock) MUST invoke ZERO snapshot/snapshotIfChanged calls.
        for (i in 1..600) {
            repo.dispatchImmediate(AppCommand.Tick(baseNowMs + i * 1_000L))
        }
        assertEquals(1, client.snapshotCalls.get())
        assertEquals(0, client.snapshotIfChangedCalls.get())

        // Blocked ToggleHazardPreview outside demo mode returns unchanged revision -> 0 snapshot calls.
        val blockedResult = repo.dispatchImmediate(AppCommand.ToggleHazardPreview)
        assertTrue(blockedResult.effects.isNotEmpty())
        assertEquals(1, client.snapshotCalls.get())
        assertEquals(0, client.snapshotIfChangedCalls.get())

        // State-changing commands MUST pull once via snapshotIfChanged and emit immediately.
        repo.dispatchImmediate(AppCommand.EnterDemoMode)
        assertEquals(OperatingMode.DEMO_LOCKED, repo.shell.value.operatingMode)
        assertEquals(1, client.snapshotCalls.get())
        assertEquals(1, client.snapshotIfChangedCalls.get())

        repo.dispatchImmediate(AppCommand.Navigate(AppRoute.FLEET))
        assertEquals(AppRoute.FLEET, repo.shell.value.activeRoute)
        assertEquals(1, client.snapshotCalls.get())
        assertEquals(2, client.snapshotIfChangedCalls.get())

        // Wallet selection must update handoff slice immediately.
        repo.dispatchImmediate(
            AppCommand.SelectSigningWallet(
                ExternalWalletKind.RABBY,
                SigningTransportKind.WALLET_CONNECT_V2,
            ),
        )
        assertEquals(ExternalWalletKind.RABBY, repo.handoff.value.selectedWallet)
        assertEquals(SigningTransportKind.WALLET_CONNECT_V2, repo.handoff.value.selectedTransport)
    }

    @Test
    fun repositoryRefreshesHandoffOnWalletOverrideEvenWhenRevisionIsUnchanged() {
        val baseNowMs = TestHarnessConfig.DEFAULT_FIXTURE_CLOCK_MS
        val delegate = FixtureHpmCoreClient(TestHarnessConfig(fixtureMode = true, frozenClockMs = baseNowMs))
        var walletOverride = ExternalWalletKind.SAFE_MOBILE
        val snapshotCalls = AtomicInteger(0)

        // Simulates UniFfiHpmCoreClient when switching between two wallets sharing the same transport.
        val client = object : HpmCoreClient by delegate {
            override fun snapshot(): ViewModelSnapshot {
                snapshotCalls.incrementAndGet()
                val snap = delegate.snapshot()
                return snap.copy(handoff = snap.handoff.copy(selectedWallet = walletOverride))
            }

            override fun snapshotIfChanged(sinceRevision: Long): ViewModelSnapshot? = null

            override fun dispatch(command: AppCommand): DispatchResult {
                if (command is AppCommand.SelectSigningWallet) {
                    walletOverride = command.wallet
                }
                val snap = delegate.snapshot()
                return DispatchResult(snap.revision, snap.sliceRevs, emptyList())
            }
        }

        val repo = HpmCoreRepository(client = client)
        assertEquals(ExternalWalletKind.SAFE_MOBILE, repo.handoff.value.selectedWallet)
        assertEquals(1, snapshotCalls.get())

        // Unchanged tick invokes 0 snapshot calls.
        repo.dispatchImmediate(AppCommand.Tick(baseNowMs + 1_000L))
        assertEquals(1, snapshotCalls.get())

        // Wallet override refreshes handoff even though revision stayed unchanged.
        repo.dispatchImmediate(
            AppCommand.SelectSigningWallet(
                ExternalWalletKind.RABBY,
                SigningTransportKind.WALLET_CONNECT_V2,
            ),
        )
        assertEquals(ExternalWalletKind.RABBY, repo.handoff.value.selectedWallet)
        assertEquals(2, snapshotCalls.get())
    }

    @Test
    fun pushFatigueLimiterMatchesReferenceSemanticsAndBoundsMemoryUnder100kUniqueIds() {
        // 1. Differential parity against naive unbounded reference across monotonic & out-of-order times.
        class ReferenceLimiter(
            private val maxTier2PerHour: Int = 2,
            private val coalesceWindowMs: Long = 90_000L,
            private val hourWindowMs: Long = 3_600_000L,
        ) {
            private val tier2 = ArrayDeque<Long>()
            private val last = HashMap<String, Long>()
            fun shouldEmit(
                tier: Int,
                collapseId: String,
                nowUnixMs: Long,
                criticalShieldOptIn: Boolean = false,
                quietHoursActive: Boolean = false,
            ): Boolean {
                if (tier == 0) return false
                if (tier == 4) return criticalShieldOptIn
                if (quietHoursActive && tier <= 2) return false
                val prev = last[collapseId]
                if (prev != null && (nowUnixMs - prev) < coalesceWindowMs) return false
                if (tier == 2) {
                    while (tier2.isNotEmpty() && (nowUnixMs - tier2.first()) >= hourWindowMs) {
                        tier2.removeFirst()
                    }
                    if (tier2.size >= maxTier2PerHour) return false
                    tier2.addLast(nowUnixMs)
                }
                last[collapseId] = nowUnixMs
                return true
            }
        }

        val ref = ReferenceLimiter()
        val sut = PushFatigueLimiter()
        val t0 = 1_795_876_200_000L
        val events = listOf(
            // tier, id, offsetMs, criticalOptIn, quietHours
            arrayOf(0, "sync", 0L, false, false),
            arrayOf(2, "c1", 0L, false, false),
            arrayOf(2, "c1", 89_999L, false, false),
            arrayOf(2, "c1", 90_000L, false, false),
            arrayOf(2, "c2", 90_500L, false, false),
            arrayOf(2, "c2", 3_600_000L, false, false),
            arrayOf(2, "c3", 3_600_100L, false, true),
            arrayOf(3, "s1", 3_600_200L, false, true),
            arrayOf(3, "s1", 3_650_000L, false, false),
            arrayOf(3, "s1", 3_690_200L, false, false),
            // Out-of-order clock jump backwards followed by forward expiry
            arrayOf(3, "oob", 3_640_000L, false, false),
            arrayOf(3, "oob", 3_729_999L, false, false),
            arrayOf(3, "oob", 3_730_000L, false, false),
            arrayOf(4, "crit", 3_730_100L, false, true),
            arrayOf(4, "crit", 3_730_100L, true, true),
        )
        for ((idx, ev) in events.withIndex()) {
            val tier = ev[0] as Int
            val id = ev[1] as String
            val now = t0 + (ev[2] as Long)
            val crit = ev[3] as Boolean
            val quiet = ev[4] as Boolean
            assertEquals(
                "Mismatch at event #$idx ($tier, $id, $now)",
                ref.shouldEmit(tier, id, now, crit, quiet),
                sut.shouldEmit(tier, id, now, crit, quiet),
            )
        }

        // 2. 100,000 unique collapse IDs over 24h (1/sec): expired entries MUST be pruned automatically.
        val longRun = PushFatigueLimiter()
        var emitted = 0
        for (i in 0 until 100_000) {
            if (longRun.shouldEmit(tier = 3, collapseId = "alert_$i", nowUnixMs = t0 + i * 1_000L)) {
                emitted += 1
            }
        }
        assertEquals(100_000, emitted)
        assertTrue(
            "Expected active window <= 90 tracked entries, got ${longRun.trackedCollapseIdCount()}",
            longRun.trackedCollapseIdCount() <= 90,
        )

        // 3. Same-millisecond adversarial flood MUST respect hard upper capacity cap.
        val capped = PushFatigueLimiter(maxTrackedCollapseIds = 256)
        for (i in 0 until 10_000) {
            assertTrue(capped.shouldEmit(tier = 3, collapseId = "burst_$i", nowUnixMs = t0))
        }
        assertEquals(256, capped.trackedCollapseIdCount())
    }

    @Test
    fun widgetSnapshotStoreSkipsRedundantWritesAndFlushesDebouncedAndPrivacyUpdates() = runTest {
        val store = CountingPreferencesDataStore()
        val t0 = 1_795_876_200_000L
        val snap1 = GlacierWidgetSnapshot(
            updatedAtUnixMs = t0,
            staleAfterUnixMs = t0 + 300_000L,
            asOfLabel = "as of 0s ago",
            netRealizableDisplay = "12,450.00 USDC",
            accountingMarkDisplay = "12,500.00 USDC",
            isConnected = true,
            privacyRedacted = true,
            globalPrivacyEnforced = false,
        )

        // 1. Initial write persists and requests Glance update; delivery is confirmed afterward.
        assertTrue(WidgetSnapshotStore.write(store, snap1, nowUnixMs = t0))
        assertEquals(1, store.writeCount.get())
        assertEquals(snap1.netRealizableDisplay, WidgetSnapshotStore.read(store, t0).netRealizableDisplay)
        WidgetSnapshotStore.markWidgetPushDelivered(store, snap1, pushedAtEpochMs = t0)
        assertEquals(2, store.writeCount.get())

        // 2. 100 identical writes (both inside and past 60s debounce) perform ZERO DataStore writes.
        for (i in 1..100) {
            assertFalse(WidgetSnapshotStore.write(store, snap1, nowUnixMs = t0 + i * 1_000L))
        }
        assertEquals(2, store.writeCount.get())

        // 3. Distinct update inside 60s debounce persists new snapshot, returns false (debounced).
        val snap2 = snap1.copy(updatedAtUnixMs = t0 + 10_000L, netRealizableDisplay = "12,600.00 USDC")
        assertFalse(WidgetSnapshotStore.write(store, snap2, nowUnixMs = t0 + 10_000L))
        assertEquals(3, store.writeCount.get())
        assertEquals("12,600.00 USDC", WidgetSnapshotStore.read(store, t0 + 10_000L).netRealizableDisplay)

        // 4. Duplicate of debounced snap2 while still inside 60s window skips redundant write.
        assertFalse(WidgetSnapshotStore.write(store, snap2, nowUnixMs = t0 + 25_000L))
        assertEquals(3, store.writeCount.get())

        // 5. Same snap2 once 60s debounce elapses flushes the pending Glance push once.
        assertTrue(WidgetSnapshotStore.write(store, snap2, nowUnixMs = t0 + 65_000L))
        assertEquals(4, store.writeCount.get())
        WidgetSnapshotStore.markWidgetPushDelivered(store, snap2, pushedAtEpochMs = t0 + 65_000L)
        assertEquals(5, store.writeCount.get())

        // 6. Further identical snap2 writes after delivery confirmation skip writes again.
        assertFalse(WidgetSnapshotStore.write(store, snap2, nowUnixMs = t0 + 130_000L))
        assertEquals(5, store.writeCount.get())

        // 7. Global privacy escalation bypasses debounce immediately and enforces redaction.
        val snapPrivate = snap2.copy(globalPrivacyEnforced = true, privacyRedacted = false)
        assertTrue(WidgetSnapshotStore.write(store, snapPrivate, nowUnixMs = t0 + 131_000L))
        assertEquals(6, store.writeCount.get())
        WidgetSnapshotStore.markWidgetPushDelivered(store, snapPrivate, pushedAtEpochMs = t0 + 131_000L)
        assertEquals(7, store.writeCount.get())
        val readPrivate = WidgetSnapshotStore.read(store, t0 + 131_000L)
        assertTrue(readPrivate.globalPrivacyEnforced)
        assertTrue(readPrivate.privacyRedacted)

        // 8. forceImmediate = true always writes and signals Glance update even if payload matches.
        assertTrue(
            WidgetSnapshotStore.write(
                store,
                snapPrivate,
                nowUnixMs = t0 + 132_000L,
                forceImmediate = true,
            ),
        )
        assertEquals(8, store.writeCount.get())

        // 9. Oversized payload (> 32 KiB UTF-8, incl. multi-byte chars) fails closed before touching DataStore.
        val hugeSnap = snap2.copy(sentinelHeadline = "\u2022".repeat(12_000)) // 36,000 UTF-8 bytes
        try {
            WidgetSnapshotStore.write(store, hugeSnap, nowUnixMs = t0 + 140_000L)
            fail("Expected IllegalArgumentException for oversized WidgetSnapshotV1")
        } catch (_: IllegalArgumentException) {
            // Expected fail-closed ceiling enforcement.
        }
        assertEquals(8, store.writeCount.get())
    }

    @Test
    fun widgetSnapshotStoreTreatsLegacySnapshotWithoutPendingKeyAsPending() = runTest {
        val store = CountingPreferencesDataStore()
        val t0 = 1_795_876_200_000L
        val legacySnap = GlacierWidgetSnapshot(
            updatedAtUnixMs = t0,
            staleAfterUnixMs = t0 + 300_000L,
            asOfLabel = "as of 0s ago",
            netRealizableDisplay = "12,450.00 USDC",
            accountingMarkDisplay = "12,500.00 USDC",
            isConnected = true,
            privacyRedacted = true,
            globalPrivacyEnforced = false,
        )

        // Seed pre-upgrade DataStore state: snapshot JSON & debounce timestamp exist, but
        // widget_pending_push is absent (legacy build persisted snapshots during debounced writes).
        store.edit { prefs ->
            prefs[stringPreferencesKey("widget_snapshot_v1_json")] =
                WidgetSnapshotStore.encodeSnapshot(legacySnap)
            prefs[booleanPreferencesKey("widget_privacy_redacted")] = true
            prefs[booleanPreferencesKey("widget_global_privacy_enforced")] = false
            prefs[longPreferencesKey("widget_last_push_unix_ms")] = t0
        }
        store.writeCount.set(0)

        // Inside 60s debounce window: identical write respects debounce and skips DataStore edit.
        assertFalse(WidgetSnapshotStore.write(store, legacySnap, nowUnixMs = t0 + 20_000L))
        assertEquals(0, store.writeCount.get())

        // Once 60s debounce elapses: absent widget_pending_push defaults to pending (true), so a
        // widget refresh runs at least once instead of being suppressed indefinitely.
        assertTrue(WidgetSnapshotStore.write(store, legacySnap, nowUnixMs = t0 + 60_000L))
        assertEquals(1, store.writeCount.get())

        // After Glance delivery is confirmed, steady-state deduplication skips identical writes.
        WidgetSnapshotStore.markWidgetPushDelivered(store, legacySnap, pushedAtEpochMs = t0 + 60_000L)
        assertEquals(2, store.writeCount.get())
        assertFalse(WidgetSnapshotStore.write(store, legacySnap, nowUnixMs = t0 + 130_000L))
        assertEquals(2, store.writeCount.get())
    }

    @Test
    fun widgetSnapshotStoreRetriesInterruptedWidgetDeliveryAfterDebounce() = runTest {
        val store = CountingPreferencesDataStore()
        val t0 = 1_795_876_200_000L
        val snap = GlacierWidgetSnapshot(
            updatedAtUnixMs = t0,
            staleAfterUnixMs = t0 + 300_000L,
            asOfLabel = "as of 0s ago",
            netRealizableDisplay = "12,450.00 USDC",
            accountingMarkDisplay = "12,500.00 USDC",
            isConnected = true,
            privacyRedacted = true,
            globalPrivacyEnforced = false,
        )

        // Initial write succeeds and signals Glance update, but updateAllWidgets() fails/cancels
        // before markWidgetPushDelivered() can run.
        assertTrue(WidgetSnapshotStore.write(store, snap, nowUnixMs = t0))
        assertEquals(1, store.writeCount.get())

        // Still inside 60s debounce window: does not retry-storm Glance or rewrite DataStore.
        assertFalse(WidgetSnapshotStore.write(store, snap, nowUnixMs = t0 + 20_000L))
        assertEquals(1, store.writeCount.get())

        // Once 60s debounce elapses: pending flag is still true, so identical write retries delivery.
        assertTrue(WidgetSnapshotStore.write(store, snap, nowUnixMs = t0 + 60_000L))
        assertEquals(2, store.writeCount.get())

        // Once delivery actually completes, subsequent identical writes deduplicate cleanly.
        WidgetSnapshotStore.markWidgetPushDelivered(store, snap, pushedAtEpochMs = t0 + 60_000L)
        assertEquals(3, store.writeCount.get())
        assertFalse(WidgetSnapshotStore.write(store, snap, nowUnixMs = t0 + 130_000L))
        assertEquals(3, store.writeCount.get())
    }

    @Test
    fun widgetSnapshotStoreIgnoresStaleDeliveryAckWhenNewerSnapshotPersisted() = runTest {
        val store = CountingPreferencesDataStore()
        val t0 = 1_795_876_200_000L
        val snapA = GlacierWidgetSnapshot(
            updatedAtUnixMs = t0,
            staleAfterUnixMs = t0 + 300_000L,
            asOfLabel = "as of 0s ago",
            netRealizableDisplay = "12,450.00 USDC",
            accountingMarkDisplay = "12,500.00 USDC",
            isConnected = true,
            privacyRedacted = true,
            globalPrivacyEnforced = false,
        )
        val snapB = snapA.copy(
            updatedAtUnixMs = t0 + 10_000L,
            netRealizableDisplay = "12,900.00 USDC",
        )

        // 1. Write snapA -> starts Glance update (pending remains true).
        assertTrue(WidgetSnapshotStore.write(store, snapA, nowUnixMs = t0))
        assertEquals(1, store.writeCount.get())

        // 2. Concurrent newer snapB persists inside 60s debounce window (debounced, pending = true).
        assertFalse(WidgetSnapshotStore.write(store, snapB, nowUnixMs = t0 + 10_000L))
        assertEquals(2, store.writeCount.get())

        // 3. Stale ack for snapA arrives late (via both snapshot & JSON overloads): MUST NOT clear
        //    snapB's pending flag or advance snapB's debounce timestamp.
        WidgetSnapshotStore.markWidgetPushDelivered(store, snapA, pushedAtEpochMs = t0 + 11_000L)
        WidgetSnapshotStore.markWidgetPushDelivered(
            store,
            WidgetSnapshotStore.encodeSnapshot(snapA),
            pushedAtEpochMs = t0 + 12_000L,
        )
        assertEquals(4, store.writeCount.get())

        // 4. At t0 + 60s (exact debounce boundary from snapA's write), snapB flushes cleanly.
        assertTrue(WidgetSnapshotStore.write(store, snapB, nowUnixMs = t0 + 60_000L))
        assertEquals(5, store.writeCount.get())

        // 5. Confirm snapB delivery -> steady-state dedup skips further identical writes.
        WidgetSnapshotStore.markWidgetPushDelivered(store, snapB, pushedAtEpochMs = t0 + 60_000L)
        assertEquals(6, store.writeCount.get())
        assertFalse(WidgetSnapshotStore.write(store, snapB, nowUnixMs = t0 + 130_000L))
        assertEquals(6, store.writeCount.get())
    }
}
