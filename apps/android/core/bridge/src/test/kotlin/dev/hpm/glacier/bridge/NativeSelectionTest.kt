package dev.hpm.glacier.bridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Use HPM_RUN_NATIVE_SELECTION_TESTS=1 (or legacy for a pre-extension library) with JNA on the host. */
class NativeSelectionTest {
    private val mode = System.getenv("HPM_RUN_NATIVE_SELECTION_TESTS")
    private val holder = "0x" + "1".repeat(40)
    private val now = TestHarnessConfig.DEFAULT_FIXTURE_CLOCK_MS
    private val config = TestHarnessConfig(fixtureMode = true, frozenClockMs = now)

    private class Probe(val native: HpmCoreBridge) : HpmCoreBridge by native {
        var fullReads = 0
        var sliceReads = 0
        var selections = 0
        var compactReplies = 0
        var omitField: String? = null
        var afterRead: (() -> Unit)? = null

        override fun snapshotJson(): String {
            fullReads++
            return native.snapshotJson()
        }

        override fun dirtySlicesPayloadJson(dirtyMask: Int): String? {
            sliceReads++
            return native.dirtySlicesPayloadJson(dirtyMask)
        }

        override fun dirtySlicesIfChangedJson(sinceRevision: Long, sinceSliceRevsJson: String): String? {
            val raw = native.dirtySlicesIfChangedJson(sinceRevision, sinceSliceRevsJson)
            if ("\"selection_v1\"" in sinceSliceRevsJson) {
                selections++
                if (raw?.contains("\"selection_v1\"") == true) compactReplies++
                afterRead?.invoke()
                omitField?.let { return raw?.replace("\"$it\":", "\"omitted\":") }
            }
            return raw
        }
    }

    private fun open(): Probe {
        assumeTrue(mode == "1" || mode == "legacy")
        // Start from a deterministic offline core regardless of the host's HPM_TEST_* flags.
        val native = checkNotNull(HpmCoreBridgeFactory.tryOpen(config))
        native.dispatchJson(RustWireAdapter.encodeCommand(AppCommand.ExitDemoMode))
        return Probe(native)
    }

    private fun hydrate(vararg ids: String) = AppCommand.HydrateLiveSnapshot(
        LiveSnapshotInput(
            now, 8453, "Base", 1234, "0x" + "2".repeat(64),
            ids.mapIndexed { i, id ->
                LiveFleetRowInput(id, "Position $i", "Pool", "base", 100_000L + i, 99_000L + i)
            },
        ),
    )

    @Test
    fun dispatchPublishesTheNativeSelectionAcrossFiltersModesAndBoundaryIndices() {
        val probe = open()
        UniFfiHpmCoreClient(probe, FixtureHpmCoreClient(config)).use { client ->
            val repo = HpmCoreRepository(client)
            var wallet: ExternalWalletKind? = null
            fun dispatch(cmd: AppCommand): DispatchResult {
                val result = repo.dispatchImmediate(cmd)
                val native = RustWireAdapter.decodeSnapshot(probe.native.snapshotJson(), selectedWalletOverride = wallet)
                assertEquals(native, repo.snapshot.value)
                assertEquals(native.fleet, repo.fleet.value)
                assertEquals(native.history, repo.history.value)
                assertEquals(native.revision, result.revision)
                assertEquals(native.sliceRevs, result.sliceRevs)
                return result
            }

            dispatch(AppCommand.SelectHistoryPoint(0))
            val request = dispatch(AppCommand.QueryHistoryAddress(holder, 3650))
            val seq = request.effects.filterIsInstance<AppEffect.FetchHistoryAnalytics>().single().requestSeq
            val points = List(3650) { i ->
                HistoryPointInput(now + i * 86_400_000L, "Day $i", 100_000L + i, if (i % 23 == 0) null else 99_000L + i)
            }
            dispatch(AppCommand.HistoryQueryCompleted(HistoryQueryResultInput(seq, holder, 3650, points = points)))
            val original = repo.history.value.points
            assertEquals(3650, original.size)
            val reads = probe.fullReads + probe.sliceReads
            for (i in listOf(1, 1, 3649, 0)) dispatch(AppCommand.SelectHistoryPoint(i))
            if (mode == "1") assertSame(original, repo.history.value.points)
            assertEquals(if (mode == "1") 3 else 0, probe.compactReplies)
            assertEquals(reads, probe.fullReads + probe.sliceReads)
            assertEquals(3, probe.selections)
            val beforeMismatch = probe.fullReads
            probe.omitField = "selected_point_index"
            dispatch(AppCommand.SelectHistoryPoint(7))
            probe.omitField = null
            assertEquals(beforeMismatch + 1, probe.fullReads)
            assertEquals(7, repo.history.value.selectedPointIndex)
            for (i in listOf(3650, Int.MAX_VALUE, Int.MIN_VALUE, -1)) dispatch(AppCommand.SelectHistoryPoint(i))

            // The same address keeps its points during refresh. Selection must preserve loading
            // and failure state, and a change of address must invalidate the old points.
            val refresh = dispatch(AppCommand.QueryHistoryAddress(holder, 3650))
            val active = refresh.effects.filterIsInstance<AppEffect.FetchHistoryAnalytics>().single().requestSeq
            dispatch(AppCommand.SelectHistoryPoint(2))
            dispatch(AppCommand.HistoryQueryFailed(active, "Synthetic disconnect"))
            dispatch(AppCommand.SelectHistoryPoint(3))
            assertTrue(repo.history.value.queryStatus is HistoryQueryStatus.Error)
            dispatch(AppCommand.QueryHistoryAddress("0x" + "2".repeat(40)))
            dispatch(AppCommand.SelectHistoryPoint(3))
            assertTrue(repo.history.value.points.isEmpty())

            val id = "pin-\"🧊"
            dispatch(hydrate(id, "other", id))
            val old = repo.fleet.value.rows
            val before = probe.fullReads + probe.sliceReads
            dispatch(AppCommand.ToggleFleetPin(id))
            val rows = repo.fleet.value.rows
            assertEquals(2, rows.count { it.positionId == id && it.pinned })
            if (mode == "1") {
                assertSame(old.single { it.positionId == "other" }, rows.single { it.positionId == "other" })
            }
            assertEquals(if (mode == "1") probe.selections else 0, probe.compactReplies)
            assertEquals(before, probe.fullReads + probe.sliceReads)
            val beforeMissingPin = probe.fullReads
            probe.omitField = if (mode == "1") "pinned" else "pinned_ids"
            dispatch(AppCommand.ToggleFleetPin(id))
            probe.omitField = null
            assertEquals(beforeMissingPin + 1, probe.fullReads)
            dispatch(AppCommand.ToggleFleetPin("missing"))
            dispatch(AppCommand.UpdateFleetFilter(query = "Position 1"))
            dispatch(AppCommand.ToggleFleetPin(id))
            dispatch(AppCommand.UpdateFleetFilter(query = ""))
            dispatch(AppCommand.EnterDemoMode)
            dispatch(AppCommand.ToggleFleetPin(repo.fleet.value.rows.first().positionId))
            dispatch(AppCommand.SelectHistoryPoint(0))
            dispatch(AppCommand.ExitDemoMode)
            dispatch(AppCommand.SetWatchOnlyAddress(holder))
            dispatch(AppCommand.ToggleFleetPin("missing"))
            dispatch(AppCommand.ConnectLiveBackend("http://127.0.0.1:8787"))
            dispatch(hydrate("fresh"))
            wallet = ExternalWalletKind.RAINBOW
            dispatch(AppCommand.SelectSigningWallet(ExternalWalletKind.RAINBOW, SigningTransportKind.WALLET_CONNECT_V2))
            dispatch(AppCommand.ToggleFleetPin("fresh"))
        }
    }

    @Test
    fun selectionMissesAfterATickDoNotRefreshUnrelatedTimeDependentSlices() {
        val probe = open()
        UniFfiHpmCoreClient(probe, FixtureHpmCoreClient(config)).use { client ->
            val repo = HpmCoreRepository(client)
            repo.dispatchImmediate(hydrate("visible", "hidden"))
            repo.dispatchImmediate(AppCommand.UpdateFleetFilter(query = "Position 0"))
            val request = repo.dispatchImmediate(AppCommand.QueryHistoryAddress(holder, 2))
            val seq = request.effects.filterIsInstance<AppEffect.FetchHistoryAnalytics>().single().requestSeq
            val points = listOf(HistoryPointInput(now, "Day 1"), HistoryPointInput(now + 1, "Day 2"))
            repo.dispatchImmediate(AppCommand.HistoryQueryCompleted(HistoryQueryResultInput(seq, holder, 2, points = points)))
            repo.dispatchImmediate(AppCommand.SelectHistoryPoint(0))
            repo.dispatchImmediate(AppCommand.Tick(now + 18_000))
            val before = repo.snapshot.value
            val full = probe.fullReads
            val slices = probe.sliceReads
            val selections = probe.selections
            for (cmd in listOf(
                AppCommand.ToggleFleetPin("hidden"),
                AppCommand.ToggleFleetPin("missing"),
                AppCommand.SelectHistoryPoint(Int.MAX_VALUE),
                AppCommand.SelectHistoryPoint(-1),
            )) {
                repo.dispatchImmediate(cmd)
                val exact = RustWireAdapter.decodeSnapshot(probe.native.snapshotJson())
                assertEquals(exact.fleet, repo.fleet.value)
                assertEquals(exact.history, repo.history.value)
                assertSame(before.sentinel, repo.snapshot.value.sentinel)
                assertEquals(repo.sentinel.value, repo.snapshot.value.sentinel)
            }
            assertEquals(full, probe.fullReads)
            assertEquals(slices + 4, probe.sliceReads)
            assertEquals(selections, probe.selections)
        }
    }

    @Test
    fun sharedHandleResyncsPreexistingStateGapsAndAnInterleavedDispatch() {
        val probe = open()
        UniFfiHpmCoreClient(probe, FixtureHpmCoreClient(config)).use { client ->
            val other = UniFfiHpmCoreClient(probe.native, FixtureHpmCoreClient(config))
            other.dispatch(hydrate("one", "two"))
            other.dispatch(AppCommand.ToggleFleetPin("one"))
            client.dispatch(AppCommand.ToggleFleetPin("two")) // No prior snapshot on this client.
            val repo = HpmCoreRepository(client)
            val pin = AppCommand.ToggleFleetPin("one")
            fun verify() = assertEquals(RustWireAdapter.decodeSnapshot(probe.native.snapshotJson()), repo.snapshot.value)
            assertTrue(repo.fleet.value.rows.single { it.positionId == "one" }.pinned)
            verify()
            repo.dispatchImmediate(pin)
            verify()
            other.dispatch(AppCommand.ToggleFleetPin("two"))
            repo.dispatchImmediate(pin)
            verify()
            assertEquals(2, probe.fullReads)
            probe.afterRead = { other.dispatch(AppCommand.UpdateFleetFilter(query = "Position 1")) }
            repo.dispatchImmediate(pin)
            probe.afterRead = null
            verify()
            assertEquals(3, probe.fullReads)
            val selections = probe.selections
            val observed = mutableListOf<ViewModelSnapshot>()
            client.observeRevisions { observed += it }.use {
                repo.dispatchImmediate(AppCommand.ToggleFleetPin("two"))
            }
            verify()
            assertEquals(repo.snapshot.value, observed.single())
            assertEquals(selections, probe.selections)
        }
    }
}
