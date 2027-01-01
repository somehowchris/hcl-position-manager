package dev.hpm.glacier.bridge

import kotlinx.serialization.SerializationException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * Verifies [RustWireAdapter], [UniFfiHpmCoreClient], and [Blake3] against canonical `snake_case`
 * JSON payloads emitted by `crates/hpm-app-core` (`integrations/hpm-app-ffi`):
 * - Exhaustive command encoding across all Stage A & previously missing commands (`P0-02`).
 * - Exact `offline503` wire serialization & zero fake calldata-hash echo (`P0-02`, `P0-04`).
 * - Stage A snapshot decoding (`operating_mode`, `export_authorization`, `unsigned_execution`,
 *   `joint_valuation` 27 bps vs Solo 41 bps, `strata.look_through_total_mark`, `history.points`
 *   preformatted displays, `sentinel.alerts[].pause_state`).
 * - Pure-Kotlin `Blake3` exact NIST/reference test vectors & `deriveVisualSas` parity (`P0-08`).
 */
class UniFfiHpmCoreClientTest {

    private val baseNowMs = 1_795_876_200_000L

    @Test
    fun decodesCanonicalRustSnakeCaseSnapshotAndReflectsMutations() {
        val fakeBridge = FakeHpmCoreBridge(
            snapshotProvider = { rev, route, theme, privacy ->
                sampleRustSnapshotJson(
                    revision = rev,
                    route = route,
                    theme = theme,
                    privacy = privacy,
                )
            },
        )
        val journal = InMemorySigningIntentStore()
        val client = UniFfiHpmCoreClient(
            bridge = fakeBridge,
            fallbackDelegate = FixtureHpmCoreClient(TestHarnessConfig(fixtureMode = true, frozenClockMs = baseNowMs), journal),
            journalStore = journal,
        )

        val initial = client.snapshot()
        assertEquals(7L, initial.revision)
        assertEquals(2L, initial.sliceRevs.reviewRev)
        assertEquals(4L, initial.sliceRevs.railMapRev)
        assertEquals(5L, initial.sliceRevs.sagaRev)
        assertEquals(6L, initial.sliceRevs.handoffRev)
        assertEquals(AppRoute.REVIEW, initial.shell.activeRoute)
        assertEquals(OperatingMode.LIVE, initial.shell.operatingMode)
        assertEquals(ThemePreference.LIGHT, initial.shell.themeMode)
        assertEquals(PrivacyMode.VISIBLE, initial.shell.privacyMode)
        assertEquals("Rebalance Base Aave + Aero CLM", initial.review.strategyTitle)
        assertEquals(41, initial.review.soloValuation.gapBps)
        assertNotNull(initial.review.jointValuation)
        assertEquals(27, initial.review.jointValuation!!.gapBps)
        assertTrue(initial.review.signGate is SignGateState.Ready)
        assertEquals("39b4f2", (initial.review.signGate as SignGateState.Ready).digestFingerprint6)
        assertTrue(initial.review.exportAuthorization.canLaunchWallet)
        assertNotNull(initial.review.unsignedExecution)
        assertEquals(42L, initial.review.unsignedExecution!!.nonce)
        assertEquals(1, initial.railMap.steps.size)
        assertEquals(1, initial.strata.nodes.size)
        assertEquals("14,200.00 USDC", initial.strata.lookThroughExposureDisplay)
        assertEquals(1, initial.fleet.rows.size)
        assertEquals(1, initial.history.points.size)
        assertEquals("42,630.50 USDC", initial.history.points.first().realizableDisplay)
        assertEquals(1, initial.sagas.activeSagas.size)
        assertEquals("op_stack_canonical", initial.sagas.activeSagas.first().executionMode)
        assertEquals(OpStackWithdrawalPhase.PROVE, initial.sagas.activeSagas.first().opStackPhase)
        assertEquals("Base", initial.shell.snapshotPin.chainLabel)
        assertEquals(54_218_400L, initial.shell.snapshotPin.blockNumber)

        // Navigate -> Fleet mutation appears immediately in decoded snapshot (never overwritten by fixture)
        val navResult = client.dispatch(AppCommand.Navigate(AppRoute.FLEET))
        assertEquals(8L, navResult.revision)
        assertTrue(fakeBridge.lastCommandJson!!.contains("\"cmd\":\"navigate\""))
        assertTrue(fakeBridge.lastCommandJson!!.contains("\"route\":\"fleet\""))
        assertEquals(AppRoute.FLEET, client.snapshot().shell.activeRoute)

        // SetTheme -> Dark
        client.dispatch(AppCommand.SetTheme(ThemePreference.DARK))
        assertEquals(ThemePreference.DARK, client.snapshot().shell.themeMode)

        // snapshotIfChanged returns null when unchanged, decoded snapshot when newer
        assertNull(client.snapshotIfChanged(fakeBridge.revision))
        assertEquals(fakeBridge.revision, client.snapshotIfChanged(fakeBridge.revision - 1L)?.revision)
    }

    @Test
    fun failsLoudlyInsteadOfFallingBackToFixtureOnMalformedSnapshot() {
        val badBridge = FakeHpmCoreBridge(
            snapshotProvider = { _, _, _, _ -> """{"revision":1,"sliceRevs":{}}""" },
        )
        val journal = InMemorySigningIntentStore()
        val client = UniFfiHpmCoreClient(
            bridge = badBridge,
            fallbackDelegate = FixtureHpmCoreClient(TestHarnessConfig(fixtureMode = true, frozenClockMs = baseNowMs), journal),
            journalStore = journal,
        )

        try {
            client.snapshot()
            fail("Expected SerializationException on non-Rust camelCase snapshot")
        } catch (expected: SerializationException) {
            assertTrue(expected.message.orEmpty().contains("slice_revs"))
        }
    }

    @Test
    fun forwardsNativeDispatchEffectsInOrderForTwoPhaseJournalCommit() {
        val effectsPayload = """
            [
              {
                "effect": "persist_signing_intent",
                "intent_id": "intent_safe_001",
                "run_id": "run_001",
                "execution_id": "exec_8a12",
                "approval_digest": "0x9c81d4e70a39b4f2",
                "approval_digest_short": "39b4f2",
                "chain_id": 8453,
                "holder": "0x1111111111111111111111111111111111111111",
                "submitter": "0x2222222222222222222222222222222222222222",
                "nonce": 42,
                "safe_tx_hash": "0x5f9c00000000000000000000000000000000000000000000000000000039b4f2",
                "expected_calldata_keccak": "0xabcdef",
                "max_fee_ceiling_wei": "1000000000000000",
                "gas_ceiling": 250000,
                "transport": "wallet_connect_v2",
                "wallet_name": "Safe Mobile",
                "exported_at_block": 54218400,
                "created_at_unix_ms": $baseNowMs,
                "updated_at_unix_ms": $baseNowMs,
                "expires_at_unix_ms": ${baseNowMs + 116_000L},
                "status": {
                  "collecting_signatures": {
                    "signed_count": 1,
                    "threshold": 2,
                    "shelf_life_unix_ms": ${baseNowMs + 86_400_000L}
                  }
                },
                "observed_tx_hash": null,
                "last_note": "Journaled write-ahead"
              },
              {
                "effect": "launch_external_wallet_handoff",
                "intent_id": "intent_safe_001",
                "transport": "wallet_connect_v2",
                "wallet_name": "Safe Mobile",
                "approval_digest_short": "39b4f2",
                "expires_at_unix_ms": ${baseNowMs + 116_000L}
              },
              {
                "effect": "reconcile_nonce_on_chain",
                "intent_id": "intent_safe_001",
                "chain_id": 8453,
                "submitter": "0x2222222222222222222222222222222222222222",
                "nonce": 42,
                "safe_tx_hash": "0x5f9c00000000000000000000000000000000000000000000000000000039b4f2"
              },
              {
                "effect": "push_watch_snapshot",
                "schema_version": 1,
                "net_realizable_display": "42,630.50 USDC",
                "sentinel_severity": 0
              }
            ]
        """.trimIndent()

        val fakeBridge = FakeHpmCoreBridge(
            nextEffectsJson = effectsPayload,
            snapshotProvider = { rev, route, theme, privacy ->
                sampleRustSnapshotJson(rev, route, theme, privacy)
            },
        )
        val journal = InMemorySigningIntentStore()
        val client = UniFfiHpmCoreClient(
            bridge = fakeBridge,
            fallbackDelegate = FixtureHpmCoreClient(TestHarnessConfig(fixtureMode = true, frozenClockMs = baseNowMs), journal),
            journalStore = journal,
        )

        val result = client.dispatch(AppCommand.TogglePrivacy)
        assertEquals(PrivacyMode.REDACTED, client.snapshot().shell.privacyMode)
        assertEquals(4, result.effects.size)
        assertTrue(result.effects[0] is AppEffect.PersistSigningIntent)
        assertTrue(result.effects[1] is AppEffect.LaunchExternalWallet)
        assertTrue(result.effects[2] is AppEffect.ReconcileNonceOnChain)
        assertEquals(AppEffect.PushWidgetSnapshot, result.effects[3])

        // Two-phase: effect coordinator persists the returned PersistSigningIntent to durable store
        val persist = result.effects[0] as AppEffect.PersistSigningIntent
        journal.saveIntent(persist.intent)
        val persisted = journal.loadIntent("intent_safe_001")
        assertNotNull(persisted)
        assertEquals(SigningIntentStatus.COLLECTING_SIGNATURES, persisted!!.status)
        assertEquals(1, persisted.signedCount)
        assertEquals(2, persisted.signatureThreshold)

        val launch = result.effects[1] as AppEffect.LaunchExternalWallet
        assertEquals("intent_safe_001", launch.intent.intentId)
        assertTrue(launch.deepLinkUri.startsWith("safe://"))
    }

    @Test
    fun encodesAllStageACommandsExhaustivelyAndNeverEchoesCalldataHash() {
        val snap = FixtureHpmCoreClient(TestHarnessConfig(fixtureMode = true, frozenClockMs = baseNowMs)).snapshot()

        val connectJson = RustWireAdapter.encodeCommand(AppCommand.ConnectLiveBackend("http://127.0.0.1:8787"), snap)
        assertTrue(connectJson.contains("\"cmd\":\"connect_live_backend\""))
        assertTrue(connectJson.contains("\"api_base_url\":\"http://127.0.0.1:8787\""))

        val offlineJson = RustWireAdapter.encodeCommand(AppCommand.SetConnectivity(ConnectivityState.OFFLINE_503), snap)
        assertTrue("Must serialize offline503 wire tag, got $offlineJson", offlineJson.contains("\"connectivity\":\"offline503\""))
        assertFalse(offlineJson.contains("offline_503"))

        val enterDemo = RustWireAdapter.encodeCommand(AppCommand.EnterDemoMode, snap)
        assertTrue(enterDemo.contains("\"cmd\":\"enter_demo_mode\""))

        val exitDemo = RustWireAdapter.encodeCommand(AppCommand.ExitDemoMode, snap)
        assertTrue(exitDemo.contains("\"cmd\":\"exit_demo_mode\""))

        val sentinelExit = RustWireAdapter.encodeCommand(AppCommand.PrepareSentinelExit("evt_base_01"), snap)
        assertTrue(sentinelExit.contains("\"cmd\":\"prepare_sentinel_exit\""))
        assertTrue(sentinelExit.contains("\"event_id\":\"evt_base_01\""))

        val sagaReview = RustWireAdapter.encodeCommand(AppCommand.PrepareSagaWave1Review("saga_2c7d14"), snap)
        assertTrue(sagaReview.contains("\"cmd\":\"prepare_saga_wave1_review\""))
        assertTrue(sagaReview.contains("\"saga_id\":\"saga_2c7d14\""))

        val reqRec = RustWireAdapter.encodeCommand(AppCommand.RequestSigningReconciliation("intent_1"), snap)
        assertTrue(reqRec.contains("\"cmd\":\"request_signing_reconciliation\""))

        val persisted = RustWireAdapter.encodeCommand(AppCommand.SigningIntentPersisted("intent_1"), snap)
        assertTrue(persisted.contains("\"cmd\":\"signing_intent_persisted\""))

        val persistFailed = RustWireAdapter.encodeCommand(AppCommand.SigningIntentPersistFailed("intent_1", "disk full"), snap)
        assertTrue(persistFailed.contains("\"cmd\":\"signing_intent_persist_failed\""))

        val launchFailed = RustWireAdapter.encodeCommand(AppCommand.WalletLaunchFailed("intent_1", "wallet missing"), snap)
        assertTrue(launchFailed.contains("\"cmd\":\"wallet_launch_failed\""))

        // P0-04: ReconcileSigningIntent MUST NOT echo expectedCalldataKeccak when observedCalldataKeccak is null!
        val recJson = RustWireAdapter.encodeCommand(
            AppCommand.ReconcileSigningIntent(
                intentId = "intent_1",
                observation = NonceObservation(
                    pendingNonceOnChain = 43L,
                    matchingTxHashFound = "0x1234",
                    observedCalldataKeccak = null,
                    nowUnixMs = baseNowMs,
                ),
            ),
            snap,
        )
        assertTrue(recJson.contains("\"tx_at_leased_nonce\":null"))
        assertFalse(recJson.contains("calldata_keccak"))
    }

    @Test
    fun pureKotlinBlake3MatchesCanonicalVectorsAndDerivesVisualSas() {
        assertEquals(
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            Blake3.hashHex(""),
        )
        assertEquals(
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
            Blake3.hashHex("abc"),
        )
        val sas = Blake3.deriveVisualSas(
            initiatorPk = ByteArray(32) { 0x11 },
            responderPk = ByteArray(32) { 0x22 },
            sasSalt = ByteArray(16) { 0x33 },
        )
        assertEquals("a8a221", sas)
    }

    @Test
    fun decodesRustHclAnalysisObjectFromAnalyzeHcl() {
        val fakeBridge = FakeHpmCoreBridge(
            hclAnalysisJson = """
                {
                  "version": 1,
                  "ok": false,
                  "source_blake3_hex": "00",
                  "error_count": 1,
                  "warning_count": 0,
                  "diagnostics": [
                    {
                      "id": "E1002:4:9:0",
                      "code": "E1002",
                      "hpm_code": "HPM-E1002",
                      "severity": "error",
                      "line": 4,
                      "col": 9,
                      "end_line": 4,
                      "end_col": 18,
                      "message": "Unknown chain slug",
                      "help": "Use base, ethereum, optimism, or arbitrum",
                      "quick_fix_count": 1
                    }
                  ],
                  "symbols": [],
                  "completions": [],
                  "flow_summary": {
                    "mode": "ast_fallback",
                    "schema_generation": "v2",
                    "program_id": null,
                    "node_count": 0,
                    "edge_count": 0,
                    "position_count": 0,
                    "action_count": 0,
                    "chains": []
                  }
                }
            """.trimIndent(),
            snapshotProvider = { rev, route, theme, privacy ->
                sampleRustSnapshotJson(rev, route, theme, privacy)
            },
        )
        val journal = InMemorySigningIntentStore()
        val client = UniFfiHpmCoreClient(
            bridge = fakeBridge,
            fallbackDelegate = FixtureHpmCoreClient(TestHarnessConfig(fixtureMode = true, frozenClockMs = baseNowMs), journal),
            journalStore = journal,
        )

        val diags = client.analyzeHcl("workspace \"demo\" {}")
        assertEquals(1, diags.size)
        assertEquals("E1002", diags[0].code)
        assertEquals(DiagnosticSeverity.ERROR, diags[0].severity)
        assertEquals(4, diags[0].line)
        assertEquals(9, diags[0].column)
    }

    @Test
    fun fleetFilterDeltaRequiresOptInAndExactlyOneFleetRevision() {
        val base = RustWireAdapter.decodeSnapshot(sampleRustSnapshotJson(7L, "fleet", "light", "visible"))
        val next = base.sliceRevs.copy(fleetRev = base.sliceRevs.fleetRev + 1)
        val revs = RustWireAdapter.encodeSliceRevisionsJson(next)
        val raw = """{"revision":8,"slice_revs":$revs,"fleet_filter_v1":{"search_query":"we","chain_filter":null}}"""
        fun decode(reply: String, optIn: Boolean = true) = RustWireAdapter.decodeDirtySlicesPayload(
            rawJson = reply,
            base = base,
            json = DefaultBridgeJson,
            selectedWalletOverride = null,
            allowFleetFilter = optIn,
        )

        val updated = decode(raw)
        assertEquals(base.copy(
            revision = 8,
            sliceRevs = next,
            fleet = base.fleet.copy(searchQuery = "we", selectedChainFilter = "All"),
        ), updated)
        assertTrue(updated.fleet.rows === base.fleet.rows)
        assertEquals("base", decode(raw.replace("null", "\"base\"")).fleet.selectedChainFilter)
        assertTrue(runCatching { decode(raw, optIn = false) }.exceptionOrNull() is SerializationException)
        for (bad in listOf(
            raw.replace("chain_filter", "missing"),
            raw.replace("search_query", "missing"),
            raw.replace("null", "true"),
            raw.replace("\"revision\":8", "\"revision\":9"),
            raw.replace(revs, RustWireAdapter.encodeSliceRevisionsJson(base.sliceRevs)),
            raw.replace(revs, RustWireAdapter.encodeSliceRevisionsJson(next.copy(shellRev = next.shellRev + 1))),
        )) {
            assertTrue(runCatching { decode(bad) }.exceptionOrNull() is SerializationException)
        }
    }

    @Test
    fun fleetIndexBoundsLargeTransientTablesAndRejectsIncompleteOrDuplicateRows() {
        val client = UniFfiHpmCoreClient(
            FakeHpmCoreBridge(snapshotProvider = ::sampleRustSnapshotJson),
            FixtureHpmCoreClient(TestHarnessConfig(fixtureMode = true, frozenClockMs = baseNowMs)),
        )
        val fleet = client.snapshot().fleet
        val row = fleet.rows.single()
        val rows = List(16_385) { row.copy(positionId = it.toString()) }
        fun index(count: Int, selected: List<FleetPositionRow> = rows.take(count)) =
            client.indexFleetRows(fleet.copy(totalPositions = count, rows = selected))

        assertNull(index(31))
        assertEquals(1_024, index(1_024)?.size)
        assertEquals(1_025, index(1_025)?.size)
        assertEquals(16_384, index(16_384)?.size)
        assertNull(index(16_385))
        assertNull(index(10_000, rows.take(9_999)))
        assertNull(index(10_000, rows.take(9_999) + rows.first()))
        assertNull(index(1_024, rows.take(1_023) + row.copy(label = "x".repeat(262_144))))
        assertNull(index(10_000, rows.take(9_999) + row.copy(label = "x".repeat(4_194_304))))
    }

    @Test
    fun fleetMembershipNeedsACompleteTableAndRejectsAmbiguousIds() {
        val base = RustWireAdapter.decodeSnapshot(sampleRustSnapshotJson(7L, "fleet", "light", "visible"))
        val first = base.fleet.rows.single()
        val second = first.copy(positionId = "other", pinned = true)
        val filtered = base.copy(fleet = base.fleet.copy(totalPositions = 2, rows = listOf(second)))
        val all = listOf(first, second).associateBy { it.positionId }
        val revs = RustWireAdapter.encodeSliceRevisionsJson(base.sliceRevs.copy(fleetRev = base.sliceRevs.fleetRev + 1))
        val raw = """{"revision":8,"slice_revs":$revs,"fleet_membership_v1":{"search_query":"","chain_filter":null,"row_ids":["other","pos_1"]}}"""
        fun decode(reply: String, rows: Map<String, FleetPositionRow>? = all) = RustWireAdapter.decodeDirtySlicesPayload(
            rawJson = reply,
            base = filtered,
            json = DefaultBridgeJson,
            selectedWalletOverride = null,
            allowFleetFilter = true,
            allRows = rows,
        )

        val restored = decode(raw).fleet
        assertEquals(filtered.fleet.copy(rows = listOf(second, first)), restored)
        assertTrue(restored.rows.first() === second)
        assertTrue(restored.rows.last() === first)
        assertTrue(runCatching { decode(raw, null) }.exceptionOrNull() is SerializationException)
        assertTrue(runCatching { decode(raw, all - "other") }.exceptionOrNull() is SerializationException)
        for (bad in listOf(
            raw.replace("pos_1", "other"),
            raw.replace("other", "missing"),
            raw.replace("\"other\"", "42"),
            raw.replace("row_ids", "extra"),
            raw.replace("\"revision\":8", "\"revision\":9"),
        )) {
            assertTrue(runCatching { decode(bad) }.exceptionOrNull() is SerializationException)
        }
    }

    @Test
    fun incrementalDispatchSkipsFullSnapshotAndPreDispatchPullAndRecoversOnGap() {
        val sliceBridge = SliceAwareFakeBridge(baseNowMs)
        val journal = InMemorySigningIntentStore()
        val client = UniFfiHpmCoreClient(
            bridge = sliceBridge,
            fallbackDelegate = FixtureHpmCoreClient(TestHarnessConfig(fixtureMode = true, frozenClockMs = baseNowMs), journal),
            journalStore = journal,
        )

        // 1. Initial bootstrap pulls full snapshot ONCE.
        val initial = client.snapshot()
        assertEquals(1, sliceBridge.fullSnapshotCalls)
        assertEquals(1L, initial.revision)

        // 2. Repeated snapshot() & snapshotIfChanged() at same rev make ZERO FFI JSON reads.
        assertEquals(initial, client.snapshot())
        assertNull(client.snapshotIfChanged(initial.revision))
        assertEquals(1, sliceBridge.fullSnapshotCalls)

        // 3. 1 Hz Tick uses single-call dirtySlicesPayloadJson (shell only) and NEVER calls snapshotJson()!
        val tickRes = client.dispatch(AppCommand.Tick(baseNowMs + 1_000L))
        assertEquals(2L, tickRes.revision)
        assertEquals(1, sliceBridge.fullSnapshotCalls)
        assertEquals(1, sliceBridge.dirtyPayloadCalls)
        assertEquals(baseNowMs + 1_000L, client.snapshot().shell.nowUnixMs)
        assertEquals(initial.fleet, client.snapshot().fleet)
        // HpmCoreRepository post-dispatch snapshotIfChanged hits cache with 0 FFI reads.
        assertEquals(2L, client.snapshotIfChanged(1L)?.revision)
        assertEquals(1, sliceBridge.fullSnapshotCalls)

        // 4. UpdateFleetFilter (one of the 7 delta commands) skips pre-dispatch snapshotJson()!
        val filterRes = client.dispatch(AppCommand.UpdateFleetFilter(query = "aero"))
        assertEquals(3L, filterRes.revision)
        assertEquals(1, sliceBridge.fullSnapshotCalls)
        assertEquals(2, sliceBridge.dirtyPayloadCalls)
        assertEquals("aero", client.snapshot().fleet.searchQuery)

        // 5. Fallback to per-slice sliceRevisionsJson() + sliceJson(name) when dirtySlicesPayloadJson returns null.
        sliceBridge.enableAtomicPayload = false
        val navRes = client.dispatch(AppCommand.Navigate(AppRoute.SENTINEL))
        assertEquals(4L, navRes.revision)
        assertEquals(1, sliceBridge.fullSnapshotCalls)
        assertEquals(listOf("shell"), sliceBridge.fetchedSlices)
        assertEquals(AppRoute.SENTINEL, client.snapshot().shell.activeRoute)

        // 6. Contiguous observer wakeup merges only dirty slices; revision gap falls back to full snapshotJson().
        sliceBridge.fetchedSlices.clear()
        sliceBridge.revision = 5L
        sliceBridge.shellRev = 5L
        sliceBridge.route = "history"
        val obsSnap = client.refreshFromRevisionEvent(
            revision = 5L,
            dirtyMask = 1 shl 9,
            dirtySlicesJson = """["shell"]""",
        )
        assertEquals(AppRoute.HISTORY, obsSnap.shell.activeRoute)
        assertEquals(1, sliceBridge.fullSnapshotCalls)
        assertEquals(listOf("shell"), sliceBridge.fetchedSlices)

        // Revision gap (jump 5 -> 9) must fall back cleanly to full snapshotJson().
        sliceBridge.revision = 9L
        sliceBridge.shellRev = 9L
        sliceBridge.route = "sagas"
        val recovered = client.refreshFromRevisionEvent(
            revision = 9L,
            dirtyMask = 1 shl 9,
            dirtySlicesJson = """["shell"]""",
        )
        assertEquals(9L, recovered.revision)
        assertEquals(AppRoute.SAGAS, recovered.shell.activeRoute)
        assertEquals(2, sliceBridge.fullSnapshotCalls)
    }

    @Test
    fun synchronousObserveRevisionsReusesCacheOnTickWithoutFullReload() {
        val sliceBridge = SliceAwareFakeBridge(baseNowMs)
        val journal = InMemorySigningIntentStore()
        val client = UniFfiHpmCoreClient(
            bridge = sliceBridge,
            fallbackDelegate = FixtureHpmCoreClient(TestHarnessConfig(fixtureMode = true, frozenClockMs = baseNowMs), journal),
            journalStore = journal,
        )

        // 1. Initial bootstrap pulls full snapshot ONCE.
        val initial = client.snapshot()
        assertEquals(1, sliceBridge.fullSnapshotCalls)

        // 2. Register an active observer matching native synchronous `HpmCoreHandle::dispatch_json` notifications.
        val observed = mutableListOf<ViewModelSnapshot>()
        val subscription = client.observeRevisions { snap -> observed += snap }

        // 3. Dispatch a shell-only Tick (`dirtyMask != 0`): the synchronous observer updates
        //    `cachedSnapshot` to rev 2 via incremental delta, and `dispatch()` MUST reuse the cache
        //    instead of calling `loadFullSnapshotLocked()` or re-fetching slices a second time!
        val tick1 = client.dispatch(AppCommand.Tick(baseNowMs + 1_000L))
        assertEquals(2L, tick1.revision)
        assertEquals(1, sliceBridge.fullSnapshotCalls)
        assertEquals(1, sliceBridge.dirtyPayloadCalls)
        assertEquals(1, observed.size)
        assertEquals(2L, observed.single().revision)
        assertEquals(baseNowMs + 1_000L, observed.single().shell.nowUnixMs)
        assertEquals(initial.fleet, client.snapshot().fleet)

        // 4. Verify the same single-fetch, zero-full-reload guarantee on the per-slice fallback path.
        sliceBridge.enableAtomicPayload = false
        sliceBridge.fetchedSlices.clear()
        val tick2 = client.dispatch(AppCommand.Tick(baseNowMs + 2_000L))
        assertEquals(3L, tick2.revision)
        assertEquals(1, sliceBridge.fullSnapshotCalls)
        assertEquals(listOf("shell"), sliceBridge.fetchedSlices)
        assertEquals(2, observed.size)
        assertEquals(3L, observed.last().revision)
        assertEquals(baseNowMs + 2_000L, observed.last().shell.nowUnixMs)

        // 5. Unsubscribing stops observer callbacks while dispatch continues incremental syncing cleanly.
        subscription.close()
        sliceBridge.fetchedSlices.clear()
        val tick3 = client.dispatch(AppCommand.Tick(baseNowMs + 3_000L))
        assertEquals(4L, tick3.revision)
        assertEquals(1, sliceBridge.fullSnapshotCalls)
        assertEquals(listOf("shell"), sliceBridge.fetchedSlices)
        assertEquals(2, observed.size)
    }

    private fun sampleRustSnapshotJson(
        revision: Long,
        route: String,
        theme: String,
        privacy: String,
    ): String {
        val b256Exec = "0x" + "8a12".repeat(16)
        val b256Digest = "0x" + "9c81d4e70a39b4f2".repeat(4)
        val b256Calldata = "0x" + "ab34".repeat(16)
        val b256Safe = "0x" + "5f9c".repeat(16)
        return """
        {
          "revision": $revision,
          "slice_revs": {
            "review_rev": 2,
            "rail_map_rev": 4,
            "strata_rev": 1,
            "fleet_rev": 3,
            "history_rev": 1,
            "score_rev": 1,
            "sentinel_rev": 1,
            "saga_rev": 5,
            "handoff_rev": 6,
            "shell_rev": $revision
          },
          "review": {
            "plan_title": "Rebalance Base Aave + Aero CLM",
            "plan_id": "$b256Digest",
            "verdict": "clean",
            "verdict_headline": "Ready to export.",
            "verdict_detail": "All post-condition guards verified.",
            "sign_gate": {
              "state": "ready",
              "execution_id": "$b256Exec",
              "approval_digest": "$b256Digest",
              "approval_digest_short": "39b4f2",
              "expires_at_unix_ms": ${baseNowMs + 116_000L},
              "remaining_secs": 116,
              "ttl_band": "nominal"
            },
            "export_authorization": {
              "can_export_unsigned_json": true,
              "can_launch_wallet": true,
              "can_display_qr": false,
              "requires_caution_confirmation": false,
              "caution_confirmed": true,
              "lock_reason": null
            },
            "unsigned_execution": {
              "execution_id": "$b256Exec",
              "approval_digest": "$b256Digest",
              "plan_id": "$b256Digest",
              "chain_id": 8453,
              "chain_label": "Base",
              "holder": "0x1111111111111111111111111111111111111111",
              "submitter": "0x2222222222222222222222222222222222222222",
              "to": "0x3333333333333333333333333333333333333333",
              "nonce": 42,
              "value_wei": "0",
              "value_display": "0.00 ETH",
              "method_label": "execTransaction",
              "operation_label": "Call",
              "calldata_keccak": "$b256Calldata",
              "max_fee_ceiling_wei": "1000000000000000",
              "gas_ceiling": 250000,
              "safe_tx_hash": "$b256Safe",
              "unsigned_payload_json": "{\"chainId\":8453,\"to\":\"0x3333333333333333333333333333333333333333\",\"nonce\":42,\"data\":\"0x\"}"
            },
            "ttl_clock_display": "01:56",
            "ttl_progress_bps": 9667,
            "has_active_ttl": true,
            "firn_mark": {"raw_signed": "42806000000", "display": "42,806.00", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "$privacy"},
            "ice_realizable": {"raw_signed": "42630500000", "display": "42,630.50", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "$privacy"},
            "joint_realizable": {"raw_signed": "42690400000", "display": "42,690.40", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "$privacy"},
            "joint_gap_bps": 27,
            "gap_amount": {"raw_signed": "175500000", "display": "175.50", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "$privacy"},
            "gap_bps": 41,
            "gap_bps_display": "41 bps",
            "friction": {
              "gas_cost": {"raw_signed": "12000000", "display": "12.00", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "$privacy"},
              "protocol_exit_fees": {"raw_signed": "63500000", "display": "63.50", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "$privacy"},
              "slippage": {"raw_signed": "100000000", "display": "100.00", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "$privacy"},
              "unexplained_leak": {"raw_signed": "0", "display": "0.00", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "$privacy"}
            },
            "guard_checks": [
              {
                "guard_address": "0x3333333333333333333333333333333333333333",
                "label": "HpmPostConditionGuardV2",
                "status": "enforced_verified",
                "codehash_pin_count": 4,
                "min_output_check_count": 2,
                "health_check_count": 1,
                "tone": "lagoon"
              }
            ],
            "hazards": [],
            "certificate": {
              "execution_id": "$b256Exec",
              "approval_digest": "$b256Digest",
              "expires_at_unix_ms": ${baseNowMs + 116_000L},
              "chain_id": 8453,
              "block_number": 54218400,
              "block_hash": "0x8f4c0000000000000000000000000000000000000000000000000000000057e3",
              "block_observed_at_unix_ms": ${baseNowMs - 4_000L},
              "guard_verified": true
            },
            "simulation_status": "certified",
            "active_scenario": "clean_review"
          },
          "rail_map": {
            "layout_hash": "0x1234",
            "async_strategy": "parallel_pre_async",
            "chains": ["base"],
            "nodes": [
              {
                "id": "n1",
                "label": "Supply USDC",
                "chain": "base",
                "wave": 0,
                "kind": "call",
                "protocol": "aave-v3",
                "bundle_id": null,
                "status": "ready",
                "abi_summary": "supply(address,uint256)",
                "is_async_boundary": false,
                "tone": "lagoon"
              }
            ],
            "edges": [],
            "bundles": [],
            "selected_node_id": "n1"
          },
          "strata": {
            "nodes": [
              {
                "id": "pos_1",
                "parent_id": null,
                "depth": 0,
                "label": "Aave v3 USDC",
                "protocol": "Aave v3",
                "chain": "base",
                "layer_kind": "receipt",
                "share_bps": 10000,
                "is_look_through_only": false,
                "firn_mark": {"raw_signed": "42806000000", "display": "42,806.00", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "$privacy"},
                "ice_realizable": {"raw_signed": "42630500000", "display": "42,630.50", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "$privacy"},
                "exit_gap_bps": 41,
                "earned_yield_bps": 520,
                "incentive_bps": 110,
                "expanded": true
              }
            ],
            "owned_total_mark": {"raw_signed": "42806000000", "display": "42,806.00", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "$privacy"},
            "owned_total_realizable": {"raw_signed": "42630500000", "display": "42,630.50", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "$privacy"},
            "look_through_total_mark": {"raw_signed": "14200000000", "display": "14,200.00", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "$privacy"},
            "excluded_look_through_count": 1,
            "is_partial_total": false,
            "selected_node_id": "pos_1"
          },
          "fleet": {
            "search_query": "",
            "chain_filter": null,
            "sort_by": "realizable_desc",
            "total_count": 1,
            "needs_attention_count": 0,
            "total_firn_mark": {"raw_signed": "42806000000", "display": "42,806.00", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "$privacy"},
            "total_ice_realizable": {"raw_signed": "42630500000", "display": "42,630.50", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "$privacy"},
            "delta_24h_display": "+142.10 USDC",
            "aggregate_exit_gap_bps": 41,
            "min_health_factor_bps": 21400,
            "in_transit_usdc_display": "5,000.00 USDC",
            "awaiting_wave1_usdc_display": "0.00 USDC",
            "rows": [
              {
                "id": "pos_1",
                "label": "Aave v3 USDC",
                "protocol": "Aave v3",
                "chain": "base",
                "firn_mark": {"raw_signed": "42806000000", "display": "42,806.00", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "$privacy"},
                "ice_realizable": {"raw_signed": "42630500000", "display": "42,630.50", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "$privacy"},
                "realizable_raw": 42630500000,
                "delta_24h_display": "+142.10 USDC",
                "exit_gap_bps": 41,
                "health_factor_bps": 21400,
                "health_factor_display": "2.14",
                "needs_attention": false,
                "attention_reason": null,
                "tone": "lagoon"
              }
            ]
          },
          "history": {
            "queried_address": "0x1111111111111111111111111111111111111111",
            "completed_address": "0x1111111111111111111111111111111111111111",
            "query_status": {"status": "ready"},
            "is_fixture_data": false,
            "window_days": 7,
            "backfill_completed": 7,
            "backfill_total": 7,
            "twr_bps": 124,
            "twr_display": "+1.24%",
            "mwr_bps": 118,
            "mwr_display": "+1.18%",
            "snapshot_pin_label": "base#54218400",
            "points": [
              {
                "timestamp_unix_ms": $baseNowMs,
                "date_label": "May 14",
                "mark_raw": 42806000000,
                "realizable_raw": 42630500000,
                "mark_display": "42,806.00 USDC",
                "realizable_display": "42,630.50 USDC",
                "exit_gap_bps": 41
              }
            ],
            "export_ready": true
          },
          "score": {
            "file_path": "positions/rebalance.hcl",
            "document_version": 1,
            "buffer": "workspace \"demo\" {}",
            "cursor_utf16": 0,
            "analysis": {
              "version": 1,
              "ok": true,
              "source_blake3_hex": "00",
              "error_count": 0,
              "warning_count": 0,
              "diagnostics": [],
              "symbols": [],
              "completions": [],
              "flow_summary": {
                "mode": "solved",
                "schema_generation": "v2",
                "program_id": null,
                "node_count": 1,
                "edge_count": 0,
                "position_count": 1,
                "action_count": 1,
                "chains": ["base"]
              }
            },
            "catalog_module_count": 12,
            "catalog_contract_count": 48
          },
          "sentinel": {
            "overall_severity": "nominal",
            "summary": "All watched feeds healthy.",
            "feeds": [
              {
                "chain_id": 8453,
                "chain_label": "Base Denim",
                "cadence_label": "200ms",
                "head_block": 54218400,
                "lag_ms": 140,
                "tone": "lagoon"
              }
            ],
            "alerts": [],
            "policies": [],
            "griefing_budget_used_bps": 4,
            "griefing_budget_cap_bps": 100,
            "unacknowledged_count": 0
          },
          "saga": {
            "sagas": [
              {
                "saga_id": "saga_op_001",
                "saga_id_short": "op_001",
                "bridge_protocol": "OP Stack Portal",
                "src_chain_id": 10,
                "src_chain_label": "OP",
                "dst_chain_id": 1,
                "dst_chain_label": "ETH",
                "asset_symbol": "USDC",
                "asset_decimals": 6,
                "expected_amount_raw": 5000000000,
                "actual_delivered_amount_raw": null,
                "state": "source_confirmed",
                "src_tx_hash": "0xaaaa",
                "src_confirmed_block": 100,
                "dst_block_number": null,
                "dst_block_hash": null,
                "current_confirmations": 1,
                "target_confirmations": 6,
                "reorg_rollback_count": 0,
                "wave1_resim": null,
                "wave1_approved_digest": null,
                "wave1_tx_hash": null,
                "eta_p50_secs": 604800,
                "eta_p95_secs": 604800,
                "updated_at_unix_ms": $baseNowMs,
                "status_note": "Waiting to prove output root on L1.",
                "op_stack_phase": "prove"
              }
            ],
            "selected_saga_id": "saga_op_001",
            "active_count": 1,
            "awaiting_wave1_count": 0,
            "in_transit_usdc_display": "5,000.00 USDC",
            "awaiting_wave1_usdc_display": "0.00 USDC"
          },
          "signing_handoff": {
            "active_intent": null,
            "preferred_transport": "wallet_connect_v2",
            "active_digest_short": "39b4f2",
            "plan_id": "$b256Digest",
            "wallet_verification": {
              "wallet_kind": "safe",
              "safe_tx_hash": "$b256Safe",
              "to_short": "0x3333…3333",
              "nonce": 42,
              "operation_label": "Call"
            },
            "co_signer_brief": null,
            "signer_chips": [],
            "ttl_clock_display": "01:56",
            "tone": "lagoon",
            "status_message": "Ready",
            "status": null,
            "sheet_visibility": "closed",
            "link_session": null,
            "history_count": 0
          },
          "shell": {
            "route": "$route",
            "now_unix_ms": $baseNowMs,
            "operating_mode": "live",
            "api_base_url": "http://127.0.0.1:8787",
            "connectivity": "online",
            "theme": "$theme",
            "cvd": "off",
            "contrast": "standard",
            "dynamic_type": "default",
            "locale": "en-US",
            "privacy": "$privacy",
            "base_currency": "USDC",
            "command_palette": "closed",
            "command_palette_query": "",
            "inspector": "closed",
            "block_pin": {
              "chain_id": 8453,
              "chain_label": "Base",
              "block_number": 54218400,
              "block_display": "#54,218,400",
              "block_hash_short": "0x8f4c…57e3",
              "observed_at_unix_ms": ${baseNowMs - 4_000L},
              "age_secs": 4,
              "tone": "neutral"
            },
            "motion_disabled": false,
            "motion_phase_bps": null,
            "fixture_mode": false,
            "active_glow_target": "hpm.review.sign-rail",
            "unread_notifications": 0,
            "last_event_id": null,
            "status_banner": null,
            "onboarding_stage": "paired_ready"
          }
        }
        """.trimIndent()
    }

    private class FakeHpmCoreBridge(
        private val nextEffectsJson: String = "[]",
        private val hclAnalysisJson: String = """{"diagnostics":[]}""",
        private val snapshotProvider: (Long, String, String, String) -> String,
    ) : HpmCoreBridge {
        var revision: Long = 7L
        var route: String = "review"
        var theme: String = "light"
        var privacy: String = "visible"
        var lastCommandJson: String? = null
        private var nextSubscriptionId: Long = 1L
        private val revisionListeners: LinkedHashMap<Long, (Long, Int, String) -> Unit> = linkedMapOf()

        override val abiVersion: String = "test-0.1"
        override val watchSnapshotMaxBytes: Int = HpmCoreBridge.WATCH_SNAPSHOT_MAX_BYTES

        override fun currentRevision(): Long = revision

        override fun dispatchJson(commandJson: String): NativeDispatchOutput {
            lastCommandJson = commandJson
            revision += 1L
            when {
                "\"route\":\"fleet\"" in commandJson -> route = "fleet"
                "\"theme\":\"dark\"" in commandJson -> theme = "dark"
                "\"cmd\":\"toggle_privacy_mode\"" in commandJson -> {
                    privacy = if (privacy == "visible") "redacted" else "visible"
                }
            }
            val result = NativeDispatchOutput(
                revision = revision,
                dirtyMask = 1,
                dirtySlicesJson = "[\"shell\"]",
                effectsJson = nextEffectsJson,
            )
            val listeners = synchronized(revisionListeners) { revisionListeners.values.toList() }
            for (listener in listeners) {
                listener(result.revision, result.dirtyMask, result.dirtySlicesJson)
            }
            return result
        }

        override fun snapshotJson(): String = snapshotProvider(revision, route, theme, privacy)

        override fun snapshotIfChangedJson(sinceRevision: Long): String? =
            if (revision > sinceRevision) snapshotJson() else null

        override fun sliceRevisionsJson(): String = "{}"
        override fun sliceJson(sliceName: String): String = "{}"
        override fun signGateJson(): String = "{}"
        override fun analyzeHclJson(source: String): String = hclAnalysisJson
        override fun exportWatchSnapshotV1(): ByteArray = byteArrayOf()
        override fun subscribeRevisions(
            onRevision: (revision: Long, dirtyMask: Int, dirtySlicesJson: String) -> Unit,
        ): Long = synchronized(revisionListeners) {
            val id = nextSubscriptionId++
            revisionListeners[id] = onRevision
            id
        }
        override fun unsubscribeRevisions(subscriptionId: Long): Boolean = synchronized(revisionListeners) {
            revisionListeners.remove(subscriptionId) != null
        }
        override fun openJournal(path: String): HpmJournalBridge = error("unused in unit test")
        override fun deriveHpmLinkSas(
            initiatorPk: ByteArray,
            responderPk: ByteArray,
            sasSalt: ByteArray,
        ): String = Blake3.deriveVisualSas(initiatorPk, responderPk, sasSalt)
        override fun verifyHpmLinkEnvelope(
            sharedKey: ByteArray,
            envelopeBytes: ByteArray,
            expectedDigestHex: String,
        ): HpmLinkVerifyResult = HpmLinkVerifyResult.Rejected("E8100", "unused")
        override fun validateZeroPiiPushJson(payloadJson: String): Result<String> = Result.success(payloadJson)
        override fun logExitGapPositionBps(gapBps: Int): Int = gapBps
        override fun classifySagaHorizonJson(startedAtUnixMs: Long, nowUnixMs: Long, remainingEtaSecs: Long): String =
            """{"horizon":"active_island"}"""
        override fun evaluatePipelineHeartbeatJson(
            lastHeartbeatUnixMs: Long,
            nowUnixMs: Long,
            priorWarnedStageJson: String?,
        ): String = """{"status":"healthy","silence_secs":0}"""
        override fun overnightSummaryJson(eventsJson: String, generatedAtUnixMs: Long): String =
            """{"event_count":0,"handled_count":0,"generated_at_unix_ms":$generatedAtUnixMs,"headline":"quiet","events":[]}"""
        override fun close() = Unit
    }

    private inner class SliceAwareFakeBridge(
        initialNowMs: Long,
    ) : HpmCoreBridge {
        var revision: Long = 1L
        var shellRev: Long = 1L
        var fleetRev: Long = 1L
        var route: String = "review"
        var nowUnixMs: Long = initialNowMs
        var fleetQuery: String = ""
        var enableAtomicPayload: Boolean = true
        var fullSnapshotCalls: Int = 0
        var dirtyPayloadCalls: Int = 0
        val fetchedSlices: MutableList<String> = mutableListOf()
        private var nextSubscriptionId: Long = 1L
        private val revisionListeners: LinkedHashMap<Long, (Long, Int, String) -> Unit> = linkedMapOf()

        override val abiVersion: String = "test-incremental-0.1"
        override val watchSnapshotMaxBytes: Int = HpmCoreBridge.WATCH_SNAPSHOT_MAX_BYTES

        override fun currentRevision(): Long = revision

        private fun currentSliceRevsJson(): String = """
            {
              "review_rev": 2,
              "rail_map_rev": 4,
              "strata_rev": 1,
              "fleet_rev": $fleetRev,
              "history_rev": 1,
              "score_rev": 1,
              "sentinel_rev": 1,
              "saga_rev": 5,
              "handoff_rev": 6,
              "shell_rev": $shellRev
            }
        """.trimIndent()

        private fun currentShellSliceJson(): String = """
            {
              "route": "$route",
              "now_unix_ms": $nowUnixMs,
              "operating_mode": "live",
              "api_base_url": "http://127.0.0.1:8787",
              "connectivity": "online",
              "theme": "light",
              "cvd": "off",
              "contrast": "standard",
              "dynamic_type": "default",
              "locale": "en-US",
              "privacy": "visible",
              "base_currency": "USDC",
              "command_palette": "closed",
              "command_palette_query": "",
              "inspector": "closed",
              "block_pin": {
                "chain_id": 8453,
                "chain_label": "Base",
                "block_number": 54218400,
                "block_display": "#54,218,400",
                "block_hash_short": "0x8f4c…57e3",
                "observed_at_unix_ms": ${nowUnixMs - 4_000L},
                "age_secs": 4,
                "tone": "neutral"
              },
              "motion_disabled": false,
              "motion_phase_bps": null,
              "fixture_mode": false,
              "active_glow_target": "hpm.review.sign-rail",
              "unread_notifications": 0,
              "last_event_id": null,
              "status_banner": null,
              "onboarding_stage": "paired_ready"
            }
        """.trimIndent()

        private fun currentFleetSliceJson(): String = """
            {
              "search_query": "$fleetQuery",
              "chain_filter": null,
              "sort_by": "realizable_desc",
              "total_count": 1,
              "needs_attention_count": 0,
              "total_firn_mark": {"raw_signed": "42806000000", "display": "42,806.00", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "visible"},
              "total_ice_realizable": {"raw_signed": "42630500000", "display": "42,630.50", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "visible"},
              "delta_24h_display": "+142.10 USDC",
              "aggregate_exit_gap_bps": 41,
              "min_health_factor_bps": 21400,
              "in_transit_usdc_display": "5,000.00 USDC",
              "awaiting_wave1_usdc_display": "0.00 USDC",
              "rows": [
                {
                  "id": "pos_1",
                  "label": "Aave v3 USDC",
                  "protocol": "Aave v3",
                  "chain": "base",
                  "firn_mark": {"raw_signed": "42806000000", "display": "42,806.00", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "visible"},
                  "ice_realizable": {"raw_signed": "42630500000", "display": "42,630.50", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "visible"},
                  "realizable_raw": 42630500000,
                  "delta_24h_display": "+142.10 USDC",
                  "exit_gap_bps": 41,
                  "health_factor_bps": 21400,
                  "health_factor_display": "2.14",
                  "needs_attention": false,
                  "attention_reason": null,
                  "tone": "lagoon"
                }
              ]
            }
        """.trimIndent()

        override fun dispatchJson(commandJson: String): NativeDispatchOutput {
            revision += 1L
            val result = when {
                "\"cmd\":\"tick\"" in commandJson -> {
                    nowUnixMs += 1_000L
                    shellRev += 1L
                    NativeDispatchOutput(
                        revision = revision,
                        dirtyMask = 1 shl 9,
                        dirtySlicesJson = """["shell"]""",
                        effectsJson = "[]",
                    )
                }
                "\"cmd\":\"update_fleet_filter\"" in commandJson -> {
                    fleetQuery = if ("\"search_query\":\"aero\"" in commandJson) "aero" else ""
                    fleetRev += 1L
                    NativeDispatchOutput(
                        revision = revision,
                        dirtyMask = 1 shl 3,
                        dirtySlicesJson = """["fleet"]""",
                        effectsJson = "[]",
                    )
                }
                "\"cmd\":\"navigate\"" in commandJson -> {
                    route = if ("\"route\":\"sentinel\"" in commandJson) "sentinel" else "fleet"
                    shellRev += 1L
                    NativeDispatchOutput(
                        revision = revision,
                        dirtyMask = 1 shl 9,
                        dirtySlicesJson = """["shell"]""",
                        effectsJson = "[]",
                    )
                }
                else -> {
                    shellRev += 1L
                    NativeDispatchOutput(
                        revision = revision,
                        dirtyMask = 1 shl 9,
                        dirtySlicesJson = """["shell"]""",
                        effectsJson = "[]",
                    )
                }
            }
            // Mirror native `HpmCoreHandle::dispatch_json` synchronous observer notification before return.
            val listeners = synchronized(revisionListeners) { revisionListeners.values.toList() }
            for (listener in listeners) {
                listener(result.revision, result.dirtyMask, result.dirtySlicesJson)
            }
            return result
        }

        override fun snapshotJson(): String {
            fullSnapshotCalls += 1
            val base = sampleRustSnapshotJson(revision, route, "light", "visible")
            return base
                .replace("\"fleet_rev\": 3,", "\"fleet_rev\": $fleetRev,")
                .replace("\"shell_rev\": $revision", "\"shell_rev\": $shellRev")
                .replace("\"now_unix_ms\": $baseNowMs,", "\"now_unix_ms\": $nowUnixMs,")
                .replace("\"search_query\": \"\",", "\"search_query\": \"$fleetQuery\",")
        }

        override fun snapshotIfChangedJson(sinceRevision: Long): String? =
            if (revision > sinceRevision) snapshotJson() else null

        override fun sliceRevisionsJson(): String = currentSliceRevsJson()

        override fun sliceJson(sliceName: String): String {
            fetchedSlices += sliceName
            return when (sliceName) {
                "shell" -> currentShellSliceJson()
                "fleet" -> currentFleetSliceJson()
                else -> error("unexpected slice fetch: $sliceName")
            }
        }

        override fun dirtySlicesPayloadJson(dirtyMask: Int): String? {
            if (!enableAtomicPayload) return null
            dirtyPayloadCalls += 1
            val entries = mutableListOf<String>()
            if ((dirtyMask and (1 shl 3)) != 0) entries += "\"fleet\":${currentFleetSliceJson()}"
            if ((dirtyMask and (1 shl 9)) != 0) entries += "\"shell\":${currentShellSliceJson()}"
            return """{"revision":$revision,"slice_revs":${currentSliceRevsJson()},"slices":{${entries.joinToString(",")}}}"""
        }

        override fun signGateJson(): String = "{}"
        override fun analyzeHclJson(source: String): String = """{"diagnostics":[]}"""
        override fun exportWatchSnapshotV1(): ByteArray = byteArrayOf()
        override fun subscribeRevisions(
            onRevision: (revision: Long, dirtyMask: Int, dirtySlicesJson: String) -> Unit,
        ): Long = synchronized(revisionListeners) {
            val id = nextSubscriptionId++
            revisionListeners[id] = onRevision
            id
        }
        override fun unsubscribeRevisions(subscriptionId: Long): Boolean = synchronized(revisionListeners) {
            revisionListeners.remove(subscriptionId) != null
        }
        override fun openJournal(path: String): HpmJournalBridge = error("unused in unit test")
        override fun verifyHpmLinkEnvelope(
            sharedKey: ByteArray,
            envelopeBytes: ByteArray,
            expectedDigestHex: String,
        ): HpmLinkVerifyResult = HpmLinkVerifyResult.Rejected("E8100", "unused")
        override fun validateZeroPiiPushJson(payloadJson: String): Result<String> = Result.success(payloadJson)
        override fun logExitGapPositionBps(gapBps: Int): Int = gapBps
        override fun classifySagaHorizonJson(startedAtUnixMs: Long, nowUnixMs: Long, remainingEtaSecs: Long): String =
            """{"horizon":"active_island"}"""
        override fun evaluatePipelineHeartbeatJson(
            lastHeartbeatUnixMs: Long,
            nowUnixMs: Long,
            priorWarnedStageJson: String?,
        ): String = """{"status":"healthy","silence_secs":0}"""
        override fun overnightSummaryJson(eventsJson: String, generatedAtUnixMs: Long): String =
            """{"event_count":0,"handled_count":0,"generated_at_unix_ms":$generatedAtUnixMs,"headline":"quiet","events":[]}"""
        override fun close() = Unit
    }
}
