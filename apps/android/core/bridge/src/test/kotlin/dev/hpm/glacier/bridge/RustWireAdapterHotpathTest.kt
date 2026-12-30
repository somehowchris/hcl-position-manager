package dev.hpm.glacier.bridge

import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.math.BigInteger
import java.util.Random

/**
 * Verifies hot-path algorithmic parity & edge cases in [RustWireAdapter]:
 * - [RustWireAdapter.IntIntNextFreeTable] DSU collision probe vs naive `HashSet<Pair<Int, Int>>`
 *   oracle across same-wave bursts, out-of-order waves, negative wave columns, `(0, 0)` and
 *   `(Int.MIN_VALUE, 0)` sentinel edge keys, and 100 randomized fuzz DAGs.
 * - [RustWireAdapter.parseBigIntClampedLong] exact parity with `BigInteger` across `Long.MIN_VALUE`,
 *   `Long.MAX_VALUE`, +/-1 boundary overflows, 256-bit integers, `+` prefix, `-0`, whitespace, and
 *   malformed inputs.
 * - [RustWireAdapter.decodeEffects] lazy lookup precedence (active sagas before completed sagas,
 *   active signing intent before journal history) for single- and multi-effect batches.
 * - Single-pass `decodeRailMapSlice`, `decodeStrataSlice`, `decodeFleetSlice`,
 *   `decodeHistorySlice`, and `decodeSentinelSlice` parity and error semantics.
 */
class RustWireAdapterHotpathTest {

    private val baseNowMs = 1_795_876_200_000L

    @Test
    fun liveSnapshotCommandKeepsExplicitDefaultsAndEmptySagas() {
        val payload = LiveSnapshotInput(10L, 42L, "Test", 99L, "0x0")
        val prefix = """{"cmd":"hydrate_live_snapshot","server_now_unix_ms":10,"chain_id":42,"chain_label":"Test","block_number":99,"block_hash":"0x0","fleet_rows":["""
        val suffix = """],"sagas":[]}"""
        assertEquals(prefix + suffix, RustWireAdapter.encodeCommand(AppCommand.HydrateLiveSnapshot(payload)))

        val row = LiveFleetRowInput("p", "雪\"\\\n", "貸", "chain", Long.MIN_VALUE, Long.MAX_VALUE)
        val raw = RustWireAdapter.encodeCommand(
            AppCommand.HydrateLiveSnapshot(payload.copy(fleetRows = listOf(row))),
            json = Json { prettyPrint = true },
        )
        assertEquals(
            prefix +
                """{"id":"p","label":"雪\"\\\n","protocol":"貸","chain":"chain","firn_mark_raw":-9223372036854775808,"ice_realizable_raw":9223372036854775807,""" +
                """"delta_24h_raw":0,"exit_gap_bps":0,"health_factor_bps":null,"needs_attention":false,"attention_reason":null,"tone":"lagoon"}""" +
                suffix,
            raw,
        )
    }

    @Test
    fun historyCommandPreservesUnpricedBreaksAndPointOrder() {
        val payload = HistoryQueryResultInput(
            requestSeq = 3L,
            address = "synthetic",
            points = listOf(HistoryPointInput(1L, "before"), HistoryPointInput(2L, "after", -5L, 7L, 12)),
        )
        assertEquals(
            """{"cmd":"history_query_completed","request_seq":3,"address":"synthetic","window_days":90,"twr_bps":0,"mwr_bps":0,"snapshot_pin_label":"","points":[""" +
                """{"timestamp_unix_ms":1,"date_label":"before","mark_raw":null,"realizable_raw":null,"exit_gap_bps":null},""" +
                """{"timestamp_unix_ms":2,"date_label":"after","mark_raw":-5,"realizable_raw":7,"exit_gap_bps":12}]}""",
            RustWireAdapter.encodeCommand(AppCommand.HistoryQueryCompleted(payload)),
        )
    }

    @Test
    fun nextFreeTableHandlesZeroSentinelMinIntAndNegativeWaves() {
        val table = RustWireAdapter.IntIntNextFreeTable(expectedEntries = 4)
        val oracle = HashSet<Pair<Int, Int>>()

        fun check(lane: Int, wave: Int) {
            var expected = wave
            while (!oracle.add(lane to expected)) {
                expected += 1
            }
            val actual = table.claimNextFree(lane, wave)
            assertEquals("Mismatch for lane=$lane wave=$wave", expected, actual)
        }

        // Packed key 0L = (0, 0) and Long.MIN_VALUE = (Int.MIN_VALUE, 0)
        check(0, 0)
        check(0, 0)
        check(Int.MIN_VALUE, 0)
        check(Int.MIN_VALUE, 0)
        check(Int.MIN_VALUE, -1)
        check(Int.MIN_VALUE, -1)

        // Negative wave columns spanning across zero
        for (i in 0 until 64) {
            check(1, -10)
        }
        // Reverse-ordered fill forcing path compression across already-occupied ranges
        for (c in 30 downTo -30) {
            check(2, c)
        }
        for (i in 0 until 20) {
            check(2, -30)
        }
        // Int.MAX_VALUE 32-bit wraparound parity
        check(3, Int.MAX_VALUE)
        check(3, Int.MAX_VALUE)
    }

    @Test
    fun nextFreeTableMatchesOracleAcross100RandomizedFuzzDags() {
        val rng = Random(0x10B1_D501L)
        var totalPlacements = 0
        for (dag in 0 until 100) {
            val nodeCount = 50 + rng.nextInt(200)
            val laneCount = 1 + rng.nextInt(6)
            val waveRange = 1 + rng.nextInt(40)
            val waveBias = -rng.nextInt(20)
            val table = RustWireAdapter.IntIntNextFreeTable(expectedEntries = nodeCount / 2)
            val oracle = HashSet<Pair<Int, Int>>(nodeCount * 2)

            for (i in 0 until nodeCount) {
                val lane = rng.nextInt(laneCount)
                val requested = if (dag % 5 == 0) {
                    waveBias // heavy same-wave collision stress
                } else {
                    waveBias + rng.nextInt(waveRange)
                }
                var expected = requested
                while (!oracle.add(lane to expected)) {
                    expected += 1
                }
                val actual = table.claimNextFree(lane, requested)
                assertEquals("DAG #$dag node #$i lane=$lane wave=$requested", expected, actual)
                totalPlacements += 1
            }
        }
        assertTrue("Expected >= 10,000 fuzz placements, got $totalPlacements", totalPlacements >= 10_000)
    }

    @Test
    fun railMapDecodeHandlesSameWaveNegativeColumnsDuplicateChainsAndBundles() {
        val nodeCount = 250
        val nodesJson = buildString {
            append('[')
            for (i in 0 until nodeCount) {
                if (i > 0) append(',')
                val chain = when (i % 4) {
                    0 -> "base"
                    1 -> "ethereum"
                    2 -> "unknown_chain"
                    else -> "base"
                }
                val wave = if (i % 5 == 0) -2 else 0
                val isBoundary = i == 7
                append(
                    """{"id":"n$i","label":"Step $i","chain":"$chain","wave":$wave,"kind":"call","protocol":"aave-v3","bundle_id":null,"status":"ready","abi_summary":"supply(address,uint256)","is_async_boundary":$isBoundary,"tone":"lagoon"}""",
                )
            }
            append(']')
        }

        val raw = buildMinimalSnapshotJson(
            railMapJson = """
                {
                  "layout_hash": "0xabcd",
                  "async_strategy": "parallel_pre_async",
                  "chains": ["base", "ethereum", "base"],
                  "nodes": $nodesJson,
                  "edges": [
                    {"from_id": "n0", "to_id": "n7"},
                    {"from_id": "n1", "to_id": "n2"}
                  ],
                  "bundles": [
                    {"id": "b1", "label": "Wave 0 Bundle", "chain": "ethereum", "wave": 5, "node_ids": ["n1", "n5", "n9", "missing_node"]},
                    {"id": "b2", "label": "Empty Bundle", "chain": "base", "wave": -3, "node_ids": ["nonexistent"]}
                  ],
                  "selected_node_id": null
                }
            """.trimIndent(),
        )

        val snap = RustWireAdapter.decodeSnapshot(raw)
        val rail = snap.railMap
        assertEquals(nodeCount, rail.steps.size)
        assertEquals("n0", rail.selectedStepId)

        // Verify oracle placement parity for every step
        val oracle = HashSet<Pair<Int, Int>>()
        val lanes = listOf("base", "ethereum", "base")
        val colById = HashMap<String, Int>()
        for (i in 0 until nodeCount) {
            val step = rail.steps[i]
            val expectedLane = lanes.indexOf(step.chainLabel).coerceAtLeast(0)
            assertEquals(expectedLane, step.laneIndex)
            var expectedCol = if (i % 5 == 0) -2 else 0
            while (!oracle.add(expectedLane to expectedCol)) {
                expectedCol += 1
            }
            assertEquals("Step n$i column mismatch", expectedCol, step.columnIndex)
            colById[step.stepId] = expectedCol
        }

        assertEquals(2, rail.edges.size)
        assertTrue(rail.edges[0].isAsyncBridge)
        assertFalse(rail.edges[1].isAsyncBridge)

        assertEquals(2, rail.bundles.size)
        val b1 = rail.bundles[0]
        assertEquals(1, b1.laneIndex)
        val expectedB1Cols = listOf(colById["n1"]!!, colById["n5"]!!, colById["n9"]!!)
        assertEquals(expectedB1Cols.min(), b1.startColumn)
        assertEquals(expectedB1Cols.max(), b1.endColumn)

        val b2 = rail.bundles[1]
        assertEquals(0, b2.laneIndex)
        assertEquals(-3, b2.startColumn)
        assertEquals(-3, b2.endColumn)
    }

    @Test
    fun bigIntClampedLongMatchesBigIntegerExactlyAcrossAllEdgeCases() {
        val minBi = BigInteger.valueOf(Long.MIN_VALUE)
        val maxBi = BigInteger.valueOf(Long.MAX_VALUE)

        val cases = listOf(
            "0",
            "-0",
            "+0",
            "1",
            "-1",
            "+123",
            "-123",
            "00000000000000000000012345",
            "-00000000000000000000012345",
            Long.MAX_VALUE.toString(),
            Long.MIN_VALUE.toString(),
            "+${Long.MAX_VALUE}",
            "9223372036854775808", // Long.MAX_VALUE + 1
            "-9223372036854775809", // Long.MIN_VALUE - 1
            "115792089237316195423570985008687907853269984665640564039457584007913129639935", // uint256::MAX
            "-115792089237316195423570985008687907853269984665640564039457584007913129639936", // -2^256
            "",
            "+",
            "-",
            "+-1",
            "--1",
            "++1",
            " 123",
            "123 ",
            "12.34",
            "1_000",
            "0x10",
            "not_a_number",
            "NaN",
            "\u0661\u0662", // Arabic-Indic digits
            "\uFF11\uFF12", // Fullwidth digits
            "-\u0661\u0662",
        )

        for (raw in cases) {
            val expectedBi = raw.toBigIntegerOrNull()
            if (expectedBi != null) {
                val expected = expectedBi.coerceIn(minBi, maxBi).toLong()
                val actual = RustWireAdapter.parseBigIntClampedLong(raw, "test_field")
                assertEquals("Parity mismatch for '$raw'", expected, actual)
            } else {
                try {
                    RustWireAdapter.parseBigIntClampedLong(raw, "test_field")
                    fail("Expected SerializationException for invalid input '$raw'")
                } catch (_: SerializationException) {
                    // Expected
                }
            }
        }
    }

    @Test
    fun decodeEffectsPreservesActiveOverCompletedSagaPrecedenceAndHandlesBatches() {
        val baseSnap = RustWireAdapter.decodeSnapshot(buildMinimalSnapshotJson())
        val activeShared = sampleSaga("saga_dup", SagaPhase.DEST_OBSERVED_UNFINALIZED, "Active Bridge")
        val completedShared = sampleSaga("saga_dup", SagaPhase.COMPLETED, "Completed Bridge")
        val completedOnly = sampleSaga("saga_done", SagaPhase.COMPLETED, "Done Bridge")

        val extraActive = (0 until 100).map { i ->
            sampleSaga("saga_act_$i", SagaPhase.SOURCE_CONFIRMED, "Active $i")
        }
        val extraCompleted = (0 until 100).map { i ->
            sampleSaga("saga_cmp_$i", SagaPhase.COMPLETED, "Completed $i")
        }

        val snap = baseSnap.copy(
            sagas = baseSnap.sagas.copy(
                activeSagas = listOf(activeShared) + extraActive,
                completedSagas = listOf(completedShared, completedOnly) + extraCompleted,
            ),
        )

        // Single-effect batch (linear zero-map path)
        val singleEffects = RustWireAdapter.decodeEffects(
            """[{"effect":"update_live_activity","kind":"bridge_saga","entity_id":"saga_dup","status_label":"fallback","tone":"lagoon"}]""",
            snap,
        )
        assertEquals(1, singleEffects.size)
        val singleSaga = (singleEffects[0] as AppEffect.UpdateLiveSagaChip).saga
        assertEquals("Active Bridge", singleSaga.bridgeProtocol)
        assertEquals(SagaPhase.DEST_OBSERVED_UNFINALIZED, singleSaga.phase)

        // Multi-effect batch (lazy HashMap index path)
        val batchJson = buildString {
            append('[')
            append("""{"effect":"update_live_activity","kind":"bridge_saga","entity_id":"saga_dup","status_label":"fb","tone":"lagoon"},""")
            append("""{"effect":"update_live_activity","kind":"bridge_saga","entity_id":"saga_done","status_label":"fb","tone":"lagoon"},""")
            append("""{"effect":"update_live_activity","kind":"bridge_saga","entity_id":"saga_missing","status_label":"Not found","tone":"neutral"},""")
            for (i in 0 until 100) {
                append("""{"effect":"update_live_activity","kind":"bridge_saga","entity_id":"saga_act_$i","status_label":"fb","tone":"lagoon"},""")
                append("""{"effect":"update_live_activity","kind":"bridge_saga","entity_id":"saga_cmp_$i","status_label":"fb","tone":"lagoon"}""")
                if (i < 99) append(',')
            }
            append(']')
        }

        val batchEffects = RustWireAdapter.decodeEffects(batchJson, snap)
        assertEquals(203, batchEffects.size)
        assertEquals("Active Bridge", (batchEffects[0] as AppEffect.UpdateLiveSagaChip).saga.bridgeProtocol)
        assertEquals("Done Bridge", (batchEffects[1] as AppEffect.UpdateLiveSagaChip).saga.bridgeProtocol)
        assertEquals("Not found", (batchEffects[2] as AppEffect.ToastNotice).message)
        assertEquals("Active 99", (batchEffects[201] as AppEffect.UpdateLiveSagaChip).saga.bridgeProtocol)
        assertEquals("Completed 99", (batchEffects[202] as AppEffect.UpdateLiveSagaChip).saga.bridgeProtocol)
    }

    @Test
    fun singlePassSliceDecodersPreserveStrataHistoryFleetAndSentinelSemantics() {
        val raw = buildMinimalSnapshotJson(
            strataJson = """
                {
                  "nodes": [
                    {
                      "id": "child_1",
                      "parent_id": "parent_1",
                      "depth": 1,
                      "label": "Child Pool",
                      "protocol": "Aave v3",
                      "chain": "base",
                      "share_bps": 10000,
                      "is_look_through_only": true,
                      "firn_mark": {"raw_signed": "100", "display": "1.00", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "visible"},
                      "ice_realizable": {"raw_signed": "99", "display": "0.99", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "visible"},
                      "exit_gap_bps": 10,
                      "earned_yield_bps": 100,
                      "incentive_bps": 0,
                      "expanded": true
                    },
                    {
                      "id": "parent_1",
                      "parent_id": null,
                      "depth": 0,
                      "label": "Parent Vault",
                      "protocol": "Morpho",
                      "chain": "base",
                      "share_bps": 10000,
                      "is_look_through_only": false,
                      "firn_mark": {"raw_signed": "100", "display": "1.00", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "visible"},
                      "ice_realizable": {"raw_signed": "99", "display": "0.99", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "visible"},
                      "exit_gap_bps": 10,
                      "earned_yield_bps": 100,
                      "incentive_bps": 0,
                      "expanded": true
                    }
                  ],
                  "owned_total_mark": {"raw_signed": "100", "display": "1.00", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "visible"},
                  "owned_total_realizable": {"raw_signed": "99", "display": "0.99", "unit": "USDC", "decimals": 6, "locale": "en-US", "privacy": "visible"},
                  "look_through_total_mark": null,
                  "excluded_look_through_count": 1,
                  "is_partial_total": false,
                  "selected_node_id": "parent_1"
                }
            """.trimIndent(),
            historyJson = """
                {
                  "queried_address": "0x1111111111111111111111111111111111111111",
                  "completed_address": null,
                  "query_status": {"status": "loaded"},
                  "is_fixture_data": false,
                  "window_days": 30,
                  "backfill_completed": 30,
                  "backfill_total": 30,
                  "twr_display": "+1.00%",
                  "mwr_display": "+0.90%",
                  "snapshot_pin_label": "base#54,218,400",
                  "points": [
                    {"timestamp_unix_ms": $baseNowMs, "date_label": "D1", "mark_raw": "9223372036854775808", "realizable_raw": "-9223372036854775809", "exit_gap_bps": 12},
                    {"timestamp_unix_ms": ${baseNowMs + 1000L}, "date_label": "D2", "mark_raw": null, "realizable_raw": "1000", "exit_gap_bps": null},
                    {"timestamp_unix_ms": ${baseNowMs + 2000L}, "date_label": "D3", "mark_raw": "2000", "realizable_raw": null, "exit_gap_bps": null}
                  ],
                  "export_ready": true
                }
            """.trimIndent(),
            sentinelJson = """
                {
                  "overall_severity": "caution",
                  "summary": "1 unresolved",
                  "feeds": [
                    {"chain_label": "Base", "cadence_label": "200ms", "head_block": 54218400, "lag_ms": 100, "tone": "garnet"}
                  ],
                  "policies": [
                    {"policy_id": "pol_1", "position_id": "old_pos", "paused": false},
                    {"policy_id": "pol_1", "position_id": "new_pos", "paused": true}
                  ],
                  "alerts": [
                    {
                      "event_id": "evt_1",
                      "policy_id": "pol_1",
                      "chain_label": "Base",
                      "block_number": 54218400,
                      "trigger_kind": "Depeg",
                      "severity": "critical",
                      "summary": "Active alert",
                      "top_frame_indices": [1, 3],
                      "resolved": false
                    },
                    {
                      "event_id": "evt_2",
                      "policy_id": "pol_2",
                      "chain_label": "Base",
                      "block_number": 54218401,
                      "trigger_kind": "Noise",
                      "severity": "nominal",
                      "summary": "Resolved alert",
                      "top_frame_indices": [],
                      "resolved": true
                    }
                  ],
                  "griefing_budget_used_bps": 5,
                  "griefing_budget_cap_bps": 100
                }
            """.trimIndent(),
        )

        val snap = RustWireAdapter.decodeSnapshot(raw)
        // Strata: child came BEFORE parent in JSON, parent must still have hasChildren = true
        assertFalse(snap.strata.nodes[0].hasChildren)
        assertTrue(snap.strata.nodes[1].hasChildren)

        // History: clamping + unpriced count + pin block number digits
        assertEquals(2, snap.history.unpricedCount)
        assertEquals(Long.MAX_VALUE, snap.history.points[0].markMinor)
        assertEquals(Long.MIN_VALUE, snap.history.points[0].realizableMinor)
        assertNull(snap.history.points[1].markMinor)
        assertTrue(snap.history.points[1].isUnpricedGap)
        assertEquals(54_218_400L, snap.history.pinnedCheckpoints.single().blockNumber)

        // Sentinel: last-wins policy mapping + unresolved fallback count + top frames
        assertFalse(snap.sentinel.chainFeeds.single().healthy)
        assertEquals(1, snap.sentinel.unresolvedCount)
        assertEquals("new_pos", snap.sentinel.alerts[0].positionId)
        assertTrue(snap.sentinel.alerts[0].policyPaused)
        assertEquals(listOf(1, 3), snap.sentinel.alerts[0].onnxTopFrames)
        assertTrue(snap.sentinel.alerts[1].onnxTopFrames.isEmpty())
    }

    private fun sampleSaga(id: String, phase: SagaPhase, protocol: String): BridgeSaga = BridgeSaga(
        sagaId = id,
        sagaIdShort = id.takeLast(6),
        routeLabel = "OP \u2192 ETH",
        bridgeProtocol = protocol,
        executionMode = "async_bridge",
        phase = phase,
        srcChainId = 10L,
        dstChainId = 1L,
        confirmationsCurrent = 1,
        confirmationsTarget = 6,
        confirmationsChain = "ETH",
        startedAtUnixMs = baseNowMs,
        etaSeconds = 120L,
        expectedDeliveredDisplay = "1,000.00 USDC",
        wave1ResimVerified = false,
        reorgCount = 0,
        reorgNotice = null,
    )

    private fun buildMinimalSnapshotJson(
        railMapJson: String = """{"layout_hash":"0x1","async_strategy":"parallel","chains":["base"],"nodes":[],"edges":[],"bundles":[],"selected_node_id":null}""",
        strataJson: String = """{"nodes":[],"owned_total_mark":{"raw_signed":"0","display":"0.00","unit":"USDC","decimals":6,"locale":"en-US","privacy":"visible"},"owned_total_realizable":{"raw_signed":"0","display":"0.00","unit":"USDC","decimals":6,"locale":"en-US","privacy":"visible"},"excluded_look_through_count":0,"is_partial_total":false,"selected_node_id":null}""",
        historyJson: String = """{"queried_address":"0x1111111111111111111111111111111111111111","window_days":7,"backfill_completed":7,"backfill_total":7,"snapshot_pin_label":"base#100","points":[],"export_ready":true}""",
        sentinelJson: String = """{"overall_severity":"nominal","summary":"ok","feeds":[],"alerts":[],"policies":[]}""",
    ): String {
        val b256 = "0x" + "ab12".repeat(16)
        val amt = """{"raw_signed":"0","display":"0.00","unit":"USDC","decimals":6,"locale":"en-US","privacy":"visible"}"""
        return """
        {
          "revision": 1,
          "slice_revs": {
            "review_rev": 1, "rail_map_rev": 1, "strata_rev": 1, "fleet_rev": 1,
            "history_rev": 1, "score_rev": 1, "sentinel_rev": 1, "saga_rev": 1,
            "handoff_rev": 1, "shell_rev": 1
          },
          "review": {
            "plan_title": "Test Plan",
            "plan_id": "$b256",
            "verdict": "clean",
            "verdict_headline": "Ready",
            "verdict_detail": "Verified",
            "sign_gate": {"state": "simulation_pending", "status_label": "idle"},
            "export_authorization": {"can_export_unsigned_json": false, "can_launch_wallet": false, "can_display_qr": false, "requires_caution_confirmation": false, "caution_confirmed": false, "lock_reason": null},
            "unsigned_execution": null,
            "ttl_clock_display": "00:00",
            "ttl_progress_bps": 0,
            "has_active_ttl": false,
            "firn_mark": $amt,
            "ice_realizable": $amt,
            "gap_amount": $amt,
            "gap_bps": 0,
            "gap_bps_display": "0 bps",
            "friction": {"gas_cost": $amt, "protocol_exit_fees": $amt, "slippage": $amt, "unexplained_leak": $amt},
            "guard_checks": [],
            "hazards": [],
            "certificate": null,
            "simulation_status": "idle",
            "active_scenario": "clean_review"
          },
          "rail_map": $railMapJson,
          "strata": $strataJson,
          "fleet": {
            "search_query": "",
            "chain_filter": null,
            "sort_by": "realizable_desc",
            "total_count": 0,
            "needs_attention_count": 0,
            "total_firn_mark": $amt,
            "total_ice_realizable": $amt,
            "aggregate_exit_gap_bps": 0,
            "rows": []
          },
          "history": $historyJson,
          "score": {
            "file_path": "positions/test.hcl",
            "buffer": "",
            "analysis": {"diagnostics": []}
          },
          "sentinel": $sentinelJson,
          "saga": {
            "sagas": [],
            "selected_saga_id": null,
            "active_count": 0
          },
          "signing_handoff": {
            "active_intent": null,
            "preferred_transport": "wallet_connect_v2",
            "active_digest_short": "",
            "plan_id": "$b256",
            "wallet_verification": null,
            "signer_chips": [],
            "ttl_clock_display": "00:00",
            "tone": "neutral",
            "status_message": "",
            "status": null,
            "sheet_visibility": "closed",
            "link_session": null
          },
          "shell": {
            "route": "review",
            "now_unix_ms": $baseNowMs,
            "operating_mode": "live",
            "connectivity": "online",
            "theme": "light",
            "cvd": "off",
            "contrast": "standard",
            "dynamic_type": "default",
            "locale": "en-US",
            "privacy": "visible",
            "base_currency": "USDC",
            "block_pin": {"chain_id": 8453, "chain_label": "Base", "block_number": 100, "block_hash_short": "0x0", "age_secs": 1}
          }
        }
        """.trimIndent()
    }
}
