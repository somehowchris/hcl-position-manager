package dev.hpm.glacier

import dev.hpm.glacier.bridge.StrataNode
import dev.hpm.glacier.design.StillWaterListState
import dev.hpm.glacier.ui.screens.filterVisibleStrataNodes
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Unit tests verifying:
 * - [StillWaterListState.computeDisplayedRows] performs pure, side-effect-free derivation with
 *   ZERO Compose state mutation during composition, and maintains 100% parity with
 *   [StillWaterListState.resolveDisplayedRows].
 * - [filterVisibleStrataNodes] handles deep 5,000-node trees cleanly and deterministically.
 */
class StillWaterLedgerFreezeTest {

    private data class SampleRow(val id: String, val value: Int)

    @Test
    fun computeDisplayedRowsIsSideEffectFreeAndPreservesFrozenOrderWithFreshValues() {
        val state = StillWaterListState()
        state.beginInteraction(listOf("a", "b", "c", "d"))

        val liveRows = listOf(
            SampleRow("c", 300),
            SampleRow("a", 100),
            SampleRow("d", 400),
            SampleRow("b", 200),
        )

        val derived = state.computeDisplayedRows(liveRows) { it.id }

        // Frozen visual order is preserved while row values hard-cut in place.
        assertEquals(listOf("a", "b", "c", "d"), derived.rows.map { it.id })
        assertEquals(listOf(100, 200, 300, 400), derived.rows.map { it.value })
        assertTrue("Expected pending moves > 0 when live order diverged", derived.pendingMoveCount > 0)

        // Critical Compose invariant: computeDisplayedRows MUST NOT mutate Compose state during composition!
        assertEquals(0, state.pendingMoveCount)

        // Committing via syncPendingMoveCount (called in SideEffect) updates state cleanly.
        state.syncPendingMoveCount(derived.pendingMoveCount)
        assertEquals(derived.pendingMoveCount, state.pendingMoveCount)
    }

    @Test
    fun computeDisplayedRowsHasExactParityWithResolveDisplayedRowsAcrossLifecycle() {
        val pureState = StillWaterListState()
        val legacyState = StillWaterListState()

        val initial = listOf(SampleRow("p1", 10), SampleRow("p2", 20), SampleRow("p3", 30))

        // 1. Unfrozen pass-through
        val unfrozenPure = pureState.computeDisplayedRows(initial) { it.id }
        pureState.syncPendingMoveCount(unfrozenPure.pendingMoveCount)
        val unfrozenLegacy = legacyState.resolveDisplayedRows(initial) { it.id }
        assertEquals(unfrozenLegacy, unfrozenPure.rows)
        assertEquals(legacyState.pendingMoveCount, pureState.pendingMoveCount)
        assertEquals(0, pureState.pendingMoveCount)

        // 2. Freeze and apply pairwise swap
        val ids = initial.map { it.id }
        pureState.beginInteraction(ids)
        legacyState.beginInteraction(ids)

        val swapped = listOf(SampleRow("p2", 25), SampleRow("p1", 15), SampleRow("p3", 35))
        val swapPure = pureState.computeDisplayedRows(swapped) { it.id }
        pureState.syncPendingMoveCount(swapPure.pendingMoveCount)
        val swapLegacy = legacyState.resolveDisplayedRows(swapped) { it.id }
        assertEquals(swapLegacy, swapPure.rows)
        assertEquals(listOf("p1", "p2", "p3"), swapPure.rows.map { it.id })
        assertEquals(listOf(15, 25, 35), swapPure.rows.map { it.value })
        assertEquals(1, swapPure.pendingMoveCount)
        assertEquals(legacyState.pendingMoveCount, pureState.pendingMoveCount)

        // 3. Frozen with removed row + newly added tail row
        val mutated = listOf(SampleRow("p3", 39), SampleRow("p1", 19), SampleRow("p4", 40))
        val mutPure = pureState.computeDisplayedRows(mutated) { it.id }
        pureState.syncPendingMoveCount(mutPure.pendingMoveCount)
        val mutLegacy = legacyState.resolveDisplayedRows(mutated) { it.id }
        assertEquals(mutLegacy, mutPure.rows)
        assertEquals(listOf("p1", "p3", "p4"), mutPure.rows.map { it.id })
        assertEquals(legacyState.pendingMoveCount, pureState.pendingMoveCount)

        // 4. Settle unfreezes and clears pending move counter
        val settledIds = mutated.map { it.id }
        pureState.settleNow(settledIds)
        legacyState.settleNow(settledIds)
        val postPure = pureState.computeDisplayedRows(mutated) { it.id }
        pureState.syncPendingMoveCount(postPure.pendingMoveCount)
        val postLegacy = legacyState.resolveDisplayedRows(mutated) { it.id }
        assertEquals(postLegacy, postPure.rows)
        assertEquals(listOf("p3", "p1", "p4"), postPure.rows.map { it.id })
        assertEquals(0, pureState.pendingMoveCount)
        assertEquals(0, legacyState.pendingMoveCount)
    }

    @Test
    fun strataVisibleNodeFilterHandlesFiveThousandNodeTreeCleanly() {
        val nodes = ArrayList<StrataNode>(5_000)
        // 1,000 root vaults x 5 nodes each (depth 0..3) = 5,000 nodes; collapse every even root.
        for (rootIdx in 0 until 1_000) {
            val expanded = rootIdx % 2 == 1
            val rootId = "root_$rootIdx"
            nodes.add(sampleStrataNode(id = rootId, parentId = null, depth = 0, expanded = expanded, hasChildren = true))
            val l1Id = "l1_$rootIdx"
            nodes.add(sampleStrataNode(id = l1Id, parentId = rootId, depth = 1, expanded = true, hasChildren = true))
            val l2aId = "l2a_$rootIdx"
            nodes.add(sampleStrataNode(id = l2aId, parentId = l1Id, depth = 2, expanded = true, hasChildren = true))
            nodes.add(sampleStrataNode(id = "l3a_$rootIdx", parentId = l2aId, depth = 3, expanded = false, hasChildren = false))
            nodes.add(sampleStrataNode(id = "l2b_$rootIdx", parentId = l1Id, depth = 2, expanded = false, hasChildren = false))
        }

        val visible = filterVisibleStrataNodes(nodes)
        // 500 collapsed roots (1 node each) + 500 expanded roots (5 nodes each) = 3,000 visible nodes.
        assertEquals(3_000, visible.size)
        assertTrue(visible.none { it.parentId == "root_0" })
        assertTrue(visible.any { it.positionId == "l3a_1" })
    }

    private fun sampleStrataNode(
        id: String,
        parentId: String?,
        depth: Int,
        expanded: Boolean,
        hasChildren: Boolean,
    ): StrataNode = StrataNode(
        positionId = id,
        parentId = parentId,
        label = "Node $id",
        protocol = "Morpho",
        chainLabel = "Base",
        depth = depth,
        isLookThroughOnly = depth > 0,
        realizableDisplay = "1,000.00 USDC",
        markDisplay = "1,004.00 USDC",
        principalBps = 9_500,
        yieldBps = 400,
        incentivesBps = 100,
        debtBps = 40,
        expanded = expanded,
        hasChildren = hasChildren,
    )
}
