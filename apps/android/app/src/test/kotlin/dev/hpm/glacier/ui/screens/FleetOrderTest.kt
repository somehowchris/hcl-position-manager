package dev.hpm.glacier.ui.screens

import dev.hpm.glacier.bridge.FleetPositionRow
import dev.hpm.glacier.design.StillWaterListState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Test

class FleetOrderTest {
    private fun row(id: String, value: Long) = FleetPositionRow(
        positionId = id, label = id, protocol = "Vault", chainLabel = "Base", holderShort = "",
        realizableDisplay = "", realizableMinor = value, markDisplay = "", delta24hDisplay = "",
        exitGapBps = 0, glyphId = "",
    )

    @Test
    fun stableOrderUsesTheLatestRowsWhileFrozen() {
        val state = StillWaterListState()
        val order = FleetOrder(listOf(row("a", 1), row("b", 2)))
        state.beginInteraction(order.ids)
        val first = order.display(state)
        state.settleNow(order.ids)
        repeat(3) {
            state.beginInteraction(order.ids)
            assertSame(first, order.display(state))
            val fresh = listOf(row("a", 3), row("b", 4))
            val result = FleetOrder(fresh).display(state)
            assertSame(fresh, result.rows)
            assertEquals(0, result.pendingMoveCount)
            state.settleNow(order.ids)
        }
    }

    @Test
    fun frozenDuplicatesAndChangesKeepStillWaterSemantics() {
        val state = StillWaterListState()
        val rows = listOf(row("a", 1), row("b", 2), row("a", 3))
        val order = FleetOrder(rows)
        assertSame(rows, order.display(state).rows)
        state.beginInteraction(order.ids)
        repeat(2) {
            assertEquals(state.computeDisplayedRows(rows) { it.positionId }, order.display(state))
        }
        val changed = listOf(row("b", 4), row("a", 5), row("c", 6))
        val result = FleetOrder(changed).display(state)
        assertEquals(listOf(changed[1], changed[0], changed[2]), result.rows)
        assertEquals(1, result.pendingMoveCount)
        assertEquals(0, state.pendingMoveCount)
    }
}
