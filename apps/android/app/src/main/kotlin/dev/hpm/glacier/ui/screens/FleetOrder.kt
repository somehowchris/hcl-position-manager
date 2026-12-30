package dev.hpm.glacier.ui.screens

import dev.hpm.glacier.bridge.FleetPositionRow
import dev.hpm.glacier.design.StillWaterDisplayResult
import dev.hpm.glacier.design.StillWaterListState

/** One Fleet projection, retained until the sorted rows change. */
internal class FleetOrder(private val rows: List<FleetPositionRow>) {
    val ids = rows.map { it.positionId }

    // At touch-down the frozen order usually already matches the live order.
    // Still Water keeps each ID's first slot and its last value, just like associateBy.
    private val frozenInPlace by lazy {
        val byId = rows.associateBy { it.positionId }
        if (byId.size == rows.size) {
            StillWaterDisplayResult(rows, pendingMoveCount = 0)
        } else {
            StillWaterDisplayResult(
                rows = byId.values.toList(),
                pendingMoveCount = StillWaterListState.countOrderMoves(byId.keys.toList(), ids),
            )
        }
    }

    fun display(state: StillWaterListState): StillWaterDisplayResult<FleetPositionRow> {
        if (state.isFrozen && ids == state.frozenOrderIds) return frozenInPlace
        return state.computeDisplayedRows(rows) { it.positionId }
    }
}
