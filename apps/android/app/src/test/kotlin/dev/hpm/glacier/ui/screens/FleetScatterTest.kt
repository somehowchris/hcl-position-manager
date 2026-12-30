package dev.hpm.glacier.ui.screens

import dev.hpm.glacier.bridge.FleetPositionRow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Test

class FleetScatterTest {
    private val live = FleetPositionRow(
        positionId = "p",
        label = "Vault",
        protocol = "Aave",
        chainLabel = "Base",
        holderShort = "",
        realizableDisplay = "",
        realizableMinor = 1_000_000L,
        markDisplay = "",
        delta24hDisplay = "",
        exitGapBps = 80,
        glyphId = "",
    )

    @Test
    fun defersRulerCallsUntilFirstUseAndReusesPointsAfterScrollingBack() {
        val seen = mutableListOf<Int>()
        val rows = listOf(
            live,
            live.copy(exitUnavailable = true, realizableMinor = Long.MAX_VALUE),
            live.copy(realizableMinor = 0),
            live.copy(realizableMinor = -1),
            live.copy(realizableMinor = 1, exitGapBps = 79),
        )
        val scatter = deferredFleetScatter(rows) { gap ->
            seen.add(gap)
            if (gap == 80) 12_000 else -1
        }
        assertFalse(scatter.isInitialized())
        assertEquals(emptyList<Int>(), seen)
        val points = scatter.value
        assertEquals(listOf(GapScatterPoint(1f, 1f, true), GapScatterPoint(0.05f, 0.05f, false)), points)
        assertSame(points, scatter.value)
        assertEquals(listOf(80, 79), seen)
    }

    @Test
    fun newerInputsCanReplaceAnUnusedMapWithoutProjectingTheOldRows() {
        val previous = deferredFleetScatter(listOf(live)) { error("Unexpected early projection") }
        val updated = deferredFleetScatter(listOf(live.copy(exitGapBps = 12))) { 5_000 }
        assertEquals(listOf(GapScatterPoint(1f, 0.5f, false)), updated.value)
        assertFalse(previous.isInitialized())
    }
}
