package dev.hpm.glacier.ui.screens

import dev.hpm.glacier.bridge.FleetPositionRow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class FleetSummaryTest {
    private fun row(chain: String, reason: String? = null) = FleetPositionRow(
        positionId = "vault",
        label = "Vault",
        protocol = "Test",
        chainLabel = chain,
        holderShort = "",
        realizableDisplay = "",
        realizableMinor = 0L,
        markDisplay = "",
        delta24hDisplay = "",
        exitGapBps = 0,
        glyphId = "",
        needsAttentionReason = reason,
    )

    @Test
    fun countsEveryChainAndPreservesAttentionOrderAndDuplicates() {
        val first = row("Base", "check")
        val second = row("base", "")
        val rows = listOf(row("Ethereum"), first, row("Base"), second, first)
        val summary = FleetSummary(rows)
        assertEquals(3, summary.distinctChainCount)
        assertEquals(listOf(first, second, first), summary.needsYou)
        assertSame(first, summary.needsYou.first())
    }

    @Test
    fun emptyFleetHasNoChainsOrAttentionRows() {
        val summary = FleetSummary(emptyList())
        assertEquals(0, summary.distinctChainCount)
        assertTrue(summary.needsYou.isEmpty())
    }

    @Test
    fun readsEachSourceRowOnce() {
        var reads = 0
        val vault = row("Base")
        val rows = object : AbstractList<FleetPositionRow>() {
            override val size = 1_000
            override fun get(index: Int): FleetPositionRow {
                reads++
                return vault
            }
        }
        val summary = FleetSummary(rows)
        assertEquals(1, summary.distinctChainCount)
        assertTrue(summary.needsYou.isEmpty())
        assertEquals(rows.size, reads)
    }
}
