package dev.hpm.glacier.ui.screens

import dev.hpm.glacier.bridge.FleetPositionRow
import dev.hpm.glacier.bridge.FleetSlice
import dev.hpm.glacier.bridge.FleetSortKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Test

class FleetRowsTest {
    private fun row(id: String, value: Long, gap: Int, health: Int?) = FleetPositionRow(
        positionId = id,
        label = "Vault $id",
        protocol = "Aave",
        chainLabel = "Base",
        holderShort = "",
        realizableDisplay = "",
        realizableMinor = value,
        markDisplay = "",
        delta24hDisplay = "",
        exitGapBps = gap,
        healthFactorBps = health,
        glyphId = "",
    )

    private val first = row("a", Long.MAX_VALUE, Int.MAX_VALUE, 1)
    private val second = row("b", 0, 0, Int.MAX_VALUE)
    private val last = row("c", Long.MIN_VALUE, Int.MIN_VALUE, null)
    private val fleet = FleetSlice(
        totalPositions = 3,
        netRealizableDisplay = "",
        accountingMarkDisplay = "",
        delta24hDisplay = "",
        weightedExitGapBps = 0,
        rows = listOf(first, second, last),
    )

    @Test
    fun reusesRowsInDisplayOrderIncludingTies() {
        for (key in FleetSortKey.entries) {
            assertSame(fleet.rows, visibleFleetRows(fleet.copy(sortKey = key, searchQuery = "  ")))
        }
        val empty = fleet.copy(rows = emptyList())
        assertSame(empty.rows, visibleFleetRows(empty))
    }

    @Test
    fun pinOverridesValueOnlyAndFallbackKeepsTiesAndInputOrder() {
        val pinned = last.copy(pinned = true)
        val slice = fleet.copy(rows = listOf(pinned, second, first))
        assertEquals(listOf(pinned, first, second), visibleFleetRows(slice))
        assertEquals(listOf(first, second, pinned), visibleFleetRows(slice.copy(sortKey = FleetSortKey.GAP_DESC)))
        // A missing health factor and Int.MAX_VALUE are equal in the Android sort.
        assertEquals(listOf(first, pinned, second), visibleFleetRows(slice.copy(sortKey = FleetSortKey.HF_ASC)))
        assertEquals(listOf(pinned, second, first), slice.rows)
        val latePin = fleet.copy(rows = listOf(first, second, pinned))
        assertEquals(listOf(pinned, first, second), visibleFleetRows(latePin))
    }

    @Test
    fun stillFiltersByChainAndTextBeforeOrdering() {
        val other = first.copy(chainLabel = "Ethereum")
        val named = second.copy(label = "Café")
        val slice = fleet.copy(rows = listOf(last, named, other), selectedChainFilter = "base")
        assertEquals(listOf(named, last), visibleFleetRows(slice))
        assertEquals(listOf(named), visibleFleetRows(slice.copy(searchQuery = " CAFÉ ")))
        assertEquals(listOf(named, last), visibleFleetRows(slice.copy(searchQuery = "aave")))
        assertEquals(emptyList<FleetPositionRow>(), visibleFleetRows(slice.copy(searchQuery = "Ethereum")))
    }

    @Test
    fun matchingTextAndChainKeepTheNativeOrderWithoutCopying() {
        for (q in listOf(" vauLT ", "aavE", "BASE", "")) {
            assertSame(fleet.rows, visibleFleetRows(fleet.copy(searchQuery = q, selectedChainFilter = "base")))
        }
    }

    @Test
    fun idOnlyHitsAndWrongChainsAreRemovedEvenAfterRepeatedMatches() {
        val idOnly = second.copy(positionId = "aave", protocol = "Lido")
        val other = second.copy(chainLabel = "Ethereum")
        val slice = fleet.copy(
            rows = listOf(first, second, idOnly, other, last),
            searchQuery = "aave",
            selectedChainFilter = "Base",
        )
        assertEquals(fleet.rows, visibleFleetRows(slice))
        assertEquals(listOf(idOnly), visibleFleetRows(slice.copy(searchQuery = "lido")))
    }

    @Test
    fun caseFoldingStillUsesLowercaseSubstrings() {
        val kelvin = first.copy(label = "\u212Aelvin")
        val dotted = second.copy(label = "\u0130stanbul")
        val slice = fleet.copy(rows = listOf(kelvin, dotted, last))
        assertEquals(listOf(kelvin), visibleFleetRows(slice.copy(searchQuery = "KELVIN")))
        assertEquals(listOf(dotted), visibleFleetRows(slice.copy(searchQuery = "i\u0307stan")))
        assertEquals(emptyList<FleetPositionRow>(), visibleFleetRows(slice.copy(searchQuery = "istan")))
    }
}
