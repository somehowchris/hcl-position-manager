package dev.hpm.glacier

import dev.hpm.glacier.bridge.FleetPositionRow
import dev.hpm.glacier.ui.PositionSearch
import dev.hpm.glacier.ui.containsQueryIgnoreCase
import dev.hpm.glacier.ui.findTopMatchingPositions
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Parity and edge-case tests for `findTopMatchingPositions` (`GlacierAppShell` global search).
 */
class ShellSearchEarlyExitTest {

    private fun referenceSearch(
        positions: List<FleetPositionRow>,
        rawQuery: String,
        limit: Int = 5,
    ): List<FleetPositionRow> {
        val q = rawQuery.trim().lowercase()
        if (q.isEmpty()) return emptyList()
        return positions.filter {
            it.label.lowercase().contains(q) ||
                it.protocol.lowercase().contains(q) ||
                it.chainLabel.lowercase().contains(q)
        }.take(limit)
    }

    private fun makeRow(
        index: Int,
        label: String,
        protocol: String,
        chainLabel: String,
    ): FleetPositionRow = FleetPositionRow(
        positionId = "pos-$index",
        label = label,
        protocol = protocol,
        chainLabel = chainLabel,
        holderShort = "0x1111…2222",
        realizableDisplay = "10,000.00 USDC",
        realizableMinor = 1_000_000L,
        markDisplay = "10,050.00 USDC",
        delta24hDisplay = "+0.42%",
        exitGapBps = index % 200,
        glyphId = "lagoon",
    )

    private fun buildFleet(count: Int): List<FleetPositionRow> {
        val protos = arrayOf("Aave v3", "Aerodrome", "Morpho Blue", "Pendle v4", "Uniswap v4", "Curve NG")
        val chains = arrayOf("Ethereum", "Base", "Optimism", "Arbitrum")
        val assets = arrayOf("WETH/USDC", "wstETH/ETH", "cbBTC/USDC", "PT-wstETH", "Café Vault")
        return List(count) { i ->
            val label = when (i) {
                count - 3 -> "Makina Rare Vault #$i"
                count - 2 -> "İstanbul \u212Aelvin Pool #$i"
                else -> "${assets[i % assets.size]} #$i"
            }
            makeRow(i, label, protos[i % protos.size], chains[i % chains.size])
        }
    }

    @Test
    fun emptyAndWhitespaceQueriesReturnEmpty() {
        val fleet = buildFleet(50)
        assertEquals(emptyList<FleetPositionRow>(), findTopMatchingPositions(fleet, ""))
        assertEquals(emptyList<FleetPositionRow>(), findTopMatchingPositions(fleet, "   \t\n  ".trim()))
        assertEquals(emptyList<FleetPositionRow>(), findTopMatchingPositions(emptyList(), "base"))
        assertEquals(emptyList<FleetPositionRow>(), findTopMatchingPositions(fleet, "base", limit = 0))
    }

    @Test
    fun exactTopFiveOrderParityOn50And5000Rows() {
        val queries = listOf(
            "a",
            "BASE",
            "aave",
            "Makina",
            "morpho blue",
            "zzzz_no_match",
            "café",
            "CAFÉ",
            "kelvin",
            "istanbul",
            "4997",
            "weth/usdc",
            "curv",
        )
        for (size in listOf(50, 5_000)) {
            val fleet = buildFleet(size)
            for (q in queries) {
                val expected = referenceSearch(fleet, q, limit = 5)
                val actual = findTopMatchingPositions(fleet, q.trim(), limit = 5)
                assertEquals("Parity mismatch for size=$size query='$q'", expected, actual)
                assertTrue(actual.size <= 5)
            }
        }
    }

    @Test
    fun extendingAnExhaustiveSearchOnlyExaminesThePriorHits() {
        val fleet = buildFleet(500)
        var reads = 0
        val counted = object : AbstractList<FleetPositionRow>() {
            override val size: Int get() = fleet.size
            override fun get(index: Int): FleetPositionRow {
                reads++
                return fleet[index]
            }
        }
        val search = PositionSearch(counted)
        for (q in listOf("Ma", "Makina", "MaX", "Makina Rare")) {
            assertEquals(referenceSearch(fleet, q), search.find(q))
        }
        assertEquals(fleet.size, reads)
    }

    @Test
    fun keepingFiveSuggestionsSkipsRescansButLosingOneFindsItsReplacement() {
        val fleet = buildFleet(500) + List(6) { i ->
            val label = if (i == 2) "Slipstream ETH" else "Slipstream WETH"
            makeRow(500 + i, label, "Aerodrome", "Base")
        }
        var reads = 0
        val counted = object : AbstractList<FleetPositionRow>() {
            override val size: Int get() = fleet.size
            override fun get(index: Int): FleetPositionRow {
                reads++
                return fleet[index]
            }
        }
        val search = PositionSearch(counted)
        for (q in listOf("slip", "slipstream", "slipst")) {
            assertEquals(referenceSearch(fleet, q), search.find(q))
        }
        assertEquals(505, reads)
        for (q in listOf("slipstream w", "slipstream", "slipstream e", "slip", "Base")) {
            assertEquals(referenceSearch(fleet, q), search.find(q))
        }
    }

    @Test
    fun narrowingNeverDropsLaterHitsOrReusesIncompleteResults() {
        val fleet = List(5) { makeRow(it, "Alpha", "Aave", "Base") } + listOf(
            makeRow(5, "Alpine", "Alpha", "Base"),
            makeRow(6, "Alpine peak", "Lido", "Ethereum"),
        )
        val search = PositionSearch(fleet)
        for (q in listOf("", "Al", "Alp", "Alpin", "Alpine p", "Alpine x", "Alpine", "Al", "Lido", "Base")) {
            assertEquals("query '$q'", referenceSearch(fleet, q), search.find(q))
        }
    }

    @Test
    fun unicodeCaseChangesAndClearingRestartTheSearch() {
        val fleet = listOf(
            makeRow(1, "ΟΣΑ", "Aave", "Base"),
            makeRow(2, "İstanbul", "Morpho", "Ethereum"),
        )
        val search = PositionSearch(fleet)
        for (q in listOf("ΟΣ", "ΟΣΑ", "i", "i\u0307stanbul", "missing", "", "Morpho")) {
            assertEquals("query '$q'", referenceSearch(fleet, q), search.find(q))
        }
    }

    @Test
    fun containsQueryIgnoreCaseHandlesAsciiAndUnicodeCorrectly() {
        assertTrue(containsQueryIgnoreCase("Review & Sign", ""))
        assertTrue(containsQueryIgnoreCase("Review & Sign", "SIGN"))
        assertTrue(containsQueryIgnoreCase("Rail Map", "rail"))
        assertFalse(containsQueryIgnoreCase("Rail Map", "sentinel"))
        assertTrue(containsQueryIgnoreCase("Café Strategy", "CAFÉ"))
        assertTrue(containsQueryIgnoreCase("\u212Aelvin", "kelvin"))
    }
}
