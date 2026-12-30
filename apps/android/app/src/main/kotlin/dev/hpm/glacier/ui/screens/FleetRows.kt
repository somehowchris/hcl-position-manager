package dev.hpm.glacier.ui.screens

import dev.hpm.glacier.bridge.FleetPositionRow
import dev.hpm.glacier.bridge.FleetSlice
import dev.hpm.glacier.bridge.FleetSortKey
import dev.hpm.glacier.ui.containsQueryIgnoreCase

/** Keep the native row list when it already satisfies the screen's filters and ordering. */
internal fun visibleFleetRows(slice: FleetSlice): List<FleetPositionRow> {
    val q = slice.searchQuery.trim().lowercase()
    val matched = if (q.isEmpty() && slice.selectedChainFilter == "All") {
        slice.rows
    } else {
        // Sibling positions often share a protocol or chain. A known hit on either is enough.
        var matchingProtocol: String? = null
        var matchingChain: String? = null
        slice.rows.filterIfNeeded { row ->
            val chainOk = slice.selectedChainFilter == "All" ||
                row.chainLabel.equals(slice.selectedChainFilter, ignoreCase = true)
            when {
                !chainOk -> false
                q.isEmpty() || matchingProtocol == row.protocol || matchingChain == row.chainLabel -> true
                containsQueryIgnoreCase(row.label, q) -> true
                containsQueryIgnoreCase(row.protocol, q) -> {
                    matchingProtocol = row.protocol
                    true
                }
                containsQueryIgnoreCase(row.chainLabel, q) -> {
                    matchingChain = row.chainLabel
                    true
                }
                else -> false
            }
        }
    }
    return when (slice.sortKey) {
        FleetSortKey.VALUE_DESC -> matched.sortedIfNeeded { a, b ->
            if (a.pinned != b.pinned) b.pinned.compareTo(a.pinned)
            else b.realizableMinor.compareTo(a.realizableMinor)
        }
        FleetSortKey.GAP_DESC -> matched.sortedIfNeeded { a, b -> b.exitGapBps.compareTo(a.exitGapBps) }
        FleetSortKey.HF_ASC -> matched.sortedIfNeeded { a, b ->
            (a.healthFactorBps ?: Int.MAX_VALUE).compareTo(b.healthFactorBps ?: Int.MAX_VALUE)
        }
    }
}

// Native slices often already match. Fixture rows and ID-only native hits still need filtering.
private inline fun List<FleetPositionRow>.filterIfNeeded(
    matches: (FleetPositionRow) -> Boolean,
): List<FleetPositionRow> {
    val rows = iterator()
    var kept = 0
    while (rows.hasNext()) {
        if (!matches(rows.next())) {
            val out = ArrayList<FleetPositionRow>()
            if (kept > 0) out.addAll(subList(0, kept))
            for (row in rows) if (matches(row)) out.add(row)
            return out
        }
        kept++
    }
    return this
}

// Pins can override native value order. Preserve the original order of ties on fallback.
private inline fun List<FleetPositionRow>.sortedIfNeeded(
    crossinline compare: (FleetPositionRow, FleetPositionRow) -> Int,
): List<FleetPositionRow> {
    if (size < 2) return this
    val rows = iterator()
    var previous = rows.next()
    while (rows.hasNext()) {
        val row = rows.next()
        if (compare(previous, row) > 0) return sortedWith { a, b -> compare(a, b) }
        previous = row
    }
    return this
}
