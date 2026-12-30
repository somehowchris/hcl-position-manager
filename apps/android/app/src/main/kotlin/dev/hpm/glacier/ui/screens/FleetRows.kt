package dev.hpm.glacier.ui.screens

import dev.hpm.glacier.bridge.FleetPositionRow
import dev.hpm.glacier.bridge.FleetSlice
import dev.hpm.glacier.bridge.FleetSortKey

/** Keep the native row list when it already satisfies the screen's filters and ordering. */
internal fun visibleFleetRows(slice: FleetSlice): List<FleetPositionRow> {
    val q = slice.searchQuery.trim().lowercase()
    val matched = if (q.isEmpty() && slice.selectedChainFilter == "All") {
        slice.rows
    } else {
        slice.rows.filter { row ->
            val chainOk = slice.selectedChainFilter == "All" ||
                row.chainLabel.equals(slice.selectedChainFilter, ignoreCase = true)
            val textOk = q.isEmpty() ||
                row.label.lowercase().contains(q) ||
                row.protocol.lowercase().contains(q) ||
                row.chainLabel.lowercase().contains(q)
            chainOk && textOk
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
