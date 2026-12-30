package dev.hpm.glacier.ui.screens

import dev.hpm.glacier.bridge.FleetPositionRow

/** Status derived from the original Fleet rows, independent of on-screen sorting. */
internal class FleetSummary(rows: List<FleetPositionRow>) {
    val needsYou: List<FleetPositionRow>
    val distinctChainCount: Int

    init {
        if (rows.isEmpty()) {
            needsYou = emptyList()
            distinctChainCount = 0
        } else {
            val chains = HashSet<String>()
            val attention = ArrayList<FleetPositionRow>()
            for (row in rows) {
                chains.add(row.chainLabel)
                if (row.needsAttentionReason != null) attention.add(row)
            }
            needsYou = attention
            distinctChainCount = chains.size
        }
    }
}
