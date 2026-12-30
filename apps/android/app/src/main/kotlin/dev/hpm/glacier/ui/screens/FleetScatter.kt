package dev.hpm.glacier.ui.screens

import androidx.compose.runtime.Immutable
import dev.hpm.glacier.bridge.FleetPositionRow
import kotlin.math.ln

@Immutable
internal data class GapScatterPoint(
    val xNorm: Float,
    val yNorm: Float,
    val isSaffron: Boolean,
)

/**
 * Compute the map when its lazy list item is first composed. Keeping this value at
 * screen scope lets a returning item reuse the same points until the rows or ruler change.
 */
internal fun deferredFleetScatter(
    rows: List<FleetPositionRow>,
    logExitGapPositionBps: (Int) -> Int,
): Lazy<List<GapScatterPoint>> = lazy {
    var maxMinor = 1_000_000L
    for (row in rows) {
        if (!row.exitUnavailable && row.realizableMinor > maxMinor) {
            maxMinor = row.realizableMinor
        }
    }
    val maxLogVal = ln(maxMinor.toDouble()).toFloat().coerceAtLeast(1f)
    val pts = ArrayList<GapScatterPoint>(rows.size)
    for (row in rows) {
        if (!row.exitUnavailable && row.realizableMinor > 0L) {
            val xNorm = (ln(row.realizableMinor.toDouble().coerceAtLeast(1.0)).toFloat() / maxLogVal).coerceIn(0.05f, 1f)
            val yNorm = (logExitGapPositionBps(row.exitGapBps).toFloat() / 10_000f).coerceIn(0.05f, 1f)
            pts.add(GapScatterPoint(xNorm = xNorm, yNorm = yNorm, isSaffron = row.exitGapBps >= 80))
        }
    }
    pts
}
