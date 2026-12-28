package dev.hpm.glacier.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.unit.dp
import dev.hpm.glacier.bridge.EvmFormatValidator
import dev.hpm.glacier.bridge.HistoryQueryStatus
import dev.hpm.glacier.bridge.HistorySlice
import dev.hpm.glacier.design.GlacierAmountFormatter
import dev.hpm.glacier.design.GlacierPillTone
import dev.hpm.glacier.design.GlacierStatusGlyph
import dev.hpm.glacier.design.LocalGlacierColors
import dev.hpm.glacier.design.LocalGlacierMotionConfig
import dev.hpm.glacier.design.LocalGlacierSpacing
import dev.hpm.glacier.design.LocalGlacierType
import dev.hpm.glacier.design.PrivacyRedactedText
import dev.hpm.glacier.design.StatusPill
import dev.hpm.glacier.design.glacierMinTouchTarget
import dev.hpm.glacier.design.glacierTestTag

/**
 * Historical Analytics screen (`ADR-010` general arbitrary-wallet analytics, `P1-09`, `P1-10`).
 *
 * - Renders Rust's pre-formatted 6-decimal USDC `realizableDisplay` / `markDisplay` directly
 *   (falling back to exact 6-decimal integer truncation `formatRawUnits(..., rawDecimals = 6)` —
 *   eliminating the former 10,000x micro-unit scaling bug, `P1-09`).
 * - Clearly distinguishes requested vs [HistorySlice.completedAddress], [HistorySlice.queryStatus],
 *   and [HistorySlice.isFixtureData] (`P1-10`).
 */
@Composable
fun HistoryScreen(
    slice: HistorySlice,
    privacyRedacted: Boolean,
    localeTag: String,
    onSelectPoint: (Int) -> Unit,
    onQueryAddress: (String) -> Unit,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val spacing = LocalGlacierSpacing.current
    var addressInput by remember(slice.addressDisplay) { mutableStateOf(slice.addressDisplay) }
    val selected = slice.points.getOrNull(slice.selectedPointIndex)
    val backfillFraction = if (slice.backfillTotal > 0) {
        (slice.backfillCompleted.toFloat() / slice.backfillTotal.toFloat()).coerceIn(0f, 1f)
    } else {
        0f
    }
    // Hoist PathEffect and chart value bounds out of DrawScope (zero DrawScope allocations).
    val markDashEffect = remember { PathEffect.dashPathEffect(floatArrayOf(10f, 8f), 0f) }
    val chartStats = remember(slice.points) {
        var hasPriced = false
        var minVal = Double.POSITIVE_INFINITY
        var maxVal = Double.NEGATIVE_INFINITY
        var maxGap = 60
        for (pt in slice.points) {
            pt.markMinor?.let { m ->
                val d = m.toDouble()
                if (d < minVal) minVal = d
                if (d > maxVal) maxVal = d
                hasPriced = true
            }
            pt.realizableMinor?.let { r ->
                val d = r.toDouble()
                if (d < minVal) minVal = d
                if (d > maxVal) maxVal = d
                hasPriced = true
            }
            pt.exitGapBps?.let { g ->
                if (g > maxGap) maxGap = g
            }
        }
        HistoryChartStats(
            hasPriced = hasPriced,
            minVal = if (hasPriced) minVal else 0.0,
            maxVal = if (hasPriced) maxVal.coerceAtLeast(minVal + 1.0) else 1.0,
            maxGap = maxGap,
        )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(spacing.md),
        verticalArrangement = Arrangement.spacedBy(spacing.lg),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text("Historical Analytics", style = type.pageTitle, color = colors.ink)
            if (slice.isFixtureData) {
                StatusPill(
                    glyph = GlacierStatusGlyph.INCOMPLETE,
                    label = "Offline Demo Data",
                    tone = GlacierPillTone.NEUTRAL,
                    testTagId = "hpm.history.fixture-badge",
                )
            }
        }

        // Arbitrary EVM address query bar (ADR-010)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            OutlinedTextField(
                value = addressInput,
                onValueChange = { addressInput = it },
                label = { Text("Arbitrary EVM address (RPC-only)") },
                textStyle = type.hash,
                singleLine = true,
                modifier = Modifier
                    .weight(1f)
                    .glacierTestTag("hpm.history.address-bar", "Arbitrary wallet address input"),
            )
            OutlinedButton(
                onClick = { onQueryAddress(addressInput.trim()) },
                border = BorderStroke(1.dp, colors.lineControl),
                modifier = Modifier
                    .glacierMinTouchTarget()
                    .glacierTestTag("hpm.history.query-btn", "Load wallet history via eRPC"),
            ) {
                Text("Load", style = type.label, color = colors.ink)
            }
        }

        // Query lifecycle status & bound completedAddress provenance (P1-10)
        when (val qs = slice.queryStatus) {
            HistoryQueryStatus.Loading -> {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = "Querying RPC archive for ${EvmFormatValidator.abbreviateHex(slice.addressDisplay)}\u2026",
                        style = type.label,
                        color = colors.signalInk,
                    )
                    LinearProgressIndicator(
                        color = colors.signalInk,
                        trackColor = colors.well,
                        modifier = Modifier.fillMaxWidth().height(4.dp),
                    )
                }
            }
            is HistoryQueryStatus.Error -> {
                Text(
                    text = qs.detail,
                    style = type.label,
                    color = colors.emberInk,
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(colors.emberWash, RoundedCornerShape(8.dp))
                        .border(1.dp, colors.emberInk, RoundedCornerShape(8.dp))
                        .glacierTestTag("hpm.history.query-error", qs.detail)
                        .padding(10.dp),
                )
            }
            HistoryQueryStatus.Loaded -> {
                slice.completedAddress?.let { bound ->
                    Text(
                        text = "Series bound to ${EvmFormatValidator.abbreviateHex(bound)}",
                        style = type.axisTick,
                        color = colors.ink3,
                    )
                }
            }
            HistoryQueryStatus.Idle -> {
                if (slice.points.isEmpty()) {
                    Text(
                        text = "Enter any public 0x EVM address above to query historical Mark vs Realizable checkpoints via eRPC.",
                        style = type.body,
                        color = colors.ink2,
                    )
                }
            }
        }

        // Determinate backfill progress bar
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .glacierTestTag(
                    "hpm.history.fraction-progress",
                    "Backfill ${slice.backfillCompleted} of ${slice.backfillTotal} checkpoints",
                ),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text("${slice.rangeLabel} RPC archive checkpoints", style = type.label, color = colors.ink2)
                Text(
                    text = "${slice.backfillCompleted}/${slice.backfillTotal} \u00b7 ${slice.backfillEtaText}",
                    style = type.axisTick,
                    color = colors.ink3,
                )
            }
            LinearProgressIndicator(
                progress = { backfillFraction },
                color = colors.signalInk,
                trackColor = colors.well,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(6.dp),
            )
        }

        // TWR / MWR / Unpriced summary row
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column {
                Text("TWR (${slice.rangeLabel})", style = type.label, color = colors.ink3)
                PrivacyRedactedText(slice.twrDisplay, redacted = privacyRedacted, style = type.title, explicitPlus = true)
            }
            Column {
                Text("MWR (${slice.rangeLabel})", style = type.label, color = colors.ink3)
                PrivacyRedactedText(slice.mwrDisplay, redacted = privacyRedacted, style = type.title, explicitPlus = true)
            }
            if (slice.unpricedCount > 0) {
                StatusPill(
                    glyph = GlacierStatusGlyph.INCOMPLETE,
                    label = "${slice.unpricedCount} unpriced gap",
                    tone = GlacierPillTone.NEUTRAL,
                )
            }
        }

        // Top Panel: Equity Curve (dashed Firn mark vs solid Ice realizable, explicit gap breaks!)
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Mark (dashed) vs Realizable (solid)", style = type.title, color = colors.ink)
            Canvas(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(160.dp)
                    .background(colors.surface, RoundedCornerShape(8.dp))
                    .border(colors.controlBorderWidthDp.dp, colors.lineHair, RoundedCornerShape(8.dp))
                    .glacierTestTag("hpm.history.equity-chart", "Equity curve with ${slice.unpricedCount} unpriced gap breaks"),
            ) {
                if (!chartStats.hasPriced) return@Canvas
                val padX = 16.dp.toPx()
                val padY = 18.dp.toPx()
                val w = (size.width - padX * 2f).coerceAtLeast(1f)
                val h = (size.height - padY * 2f).coerceAtLeast(1f)
                val minVal = chartStats.minVal
                val maxVal = chartStats.maxVal
                val stepX = if (slice.points.size > 1) w / (slice.points.size - 1) else w

                fun yFor(minor: Long): Float {
                    val norm = ((minor.toDouble() - minVal) / (maxVal - minVal)).toFloat().coerceIn(0f, 1f)
                    return padY + (1f - norm) * h
                }

                for (i in 0 until slice.points.lastIndex) {
                    val a = slice.points[i]
                    val b = slice.points[i + 1]
                    if (a.isUnpricedGap || b.isUnpricedGap) continue
                    val x0 = padX + i * stepX
                    val x1 = padX + (i + 1) * stepX
                    val aMark = a.markMinor
                    val bMark = b.markMinor
                    if (aMark != null && bMark != null) {
                        drawLine(
                            color = colors.ink3,
                            start = Offset(x0, yFor(aMark)),
                            end = Offset(x1, yFor(bMark)),
                            strokeWidth = 1.5.dp.toPx(),
                            pathEffect = markDashEffect,
                        )
                    }
                    val aReal = a.realizableMinor
                    val bReal = b.realizableMinor
                    if (aReal != null && bReal != null) {
                        drawLine(
                            color = colors.lagoonMark,
                            start = Offset(x0, yFor(aReal)),
                            end = Offset(x1, yFor(bReal)),
                            strokeWidth = 2.2.dp.toPx(),
                        )
                    }
                }

                slice.points.forEachIndexed { idx, pt ->
                    val cx = padX + idx * stepX
                    val ptReal = pt.realizableMinor
                    if (pt.isUnpricedGap) {
                        drawRect(
                            color = colors.well,
                            topLeft = Offset(cx - 10.dp.toPx(), padY),
                            size = Size(20.dp.toPx(), h),
                        )
                    } else if (ptReal != null) {
                        val isSel = idx == slice.selectedPointIndex
                        drawCircle(
                            color = if (isSel) colors.signalInk else colors.lagoonMark,
                            radius = if (isSel) 5.dp.toPx() else 3.dp.toPx(),
                            center = Offset(cx, yFor(ptReal)),
                        )
                    }
                    if (idx == slice.selectedPointIndex) {
                        drawLine(
                            color = colors.signalInk.copy(alpha = 0.55f),
                            start = Offset(cx, padY),
                            end = Offset(cx, size.height - padY),
                            strokeWidth = 1.dp.toPx(),
                        )
                    }
                }
            }

            Text("Aligned exit-gap strip (bps)", style = type.label, color = colors.ink2)
            Canvas(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(52.dp)
                    .background(colors.surface, RoundedCornerShape(6.dp))
                    .border(1.dp, colors.lineHair, RoundedCornerShape(6.dp))
                    .glacierTestTag("hpm.history.exit-gap-strip", "Aligned exit-gap basis points strip"),
            ) {
                val padX = 16.dp.toPx()
                val w = (size.width - padX * 2f).coerceAtLeast(1f)
                val stepX = if (slice.points.size > 1) w / (slice.points.size - 1) else w
                val barW = 12.dp.toPx()
                val maxGap = chartStats.maxGap
                slice.points.forEachIndexed { idx, pt ->
                    val cx = padX + idx * stepX
                    val gap = pt.exitGapBps
                    if (gap != null && !pt.isUnpricedGap) {
                        val barH = ((gap.toFloat() / maxGap.toFloat()).coerceIn(0.1f, 1f)) * (size.height - 12.dp.toPx())
                        drawRect(
                            color = if (idx == slice.selectedPointIndex) colors.signalInk else colors.emberMark,
                            topLeft = Offset(cx - barW * 0.5f, size.height - 4.dp.toPx() - barH),
                            size = Size(barW, barH),
                        )
                    }
                }
            }

            val checkpointListState = rememberLazyListState(
                initialFirstVisibleItemIndex = if (slice.points.isNotEmpty()) {
                    slice.selectedPointIndex.coerceIn(0, slice.points.lastIndex)
                } else {
                    0
                },
            )
            val motionConfig = LocalGlacierMotionConfig.current
            LaunchedEffect(slice.selectedPointIndex, slice.points.size) {
                val targetIndex = slice.selectedPointIndex
                if (targetIndex in slice.points.indices) {
                    val alreadyVisible = checkpointListState.layoutInfo.visibleItemsInfo.any { it.index == targetIndex }
                    if (!alreadyVisible) {
                        if (motionConfig.reducedMotion) {
                            checkpointListState.scrollToItem(targetIndex)
                        } else {
                            checkpointListState.animateScrollToItem(targetIndex)
                        }
                    }
                }
            }
            LazyRow(
                state = checkpointListState,
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                itemsIndexed(
                    items = slice.points,
                    key = { idx, pt -> "${idx}_${pt.label}" },
                    contentType = { _, _ -> "history_checkpoint" },
                ) { idx, pt ->
                    val isSel = idx == slice.selectedPointIndex
                    OutlinedButton(
                        onClick = { onSelectPoint(idx) },
                        border = BorderStroke(if (isSel) 1.5.dp else 1.dp, if (isSel) colors.signalInk else colors.lineHair),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                        modifier = Modifier.glacierMinTouchTarget(),
                    ) {
                        Text(
                            text = if (pt.isUnpricedGap) "${pt.label} (gap)" else pt.label,
                            style = type.axisTick,
                            color = if (isSel) colors.ink else colors.ink2,
                        )
                    }
                }
            }

            // Pinned readout for selected checkpoint — P1-09: strictly 6-decimal USDC or Rust pre-formatted string!
            if (selected != null) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(colors.well, RoundedCornerShape(6.dp))
                        .padding(10.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text("Pinned ${selected.label}", style = type.label, color = colors.ink2)
                    val selectedReal = selected.realizableMinor
                    if (selected.isUnpricedGap || selectedReal == null) {
                        Text("${GlacierAmountFormatter.EM_DASH_UNPRICED} unpriced", style = type.hash, color = colors.ink3)
                    } else {
                        val formatted = selected.realizableDisplay?.takeIf { it.isNotBlank() }
                            ?: GlacierAmountFormatter.formatRawUnits(
                                rawUnits = selectedReal,
                                rawDecimals = 6,
                                displayDecimals = 2,
                                symbol = "USDC",
                                localeTag = localeTag,
                            )
                        PrivacyRedactedText(
                            value = "$formatted (${selected.exitGapBps ?: 0} bps)",
                            redacted = privacyRedacted,
                            style = type.hash,
                            accessibleLabel = "Selected checkpoint realizable value",
                        )
                    }
                }
            }
        }

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .glacierTestTag("hpm.history.reconcile-tab", "Pinned block checkpoints and reconciliation"),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            HorizontalDivider(color = colors.lineHair)
            Spacer(modifier = Modifier.height(4.dp))
            Text("Pinned chain checkpoints", style = type.title, color = colors.ink)
            slice.pinnedCheckpoints.forEach { cp ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 4.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(cp.chainLabel, style = type.body, color = colors.ink)
                    Text(
                        text = "${GlacierAmountFormatter.formatBlockNumber(cp.blockNumber, localeTag)} \u00b7 ${cp.blockHashShort}",
                        style = type.hash,
                        color = colors.ink3,
                    )
                }
            }
            Text(
                text = if (slice.exportReady) "RFC 4180 CSV / JSON reconciliation ready." else "Awaiting archive completion before export.",
                style = type.axisTick,
                color = colors.ink3,
            )
        }
    }
}

private data class HistoryChartStats(
    val hasPriced: Boolean,
    val minVal: Double,
    val maxVal: Double,
    val maxGap: Int,
)
