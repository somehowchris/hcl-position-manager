package dev.hpm.glacier.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.waitForUpOrCancellation
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import dev.hpm.glacier.bridge.FleetPositionRow
import dev.hpm.glacier.bridge.FleetSlice
import dev.hpm.glacier.bridge.FleetSortKey
import dev.hpm.glacier.design.GlacierAmountFormatter
import dev.hpm.glacier.design.GlacierMotionSpecs
import dev.hpm.glacier.design.GlacierStatusGlyph
import dev.hpm.glacier.design.GlacierStatusGlyphView
import dev.hpm.glacier.design.HealthFactorGauge
import dev.hpm.glacier.design.LocalGlacierColors
import dev.hpm.glacier.design.LocalGlacierSpacing
import dev.hpm.glacier.design.LocalGlacierType
import dev.hpm.glacier.design.LogExitGapAxisHeader
import dev.hpm.glacier.design.LogExitGapRuler
import dev.hpm.glacier.design.PrivacyRedactedText
import dev.hpm.glacier.design.ProvideDarkFieldGlacierColors
import dev.hpm.glacier.design.StillWaterPendingPill
import dev.hpm.glacier.design.glacierMinTouchTarget
import dev.hpm.glacier.design.glacierTestTag
import dev.hpm.glacier.design.rememberStillWaterListState
import kotlin.math.ln

private val FLEET_CHAIN_FILTERS: List<String> = listOf("All", "Ethereum", "Base", "Arbitrum", "Optimism")

@Immutable
private data class GapScatterPoint(
    val xNorm: Float,
    val yNorm: Float,
    val isSaffron: Boolean,
)

/**
 * Portfolio Fleet Ledger Wall (`ui-v3` `fleet-1440.png` + Fable 5.2 upgrades).
 *
 * - Full-bleed dark `glacierField` header panorama (`Realizable NAV`, `Accounting mark`,
 *   `Mark-to-exit gap`) with transparent **in-transit / awaiting Wave 1** breakdown so active
 *   cross-chain bridges never look like a balance drop!
 * - **Still Water (`StillWaterListState`):** freezes `LazyColumn` reorders & wash flashes on
 *   touch/scroll (`"N moves pending"` pill), hard-cuts fresh values in place, settles `800ms`
 *   after release via `spring(1.0f, 304.6f)`, and fades ambient motion after `20s` idle.
 * - **Shared Log Exit-Gap Ruler** (`1bp | 10bp | 1% | 10% | 100%`) across every row plotting
 *   `●` gap + `╎` `risk_mandate` cap on one aligned horizontal scale.
 * - Strictly zero swipe-to-sign: row actions support only safe non-custodial ergonomics.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun FleetScreen(
    slice: FleetSlice,
    privacyRedacted: Boolean,
    localeTag: String,
    logExitGapPositionBps: (Int) -> Int,
    onFilterChange: (query: String?, chain: String?, sortKey: FleetSortKey?) -> Unit,
    onTogglePin: (String) -> Unit,
    onInspectStrata: (String) -> Unit,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val spacing = LocalGlacierSpacing.current
    val listState = rememberLazyListState()

    val liveSortedRows = remember(slice.rows, slice.searchQuery, slice.selectedChainFilter, slice.sortKey) {
        val q = slice.searchQuery.trim().lowercase()
        val matched = slice.rows.filter { row ->
            val chainOk = slice.selectedChainFilter == "All" ||
                row.chainLabel.equals(slice.selectedChainFilter, ignoreCase = true)
            val textOk = q.isEmpty() ||
                row.label.lowercase().contains(q) ||
                row.protocol.lowercase().contains(q) ||
                row.chainLabel.lowercase().contains(q)
            chainOk && textOk
        }
        when (slice.sortKey) {
            FleetSortKey.VALUE_DESC -> matched.sortedWith(
                compareByDescending<FleetPositionRow> { it.pinned }.thenByDescending { it.realizableMinor },
            )
            FleetSortKey.GAP_DESC -> matched.sortedByDescending { it.exitGapBps }
            FleetSortKey.HF_ASC -> matched.sortedBy { it.healthFactorBps ?: Int.MAX_VALUE }
        }
    }

    val liveIds = remember(liveSortedRows) { liveSortedRows.map { it.positionId } }
    val latestLiveIds by rememberUpdatedState(liveIds)
    val stillWater = rememberStillWaterListState(latestRowIds = liveIds)

    // Freeze automatically during LazyColumn scroll gestures; settle 800ms after release
    LaunchedEffect(listState.isScrollInProgress, stillWater) {
        if (listState.isScrollInProgress) {
            stillWater.beginInteraction(latestLiveIds)
        } else {
            stillWater.endInteraction()
        }
    }

    // Pure side-effect-free Still Water derivation keyed on inputs; sync count in SideEffect.
    val resolvedDisplay = remember(liveSortedRows, stillWater.isFrozen, stillWater.frozenOrderIds) {
        stillWater.computeDisplayedRows(liveSortedRows) { it.positionId }
    }
    val displayedRows = resolvedDisplay.rows
    SideEffect {
        stillWater.syncPendingMoveCount(resolvedDisplay.pendingMoveCount)
    }

    val needsYou = remember(slice.rows) { slice.rows.filter { it.needsAttentionReason != null } }
    val distinctChainCount = remember(slice.rows) { slice.rows.map { it.chainLabel }.distinct().size }
    val scatterPoints = remember(slice.rows, logExitGapPositionBps) {
        var maxMinor = 1_000_000L
        for (row in slice.rows) {
            if (!row.exitUnavailable && row.realizableMinor > maxMinor) {
                maxMinor = row.realizableMinor
            }
        }
        val maxLogVal = ln(maxMinor.toDouble()).toFloat().coerceAtLeast(1f)
        val pts = ArrayList<GapScatterPoint>(slice.rows.size)
        for (row in slice.rows) {
            if (!row.exitUnavailable && row.realizableMinor > 0L) {
                val xNorm = (ln(row.realizableMinor.toDouble().coerceAtLeast(1.0)).toFloat() / maxLogVal).coerceIn(0.05f, 1f)
                val yNorm = (logExitGapPositionBps(row.exitGapBps).toFloat() / 10_000f).coerceIn(0.05f, 1f)
                pts.add(GapScatterPoint(xNorm = xNorm, yNorm = yNorm, isSaffron = row.exitGapBps >= 80))
            }
        }
        pts
    }
    val density = LocalDensity.current
    val defaultDotStroke = remember(density) { Stroke(width = with(density) { 1.dp.toPx() }) }
    val saffronDotStroke = remember(density, colors.isDark) {
        Stroke(width = with(density) { if (!colors.isDark) 1.5.dp.toPx() else 1.dp.toPx() })
    }
    val placementSpring = remember { GlacierMotionSpecs.smoothSpring<IntOffset>() }
    val ambientAlpha = if (stillWater.isAmbientIdle) 0.55f else 1.0f

    Box(modifier = Modifier.fillMaxSize()) {
        LazyColumn(
            state = listState,
            modifier = Modifier
                .fillMaxSize()
                .pointerInput(stillWater) {
                    awaitEachGesture {
                        awaitFirstDown(requireUnconsumed = false)
                        stillWater.beginInteraction(latestLiveIds)
                        waitForUpOrCancellation()
                        stillWater.endInteraction()
                    }
                }
                .glacierTestTag("hpm.fleet.table", "Fleet ledger wall with ${displayedRows.size} positions"),
            contentPadding = PaddingValues(bottom = spacing.xl),
        ) {
            // Full-bleed dark glacierField banner matching ui-v3 fleet-1440.png
            item(key = "hero_banner", contentType = "hero_banner") {
                Column(modifier = Modifier.fillMaxWidth().padding(bottom = spacing.md)) {
                    if (colors.isDark) {
                        HorizontalDivider(thickness = 1.dp, color = colors.glacier)
                    }
                    ProvideDarkFieldGlacierColors {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(colors.glacierField)
                                .glacierTestTag(
                                    "hpm.fleet.kpi-strip",
                                    if (privacyRedacted) "Portfolio realizable hidden" else "Portfolio realizable ${slice.netRealizableDisplay}",
                                )
                                .padding(horizontal = spacing.md, vertical = spacing.lg),
                            verticalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.Bottom,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text("Portfolio Fleet", style = type.pageTitle, color = colors.onGlacierField)
                                    Text(
                                        text = "${slice.totalPositions} positions on $distinctChainCount chains",
                                        style = type.label,
                                        color = colors.onGlacierField.copy(alpha = 0.72f),
                                    )
                                }
                                Column(horizontalAlignment = Alignment.End) {
                                    Text(
                                        text = "Realizable NAV",
                                        style = type.axisTick,
                                        color = colors.onGlacierField.copy(alpha = 0.72f),
                                    )
                                    PrivacyRedactedText(
                                        value = slice.netRealizableDisplay,
                                        redacted = privacyRedacted,
                                        style = type.figure,
                                        onDarkField = true,
                                    )
                                }
                            }
                            HorizontalDivider(color = colors.onGlacierField.copy(alpha = 0.18f))
                            FlowRow(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(18.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Column {
                                    Text("Accounting mark", style = type.axisTick, color = colors.onGlacierField.copy(alpha = 0.68f))
                                    PrivacyRedactedText(slice.accountingMarkDisplay, privacyRedacted, style = type.bodyMediumWeight, onDarkField = true)
                                }
                                Column {
                                    Text("Mark-to-exit gap", style = type.axisTick, color = colors.onGlacierField.copy(alpha = 0.68f))
                                    Text(
                                        text = GlacierAmountFormatter.formatBps(slice.weightedExitGapBps.toLong(), localeTag),
                                        style = type.bodyMediumWeight,
                                        color = colors.onGlacierField,
                                    )
                                }
                                Column {
                                    Text("24h change", style = type.axisTick, color = colors.onGlacierField.copy(alpha = 0.68f))
                                    PrivacyRedactedText(slice.delta24hDisplay, privacyRedacted, style = type.bodyMediumWeight, onDarkField = true, explicitPlus = true)
                                }
                            }
                        }
                    }
                    if (colors.isDark) {
                        HorizontalDivider(thickness = 1.dp, color = colors.glacier)
                    }
                }
            }

            // Transparent In-Transit / Awaiting Wave 1 balance breakdown (prevents -$50k phantom drops!)
            item(key = "in_transit_breakdown", contentType = "in_transit_breakdown") {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = spacing.md, end = spacing.md, bottom = spacing.md)
                        .glacierTestTag(
                            "hpm.fleet.in-transit-strip",
                            if (privacyRedacted) {
                                "In transit and awaiting Wave 1 hidden"
                            } else {
                                "In transit ${slice.inTransitUsdcDisplay}, awaiting Wave 1 ${slice.awaitingWave1UsdcDisplay}"
                            },
                        )
                        .background(colors.surface, RoundedCornerShape(10.dp))
                        .border(colors.controlBorderWidthDp.dp, colors.lineHair, RoundedCornerShape(10.dp))
                        .padding(spacing.md),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column {
                            Text("In-transit bridges", style = type.axisTick, color = colors.ink3)
                            PrivacyRedactedText(
                                value = slice.inTransitUsdcDisplay,
                                redacted = privacyRedacted,
                                style = type.bodyMediumWeight,
                            )
                        }
                        Column(horizontalAlignment = Alignment.End) {
                            Text("Awaiting Wave 1 deploy", style = type.axisTick, color = colors.ink3)
                            PrivacyRedactedText(
                                value = slice.awaitingWave1UsdcDisplay,
                                redacted = privacyRedacted,
                                style = type.bodyMediumWeight,
                            )
                        }
                    }
                    Text(
                        text = "Funds moving across bridges or queued for Wave 1 remain in your balance accounting.",
                        style = type.axisTick,
                        color = colors.ink3,
                    )
                    HorizontalDivider(color = colors.lineHair)
                    HealthFactorGauge(
                        healthFactorBps = slice.minHealthFactorBps,
                        policyFloorBps = 15_000,
                        liquidationDistancePctText = slice.minHealthLiqDistanceText,
                        testTagId = "hpm.fleet.health-gauge",
                    )
                }
            }

            // "Needs your review" exception queue (virtualized LazyColumn items matching fleet-1440.png)
            if (needsYou.isNotEmpty()) {
                item(key = "needs_you_header", contentType = "needs_you_header") {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = spacing.md)
                            .glacierTestTag("hpm.fleet.needs-you-queue", "Needs your review (${needsYou.size})"),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text("Needs your review  ${needsYou.size}", style = type.title, color = colors.ink)
                            slice.minHealthFactorBps?.let { minHf ->
                                Text(
                                    text = "Lowest HF ${GlacierAmountFormatter.formatHealthFactorBps(minHf)}",
                                    style = type.axisTick,
                                    color = colors.ink3,
                                )
                            }
                        }
                        HorizontalDivider(color = colors.lineHair)
                    }
                }

                items(
                    items = needsYou,
                    key = { "needs_${it.positionId}" },
                    contentType = { "needs_you_row" },
                ) { row ->
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = spacing.md),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .glacierMinTouchTarget()
                                .clickable { onInspectStrata(row.positionId) }
                                .padding(vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            GlacierStatusGlyphView(
                                glyph = GlacierStatusGlyph.fromSymbolId(row.glyphId),
                                size = 18.dp,
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text("${row.label} \u00b7 ${row.chainLabel}", style = type.bodyMediumWeight, color = colors.ink)
                                Text(row.needsAttentionReason.orEmpty(), style = type.axisTick, color = colors.saffronInk)
                            }
                            Column(horizontalAlignment = Alignment.End) {
                                PrivacyRedactedText(
                                    value = row.realizableDisplay,
                                    redacted = privacyRedacted && !row.exitUnavailable,
                                    style = type.label,
                                )
                                Text(
                                    text = if (row.exitUnavailable) "Locked" else "${row.exitGapBps} bps",
                                    style = type.axisTick,
                                    color = colors.saffronInk,
                                )
                            }
                        }
                        HorizontalDivider(color = colors.lineHair)
                    }
                }
            }

            // Log-scale Exit Friction Map scatter (pre-filtered points + hoisted Strokes, zero DrawScope allocs)
            item(key = "gap_map", contentType = "gap_map") {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = spacing.md, vertical = spacing.md)
                        .alpha(ambientAlpha),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("Exit friction across positions", style = type.title, color = colors.ink)
                        Text(
                            text = if (stillWater.isFrozen) "Order frozen" else if (stillWater.isAmbientIdle) "Idle" else "Live",
                            style = type.axisTick,
                            color = if (stillWater.isFrozen) colors.signalInk else colors.ink3,
                        )
                    }
                    Canvas(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(86.dp)
                            .background(colors.surface, RoundedCornerShape(8.dp))
                            .border(1.dp, colors.lineHair, RoundedCornerShape(8.dp))
                            .glacierTestTag("hpm.fleet.gap-map", "Log-scale exit friction gap map"),
                    ) {
                        val pad = 16.dp.toPx()
                        val w = (size.width - pad * 2f).coerceAtLeast(1f)
                        val h = (size.height - pad * 2f).coerceAtLeast(1f)
                        val radius = 5.5.dp.toPx()
                        drawLine(colors.lineHair, Offset(pad, size.height - pad), Offset(size.width - pad, size.height - pad), 1.dp.toPx())
                        for (pt in scatterPoints) {
                            val cx = pad + pt.xNorm * w
                            val cy = size.height - pad - pt.yNorm * h
                            val dotColor = if (pt.isSaffron) colors.saffronMark else colors.lagoonMark
                            val strokeColor = if (pt.isSaffron) colors.saffronInk else colors.lagoonInk
                            val stroke = if (pt.isSaffron) saffronDotStroke else defaultDotStroke
                            val center = Offset(cx, cy)
                            drawCircle(dotColor, radius = radius, center = center)
                            drawCircle(strokeColor, radius = radius, center = center, style = stroke)
                        }
                    }
                    Text("X: log realizable size \u00b7 Y: shared log exit gap (1bp\u2013100%)", style = type.axisTick, color = colors.ink3)
                }
            }

            // Filter & sort controls placed directly above the table they filter
            item(key = "controls", contentType = "controls") {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = spacing.md, end = spacing.md, bottom = spacing.sm),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedTextField(
                        value = slice.searchQuery,
                        onValueChange = { onFilterChange(it, null, null) },
                        label = { Text("Filter wallet, protocol, chain\u2026") },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .glacierTestTag("hpm.fleet.search-input", "Search fleet positions"),
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        FLEET_CHAIN_FILTERS.forEach { chain ->
                            val selected = slice.selectedChainFilter == chain
                            OutlinedButton(
                                onClick = { onFilterChange(null, chain, null) },
                                border = BorderStroke(
                                    if (selected) 1.5.dp else 1.dp,
                                    if (selected) colors.signalInk else colors.lineHair,
                                ),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                                modifier = Modifier.glacierMinTouchTarget(),
                            ) {
                                Text(chain, style = type.label, color = if (selected) colors.ink else colors.ink2)
                            }
                        }
                    }
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        FleetSortKey.entries.forEach { sortKey ->
                            val selected = slice.sortKey == sortKey
                            OutlinedButton(
                                onClick = { onFilterChange(null, null, sortKey) },
                                border = BorderStroke(
                                    if (selected) 1.5.dp else 1.dp,
                                    if (selected) colors.signalInk else colors.lineHair,
                                ),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                                modifier = Modifier.glacierMinTouchTarget(),
                            ) {
                                Text("Sort: ${sortKey.label}", style = type.axisTick, color = colors.ink)
                            }
                        }
                    }
                    Spacer(modifier = Modifier.height(2.dp))
                    // Shared column axis header for inline LogExitGapRuler across every row!
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "All positions (${displayedRows.size})",
                            style = type.label,
                            color = colors.ink2,
                        )
                        Text(
                            text = "Exit-gap log scale (dashed = mandate cap)",
                            style = type.axisTick,
                            color = colors.ink3,
                        )
                    }
                    LogExitGapAxisHeader()
                    HorizontalDivider(color = colors.lineHair)
                }
            }

            // Virtualized position rows settling smoothly via spring(1.0f, 304.6f) when Still Water releases
            items(
                items = displayedRows,
                key = { it.positionId },
                contentType = { "fleet_position_row" },
            ) { row ->
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .animateItem(placementSpec = placementSpring)
                        .padding(horizontal = spacing.md),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .glacierMinTouchTarget()
                            .clickable { onInspectStrata(row.positionId) }
                            .glacierTestTag(
                                "hpm.fleet.row.${row.positionId}",
                                if (privacyRedacted) "${row.label}, amount hidden" else "${row.label} ${row.realizableDisplay}",
                            )
                            .padding(top = 10.dp, bottom = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        GlacierStatusGlyphView(
                            glyph = GlacierStatusGlyph.fromSymbolId(row.glyphId),
                            size = 18.dp,
                        )
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                text = if (row.pinned) "${row.label} \u00b7 Pinned" else row.label,
                                style = type.bodyMediumWeight,
                                color = colors.ink,
                            )
                            Text(
                                text = listOf(row.protocol, row.chainLabel, row.holderShort)
                                    .filter { it.isNotBlank() }
                                    .joinToString(" \u00b7 "),
                                style = type.axisTick,
                                color = colors.ink3,
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text(
                                    text = if (row.exitUnavailable) "Exit unavailable" else "${row.exitGapBps} bps",
                                    style = type.axisTick,
                                    color = if (row.exitGapBps >= 80 || row.exitUnavailable) colors.saffronInk else colors.ink3,
                                )
                                row.healthFactorBps?.let { hf ->
                                    Text(
                                        text = "HF ${GlacierAmountFormatter.formatHealthFactorBps(hf)}",
                                        style = type.axisTick,
                                        color = colors.ink2,
                                    )
                                }
                            }
                        }
                        Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            PrivacyRedactedText(
                                value = row.realizableDisplay,
                                redacted = privacyRedacted && !row.exitUnavailable,
                                style = type.bodyMediumWeight,
                            )
                            PrivacyRedactedText(
                                value = row.delta24hDisplay,
                                redacted = privacyRedacted,
                                style = type.axisTick,
                                explicitPlus = true,
                            )
                            OutlinedButton(
                                onClick = { onTogglePin(row.positionId) },
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                border = BorderStroke(1.dp, if (row.pinned) colors.signalInk else colors.lineHair),
                                modifier = Modifier
                                    .glacierMinTouchTarget()
                                    .glacierTestTag("hpm.fleet.pin.${row.positionId}", if (row.pinned) "Unpin ${row.label}" else "Pin ${row.label}"),
                            ) {
                                Text(if (row.pinned) "Unpin" else "Pin", style = type.axisTick, color = colors.ink2)
                            }
                        }
                    }

                    // Aligned shared log Exit-Gap Ruler (1bp - 100%) on every row
                    LogExitGapRuler(
                        gapBps = row.exitGapBps,
                        mandateCapBps = row.mandateCapBps,
                        exitUnavailable = row.exitUnavailable,
                        gapPositionBpsOverride = logExitGapPositionBps(row.exitGapBps),
                        mandatePositionBpsOverride = logExitGapPositionBps(row.mandateCapBps),
                        compact = true,
                        localeTag = localeTag,
                        testTagId = "hpm.fleet.gap-ruler.${row.positionId}",
                        modifier = Modifier.padding(bottom = 8.dp),
                    )
                    HorizontalDivider(color = colors.lineHair)
                }
            }
        }

        // Still Water "N moves pending" pill anchored calmly at top-center while frozen
        if (stillWater.pendingMoveCount > 0) {
            StillWaterPendingPill(
                pendingMoveCount = stillWater.pendingMoveCount,
                onSettleNow = { stillWater.settleNow(liveIds) },
                modifier = Modifier
                    .align(Alignment.TopCenter)
                    .padding(top = 12.dp),
            )
        }
    }
}
