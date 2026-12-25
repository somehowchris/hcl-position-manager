package dev.hpm.glacier.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.hpm.glacier.bridge.StrataAttributionItem
import dev.hpm.glacier.bridge.StrataNode
import dev.hpm.glacier.bridge.StrataSlice
import dev.hpm.glacier.design.GlacierAmountFormatter
import dev.hpm.glacier.design.GlacierPillTone
import dev.hpm.glacier.design.GlacierStatusGlyph
import dev.hpm.glacier.design.LocalGlacierColors
import dev.hpm.glacier.design.LocalGlacierSpacing
import dev.hpm.glacier.design.LocalGlacierType
import dev.hpm.glacier.design.PrivacyRedactedText
import dev.hpm.glacier.design.StatusPill
import dev.hpm.glacier.design.StrataReturnMicrobar
import dev.hpm.glacier.design.glacierMinTouchTarget
import dev.hpm.glacier.design.glacierTestTag

/**
 * Liquidity Strata Explorer (`SPEC-16 §5.3`, `P1-12`, `P2-13`).
 *
 * - Strictly separates owned claims (`ownedTotalDisplay`) from non-additive look-through
 *   exposure (`lookThroughExposureDisplay`) and shows `isPartialTotal` honestly (`P1-12`).
 * - Filters descendants of collapsed parent nodes cleanly via `parentId` hierarchy (`P1-12`).
 * - Virtualized with `LazyColumn` keyed by `positionId` and typed by `depth` so large
 *   multi-thousand-node trees materialize only visible viewport rows.
 * - Redacts ALL semantics & accessibility descriptions when `privacyRedacted == true` (`P2-13`).
 */
@Composable
fun StrataScreen(
    slice: StrataSlice,
    privacyRedacted: Boolean,
    onToggleNode: (String) -> Unit,
    onSelectNode: (String) -> Unit = {},
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val spacing = LocalGlacierSpacing.current

    // P1-12: Filter descendants whose parent (or any ancestor) is collapsed
    val visibleNodes = remember(slice.nodes) {
        filterVisibleStrataNodes(slice.nodes)
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .glacierTestTag("hpm.strata.treegrid", "Strata position decomposition tree"),
        contentPadding = PaddingValues(spacing.md),
    ) {
        item(key = "header", contentType = "header") {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(bottom = spacing.lg),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("Liquidity Strata", style = type.pageTitle, color = colors.ink)
                if (slice.isPartialTotal) {
                    StatusPill(
                        glyph = GlacierStatusGlyph.INCOMPLETE,
                        label = "Partial total",
                        tone = GlacierPillTone.CAUTION,
                        testTagId = "hpm.strata.partial-badge",
                    )
                }
            }
        }

        // Owned Total vs Look-Through Exposure header (strictly separate, zero double-counting)
        item(key = "totals", contentType = "totals") {
            val ownedDesc = if (privacyRedacted) {
                "Owned claims total redacted"
            } else {
                "Owned claims total ${slice.ownedTotalDisplay}"
            }
            Column(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(colors.surface, RoundedCornerShape(10.dp))
                        .border(colors.controlBorderWidthDp.dp, colors.lineHair, RoundedCornerShape(10.dp))
                        .padding(spacing.md),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(
                        modifier = Modifier.glacierTestTag("hpm.strata.owned-total", ownedDesc),
                    ) {
                        Text("Owned claims total", style = type.label, color = colors.ink2)
                        val ownedVal = if (slice.isPartialTotal) {
                            GlacierAmountFormatter.PARTIAL_PREFIX + slice.ownedTotalDisplay
                        } else {
                            slice.ownedTotalDisplay
                        }
                        PrivacyRedactedText(value = ownedVal, redacted = privacyRedacted, style = type.figure)
                    }
                    Column(horizontalAlignment = Alignment.End) {
                        Text(
                            text = "Look-through (non-additive)",
                            style = type.label,
                            color = colors.ink3,
                            modifier = Modifier.glacierTestTag("hpm.strata.lookthrough-badge", "Look-through exposure"),
                        )
                        Text(
                            text = if (privacyRedacted) GlacierAmountFormatter.PRIVACY_MASK else "~ ${slice.lookThroughExposureDisplay}",
                            style = type.title,
                            color = colors.ink3,
                        )
                    }
                }
                Spacer(modifier = Modifier.height(spacing.lg))
                HorizontalDivider(color = colors.lineHair)
            }
        }

        // Virtualized 4-layer claim treegrid (collapsed descendants filtered; slots reused per depth)
        items(
            items = visibleNodes,
            key = { it.positionId },
            contentType = { it.depth },
        ) { node ->
            StrataNodeRow(
                node = node,
                isSelected = slice.selectedNodeId == node.positionId,
                privacyRedacted = privacyRedacted,
                onSelectNode = onSelectNode,
                onToggleNode = onToggleNode,
            )
        }

        if (slice.attribution.isNotEmpty()) {
            item(key = "attribution_header", contentType = "attribution_header") {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = spacing.lg)
                        .glacierTestTag("hpm.strata.attribution-bridge", "Yield attribution bridge"),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text("Attribution bridge", style = type.title, color = colors.ink)
                    Text(
                        text = "3-segment return microbar around fixed zero: costs (hatch), earned yield & fees (solid), protocol incentives (hollow). Slivers < 2dp omitted.",
                        style = type.axisTick,
                        color = colors.ink3,
                    )
                    HorizontalDivider(color = colors.lineHair)
                }
            }

            itemsIndexed(
                items = slice.attribution,
                key = { idx, item -> "attr_${idx}_${item.kind}" },
                contentType = { _, _ -> "attribution_row" },
            ) { idx, item ->
                StrataAttributionRow(
                    item = item,
                    extraTopGap = idx == 1,
                    privacyRedacted = privacyRedacted,
                )
            }
        }
    }
}

@Composable
private fun StrataNodeRow(
    node: StrataNode,
    isSelected: Boolean,
    privacyRedacted: Boolean,
    onSelectNode: (String) -> Unit,
    onToggleNode: (String) -> Unit,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val indentDp = (node.depth * 18).dp
    val rowDesc = if (privacyRedacted) {
        "${node.label}, ${if (node.isLookThroughOnly) "look-through exposure" else "owned claim"}, amount redacted"
    } else {
        "${node.label}, ${if (node.isLookThroughOnly) "look-through exposure" else "owned claim"}, ${node.realizableDisplay}"
    }
    val clickModifier = if (node.hasChildren) {
        Modifier.clickable {
            onSelectNode(node.positionId)
            onToggleNode(node.positionId)
        }
    } else {
        Modifier
    }

    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .glacierMinTouchTarget()
                .background(if (isSelected) colors.signalWash.copy(alpha = 0.45f) else colors.canvas)
                .then(clickModifier)
                .glacierTestTag("hpm.strata.row.${node.positionId}", rowDesc)
                .padding(start = indentDp, top = 10.dp, bottom = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                val depthTag = if (node.isLookThroughOnly) "exposure" else "owned"
                val chevron = when {
                    !node.hasChildren -> ""
                    node.expanded -> "\u25be "
                    else -> "\u25b8 "
                }
                Text(
                    text = "$chevron${node.label}",
                    style = if (node.isLookThroughOnly) type.body else type.bodyMediumWeight,
                    color = if (node.isLookThroughOnly) colors.ink3 else colors.ink,
                )
                Text(
                    text = "${node.protocol} \u00b7 ${node.chainLabel} \u00b7 $depthTag",
                    style = type.axisTick,
                    color = colors.ink3,
                )
                Spacer(modifier = Modifier.height(2.dp))
                StrataReturnMicrobar(
                    costBps = node.debtBps,
                    earnedBps = node.yieldBps,
                    incentiveBps = node.incentivesBps,
                )
            }
            Column(horizontalAlignment = Alignment.End) {
                if (node.isLookThroughOnly) {
                    Text(
                        text = if (privacyRedacted) GlacierAmountFormatter.PRIVACY_MASK else "~ ${node.realizableDisplay}",
                        style = type.body,
                        color = colors.ink3,
                    )
                } else {
                    PrivacyRedactedText(
                        value = node.realizableDisplay,
                        redacted = privacyRedacted,
                        style = type.bodyMediumWeight,
                    )
                }
                Text(
                    text = if (privacyRedacted) "Mark redacted" else "Mark ${node.markDisplay}",
                    style = type.axisTick,
                    color = colors.ink3,
                )
            }
        }
        HorizontalDivider(color = colors.lineHair)
    }
}

@Composable
private fun StrataAttributionRow(
    item: StrataAttributionItem,
    extraTopGap: Boolean,
    privacyRedacted: Boolean,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current

    Column(modifier = Modifier.fillMaxWidth()) {
        if (extraTopGap) {
            Spacer(modifier = Modifier.height(8.dp))
        }
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 7.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = item.kind,
                style = if (item.isContribution) type.bodyMediumWeight else type.body,
                color = if (item.isContribution) colors.slateMark else colors.ink2,
                modifier = Modifier.weight(1f),
            )
            Column(horizontalAlignment = Alignment.End) {
                PrivacyRedactedText(
                    value = item.amountDisplay,
                    redacted = privacyRedacted,
                    style = type.bodyMediumWeight,
                )
                Text(
                    text = item.bpsDisplay,
                    style = type.axisTick,
                    color = if (item.isDeduction) colors.emberInk else colors.ink3,
                )
            }
        }
        HorizontalDivider(color = colors.lineHair)
    }
}

internal fun filterVisibleStrataNodes(nodes: List<StrataNode>): List<StrataNode> {
    if (nodes.isEmpty()) return emptyList()
    val byId = HashMap<String, StrataNode>((nodes.size * 4) / 3 + 1)
    for (node in nodes) {
        byId[node.positionId] = node
    }
    val visibleMemo = HashMap<String, Boolean>((nodes.size * 4) / 3 + 1)
    val out = ArrayList<StrataNode>(nodes.size)
    for (node in nodes) {
        var visible = true
        var cursorParentId = node.parentId
        var guard = 0
        while (cursorParentId != null && guard < 16) {
            val cached = visibleMemo[cursorParentId]
            val parent = byId[cursorParentId] ?: break
            if (!parent.expanded) {
                visible = false
                break
            }
            if (cached != null) {
                visible = cached
                break
            }
            cursorParentId = parent.parentId
            guard += 1
        }
        visibleMemo[node.positionId] = visible
        if (visible) out.add(node)
    }
    return out
}
