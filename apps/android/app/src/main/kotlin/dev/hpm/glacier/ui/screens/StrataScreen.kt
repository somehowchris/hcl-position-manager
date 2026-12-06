package dev.hpm.glacier.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.hpm.glacier.bridge.StrataSlice
import dev.hpm.glacier.design.GlacierAmountFormatter
import dev.hpm.glacier.design.LocalGlacierColors
import dev.hpm.glacier.design.LocalGlacierSpacing
import dev.hpm.glacier.design.LocalGlacierType
import dev.hpm.glacier.design.PrivacyRedactedText
import dev.hpm.glacier.design.StrataReturnMicrobar
import dev.hpm.glacier.design.glacierMinTouchTarget
import dev.hpm.glacier.design.glacierTestTag

/**
 * Liquidity Strata Explorer (`SPEC-16 §5.3`, `SPEC-17 §1.2`).
 *
 * Strictly separates outermost owned claims (summed in `ink`) from `isLookThroughOnly`
 * underlying exposures (`ink-3`, `"~ exposure"`, zero double-counting!).
 */
@Composable
fun StrataScreen(
    slice: StrataSlice,
    privacyRedacted: Boolean,
    onToggleNode: (String) -> Unit,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val spacing = LocalGlacierSpacing.current

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(spacing.md),
        verticalArrangement = Arrangement.spacedBy(spacing.lg),
    ) {
        Text("Liquidity Strata", style = type.pageTitle, color = colors.ink)

        // Owned Total vs Look-Through Exposure header (flat editorial strip)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(colors.surface, RoundedCornerShape(10.dp))
                .border(colors.controlBorderWidthDp.dp, colors.lineHair, RoundedCornerShape(10.dp))
                .padding(spacing.md),
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Column(
                modifier = Modifier.glacierTestTag("hpm.strata.owned-total", "Owned total ${slice.ownedTotalDisplay}"),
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

        // Recursive 4-layer claim treegrid
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .glacierTestTag("hpm.strata.treegrid", "Strata position decomposition tree"),
        ) {
            HorizontalDivider(color = colors.lineHair)
            slice.nodes.forEach { node ->
                val indentDp = (node.depth * 18).dp
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .glacierMinTouchTarget()
                        .clickable { if (node.hasChildren) onToggleNode(node.positionId) }
                        .glacierTestTag(
                            "hpm.strata.row.${node.positionId}",
                            "${node.label}, ${if (node.isLookThroughOnly) "look-through exposure" else "owned claim"}, ${node.realizableDisplay}",
                        )
                        .padding(start = indentDp, top = 10.dp, bottom = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        val depthTag = if (node.isLookThroughOnly) "exposure" else "owned"
                        Text(
                            text = node.label,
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

        // Yield Component Attribution Bridge (separating Net Contributions via whitespace)
        Column(
            modifier = Modifier
                .fillMaxWidth()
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
            slice.attribution.forEachIndexed { idx, item ->
                if (idx == 1) {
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
    }
}
