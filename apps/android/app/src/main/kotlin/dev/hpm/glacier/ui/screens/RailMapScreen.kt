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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import dev.hpm.glacier.bridge.RailMapSlice
import dev.hpm.glacier.design.GlacierPillTone
import dev.hpm.glacier.design.GlacierStatusGlyph
import dev.hpm.glacier.design.GlacierStatusGlyphView
import dev.hpm.glacier.design.LocalGlacierColors
import dev.hpm.glacier.design.LocalGlacierMotionConfig
import dev.hpm.glacier.design.LocalGlacierSpacing
import dev.hpm.glacier.design.LocalGlacierType
import dev.hpm.glacier.design.RailMapBundleUi
import dev.hpm.glacier.design.RailMapCanvas
import dev.hpm.glacier.design.RailMapEdgeUi
import dev.hpm.glacier.design.RailMapNodeUi
import dev.hpm.glacier.design.StatusPill
import dev.hpm.glacier.design.glacierMinTouchTarget
import dev.hpm.glacier.design.glacierTestTag

/**
 * Lonser Rail Map screen (`SPEC-16 §5.3`, `SPEC-17 §1.2`):
 * pan/zoom Compose `Canvas` DAG + synchronized accessible Steps Table + lowered ABI inspector.
 */
@Composable
fun RailMapScreen(
    slice: RailMapSlice,
    onSelectStep: (String) -> Unit,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val spacing = LocalGlacierSpacing.current
    val selected = remember(slice.steps, slice.selectedStepId) {
        slice.steps.firstOrNull { it.stepId == slice.selectedStepId } ?: slice.steps.firstOrNull()
    }
    val canvasNodes = remember(slice.steps) {
        slice.steps.map { step ->
            RailMapNodeUi(
                stepId = step.stepId,
                label = step.label,
                chainLabel = step.chainLabel,
                laneIndex = step.laneIndex,
                columnIndex = step.columnIndex,
                glyph = GlacierStatusGlyph.fromSymbolId(step.glyphId),
                isBridgeBoundary = step.isBridgeBoundary,
                bundleId = step.bundleId,
                summary = step.summary,
            )
        }
    }
    val canvasEdges = remember(slice.edges) {
        slice.edges.map { RailMapEdgeUi(it.fromStepId, it.toStepId, it.isAsyncBridge) }
    }
    val canvasBundles = remember(slice.bundles) {
        slice.bundles.map { RailMapBundleUi(it.bundleId, it.label, it.laneIndex, it.startColumn, it.endColumn) }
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
            Column(modifier = Modifier.weight(1f)) {
                Text("Rail Map", style = type.pageTitle, color = colors.ink)
                Text(
                    text = "${slice.executionMode} \u00b7 layout ${slice.layoutHash}",
                    style = type.hash,
                    color = colors.ink3,
                )
            }
            StatusPill(
                glyph = GlacierStatusGlyph.ATOMIC_BUNDLE,
                label = "${slice.bundles.size} bundles",
                tone = GlacierPillTone.NEUTRAL,
            )
        }

        RailMapCanvas(
            lanes = slice.lanes,
            nodes = canvasNodes,
            edges = canvasEdges,
            bundles = canvasBundles,
            selectedStepId = slice.selectedStepId,
            onSelectStep = onSelectStep,
        )

        // Selected Step Lowered ABI Inspector
        if (selected != null) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .glacierTestTag("hpm.railmap.inspector", "Selected step inspector ${selected.label}")
                    .background(colors.surface, RoundedCornerShape(12.dp))
                    .border(colors.controlBorderWidthDp.dp, colors.lineControl, RoundedCornerShape(12.dp))
                    .padding(spacing.md),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("${selected.stepId.uppercase()} \u00b7 ${selected.label}", style = type.title, color = colors.ink)
                    StatusPill(
                        glyph = GlacierStatusGlyph.fromSymbolId(selected.glyphId),
                        label = selected.chainLabel,
                        tone = GlacierPillTone.ACTIVE,
                    )
                }
                Text(selected.summary, style = type.body, color = colors.ink2)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text("Selector ${selected.loweredSelector}", style = type.hash, color = colors.ink3)
                    val isReadOnlyRpc = selected.loweredSelector.equals("eth_getLogs", ignoreCase = true) ||
                        selected.loweredSelector.startsWith("eth_call", ignoreCase = true)
                    Text(
                        text = when {
                            selected.gasEstimate > 0L -> "Gas ${selected.gasEstimate}"
                            isReadOnlyRpc -> "Read-only RPC check"
                            else -> "Gas simulated on run"
                        },
                        style = type.hash,
                        color = colors.ink3,
                    )
                }
                Text(
                    text = selected.abiPreview,
                    style = type.code,
                    color = colors.ink,
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(colors.well, RoundedCornerShape(6.dp))
                        .padding(10.dp),
                )
            }
        }

        // Synchronized Accessible Steps Table (SPEC-16 §5.3)
        // Bounded maxHeight prevents infinite-height nesting inside the parent verticalScroll Column
        // while virtualizing large DAGs to O(1) visible LayoutNodes.
        val stepsListState = rememberLazyListState()
        val motionConfig = LocalGlacierMotionConfig.current
        androidx.compose.runtime.LaunchedEffect(slice.selectedStepId, slice.steps.size) {
            val targetIdx = slice.steps.indexOfFirst { it.stepId == slice.selectedStepId }
            if (targetIdx >= 0) {
                val alreadyVisible = stepsListState.layoutInfo.visibleItemsInfo.any { it.index == targetIdx }
                if (!alreadyVisible) {
                    if (motionConfig.reducedMotion) {
                        stepsListState.scrollToItem(targetIdx)
                    } else {
                        stepsListState.animateScrollToItem(targetIdx)
                    }
                }
            }
        }
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .glacierTestTag("hpm.railmap.steps-grid", "Execution steps table"),
        ) {
            HorizontalDivider(color = colors.lineHair)
            Spacer(modifier = Modifier.height(8.dp))
            Text("Steps table", style = type.title, color = colors.ink)
            Spacer(modifier = Modifier.height(8.dp))
            LazyColumn(
                state = stepsListState,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 480.dp),
            ) {
                itemsIndexed(
                    items = slice.steps,
                    key = { idx, step -> "${idx}_${step.stepId}" },
                    contentType = { _, _ -> "railmap_step" },
                ) { _, step ->
                    val isSelected = step.stepId == slice.selectedStepId
                    Column(modifier = Modifier.fillMaxWidth()) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .glacierMinTouchTarget()
                                .background(if (isSelected) colors.signalWash else colors.canvas)
                                .clickable { onSelectStep(step.stepId) }
                                .semantics { role = Role.Button }
                                .padding(horizontal = 8.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            GlacierStatusGlyphView(
                                glyph = GlacierStatusGlyph.fromSymbolId(step.glyphId),
                                size = 18.dp,
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text("${step.label} (${step.protocol})", style = type.bodyMediumWeight, color = colors.ink)
                                Text("${step.chainLabel} \u00b7 ${step.loweredSelector}", style = type.axisTick, color = colors.ink3)
                            }
                            val isReadOnlyStep = step.loweredSelector.equals("eth_getLogs", ignoreCase = true) ||
                                step.loweredSelector.startsWith("eth_call", ignoreCase = true)
                            Text(
                                text = when {
                                    step.gasEstimate > 0L -> "${step.gasEstimate}"
                                    isReadOnlyStep -> "RPC"
                                    else -> "Est."
                                },
                                style = type.hash,
                                color = colors.ink2,
                            )
                        }
                        HorizontalDivider(color = colors.lineHair)
                    }
                }
            }
        }
    }
}
