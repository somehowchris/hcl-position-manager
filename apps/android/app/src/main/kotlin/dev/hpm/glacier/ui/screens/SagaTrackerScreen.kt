package dev.hpm.glacier.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.hpm.glacier.bridge.BridgeSaga
import dev.hpm.glacier.bridge.LiveActivityHorizon
import dev.hpm.glacier.bridge.OpStackWithdrawalPhase
import dev.hpm.glacier.bridge.OperatingMode
import dev.hpm.glacier.bridge.SagaPhase
import dev.hpm.glacier.bridge.SagaSlice
import dev.hpm.glacier.design.GlacierAmountFormatter
import dev.hpm.glacier.design.GlacierPillTone
import dev.hpm.glacier.design.GlacierStatusGlyph
import dev.hpm.glacier.design.LocalGlacierColors
import dev.hpm.glacier.design.LocalGlacierSpacing
import dev.hpm.glacier.design.LocalGlacierType
import dev.hpm.glacier.design.PearlChainStepUi
import dev.hpm.glacier.design.PearlChainTimeline
import dev.hpm.glacier.design.PrivacyRedactedText
import dev.hpm.glacier.design.StatusPill
import dev.hpm.glacier.design.glacierMinTouchTarget
import dev.hpm.glacier.design.glacierTestTag

/**
 * Cross-Chain Bridge Saga & OP Stack 3-Step Withdrawal Tracker (`SPEC-07`, `SPEC-17 §2.4`, `NAT-006`).
 *
 * - **`P0-07` Review Desk binding:** `"Review Wave 1"` and OP Stack `"Review Finalize tx"` dispatch
 *   `PrepareSagaWave1Review(sagaId)` (never a bare tab switch!).
 * - **Demo controls isolated:** `"Test reorg rollback"`, `"Advance phase"`, and `"Test ProofInvalidated"`
 *   appear ONLY when `operatingMode == OperatingMode.DEMO_LOCKED`.
 * - **`P2-13` Privacy redaction:** redacts expected/actual amounts inside OP Stack and notice prose.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SagaTrackerScreen(
    slice: SagaSlice,
    operatingMode: OperatingMode,
    nowUnixMs: Long,
    privacyRedacted: Boolean,
    classifyHorizon: (startedAtUnixMs: Long, nowUnixMs: Long, remainingEtaSecs: Long) -> LiveActivityHorizon,
    onAdvanceDemo: (String) -> Unit,
    onSimulateReorg: (String) -> Unit,
    onResimulateWave1: (String) -> Unit,
    onTransitionOpStack: (String, OpStackWithdrawalPhase) -> Unit,
    onPrepareWave1Review: (String) -> Unit,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val spacing = LocalGlacierSpacing.current
    val isDemo = operatingMode == OperatingMode.DEMO_LOCKED

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(spacing.md),
    ) {
        item(key = "title", contentType = "header") {
            Text("Cross-Chain Bridges", style = type.pageTitle, color = colors.ink)
        }

        // Transparent in-transit / awaiting Wave 1 balance summary strip
        item(key = "balance_summary", contentType = "summary") {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = spacing.lg)
                    .background(colors.surface, RoundedCornerShape(10.dp))
                    .border(colors.controlBorderWidthDp.dp, colors.lineHair, RoundedCornerShape(10.dp))
                    .padding(spacing.md),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column {
                    Text("In transit", style = type.axisTick, color = colors.ink3)
                    PrivacyRedactedText(slice.inTransitUsdcDisplay, privacyRedacted, style = type.title)
                }
                Column(horizontalAlignment = Alignment.End) {
                    Text("Awaiting Wave 1", style = type.axisTick, color = colors.ink3)
                    PrivacyRedactedText(slice.awaitingWave1UsdcDisplay, privacyRedacted, style = type.title)
                }
            }
        }

        if (slice.activeSagas.isEmpty() && slice.completedSagas.isEmpty()) {
            item(key = "empty_sagas", contentType = "empty") {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = spacing.lg)
                        .background(colors.surface, RoundedCornerShape(12.dp))
                        .border(colors.controlBorderWidthDp.dp, colors.lineHair, RoundedCornerShape(12.dp))
                        .padding(spacing.md),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text("No active cross-chain sagas", style = type.title, color = colors.ink)
                    Text(
                        text = if (operatingMode == OperatingMode.OFFLINE_UNCONFIGURED) {
                            "Connect your self-hosted hpm serve node to track live bridges and OP Stack withdrawals."
                        } else {
                            "No funds are currently in transit across bridges or waiting on Wave 1 re-simulation."
                        },
                        style = type.body,
                        color = colors.ink2,
                    )
                }
            }
        }

        itemsIndexed(
            items = slice.activeSagas,
            key = { index, saga -> "active:${saga.sagaId}#$index" },
            contentType = { _, _ -> "active_saga" },
        ) { _, saga ->
            val horizon = classifyHorizon(saga.startedAtUnixMs, nowUnixMs, saga.etaSeconds)
            val confFrac = if (saga.confirmationsTarget > 0) {
                (saga.confirmationsCurrent.toFloat() / saga.confirmationsTarget.toFloat()).coerceIn(0f, 1f)
            } else {
                0f
            }
            val isWave1Gate = saga.phase == SagaPhase.WAVE1_RESIM_REQUIRED ||
                saga.phase == SagaPhase.SETTLED_RESERVED ||
                saga.phase == SagaPhase.WAVE1_APPROVED
            val opPhase = saga.opStackPhase

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = spacing.lg)
                    .glacierTestTag("hpm.saga.card.${saga.sagaIdShort}", "Saga ${saga.routeLabel}, phase ${saga.phase.label}")
                    .background(colors.surface, RoundedCornerShape(12.dp))
                    .border(
                        width = if (!saga.reorgNotice.isNullOrBlank() && !colors.isDark) 1.5.dp else colors.controlBorderWidthDp.dp,
                        color = if (!saga.reorgNotice.isNullOrBlank()) colors.saffronInk else colors.lineHair,
                        shape = RoundedCornerShape(12.dp),
                    )
                    .padding(spacing.md),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(saga.routeLabel, style = type.title, color = colors.ink)
                        Text(
                            text = "${saga.bridgeProtocol} \u00b7 ${saga.executionMode} \u00b7 #${saga.sagaIdShort}",
                            style = type.axisTick,
                            color = colors.ink3,
                        )
                    }
                    StatusPill(
                        glyph = when {
                            opPhase == OpStackWithdrawalPhase.PROOF_INVALIDATED -> GlacierStatusGlyph.CAUTION
                            else -> GlacierStatusGlyph.fromSymbolId(saga.phase.glyphId)
                        },
                        label = opPhase?.label ?: saga.phase.label,
                        tone = when {
                            opPhase == OpStackWithdrawalPhase.PROOF_INVALIDATED -> GlacierPillTone.CAUTION
                            saga.phase == SagaPhase.COMPLETED -> GlacierPillTone.SEALED
                            saga.phase == SagaPhase.WAVE1_RESIM_REQUIRED || saga.phase == SagaPhase.RECOVERABLE_CUSTODY_HOLD -> GlacierPillTone.CAUTION
                            else -> GlacierPillTone.ACTIVE
                        },
                    )
                }

                // Long-horizon (> 7h30m / multi-day) self-parking notice (Fable 5.2 C9)
                when (horizon) {
                    is LiveActivityHorizon.ParkBeforeCutoff -> {
                        Text(
                            text = "Parked before 7h30m cutoff: ${horizon.parkReason}",
                            style = type.axisTick,
                            color = colors.signalInk,
                            modifier = Modifier
                                .fillMaxWidth()
                                .glacierTestTag("hpm.saga.parked.${saga.sagaIdShort}", "Long-horizon parked before 7h30m")
                                .background(colors.signalWash, RoundedCornerShape(6.dp))
                                .border(1.dp, colors.signalInk, RoundedCornerShape(6.dp))
                                .padding(horizontal = 10.dp, vertical = 8.dp),
                        )
                    }
                    is LiveActivityHorizon.MultiDayWidget -> {
                        val daysRem = ((saga.etaSeconds + 86_399L) / 86_400L).coerceAtLeast(1L)
                        val dayNote = saga.challengeWindowLabel ?: "${daysRem}d remaining"
                        Text(
                            text = "Multi-day parked to widget ($dayNote) \u2014 ongoing chip paused (<7h30m rule); local milestone alert scheduled.",
                            style = type.axisTick,
                            color = colors.signalInk,
                            modifier = Modifier
                                .fillMaxWidth()
                                .glacierTestTag("hpm.saga.parked.${saga.sagaIdShort}", "Multi-day withdrawal parked to widget")
                                .background(colors.signalWash, RoundedCornerShape(6.dp))
                                .border(1.dp, colors.signalInk, RoundedCornerShape(6.dp))
                                .padding(horizontal = 10.dp, vertical = 8.dp),
                        )
                    }
                    LiveActivityHorizon.ActiveIsland -> Unit
                }

                // Calm Saffron reorg rollback or OP Stack proof-invalidation notice
                saga.reorgNotice?.let { notice ->
                    Text(
                        text = GlacierAmountFormatter.redactMonetaryProse(notice, privacyRedacted),
                        style = type.label,
                        color = colors.saffronInk,
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(colors.saffronWash, RoundedCornerShape(6.dp))
                            .border(if (!colors.isDark) 1.5.dp else 1.dp, colors.saffronInk, RoundedCornerShape(6.dp))
                            .padding(10.dp),
                    )
                }

                // Confirmation depth / signature step meter
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(
                            text = if (opPhase != null) {
                                "OP Stack 3-step withdrawal (${saga.confirmationsChain})"
                            } else {
                                "Arrival verification (${saga.confirmationsChain})"
                            },
                            style = type.label,
                            color = colors.ink2,
                        )
                        val etaText = when {
                            saga.etaSeconds >= 86_400L -> " \u00b7 ${(saga.etaSeconds + 43_200L) / 86_400L}d left"
                            saga.etaSeconds > 0L -> " \u00b7 ETA ${GlacierAmountFormatter.formatCountdownSeconds(saga.etaSeconds)}"
                            else -> ""
                        }
                        val counterText = if (opPhase != null) {
                            "Sig ${opPhase.stepNumber}/3$etaText"
                        } else {
                            "${saga.confirmationsCurrent}/${saga.confirmationsTarget} blocks$etaText"
                        }
                        Text(text = counterText, style = type.hash, color = colors.ink)
                    }
                    val progressVal = if (opPhase != null) {
                        (opPhase.stepNumber.toFloat() / 3f).coerceIn(0f, 1f)
                    } else {
                        confFrac
                    }
                    LinearProgressIndicator(
                        progress = { progressVal },
                        color = when {
                            opPhase == OpStackWithdrawalPhase.PROOF_INVALIDATED -> colors.saffronInk
                            saga.phase == SagaPhase.COMPLETED -> colors.lagoonMark
                            else -> colors.signalInk
                        },
                        trackColor = colors.well,
                        modifier = Modifier.fillMaxWidth().height(6.dp),
                    )
                }

                // Expected vs actual delivered amounts
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column {
                        Text("Expected", style = type.axisTick, color = colors.ink3)
                        PrivacyRedactedText(saga.expectedDeliveredDisplay, privacyRedacted, style = type.body)
                    }
                    Column(horizontalAlignment = Alignment.End) {
                        Text("Actual delivered", style = type.axisTick, color = colors.ink3)
                        PrivacyRedactedText(
                            value = saga.actualDeliveredDisplay ?: GlacierAmountFormatter.EM_DASH_UNPRICED,
                            redacted = privacyRedacted && saga.actualDeliveredDisplay != null,
                            style = type.bodyMediumWeight,
                        )
                    }
                }

                // Vertical timeline: OP Stack 3-step OR standard cross-chain bridge steps
                PearlChainTimeline(
                    steps = if (opPhase != null) {
                        buildOpStackSteps(opPhase, saga, privacyRedacted)
                    } else {
                        buildPearlChainSteps(saga)
                    },
                )

                HorizontalDivider(color = colors.lineHair)

                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    if (opPhase != null) {
                        when (opPhase) {
                            OpStackWithdrawalPhase.INITIATE -> {
                                Button(
                                    onClick = { onTransitionOpStack(saga.sagaId, OpStackWithdrawalPhase.PROVE) },
                                    colors = ButtonDefaults.buttonColors(containerColor = colors.action, contentColor = colors.onAction),
                                    modifier = Modifier
                                        .glacierMinTouchTarget()
                                        .glacierTestTag("hpm.saga.op.prove.${saga.sagaIdShort}", "Prove withdrawal on L1"),
                                ) {
                                    Text("Prepare Prove (Sig 2)", style = type.label)
                                }
                            }
                            OpStackWithdrawalPhase.PROVE -> {
                                Button(
                                    onClick = { onTransitionOpStack(saga.sagaId, OpStackWithdrawalPhase.FINALIZE) },
                                    colors = ButtonDefaults.buttonColors(containerColor = colors.action, contentColor = colors.onAction),
                                    modifier = Modifier
                                        .glacierMinTouchTarget()
                                        .glacierTestTag("hpm.saga.op.finalize.${saga.sagaIdShort}", "Finalize withdrawal on L1"),
                                ) {
                                    Text("Advance to Finalize (Sig 3)", style = type.label)
                                }
                                if (isDemo) {
                                    OutlinedButton(
                                        onClick = { onTransitionOpStack(saga.sagaId, OpStackWithdrawalPhase.PROOF_INVALIDATED) },
                                        border = BorderStroke(if (!colors.isDark) 1.5.dp else 1.dp, colors.saffronInk),
                                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                                        modifier = Modifier
                                            .glacierMinTouchTarget()
                                            .glacierTestTag("hpm.saga.op.invalidate.${saga.sagaIdShort}", "Simulate proof invalidation"),
                                    ) {
                                        Text("Test ProofInvalidated", style = type.label, color = colors.saffronInk)
                                    }
                                }
                            }
                            OpStackWithdrawalPhase.PROOF_INVALIDATED -> {
                                Button(
                                    onClick = { onTransitionOpStack(saga.sagaId, OpStackWithdrawalPhase.PROVE) },
                                    colors = ButtonDefaults.buttonColors(containerColor = colors.action, contentColor = colors.onAction),
                                    modifier = Modifier
                                        .glacierMinTouchTarget()
                                        .glacierTestTag("hpm.saga.op.reprove.${saga.sagaIdShort}", "Re-submit Prove signature"),
                                ) {
                                    Text("Re-submit Prove (Sig 2)", style = type.label)
                                }
                            }
                            OpStackWithdrawalPhase.FINALIZE -> {
                                Button(
                                    onClick = { onPrepareWave1Review(saga.sagaId) },
                                    colors = ButtonDefaults.buttonColors(containerColor = colors.action, contentColor = colors.onAction),
                                    modifier = Modifier
                                        .glacierMinTouchTarget()
                                        .glacierTestTag("hpm.saga.op.review-finalize.${saga.sagaIdShort}", "Review Finalize transaction in Review Desk"),
                                ) {
                                    Text("Review Finalize tx", style = type.label)
                                }
                            }
                        }
                    } else {
                        if (isWave1Gate && !saga.wave1ResimVerified) {
                            Button(
                                onClick = { onResimulateWave1(saga.sagaId) },
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = colors.action,
                                    contentColor = colors.onAction,
                                ),
                                modifier = Modifier
                                    .glacierMinTouchTarget()
                                    .glacierTestTag("hpm.saga.resim-wave1.${saga.sagaIdShort}", "Re-simulate Wave 1 on delivered amount"),
                            ) {
                                Text("Re-simulate Wave 1", style = type.label)
                            }
                        }
                        if (isWave1Gate && saga.wave1ResimVerified) {
                            Button(
                                onClick = { onPrepareWave1Review(saga.sagaId) },
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = colors.action,
                                    contentColor = colors.onAction,
                                ),
                                modifier = Modifier
                                    .glacierMinTouchTarget()
                                    .glacierTestTag("hpm.saga.approve-wave1.${saga.sagaIdShort}", "Review Wave 1 in Review Desk"),
                            ) {
                                Text("Review Wave 1", style = type.label)
                            }
                        }
                        if (isDemo && saga.phase == SagaPhase.DEST_OBSERVED_UNFINALIZED) {
                            OutlinedButton(
                                onClick = { onSimulateReorg(saga.sagaId) },
                                border = BorderStroke(if (!colors.isDark) 1.5.dp else 1.dp, colors.saffronInk),
                                modifier = Modifier
                                    .glacierMinTouchTarget()
                                    .glacierTestTag("hpm.saga.reorg-test.${saga.sagaIdShort}", "Simulate destination reorg rollback"),
                            ) {
                                Text("Test reorg rollback", style = type.label, color = colors.saffronInk)
                            }
                        }
                        if (isDemo && saga.phase != SagaPhase.COMPLETED) {
                            OutlinedButton(
                                onClick = { onAdvanceDemo(saga.sagaId) },
                                border = BorderStroke(1.dp, colors.lineControl),
                                modifier = Modifier
                                    .glacierMinTouchTarget()
                                    .glacierTestTag("hpm.saga.advance.${saga.sagaIdShort}", "Advance saga checkpoint"),
                            ) {
                                Text("Advance phase", style = type.label, color = colors.ink)
                            }
                        }
                    }
                }
            }
        }

        if (slice.completedSagas.isNotEmpty()) {
            item(key = "settled_header", contentType = "section_header") {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = spacing.lg),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    HorizontalDivider(color = colors.lineHair)
                    Spacer(modifier = Modifier.height(2.dp))
                    Text("Settled history", style = type.title, color = colors.ink)
                }
            }

            itemsIndexed(
                items = slice.completedSagas,
                key = { index, saga -> "settled:${saga.sagaId}#$index" },
                contentType = { _, _ -> "settled_saga" },
            ) { _, saga ->
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 6.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column {
                            Text("${saga.routeLabel} (${saga.bridgeProtocol})", style = type.bodyMediumWeight, color = colors.ink)
                            Text("#${saga.sagaIdShort} \u00b7 ${saga.executionMode}", style = type.axisTick, color = colors.ink3)
                        }
                        StatusPill(GlacierStatusGlyph.FINAL_SEALED, "Final sealed", GlacierPillTone.SEALED)
                    }
                    HorizontalDivider(color = colors.lineHair)
                }
            }
        }
    }
}

private fun buildOpStackSteps(
    phase: OpStackWithdrawalPhase,
    saga: BridgeSaga,
    privacyRedacted: Boolean,
): List<PearlChainStepUi> = listOf(
    PearlChainStepUi(
        id = "op_initiate",
        title = "1. Initiate withdrawal (L2)",
        subtitle = "L2ToL1MessagePasser burn signed externally",
        glyph = if (phase == OpStackWithdrawalPhase.INITIATE) GlacierStatusGlyph.LIVE else GlacierStatusGlyph.SUCCEEDED,
        isCurrent = phase == OpStackWithdrawalPhase.INITIATE,
    ),
    PearlChainStepUi(
        id = "op_prove",
        title = if (phase == OpStackWithdrawalPhase.PROOF_INVALIDATED) {
            "2. Proof invalidated \u2014 re-prove (L1)"
        } else {
            "2. Prove output root (L1)"
        },
        subtitle = when (phase) {
            OpStackWithdrawalPhase.PROOF_INVALIDATED -> "Dispute game invalidated root; re-submit OptimismPortal2 proof"
            OpStackWithdrawalPhase.PROVE -> saga.challengeWindowLabel ?: "Waiting 7-day fault-proof challenge window"
            OpStackWithdrawalPhase.FINALIZE -> "Canonical Merkle proof survived challenge window"
            OpStackWithdrawalPhase.INITIATE -> "Awaiting L1 output root proposal"
        },
        glyph = when (phase) {
            OpStackWithdrawalPhase.INITIATE -> GlacierStatusGlyph.NOT_STARTED
            OpStackWithdrawalPhase.PROVE -> GlacierStatusGlyph.BRIDGE_ATTESTED
            OpStackWithdrawalPhase.PROOF_INVALIDATED -> GlacierStatusGlyph.CAUTION
            OpStackWithdrawalPhase.FINALIZE -> GlacierStatusGlyph.BRIDGE_FINALIZED
        },
        isCurrent = phase == OpStackWithdrawalPhase.PROVE || phase == OpStackWithdrawalPhase.PROOF_INVALIDATED,
        isReorgWarning = phase == OpStackWithdrawalPhase.PROOF_INVALIDATED,
    ),
    PearlChainStepUi(
        id = "op_finalize",
        title = "3. Finalize claim (L1)",
        subtitle = if (phase == OpStackWithdrawalPhase.FINALIZE) {
            val claimAmount = if (privacyRedacted) GlacierAmountFormatter.PRIVACY_MASK else saga.expectedDeliveredDisplay
            "Ready to claim $claimAmount on Ethereum L1"
        } else {
            "Unlocks after 7-day challenge window"
        },
        glyph = if (phase == OpStackWithdrawalPhase.FINALIZE) {
            GlacierStatusGlyph.AWAITING_APPROVAL
        } else {
            GlacierStatusGlyph.NOT_STARTED
        },
        isCurrent = phase == OpStackWithdrawalPhase.FINALIZE,
    ),
)

private fun buildPearlChainSteps(saga: BridgeSaga): List<PearlChainStepUi> {
    val idx = saga.phase.index
    return listOf(
        PearlChainStepUi(
            id = "wave0",
            title = "Wave 0 source bundle",
            subtitle = if (idx == 0) "Pending source confirmation" else "Confirmed via eRPC",
            glyph = if (idx >= 1) GlacierStatusGlyph.SUCCEEDED else GlacierStatusGlyph.LIVE,
            isCurrent = idx == 0,
        ),
        PearlChainStepUi(
            id = "transit",
            title = "${saga.bridgeProtocol} transit",
            subtitle = if (saga.reorgCount > 0) "Rolled back ${saga.reorgCount}x on reorg" else "RPC-only arrival check",
            glyph = when {
                idx > 1 -> GlacierStatusGlyph.BRIDGE_FINALIZED
                idx == 1 -> GlacierStatusGlyph.BRIDGE_PENDING
                else -> GlacierStatusGlyph.NOT_STARTED
            },
            isCurrent = idx == 1,
            isReorgWarning = !saga.reorgNotice.isNullOrBlank(),
        ),
        PearlChainStepUi(
            id = "finality",
            title = "Destination finality (${saga.confirmationsCurrent}/${saga.confirmationsTarget})",
            subtitle = saga.destBlockHashShort?.let { "Pinned $it" } ?: "Awaiting canonical fill",
            glyph = when {
                idx > 2 -> GlacierStatusGlyph.SUCCEEDED
                idx == 2 -> GlacierStatusGlyph.BRIDGE_ATTESTED
                else -> GlacierStatusGlyph.NOT_STARTED
            },
            isCurrent = idx == 2,
        ),
        PearlChainStepUi(
            id = "wave1",
            title = "Wave 1 re-simulation & approval",
            subtitle = when {
                saga.phase == SagaPhase.COMPLETED -> "Completed and final sealed"
                saga.phase == SagaPhase.WAVE1_APPROVED -> "Approved \u2014 awaiting destination execution"
                saga.wave1ResimVerified -> "Fresh local cert ready \u2014 review in Review Desk"
                else -> "Mandatory manual re-sim gate"
            },
            glyph = when {
                saga.phase == SagaPhase.COMPLETED -> GlacierStatusGlyph.FINAL_SEALED
                saga.phase == SagaPhase.WAVE1_APPROVED -> GlacierStatusGlyph.SUCCEEDED
                idx >= 3 && saga.wave1ResimVerified -> GlacierStatusGlyph.SIMULATED
                idx == 3 -> GlacierStatusGlyph.AWAITING_APPROVAL
                else -> GlacierStatusGlyph.NOT_STARTED
            },
            isCurrent = idx == 3,
        ),
    )
}
