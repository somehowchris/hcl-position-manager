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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.hpm.glacier.bridge.HeartbeatStatus
import dev.hpm.glacier.bridge.PipelineHeartbeat
import dev.hpm.glacier.bridge.SentinelSeverity
import dev.hpm.glacier.bridge.SentinelSlice
import dev.hpm.glacier.bridge.WhoMustAct
import dev.hpm.glacier.design.GlacierAmountFormatter
import dev.hpm.glacier.design.GlacierPillTone
import dev.hpm.glacier.design.GlacierStatusGlyph
import dev.hpm.glacier.design.GlacierStatusGlyphView
import dev.hpm.glacier.design.LocalGlacierColors
import dev.hpm.glacier.design.LocalGlacierSpacing
import dev.hpm.glacier.design.LocalGlacierType
import dev.hpm.glacier.design.PrivacyRedactedText
import dev.hpm.glacier.design.StatusPill
import dev.hpm.glacier.design.glacierMinTouchTarget
import dev.hpm.glacier.design.glacierTestTag

/**
 * Sentinel Shield — 3:14 AM Stress-Tested Triage Console (`SPEC-14`, `SPEC-17 §5.2`).
 *
 * - **`<= 4` chunks above the fold per alert:**
 *   1. Plain-English verdict sentence + **currency at risk before bps**
 *   2. Unambiguous `WhoMustAct` responsibility badge (`Your action needed` vs `Handled by Guardian`)
 *   3. Single calm primary action (`colors.action` / `colors.onAction`) — NEVER makes Pause the sole button!
 *   4. Secondary non-cancelling `1 position · 1h` Pause (`auto-resumes`, never cancels in-flight tx)
 * - **Alert-pipeline heartbeat:** surfaces `"Not being watched"` after `10 min` (`600s`) silence
 *   (and once more at `24h`) so node silence never masquerades as safety.
 * - **Overnight morning summary:** quiet rollup of Guardian-handled events (`wake_on_handled_guardian = false`).
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SentinelShieldScreen(
    slice: SentinelSlice,
    nowUnixMs: Long,
    heartbeatStatus: HeartbeatStatus,
    privacyRedacted: Boolean,
    localeTag: String,
    onAcknowledge: (String) -> Unit,
    onSilence: (String) -> Unit,
    onPausePolicy: (policyId: String, positionId: String) -> Unit,
    onToggleWakeOnHandled: () -> Unit,
    onCheckHeartbeat: (silenceSecs: Long) -> Unit,
    onOpenReviewUnwind: () -> Unit,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val spacing = LocalGlacierSpacing.current
    var expandedDetailsId by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(spacing.md),
        verticalArrangement = Arrangement.spacedBy(spacing.lg),
    ) {
        Text("Sentinel Protection", style = type.pageTitle, color = colors.ink)

        // Alert-pipeline heartbeat banner — surfaces "Not being watched" after 10 min silence!
        if (heartbeatStatus.isUnwatched) {
            val mins = (heartbeatStatus.silenceSecs / 60L).coerceAtLeast(10L)
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .glacierTestTag("hpm.sentinel.heartbeat-banner", PipelineHeartbeat.NOT_BEING_WATCHED_LABEL)
                    .background(colors.saffronWash, RoundedCornerShape(10.dp))
                    .border(
                        width = if (!colors.isDark) 1.5.dp else 1.dp,
                        color = colors.saffronInk,
                        shape = RoundedCornerShape(10.dp),
                    )
                    .padding(spacing.md),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    GlacierStatusGlyphView(glyph = GlacierStatusGlyph.CAUTION, size = 20.dp)
                    Text(
                        text = PipelineHeartbeat.NOT_BEING_WATCHED_LABEL,
                        style = type.title,
                        color = colors.saffronInk,
                    )
                }
                Text(
                    text = "No node heartbeat for ${mins}m. Silence does not mean safety \u2014 check your self-hosted hpm-api or eRPC feed.",
                    style = type.body,
                    color = colors.ink,
                )
                OutlinedButton(
                    onClick = { onCheckHeartbeat(0L) },
                    border = BorderStroke(1.5.dp, colors.saffronInk),
                    modifier = Modifier
                        .glacierMinTouchTarget()
                        .glacierTestTag("hpm.sentinel.heartbeat-reset-btn", "Reconnect watcher heartbeat"),
                ) {
                    Text("Reconnect watcher", style = type.label, color = colors.saffronInk)
                }
            }
        }

        // Priority 3:14 AM Triage Alerts FIRST above the fold (<= 4 chunks visible before expanding!)
        slice.alerts.forEach { alert ->
            val isCrit = alert.severity == SentinelSeverity.CRITICAL
            val requiresUserAction = alert.whoMustAct == WhoMustAct.USER_ACTION_REQUIRED ||
                alert.whoMustAct == WhoMustAct.MULTI_SIG_CO_SIGN_NEEDED
            val detailsOpen = expandedDetailsId == alert.alertId

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .glacierTestTag("hpm.sentinel.threat-alert", "Sentinel alert ${alert.triggerKind} on ${alert.chainLabel}")
                    .background(if (isCrit && requiresUserAction) colors.garnetWash else colors.surface, RoundedCornerShape(12.dp))
                    .border(
                        width = if (isCrit && requiresUserAction) 2.dp else if (!colors.isDark && !requiresUserAction) 1.5.dp else 1.dp,
                        color = if (isCrit && requiresUserAction) colors.garnetInk else colors.lineHair,
                        shape = RoundedCornerShape(12.dp),
                    )
                    .padding(spacing.md),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                // Chunk 1: Who-must-act responsibility badge + plain headline
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    StatusPill(
                        glyph = when (alert.whoMustAct) {
                            WhoMustAct.GUARDIAN_HANDLED -> GlacierStatusGlyph.SUCCEEDED
                            WhoMustAct.GUARDIAN_IN_FLIGHT -> GlacierStatusGlyph.LIVE
                            WhoMustAct.MULTI_SIG_CO_SIGN_NEEDED -> GlacierStatusGlyph.AWAITING_APPROVAL
                            WhoMustAct.USER_ACTION_REQUIRED -> if (isCrit) GlacierStatusGlyph.CRITICAL else GlacierStatusGlyph.CAUTION
                        },
                        label = alert.outcomeLabel,
                        tone = when (alert.whoMustAct) {
                            WhoMustAct.GUARDIAN_HANDLED -> GlacierPillTone.SEALED
                            WhoMustAct.GUARDIAN_IN_FLIGHT -> GlacierPillTone.ACTIVE
                            WhoMustAct.MULTI_SIG_CO_SIGN_NEEDED -> GlacierPillTone.CAUTION
                            WhoMustAct.USER_ACTION_REQUIRED -> if (isCrit) GlacierPillTone.CRITICAL else GlacierPillTone.CAUTION
                        },
                        testTagId = "hpm.sentinel.who-must-act.${alert.alertId}",
                    )
                    Text(
                        text = alert.chainLabel,
                        style = type.axisTick,
                        color = colors.ink3,
                    )
                }

                // Chunk 2: Currency at risk BEFORE basis points + calm plain-English verdict
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (alert.atRiskDisplay.isNotBlank()) {
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.Bottom,
                        ) {
                            PrivacyRedactedText(
                                value = alert.atRiskDisplay,
                                redacted = privacyRedacted,
                                style = type.figure,
                                accessibleLabel = "Amount at risk",
                            )
                            Text(
                                text = if (requiresUserAction) "at risk" else "protected",
                                style = type.label,
                                color = if (isCrit && requiresUserAction) colors.garnetInk else colors.lagoonInk,
                                modifier = Modifier.padding(bottom = 4.dp),
                            )
                        }
                    }
                    val verdictCopy = alert.plainVerdict.ifBlank { alert.summary }
                    Text(
                        text = verdictCopy,
                        style = type.bodyLg,
                        color = colors.ink,
                    )
                }

                // Chunk 3: Single calm primary action (never Pause while rescue is in flight!)
                if (requiresUserAction) {
                    Button(
                        onClick = onOpenReviewUnwind,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.action,
                            contentColor = colors.onAction,
                        ),
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .glacierMinTouchTarget(minHeight = 50.dp)
                            .glacierTestTag("hpm.sentinel.verify-unwind.${alert.alertId}", "Review and export exit"),
                    ) {
                        Text(
                            text = if (alert.whoMustAct == WhoMustAct.MULTI_SIG_CO_SIGN_NEEDED) {
                                "Open Safe co-signer brief"
                            } else {
                                "Review & export exit"
                            },
                            style = type.bodyMediumWeight,
                        )
                    }
                }

                // Chunk 4: Secondary non-cancelling 1 position x 1h Pause + Acknowledge + expandable trace
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        onClick = { onAcknowledge(alert.alertId) },
                        enabled = !alert.acknowledged,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                        modifier = Modifier
                            .glacierMinTouchTarget()
                            .glacierTestTag("hpm.sentinel.ack.${alert.alertId}", "Acknowledge ${alert.triggerKind}"),
                    ) {
                        Text(if (alert.acknowledged) "Acknowledged" else "Acknowledge", style = type.label)
                    }
                    OutlinedButton(
                        onClick = { onPausePolicy(alert.policyId, alert.positionId) },
                        enabled = !alert.policyPaused,
                        border = BorderStroke(1.dp, colors.lineControl),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                        modifier = Modifier
                            .glacierMinTouchTarget()
                            .glacierTestTag("hpm.sentinel.pause-policy-btn", "Pause 1 position for 1 hour"),
                    ) {
                        Text(
                            text = if (alert.policyPaused) "Paused (1 pos \u00b7 1h)" else "Pause 1 pos \u00b7 1h",
                            style = type.label,
                            color = colors.ink2,
                        )
                    }
                    OutlinedButton(
                        onClick = { expandedDetailsId = if (detailsOpen) null else alert.alertId },
                        border = BorderStroke(1.dp, colors.lineHair),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                        modifier = Modifier.glacierMinTouchTarget(),
                    ) {
                        Text(if (detailsOpen) "Hide details" else "Technical details", style = type.label, color = colors.ink2)
                    }
                }
                Text(
                    text = "Pause applies to ${alert.positionId} for 1h (auto-resumes) and never cancels an already-sent rescue tx.",
                    style = type.axisTick,
                    color = colors.ink3,
                )

                // Technical evidence & ONNX trace tucked below the 4-chunk fold
                if (detailsOpen) {
                    HorizontalDivider(color = colors.lineHair)
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .glacierTestTag("hpm.sentinel.onnx-trace", "Technical evidence and ONNX frame trace"),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(colors.canvas, RoundedCornerShape(6.dp))
                                .border(1.dp, colors.lineHair, RoundedCornerShape(6.dp))
                                .padding(10.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Column {
                                Text("Estimated loss (bps)", style = type.axisTick, color = colors.ink3)
                                Text(
                                    text = GlacierAmountFormatter.formatBps(alert.deltaLossBps.toLong(), localeTag),
                                    style = type.bodyMediumWeight,
                                    color = colors.ink,
                                )
                            }
                            Column(horizontalAlignment = Alignment.End) {
                                Text("Exit cost (bps)", style = type.axisTick, color = colors.ink3)
                                Text(
                                    text = GlacierAmountFormatter.formatBps(alert.totalCostBps.toLong(), localeTag),
                                    style = type.bodyMediumWeight,
                                    color = colors.ink,
                                )
                            }
                        }
                        Text(
                            text = "GuardV2 ${alert.guardV2ContractShort} \u00b7 ${alert.guardV2Selector} \u00b7 ${GlacierAmountFormatter.formatBlockNumber(alert.blockNumber, localeTag)}",
                            style = type.hash,
                            color = colors.ink3,
                        )
                        val uncPct = "${alert.onnxUncertaintyBps / 100}.${(alert.onnxUncertaintyBps % 100) / 10}%"
                        Text(
                            text = "Call frames ${alert.onnxTopFrames.joinToString(", ") { "#$it" }} \u00b7 uncertainty $uncPct",
                            style = type.axisTick,
                            color = colors.ink3,
                        )
                        alert.onnxScores.forEach { score ->
                            val pctText = "${score.probabilityBps / 100}.${(score.probabilityBps % 100) / 10}%"
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(score.className, style = type.hash, color = colors.ink)
                                Text(pctText, style = type.hash, color = colors.ink2)
                            }
                            LinearProgressIndicator(
                                progress = { (score.probabilityBps.toFloat() / 10_000f).coerceIn(0f, 1f) },
                                color = if (isCrit && score.probabilityBps > 5000) colors.garnetMark else colors.signalInk,
                                trackColor = colors.well,
                                modifier = Modifier.fillMaxWidth().height(4.dp),
                            )
                        }
                        OutlinedButton(
                            onClick = { onSilence(alert.alertId) },
                            border = BorderStroke(1.dp, colors.lineHair),
                            modifier = Modifier
                                .glacierMinTouchTarget()
                                .glacierTestTag("hpm.sentinel.silence.${alert.alertId}", "Snooze ${alert.triggerKind} 1 hour"),
                        ) {
                            Text(alert.silencedLabel ?: "Snooze alerts 1h", style = type.label, color = colors.ink2)
                        }
                    }
                }
            }
        }

        // Quiet Overnight Morning Summary (batching Guardian successes while sleeping)
        slice.overnightSummary?.let { summary ->
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .glacierTestTag("hpm.sentinel.overnight-summary", summary.headline),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                HorizontalDivider(color = colors.lineHair)
                Spacer(modifier = Modifier.height(2.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(summary.headline, style = type.title, color = colors.ink, modifier = Modifier.weight(1f))
                    OutlinedButton(
                        onClick = onToggleWakeOnHandled,
                        border = BorderStroke(1.dp, if (!slice.wakeOnHandledGuardian) colors.lagoonInk else colors.lineControl),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                        modifier = Modifier.glacierMinTouchTarget(),
                    ) {
                        Text(
                            text = if (slice.wakeOnHandledGuardian) "Wakes at night" else "Quiet overnight",
                            style = type.axisTick,
                            color = colors.ink,
                        )
                    }
                }
                summary.events.forEach { ev ->
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.Top,
                    ) {
                        GlacierStatusGlyphView(glyph = GlacierStatusGlyph.SUCCEEDED, size = 16.dp)
                        Column(modifier = Modifier.weight(1f)) {
                            Text(ev.chainLabel, style = type.label, color = colors.ink)
                            Text(ev.summary, style = type.body, color = colors.ink2)
                        }
                    }
                }
            }
        }

        // Shield status & pipeline heartbeat summary card (hpm.sentinel.shield-card)
        val isGlobalCritical = slice.overallSeverity == SentinelSeverity.CRITICAL
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .glacierTestTag("hpm.sentinel.shield-card", "Sentinel status ${slice.overallSeverity.label}")
                .background(if (isGlobalCritical) colors.garnetWash else colors.surface, RoundedCornerShape(12.dp))
                .border(
                    width = if (isGlobalCritical) 2.dp else colors.controlBorderWidthDp.dp,
                    color = if (isGlobalCritical) colors.garnetInk else colors.lineHair,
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
                StatusPill(
                    glyph = when {
                        heartbeatStatus.isUnwatched -> GlacierStatusGlyph.CAUTION
                        slice.overallSeverity == SentinelSeverity.CRITICAL -> GlacierStatusGlyph.CRITICAL
                        slice.overallSeverity == SentinelSeverity.HIGH || slice.overallSeverity == SentinelSeverity.CAUTION -> GlacierStatusGlyph.CAUTION
                        else -> GlacierStatusGlyph.FINAL_SEALED
                    },
                    label = if (heartbeatStatus.isUnwatched) PipelineHeartbeat.NOT_BEING_WATCHED_LABEL else slice.overallSeverity.label,
                    tone = when {
                        heartbeatStatus.isUnwatched -> GlacierPillTone.CAUTION
                        slice.overallSeverity == SentinelSeverity.CRITICAL -> GlacierPillTone.CRITICAL
                        slice.overallSeverity == SentinelSeverity.HIGH || slice.overallSeverity == SentinelSeverity.CAUTION -> GlacierPillTone.CAUTION
                        else -> GlacierPillTone.SEALED
                    },
                )
                Text(
                    text = "Heartbeat ${heartbeatStatus.silenceSecs}s ago",
                    style = type.axisTick,
                    color = if (heartbeatStatus.isUnwatched) colors.saffronInk else colors.ink3,
                )
            }
            Text(slice.summaryText, style = type.body, color = colors.ink2)

            HorizontalDivider(color = colors.lineHair)
            slice.chainFeeds.forEach { feed ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        GlacierStatusGlyphView(
                            glyph = if (feed.healthy && !heartbeatStatus.isUnwatched) GlacierStatusGlyph.LIVE else GlacierStatusGlyph.FAILED,
                            size = 14.dp,
                        )
                        Text("${feed.chainLabel} (${feed.cadenceLabel})", style = type.label, color = colors.ink)
                    }
                    Text(
                        text = "${GlacierAmountFormatter.formatBlockNumber(feed.latestBlock, localeTag)} \u00b7 ${feed.latencyMs}ms",
                        style = type.axisTick,
                        color = colors.ink3,
                    )
                }
            }
            HorizontalDivider(color = colors.lineHair)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("24h budget ${slice.griefingBudgetCapDisplay}", style = type.axisTick, color = colors.ink3)
                OutlinedButton(
                    onClick = {
                        val target = if (heartbeatStatus.isUnwatched) 0L else PipelineHeartbeat.INITIAL_SILENCE_SECS + 30L
                        onCheckHeartbeat(target)
                    },
                    border = BorderStroke(1.dp, colors.lineHair),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                    modifier = Modifier.glacierMinTouchTarget(),
                ) {
                    Text(
                        text = if (heartbeatStatus.isUnwatched) "Restore heartbeat" else "Test 10m silence",
                        style = type.axisTick,
                        color = colors.ink2,
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(spacing.md))
    }
}
