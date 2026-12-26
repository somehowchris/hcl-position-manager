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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.hpm.glacier.bridge.HeartbeatStatus
import dev.hpm.glacier.bridge.OperatingMode
import dev.hpm.glacier.bridge.PipelineHeartbeat
import dev.hpm.glacier.bridge.PolicyPauseState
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
 * - **`P0-07` Incident-bound exit:** `"Review & export exit"` dispatches `PrepareSentinelExit(eventId)`
 *   to simulate and bind the exact incident position into Review Desk (never a bare tab switch!).
 * - **`P0-08` / `P1-18` Confirmed policy pause:** shows `PendingConfirmation` vs `PausedConfirmed`
 *   vs `Failed(reason)` scoped to `(policyId, positionId)` (`1 position · 1h`, never cancels in-flight tx).
 * - **`P1-15` Critical integrity:** unresolved `CRITICAL` alerts cannot be snoozed; operators can
 *   explicitly mark alerts resolved via `ResolveSentinelAlert`.
 * - **`P1-16` Honest Guardian state:** distinguishes `"rescue in flight"` (`GUARDIAN_IN_FLIGHT`)
 *   from `"protected"` (`GUARDIAN_HANDLED`).
 * - **`P2-13` Privacy redaction:** masks monetary figures in alert prose, overnight summaries,
 *   griefing budget, and accessibility semantics when `privacyRedacted == true`.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SentinelShieldScreen(
    slice: SentinelSlice,
    operatingMode: OperatingMode,
    nowUnixMs: Long,
    heartbeatStatus: HeartbeatStatus,
    privacyRedacted: Boolean,
    localeTag: String,
    notificationsPermissionGranted: Boolean = true,
    onRequestNotificationPermission: () -> Unit = {},
    onAcknowledge: (String) -> Unit,
    onResolveAlert: (String) -> Unit,
    onSilence: (String) -> Unit,
    onPausePolicy: (policyId: String, positionId: String) -> Unit,
    onToggleWakeOnHandled: () -> Unit,
    onCheckHeartbeat: (silenceSecs: Long) -> Unit,
    onPrepareSentinelExit: (eventId: String) -> Unit,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val spacing = LocalGlacierSpacing.current
    var expandedDetailsId by remember { mutableStateOf<String?>(null) }
    val effectiveHeartbeat = slice.heartbeatStatus ?: heartbeatStatus

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(spacing.md),
    ) {
        item(key = "title", contentType = "header") {
            Text("Sentinel Protection", style = type.pageTitle, color = colors.ink)
        }

        // Android 13+ POST_NOTIFICATIONS runtime permission guidance (`P2-04`)
        if (!notificationsPermissionGranted) {
            item(key = "notifications_banner", contentType = "banner") {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = spacing.lg)
                        .glacierTestTag("hpm.sentinel.notifications-banner", "Notification permission required for alerts")
                        .background(colors.signalWash, RoundedCornerShape(10.dp))
                        .border(1.dp, colors.signalInk, RoundedCornerShape(10.dp))
                        .padding(spacing.md),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text("System notifications are paused", style = type.title, color = colors.signalInk)
                    Text(
                        text = "Grant Android notification permission so Sentinel threats and signing TTL countdowns can surface while Glacier is backgrounded.",
                        style = type.body,
                        color = colors.ink,
                    )
                    OutlinedButton(
                        onClick = onRequestNotificationPermission,
                        border = BorderStroke(1.5.dp, colors.signalInk),
                        modifier = Modifier
                            .glacierMinTouchTarget()
                            .glacierTestTag("hpm.sentinel.enable-notifications-btn", "Enable Android notifications"),
                    ) {
                        Text("Enable notifications", style = type.label, color = colors.signalInk)
                    }
                }
            }
        }

        // Alert-pipeline heartbeat banner — surfaces "Not being watched" after 10 min silence!
        if (effectiveHeartbeat.isUnwatched) {
            item(key = "heartbeat_banner", contentType = "banner") {
                val mins = (effectiveHeartbeat.silenceSecs / 60L).coerceAtLeast(10L)
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = spacing.lg)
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
                        text = "No node heartbeat for ${mins}m. Silence does not mean safety \u2014 check your self-hosted hpm serve or eRPC feed.",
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
                        Text(
                            text = if (operatingMode == OperatingMode.DEMO_LOCKED) "Reconnect demo watcher" else "Reconnect watcher",
                            style = type.label,
                            color = colors.saffronInk,
                        )
                    }
                }
            }
        }

        if (slice.alerts.isEmpty()) {
            item(key = "empty_alerts", contentType = "empty") {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = spacing.lg)
                        .background(colors.surface, RoundedCornerShape(12.dp))
                        .border(colors.controlBorderWidthDp.dp, colors.lineHair, RoundedCornerShape(12.dp))
                        .padding(spacing.md),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text("No active Sentinel incidents", style = type.title, color = colors.ink)
                    Text(
                        text = if (operatingMode == OperatingMode.OFFLINE_UNCONFIGURED) {
                            "Connect your self-hosted hpm serve node to stream live Sentinel policy events."
                        } else {
                            "All monitored positions are within their GuardV2 bounds."
                        },
                        style = type.body,
                        color = colors.ink2,
                    )
                }
            }
        }

        // Priority 3:14 AM Triage Alerts FIRST above the fold (<= 4 chunks visible before expanding!)
        itemsIndexed(
            items = slice.alerts,
            key = { index, alert -> "alert:${alert.alertId}#$index" },
            contentType = { _, _ -> "sentinel_alert" },
        ) { _, alert ->
            val isCrit = alert.severity == SentinelSeverity.CRITICAL
            val requiresUserAction = !alert.resolved && (
                alert.whoMustAct == WhoMustAct.USER_ACTION_REQUIRED ||
                    alert.whoMustAct == WhoMustAct.MULTI_SIG_CO_SIGN_NEEDED
                )
            val detailsOpen = expandedDetailsId == alert.alertId

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = spacing.lg)
                    .glacierTestTag(
                        "hpm.sentinel.threat-alert",
                        "Sentinel alert ${alert.triggerKind} on ${alert.chainLabel}",
                    )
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
                        glyph = when {
                            alert.resolved -> GlacierStatusGlyph.FINAL_SEALED
                            alert.whoMustAct == WhoMustAct.GUARDIAN_HANDLED -> GlacierStatusGlyph.SUCCEEDED
                            alert.whoMustAct == WhoMustAct.GUARDIAN_IN_FLIGHT -> GlacierStatusGlyph.LIVE
                            alert.whoMustAct == WhoMustAct.MULTI_SIG_CO_SIGN_NEEDED -> GlacierStatusGlyph.AWAITING_APPROVAL
                            isCrit -> GlacierStatusGlyph.CRITICAL
                            else -> GlacierStatusGlyph.CAUTION
                        },
                        label = if (alert.resolved) "Resolved" else alert.outcomeLabel,
                        tone = when {
                            alert.resolved -> GlacierPillTone.SEALED
                            alert.whoMustAct == WhoMustAct.GUARDIAN_HANDLED -> GlacierPillTone.SEALED
                            alert.whoMustAct == WhoMustAct.GUARDIAN_IN_FLIGHT -> GlacierPillTone.ACTIVE
                            alert.whoMustAct == WhoMustAct.MULTI_SIG_CO_SIGN_NEEDED -> GlacierPillTone.CAUTION
                            isCrit -> GlacierPillTone.CRITICAL
                            else -> GlacierPillTone.CAUTION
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
                            val exposureRole = when {
                                alert.resolved -> "resolved"
                                requiresUserAction -> "at risk"
                                alert.whoMustAct == WhoMustAct.GUARDIAN_IN_FLIGHT -> "rescue in flight"
                                else -> "protected"
                            }
                            val exposureColor = when {
                                alert.resolved -> colors.lagoonInk
                                isCrit && requiresUserAction -> colors.garnetInk
                                requiresUserAction -> colors.saffronInk
                                alert.whoMustAct == WhoMustAct.GUARDIAN_IN_FLIGHT -> colors.signalInk
                                else -> colors.lagoonInk
                            }
                            Text(
                                text = exposureRole,
                                style = type.label,
                                color = exposureColor,
                                modifier = Modifier.padding(bottom = 4.dp),
                            )
                        }
                    }
                    val rawVerdict = alert.plainVerdict.ifBlank { alert.summary }
                    Text(
                        text = GlacierAmountFormatter.redactMonetaryProse(rawVerdict, privacyRedacted),
                        style = type.bodyLg,
                        color = colors.ink,
                    )
                }

                // Chunk 3: Single calm incident-bound primary action (`P0-07`: PrepareSentinelExit(eventId))
                if (requiresUserAction) {
                    Button(
                        onClick = { onPrepareSentinelExit(alert.alertId) },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.action,
                            contentColor = colors.onAction,
                        ),
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .glacierMinTouchTarget(minHeight = 50.dp)
                            .glacierTestTag("hpm.sentinel.verify-unwind.${alert.alertId}", "Prepare emergency exit for ${alert.positionId}"),
                    ) {
                        Text(
                            text = if (alert.whoMustAct == WhoMustAct.MULTI_SIG_CO_SIGN_NEEDED) {
                                "Prepare Safe co-signer exit"
                            } else {
                                "Prepare emergency exit"
                            },
                            style = type.bodyMediumWeight,
                        )
                    }
                }

                // Chunk 4: Secondary non-cancelling 1 position x 1h Pause + Acknowledge + Mark resolved + details
                val pauseState = alert.pauseState
                val pauseButtonEnabled = when (pauseState) {
                    PolicyPauseState.Active -> !alert.policyPaused
                    is PolicyPauseState.Failed -> true
                    PolicyPauseState.PendingConfirmation, PolicyPauseState.PausedConfirmed -> false
                }
                val pauseButtonLabel = when (pauseState) {
                    PolicyPauseState.PendingConfirmation -> "Pausing on node\u2026"
                    PolicyPauseState.PausedConfirmed -> "Paused (1 pos \u00b7 1h)"
                    is PolicyPauseState.Failed -> "Retry pause (1 pos \u00b7 1h)"
                    PolicyPauseState.Active -> if (alert.policyPaused) "Paused (1 pos \u00b7 1h)" else "Pause 1 pos \u00b7 1h"
                }

                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        onClick = { onAcknowledge(alert.alertId) },
                        enabled = !alert.acknowledged && !alert.resolved,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                        modifier = Modifier
                            .glacierMinTouchTarget()
                            .glacierTestTag("hpm.sentinel.ack.${alert.alertId}", "Acknowledge ${alert.triggerKind}"),
                    ) {
                        Text(if (alert.acknowledged) "Acknowledged" else "Acknowledge", style = type.label)
                    }
                    OutlinedButton(
                        onClick = { onPausePolicy(alert.policyId, alert.positionId) },
                        enabled = pauseButtonEnabled,
                        border = BorderStroke(
                            1.dp,
                            if (pauseState is PolicyPauseState.Failed) colors.emberInk else colors.lineControl,
                        ),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                        modifier = Modifier
                            .glacierMinTouchTarget()
                            .glacierTestTag("hpm.sentinel.pause-policy-btn", "Pause 1 position for 1 hour"),
                    ) {
                        Text(
                            text = pauseButtonLabel,
                            style = type.label,
                            color = if (pauseState is PolicyPauseState.Failed) colors.emberInk else colors.ink2,
                        )
                    }
                    if (!alert.resolved) {
                        OutlinedButton(
                            onClick = { onResolveAlert(alert.alertId) },
                            border = BorderStroke(1.dp, colors.lagoonInk),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                            modifier = Modifier
                                .glacierMinTouchTarget()
                                .glacierTestTag("hpm.sentinel.resolve.${alert.alertId}", "Mark alert resolved"),
                        ) {
                            Text("Mark resolved", style = type.label, color = colors.lagoonInk)
                        }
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

                when (pauseState) {
                    PolicyPauseState.PendingConfirmation -> {
                        Text(
                            text = "Awaiting remote pause confirmation from hpm serve for ${alert.positionId} (1h auto-resume).",
                            style = type.axisTick,
                            color = colors.signalInk,
                        )
                    }
                    PolicyPauseState.PausedConfirmed -> {
                        val remainingMins = alert.pausedUntilUnixMs?.let { ((it - nowUnixMs) / 60_000L).coerceAtLeast(0L) }
                        Text(
                            text = if (remainingMins != null) {
                                "Pause confirmed on node for ${alert.positionId} (${remainingMins}m remaining, auto-resumes; never cancels in-flight tx)."
                            } else {
                                "Pause confirmed on node for ${alert.positionId} (1h auto-resume; never cancels in-flight tx)."
                            },
                            style = type.axisTick,
                            color = colors.lagoonInk,
                        )
                    }
                    is PolicyPauseState.Failed -> {
                        Text(
                            text = "Remote policy pause failed: ${pauseState.reason}",
                            style = type.axisTick,
                            color = colors.emberInk,
                        )
                    }
                    PolicyPauseState.Active -> {
                        Text(
                            text = "Pause applies to ${alert.positionId} for 1h (auto-resumes) and never cancels an already-sent rescue tx.",
                            style = type.axisTick,
                            color = colors.ink3,
                        )
                    }
                }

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
                        // P1-15: Never allow snoozing unresolved CRITICAL threats!
                        if (!(isCrit && !alert.resolved)) {
                            OutlinedButton(
                                onClick = { onSilence(alert.alertId) },
                                border = BorderStroke(1.dp, colors.lineHair),
                                modifier = Modifier
                                    .glacierMinTouchTarget()
                                    .glacierTestTag("hpm.sentinel.silence.${alert.alertId}", "Snooze ${alert.triggerKind} 1 hour"),
                            ) {
                                Text(alert.silencedLabel ?: "Snooze alerts 1h", style = type.label, color = colors.ink2)
                            }
                        } else {
                            Text(
                                text = "Unresolved Critical threats cannot be snoozed \u2014 prepare an exit or mark resolved once verified on-chain.",
                                style = type.axisTick,
                                color = colors.garnetInk,
                            )
                        }
                    }
                }
            }
        }

        // Quiet Overnight Morning Summary (batching Guardian successes while sleeping, lazily virtualized)
        slice.overnightSummary?.let { summary ->
            item(key = "overnight_header", contentType = "overnight_header") {
                val safeHeadline = GlacierAmountFormatter.redactMonetaryProse(summary.headline, privacyRedacted)
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = spacing.lg)
                        .glacierTestTag(
                            "hpm.sentinel.overnight-summary",
                            if (privacyRedacted) "Overnight Guardian summary, amounts hidden" else summary.headline,
                        ),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    HorizontalDivider(color = colors.lineHair)
                    Spacer(modifier = Modifier.height(2.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(safeHeadline, style = type.title, color = colors.ink, modifier = Modifier.weight(1f))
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
                }
            }

            itemsIndexed(
                items = summary.events,
                key = { index, ev -> "overnight:${ev.eventId}#$index" },
                contentType = { _, _ -> "overnight_event" },
            ) { _, ev ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 8.dp)
                        .padding(vertical = 4.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.Top,
                ) {
                    GlacierStatusGlyphView(glyph = GlacierStatusGlyph.SUCCEEDED, size = 16.dp)
                    Column(modifier = Modifier.weight(1f)) {
                        Text(ev.chainLabel, style = type.label, color = colors.ink)
                        Text(
                            text = GlacierAmountFormatter.redactMonetaryProse(ev.summary, privacyRedacted),
                            style = type.body,
                            color = colors.ink2,
                        )
                    }
                }
            }
        }

        // Shield status & pipeline heartbeat summary card (hpm.sentinel.shield-card)
        item(key = "shield_card", contentType = "shield_card") {
            val isGlobalCritical = slice.overallSeverity == SentinelSeverity.CRITICAL
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = spacing.lg)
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
                            effectiveHeartbeat.isUnwatched -> GlacierStatusGlyph.CAUTION
                            slice.overallSeverity == SentinelSeverity.CRITICAL -> GlacierStatusGlyph.CRITICAL
                            slice.overallSeverity == SentinelSeverity.HIGH || slice.overallSeverity == SentinelSeverity.CAUTION -> GlacierStatusGlyph.CAUTION
                            else -> GlacierStatusGlyph.FINAL_SEALED
                        },
                        label = if (effectiveHeartbeat.isUnwatched) PipelineHeartbeat.NOT_BEING_WATCHED_LABEL else slice.overallSeverity.label,
                        tone = when {
                            effectiveHeartbeat.isUnwatched -> GlacierPillTone.CAUTION
                            slice.overallSeverity == SentinelSeverity.CRITICAL -> GlacierPillTone.CRITICAL
                            slice.overallSeverity == SentinelSeverity.HIGH || slice.overallSeverity == SentinelSeverity.CAUTION -> GlacierPillTone.CAUTION
                            else -> GlacierPillTone.SEALED
                        },
                    )
                    Text(
                        text = "Heartbeat ${effectiveHeartbeat.silenceSecs}s ago",
                        style = type.axisTick,
                        color = if (effectiveHeartbeat.isUnwatched) colors.saffronInk else colors.ink3,
                    )
                }
                Text(
                    text = GlacierAmountFormatter.redactMonetaryProse(slice.summaryText, privacyRedacted),
                    style = type.body,
                    color = colors.ink2,
                )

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
                                glyph = if (feed.healthy && !effectiveHeartbeat.isUnwatched) GlacierStatusGlyph.LIVE else GlacierStatusGlyph.FAILED,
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
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("24h budget", style = type.axisTick, color = colors.ink3)
                        PrivacyRedactedText(
                            value = slice.griefingBudgetCapDisplay,
                            redacted = privacyRedacted,
                            style = type.axisTick,
                            accessibleLabel = "24 hour griefing budget cap",
                        )
                    }
                    if (operatingMode == OperatingMode.DEMO_LOCKED || effectiveHeartbeat.isUnwatched) {
                        OutlinedButton(
                            onClick = {
                                val target = if (effectiveHeartbeat.isUnwatched) 0L else PipelineHeartbeat.INITIAL_SILENCE_SECS + 30L
                                onCheckHeartbeat(target)
                            },
                            border = BorderStroke(1.dp, colors.lineHair),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                            modifier = Modifier.glacierMinTouchTarget(),
                        ) {
                            Text(
                                text = if (effectiveHeartbeat.isUnwatched) "Refresh heartbeat" else "Test 10m silence",
                                style = type.axisTick,
                                color = colors.ink2,
                            )
                        }
                    }
                }
            }
        }

        item(key = "bottom_spacer", contentType = "spacer") {
            Spacer(modifier = Modifier.height(spacing.lg + spacing.md))
        }
    }
}
