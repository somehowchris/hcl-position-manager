package dev.hpm.glacier.widgets

import android.content.Context
import androidx.compose.runtime.Composable
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.glance.GlanceId
import androidx.glance.GlanceModifier
import androidx.glance.action.clickable
import androidx.glance.appwidget.GlanceAppWidget
import androidx.glance.appwidget.GlanceAppWidgetReceiver
import androidx.glance.appwidget.action.actionRunCallback
import androidx.glance.appwidget.cornerRadius
import androidx.glance.appwidget.provideContent
import androidx.glance.background
import androidx.glance.layout.Alignment
import androidx.glance.layout.Box
import androidx.glance.layout.Column
import androidx.glance.layout.Row
import androidx.glance.layout.Spacer
import androidx.glance.layout.fillMaxSize
import androidx.glance.layout.fillMaxWidth
import androidx.glance.layout.height
import androidx.glance.layout.padding
import androidx.glance.semantics.contentDescription
import androidx.glance.semantics.semantics
import androidx.glance.text.FontWeight
import androidx.glance.text.Text
import androidx.glance.text.TextStyle

/**
 * Sentinel Shield & Active Cross-Chain Sagas Widget (`hpm.widget.shield`, `SPEC-17 §3.2`).
 *
 * Uses Garnet tint strictly at severity level 3 (active exploit threat / critical hazard).
 * Exposes zero transaction signing or private-key operations (`INV-CLI-06`).
 */
class GlacierSentinelWidget : GlanceAppWidget() {
    override suspend fun provideGlance(context: Context, id: GlanceId) {
        val nowMs = System.currentTimeMillis()
        val snapshot = WidgetSnapshotStore.read(context, nowMs)
        provideContent {
            GlacierSentinelWidgetContent(snapshot = snapshot, nowUnixMs = nowMs)
        }
    }
}

class GlacierSentinelWidgetReceiver : GlanceAppWidgetReceiver() {
    override val glanceAppWidget: GlanceAppWidget = GlacierSentinelWidget()
}

@Composable
private fun GlacierSentinelWidgetContent(
    snapshot: GlacierWidgetSnapshot,
    nowUnixMs: Long,
) {
    val stale = snapshot.isStale(nowUnixMs)
    val heartbeatLost = !snapshot.pipelineHeartbeatHealthy
    val isCritical = snapshot.sentinelSeverityLevel >= WidgetSnapshotStore.CRITICAL_SEVERITY_LEVEL
    val isCaution = heartbeatLost || snapshot.sentinelSeverityLevel in 1..2

    val containerBg = if (isCritical) GlanceGlacierColors.garnetWash else GlanceGlacierColors.surface
    val statusBg = when {
        isCritical -> GlanceGlacierColors.garnetMark
        isCaution -> GlanceGlacierColors.saffronWash
        else -> GlanceGlacierColors.lagoonWash
    }
    val statusFg = when {
        isCritical -> GlanceGlacierColors.surface
        isCaution -> GlanceGlacierColors.saffronInk
        else -> GlanceGlacierColors.lagoonInk
    }
    val displayStatus = if (heartbeatLost) "Not being watched" else snapshot.sentinelLabel

    Box(
        modifier = GlanceModifier
            .fillMaxSize()
            .cornerRadius(16.dp)
            .background(containerBg)
            .clickable(GlacierWidgetDeepLinks.openRoute("sentinel"))
            .semantics {
                contentDescription = "hpm.widget.shield Sentinel status ${snapshot.sentinelLabel}, ${snapshot.activeSagaCount} active sagas"
            }
            .padding(14.dp),
    ) {
        Column(modifier = GlanceModifier.fillMaxSize()) {
            Row(
                modifier = GlanceModifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "Sentinel",
                    style = TextStyle(
                        color = if (isCritical) GlanceGlacierColors.garnetInk else GlanceGlacierColors.ink2,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium,
                    ),
                    modifier = GlanceModifier.defaultWeight(),
                )
                Box(
                    modifier = GlanceModifier
                        .cornerRadius(6.dp)
                        .background(GlanceGlacierColors.well)
                        .clickable(actionRunCallback<RefreshWidgetActionCallback>())
                        .semantics { contentDescription = "Refresh Sentinel widget" }
                        .padding(horizontal = 8.dp, vertical = 4.dp),
                ) {
                    Text(
                        text = "Sync",
                        style = TextStyle(color = GlanceGlacierColors.ink, fontSize = 10.sp),
                    )
                }
            }

            Spacer(modifier = GlanceModifier.height(6.dp))

            Box(
                modifier = GlanceModifier
                    .cornerRadius(6.dp)
                    .background(statusBg)
                    .padding(horizontal = 8.dp, vertical = 4.dp),
            ) {
                Text(
                    text = displayStatus,
                    style = TextStyle(color = statusFg, fontSize = 12.sp, fontWeight = FontWeight.Bold),
                    maxLines = 1,
                )
            }

            Spacer(modifier = GlanceModifier.height(8.dp))

            Text(
                text = when {
                    !snapshot.parkedSagaDayLabel.isNullOrBlank() -> "Parked: ${snapshot.parkedSagaDayLabel}"
                    snapshot.activeSagaCount > 0 -> "Bridge: ${snapshot.nextSagaRouteLabel}"
                    else -> "No active cross-chain bridges"
                },
                style = TextStyle(color = GlanceGlacierColors.ink, fontSize = 12.sp, fontWeight = FontWeight.Medium),
                maxLines = 1,
            )
            if (snapshot.activeSagaCount > 0) {
                Text(
                    text = snapshot.nextSagaEtaLabel,
                    style = TextStyle(color = GlanceGlacierColors.signalInk, fontSize = 11.sp),
                    maxLines = 1,
                )
            }

            Spacer(modifier = GlanceModifier.defaultWeight())

            Text(
                text = if (stale) {
                    "${snapshot.sentinelChainSummary} \u00b7 ${snapshot.asOfLabel}"
                } else {
                    "${snapshot.sentinelChainSummary} \u00b7 ${snapshot.blockPinLabel}"
                },
                style = TextStyle(color = GlanceGlacierColors.ink3, fontSize = 10.sp),
                maxLines = 1,
            )
        }
    }
}
