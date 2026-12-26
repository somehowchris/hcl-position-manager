package dev.hpm.glacier.widgets

import android.content.Context
import androidx.compose.runtime.Composable
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.glance.GlanceId
import androidx.glance.GlanceModifier
import androidx.glance.LocalContext
import androidx.glance.action.clickable
import androidx.glance.appwidget.GlanceAppWidget
import androidx.glance.appwidget.GlanceAppWidgetReceiver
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
import dev.hpm.glacier.design.GlacierAmountFormatter

/**
 * Small (`2x2`) Health Factor Gauge & Risk Status Widget (`hpm.widget.health`).
 *
 * Intentionally displays ZERO monetary amounts so it remains shoulder-surf safe on
 * lock screens and shared tablets (`SPEC-17 §3.2`).
 */
class GlacierHealthWidget : GlanceAppWidget() {
    override suspend fun provideGlance(context: Context, id: GlanceId) {
        val nowMs = System.currentTimeMillis()
        val snapshot = WidgetSnapshotStore.read(context, nowMs)
        provideContent {
            GlacierHealthWidgetContent(snapshot = snapshot, nowUnixMs = nowMs)
        }
    }
}

class GlacierHealthWidgetReceiver : GlanceAppWidgetReceiver() {
    override val glanceAppWidget: GlanceAppWidget = GlacierHealthWidget()
}

@Composable
private fun GlacierHealthWidgetContent(
    snapshot: GlacierWidgetSnapshot,
    nowUnixMs: Long,
) {
    val context = LocalContext.current
    val stale = snapshot.isStale(nowUnixMs)
    val freshness = snapshot.honestFreshnessLabel(nowUnixMs)
    val hfBps = snapshot.minHealthFactorBps
    val hfDisplay = GlacierAmountFormatter.formatHealthFactorBps(hfBps)
    val mandateDisplay = GlacierAmountFormatter.formatHealthFactorBps(snapshot.policyFloorBps)

    val (riskLabel, barColor, badgeBg, badgeFg) = when {
        !snapshot.isConnected && !snapshot.isDemoMode -> HealthVisual("Offline", GlanceGlacierColors.ink3, GlanceGlacierColors.well, GlanceGlacierColors.ink2)
        hfBps == null -> HealthVisual("Unlevered", GlanceGlacierColors.ink3, GlanceGlacierColors.well, GlanceGlacierColors.ink2)
        hfBps < 11_000 -> HealthVisual("Critical", GlanceGlacierColors.garnetMark, GlanceGlacierColors.garnetWash, GlanceGlacierColors.garnetInk)
        hfBps < snapshot.policyFloorBps -> HealthVisual("Watch", GlanceGlacierColors.saffronMark, GlanceGlacierColors.saffronWash, GlanceGlacierColors.saffronInk)
        else -> HealthVisual("Healthy", GlanceGlacierColors.lagoonMark, GlanceGlacierColors.lagoonWash, GlanceGlacierColors.lagoonInk)
    }

    Box(
        modifier = GlanceModifier
            .fillMaxSize()
            .cornerRadius(16.dp)
            .background(GlanceGlacierColors.surface)
            .clickable(GlacierWidgetDeepLinks.openRoute(context, "fleet"))
            .semantics {
                contentDescription = "hpm.widget.health Minimum health factor $hfDisplay, status $riskLabel, ${if (stale) freshness else snapshot.liqDistanceLabel}"
            }
            .padding(14.dp),
    ) {
        Column(modifier = GlanceModifier.fillMaxSize()) {
            Row(
                modifier = GlanceModifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "Min HF",
                    style = TextStyle(color = GlanceGlacierColors.ink2, fontSize = 12.sp, fontWeight = FontWeight.Medium),
                    modifier = GlanceModifier.defaultWeight(),
                )
                Box(
                    modifier = GlanceModifier
                        .cornerRadius(6.dp)
                        .background(badgeBg)
                        .padding(horizontal = 6.dp, vertical = 2.dp),
                ) {
                    Text(
                        text = riskLabel,
                        style = TextStyle(color = badgeFg, fontSize = 10.sp, fontWeight = FontWeight.Medium),
                    )
                }
            }

            Spacer(modifier = GlanceModifier.height(8.dp))

            Text(
                text = hfDisplay,
                style = TextStyle(
                    color = if (stale) GlanceGlacierColors.ink2 else GlanceGlacierColors.ink,
                    fontSize = 28.sp,
                    fontWeight = FontWeight.Bold,
                ),
            )
            Text(
                text = if (stale) freshness else snapshot.liqDistanceLabel,
                style = TextStyle(color = GlanceGlacierColors.ink2, fontSize = 11.sp),
                maxLines = 1,
            )

            Spacer(modifier = GlanceModifier.defaultWeight())

            val isWatch = hfBps != null && hfBps >= 11_000 && hfBps < snapshot.policyFloorBps
            Box(
                modifier = GlanceModifier
                    .fillMaxWidth()
                    .height(if (isWatch) 9.dp else 6.dp)
                    .cornerRadius(4.dp)
                    .background(if (isWatch) GlanceGlacierColors.saffronInk else GlanceGlacierColors.well)
                    .padding(if (isWatch) 1.5.dp else 0.dp),
            ) {
                Box(
                    modifier = GlanceModifier
                        .fillMaxWidth()
                        .height(6.dp)
                        .cornerRadius(3.dp)
                        .background(barColor),
                ) {}
            }

            Spacer(modifier = GlanceModifier.height(4.dp))

            Text(
                text = "Floor $mandateDisplay \u00b7 Liq 1.00",
                style = TextStyle(color = GlanceGlacierColors.ink3, fontSize = 10.sp),
                maxLines = 1,
            )
        }
    }
}

private data class HealthVisual(
    val label: String,
    val barColor: androidx.glance.unit.ColorProvider,
    val badgeBg: androidx.glance.unit.ColorProvider,
    val badgeFg: androidx.glance.unit.ColorProvider,
)
