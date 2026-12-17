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
import androidx.glance.layout.width
import androidx.glance.semantics.contentDescription
import androidx.glance.semantics.semantics
import androidx.glance.text.FontWeight
import androidx.glance.text.Text
import androidx.glance.text.TextStyle

/**
 * Medium (`4x2`) Jetpack Glance Home Screen Widget (`hpm.widget.fleet-nav`).
 *
 * Displays portfolio Net Realizable value, transparent in-transit bridge balance, honest
 * staleness indicator (`"as of ..."`), and an interactive one-tap privacy blur (`••••`)
 * toggle that **automatically re-hides after 2 minutes** (`PRIVACY_AUTO_REHIDE_MS = 120_000L`)
 * and defers strictly to app-wide Privacy Mode (`P2-13`).
 */
class GlacierNavWidget : GlanceAppWidget() {
    override suspend fun provideGlance(context: Context, id: GlanceId) {
        val nowMs = System.currentTimeMillis()
        val snapshot = WidgetSnapshotStore.read(context, nowMs)
        provideContent {
            GlacierNavWidgetContent(snapshot = snapshot, nowUnixMs = nowMs)
        }
    }

    companion object {
        const val PRIVACY_AUTO_REHIDE_SECONDS: Int = 120
        const val PRIVACY_AUTO_REHIDE_METADATA: String = "auto_rehide_after_2m"
    }
}

class GlacierNavWidgetReceiver : GlanceAppWidgetReceiver() {
    override val glanceAppWidget: GlanceAppWidget = GlacierNavWidget()
}

@Composable
private fun GlacierNavWidgetContent(
    snapshot: GlacierWidgetSnapshot,
    nowUnixMs: Long,
) {
    val context = LocalContext.current
    val redacted = snapshot.isEffectivelyRedacted(nowUnixMs)
    val stale = snapshot.isStale(nowUnixMs)
    val freshness = snapshot.honestFreshnessLabel(nowUnixMs)
    val navText = when {
        !snapshot.isConnected && !snapshot.isDemoMode -> "Not connected"
        redacted -> GlacierWidgetSnapshot.PRIVACY_MASK
        else -> snapshot.netRealizableDisplay
    }
    val deltaText = when {
        !snapshot.isConnected && !snapshot.isDemoMode -> "Connect local hpm serve"
        redacted -> "Hidden"
        else -> snapshot.delta24hDisplay
    }
    val hasAutoRehide = !redacted && snapshot.privacyAutoRehideAtUnixMs != null
    val toggleLabel = when {
        snapshot.globalPrivacyEnforced -> "Hidden (App)"
        redacted -> "Show (2m)"
        hasAutoRehide -> "Hide \u00b7 2m"
        else -> "Hide"
    }
    val primaryInk = if (stale) GlanceGlacierColors.ink2 else GlanceGlacierColors.ink

    Box(
        modifier = GlanceModifier
            .fillMaxSize()
            .cornerRadius(16.dp)
            .background(GlanceGlacierColors.surface)
            .clickable(GlacierWidgetDeepLinks.openRoute(context, "fleet"))
            .semantics {
                val rehideNote = if (hasAutoRehide) ", auto-hides after 2 minutes" else ""
                val staleNote = if (stale) ", $freshness" else ""
                contentDescription = if (redacted) {
                    "hpm.widget.fleet-nav Portfolio balance hidden$staleNote"
                } else {
                    "hpm.widget.fleet-nav Realizable exit $navText, delta $deltaText$rehideNote$staleNote"
                }
            }
            .padding(14.dp),
    ) {
        Column(
            modifier = GlanceModifier.fillMaxSize(),
        ) {
            Row(
                modifier = GlanceModifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = if (stale) "Realizable Exit \u00b7 $freshness" else "Realizable Exit",
                    style = TextStyle(
                        color = GlanceGlacierColors.ink2,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium,
                    ),
                    modifier = GlanceModifier.defaultWeight(),
                    maxLines = 1,
                )
                // Interactive Privacy Blur Toggle with 2-minute auto-rehide (accessible hit zone)
                Box(
                    modifier = GlanceModifier
                        .cornerRadius(8.dp)
                        .background(GlanceGlacierColors.well)
                        .clickable(actionRunCallback<TogglePrivacyActionCallback>())
                        .semantics {
                            contentDescription = when {
                                snapshot.globalPrivacyEnforced -> "Hidden by app-wide privacy mode"
                                redacted -> "Show portfolio balance, auto-hides after 2 minutes"
                                else -> "Hide portfolio balance"
                            }
                        }
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = toggleLabel,
                        style = TextStyle(
                            color = GlanceGlacierColors.ink,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Medium,
                        ),
                    )
                }
            }

            Spacer(modifier = GlanceModifier.height(6.dp))

            Text(
                text = navText,
                style = TextStyle(
                    color = primaryInk,
                    fontSize = 22.sp,
                    fontWeight = FontWeight.Bold,
                ),
                maxLines = 1,
            )

            Spacer(modifier = GlanceModifier.height(2.dp))

            val transitSuffix = if (!redacted && !snapshot.inTransitUsdcDisplay.isNullOrBlank()) {
                " \u00b7 +${snapshot.inTransitUsdcDisplay} in transit"
            } else {
                ""
            }
            val subLine = if (!snapshot.isConnected && !snapshot.isDemoMode) {
                deltaText
            } else {
                "$deltaText \u00b7 Gap ${snapshot.exitGapBps} bps$transitSuffix"
            }
            Text(
                text = subLine,
                style = TextStyle(
                    color = GlanceGlacierColors.ink2,
                    fontSize = 11.sp,
                ),
                maxLines = 1,
            )

            Spacer(modifier = GlanceModifier.defaultWeight())

            // Mini Ice bar + Footer block pin & saga summary
            Row(
                modifier = GlanceModifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    modifier = GlanceModifier
                        .defaultWeight()
                        .height(5.dp)
                        .cornerRadius(3.dp)
                        .background(if (stale) GlanceGlacierColors.ink3 else GlanceGlacierColors.lagoonMark),
                ) {}
                Spacer(modifier = GlanceModifier.width(4.dp))
                Box(
                    modifier = GlanceModifier
                        .width(12.dp)
                        .height(5.dp)
                        .cornerRadius(3.dp)
                        .background(GlanceGlacierColors.well),
                ) {}
            }

            Spacer(modifier = GlanceModifier.height(6.dp))

            Row(
                modifier = GlanceModifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                val leftMeta = when {
                    !snapshot.isConnected && !snapshot.isDemoMode -> "Offline"
                    !snapshot.pipelineHeartbeatHealthy -> "Not being watched"
                    else -> "${snapshot.sentinelLabel} \u00b7 ${snapshot.activeSagaCount} bridges"
                }
                Text(
                    text = leftMeta,
                    style = TextStyle(
                        color = if (!snapshot.pipelineHeartbeatHealthy && (snapshot.isConnected || snapshot.isDemoMode)) {
                            GlanceGlacierColors.saffronInk
                        } else {
                            GlanceGlacierColors.ink3
                        },
                        fontSize = 11.sp,
                    ),
                    modifier = GlanceModifier.defaultWeight(),
                    maxLines = 1,
                )
                Text(
                    text = if (stale) freshness else snapshot.blockPinLabel,
                    style = TextStyle(
                        color = GlanceGlacierColors.ink3,
                        fontSize = 11.sp,
                    ),
                    maxLines = 1,
                )
            }
        }
    }
}
