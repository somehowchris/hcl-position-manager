package dev.hpm.glacier.notifications

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.annotation.RequiresApi
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import dev.hpm.glacier.R
import dev.hpm.glacier.bridge.BridgeSaga
import dev.hpm.glacier.bridge.LiveActivityHorizon
import dev.hpm.glacier.bridge.SagaHorizonClassifier
import dev.hpm.glacier.bridge.SagaPhase
import dev.hpm.glacier.bridge.SentinelAlert
import dev.hpm.glacier.bridge.SentinelSeverity
import dev.hpm.glacier.bridge.SigningIntent
import dev.hpm.glacier.bridge.TtlBand
import dev.hpm.glacier.design.GlacierAmountFormatter
import dev.hpm.glacier.tokens.GlacierGlancePalette

/**
 * Android 16 (`API 36+`) Promoted Live Chips via `Notification.ProgressStyle` with graceful
 * `NotificationCompat` progress fallback on API 28–35 (`SPEC-17 §3.1`, `NAT-005`).
 *
 * Hardening fixes:
 * - **`P2-05`:** Uses `<= 6` char `shortCriticalText` (`fp` or `"EXP"`) so Android 16 promoted
 *   status-bar chips run a real hardware chronometer instead of truncating a frozen string, and
 *   scales progress against real `totalSeconds` instead of a hardcoded `120`.
 * - **`P1-19`:** Checks `saga.phase == SagaPhase.COMPLETED` explicitly (never `phaseIdx >= 4`).
 * - **`P2-13`:** Redacts embedded monetary amounts & switches lock-screen visibility to `PRIVATE`
 *   whenever `privacyRedacted == true`.
 */
object LiveProgressNotifier {
    const val CHANNEL_SENTINEL = "hpm_sentinel_critical"
    const val CHANNEL_SIGNING = "hpm_signing_handoff"
    const val CHANNEL_SAGA = "hpm_bridge_saga"
    const val CHANNEL_TX = "hpm_tx_inclusion"
    const val CHANNEL_PASSIVE = "hpm_passive_summary"

    const val NOTIF_ID_SIGNING_BASE = 4100
    const val NOTIF_ID_SAGA_BASE = 4200
    const val NOTIF_ID_TX_BASE = 4300
    const val NOTIF_ID_SENTINEL_BASE = 4400

    private const val EXTRA_REQUEST_PROMOTED_ONGOING = "android.requestPromotedOngoing"

    private val palette = GlacierGlancePalette.Default
    private val ARGB_GLACIER: Int get() = palette.action.argbLight.toInt()
    private val ARGB_SIGNAL: Int get() = palette.signalInk.argbLight.toInt()
    private val ARGB_LAGOON: Int get() = palette.lagoonMark.argbLight.toInt()
    private val ARGB_SAFFRON: Int get() = palette.saffronMark.argbLight.toInt()
    private val ARGB_GARNET: Int get() = palette.garnetMark.argbLight.toInt()
    private val ARGB_WELL: Int get() = palette.lineHair.argbLight.toInt()

    @Volatile
    private var lastSigningNotifId: Int? = null

    /** Registers all 5 tiered notification channels matching `SPEC-17 §2.4`. */
    fun ensureChannels(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        val channels = listOf(
            NotificationChannel(
                CHANNEL_PASSIVE,
                context.getString(R.string.channel_passive_name),
                NotificationManager.IMPORTANCE_MIN,
            ).apply {
                description = context.getString(R.string.channel_passive_desc)
                setShowBadge(false)
            },
            NotificationChannel(
                CHANNEL_SAGA,
                context.getString(R.string.channel_saga_name),
                NotificationManager.IMPORTANCE_DEFAULT,
            ).apply {
                description = context.getString(R.string.channel_saga_desc)
            },
            NotificationChannel(
                CHANNEL_TX,
                context.getString(R.string.channel_tx_name),
                NotificationManager.IMPORTANCE_DEFAULT,
            ).apply {
                description = context.getString(R.string.channel_tx_desc)
            },
            NotificationChannel(
                CHANNEL_SIGNING,
                context.getString(R.string.channel_signing_name),
                NotificationManager.IMPORTANCE_HIGH,
            ).apply {
                description = context.getString(R.string.channel_signing_desc)
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            },
            NotificationChannel(
                CHANNEL_SENTINEL,
                context.getString(R.string.channel_sentinel_name),
                NotificationManager.IMPORTANCE_HIGH,
            ).apply {
                description = context.getString(R.string.channel_sentinel_desc)
                enableVibration(true)
                lockscreenVisibility = Notification.VISIBILITY_PRIVATE
            },
        )
        manager.createNotificationChannels(channels)
    }

    /**
     * Pure status-chip copy builder verifying `NAT-005` Saffron `<= 20s` and Garnet `0s` rules.
     * Exposes both full [SigningChipPresentation.chipText] and `<= 6`-char
     * [SigningChipPresentation.shortCriticalText] for Android 16 promoted chips (`P2-05`).
     */
    fun signingChipSummary(
        digestFingerprint6: String,
        walletName: String,
        remainingSeconds: Long,
        ttlBand: TtlBand,
    ): SigningChipPresentation {
        val fp = digestFingerprint6.trim().removePrefix("0x").removePrefix("0X").lowercase().takeLast(6)
        return when (ttlBand) {
            TtlBand.EXPIRED -> SigningChipPresentation(
                chipText = "$fp \u00b7 EXP",
                shortCriticalText = "EXP",
                title = "Expired \u2014 Do not sign",
                body = "Plan $fp for $walletName expired. Reject any open prompt inside $walletName and re-simulate.",
                accentArgb = ARGB_GARNET,
                isOngoing = false,
            )
            TtlBand.CAUTION -> SigningChipPresentation(
                chipText = "$fp \u00b7 ${GlacierAmountFormatter.formatCountdownSeconds(remainingSeconds)}",
                shortCriticalText = fp.ifBlank { "WARN" },
                title = "Expiring soon \u00b7 Plan $fp",
                body = "Verify nonce & destination in $walletName before deadline (${remainingSeconds}s left).",
                accentArgb = ARGB_SAFFRON,
                isOngoing = true,
            )
            TtlBand.REST -> SigningChipPresentation(
                chipText = "$fp \u00b7 ${GlacierAmountFormatter.formatCountdownSeconds(remainingSeconds)}",
                shortCriticalText = fp.ifBlank { "SIGN" },
                title = "Check wallet fields \u00b7 Plan $fp",
                body = "External zero-custody export to $walletName. Tap to return and verify nonce.",
                accentArgb = ARGB_GLACIER,
                isOngoing = true,
            )
        }
    }

    /** Posts or updates the External-Wallet Signing Handoff Live Chip (`NAT-005`, `P2-05`). */
    fun postSigningCountdown(
        context: Context,
        intent: SigningIntent,
        remainingSeconds: Long,
        totalSeconds: Long = 120L,
        ttlBand: TtlBand,
        privacyRedacted: Boolean = false,
    ) {
        if (!canPostNotifications(context)) return
        val pres = signingChipSummary(
            digestFingerprint6 = intent.digestFingerprint6,
            walletName = intent.wallet.displayName,
            remainingSeconds = remainingSeconds,
            ttlBand = ttlBand,
        )
        val returnPending = deepLinkPendingIntent(
            context,
            "hpm://sign-return?intent=${intent.intentId}",
            NOTIF_ID_SIGNING_BASE,
        )

        val progressMax = totalSeconds.coerceAtLeast(1L).toInt()
        val progressVal = remainingSeconds.coerceIn(0L, progressMax.toLong()).toInt()
        val visibility = if (privacyRedacted) Notification.VISIBILITY_PRIVATE else Notification.VISIBILITY_PUBLIC

        val notification = if (Build.VERSION.SDK_INT >= 36) {
            buildApi36ProgressNotification(
                context = context,
                channelId = CHANNEL_SIGNING,
                title = pres.title,
                body = pres.body,
                shortCriticalText = pres.shortCriticalText,
                accentArgb = pres.accentArgb,
                segmentColors = listOf(pres.accentArgb, ARGB_WELL),
                segmentLengths = listOf(progressVal.coerceAtLeast(1), (progressMax - progressVal).coerceAtLeast(1)),
                progress = progressVal,
                ongoing = pres.isOngoing,
                whenUnixMs = if (ttlBand == TtlBand.EXPIRED) System.currentTimeMillis() else intent.expiresAtUnixMs,
                countdownChronometer = ttlBand != TtlBand.EXPIRED,
                visibility = visibility,
                contentIntent = returnPending,
            )
        } else {
            NotificationCompat.Builder(context, CHANNEL_SIGNING)
                .setSmallIcon(R.drawable.ic_launcher_vector)
                .setContentTitle(pres.title)
                .setContentText(pres.body)
                .setSubText("Plan ${intent.digestFingerprint6}")
                .setColor(pres.accentArgb)
                .setOngoing(pres.isOngoing)
                .setOnlyAlertOnce(ttlBand == TtlBand.REST)
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setCategory(NotificationCompat.CATEGORY_STATUS)
                .setVisibility(visibility)
                .setWhen(if (ttlBand == TtlBand.EXPIRED) System.currentTimeMillis() else intent.expiresAtUnixMs)
                .setUsesChronometer(ttlBand != TtlBand.EXPIRED)
                .setChronometerCountDown(ttlBand != TtlBand.EXPIRED)
                .setProgress(progressMax, progressVal, false)
                .setContentIntent(returnPending)
                .build()
        }

        val notifId = NOTIF_ID_SIGNING_BASE + (intent.intentId.hashCode() and 0x3F)
        lastSigningNotifId = notifId
        NotificationManagerCompat.from(context).notify(notifId, notification)
    }

    /** Backwards-compatible alias for [postSigningCountdown]. */
    fun postSigningHandoffChip(
        context: Context,
        intent: SigningIntent,
        remainingSeconds: Long,
        ttlBand: TtlBand,
    ) = postSigningCountdown(
        context = context,
        intent = intent,
        remainingSeconds = remainingSeconds,
        totalSeconds = 120L,
        ttlBand = ttlBand,
        privacyRedacted = false,
    )

    fun dismissSigningCountdown(context: Context, intentId: String? = null) {
        val mgr = NotificationManagerCompat.from(context)
        if (intentId != null) {
            mgr.cancel(NOTIF_ID_SIGNING_BASE + (intentId.hashCode() and 0x3F))
        } else {
            lastSigningNotifId?.let { mgr.cancel(it) }
            lastSigningNotifId = null
        }
    }

    fun dismissSigningHandoffChip(context: Context, intentId: String) =
        dismissSigningCountdown(context, intentId)

    /**
     * Posts or updates the 4-segment Cross-Chain Bridge Saga Live Chip.
     * Uses explicit `saga.phase == SagaPhase.COMPLETED` (`P1-19`) and redacts monetary prose when
     * [privacyRedacted] is true (`P2-13`).
     */
    fun postSagaProgress(
        context: Context,
        saga: BridgeSaga,
        nowUnixMs: Long = System.currentTimeMillis(),
        privacyRedacted: Boolean = false,
    ) {
        if (!canPostNotifications(context)) return
        val horizon = SagaHorizonClassifier.classify(saga.startedAtUnixMs, nowUnixMs, saga.etaSeconds)
        val isParkedLongHorizon = horizon is LiveActivityHorizon.ParkBeforeCutoff ||
            horizon is LiveActivityHorizon.MultiDayWidget
        val isComplete = saga.phase == SagaPhase.COMPLETED
        val phaseIdx = saga.phase.index.coerceIn(0, 4)
        val keepOngoing = !isComplete && !isParkedLongHorizon
        val reorgNotice = saga.reorgNotice
        val isReorg = !reorgNotice.isNullOrBlank()
        val accent = when {
            isComplete -> ARGB_LAGOON
            isReorg -> ARGB_SAFFRON
            else -> ARGB_SIGNAL
        }
        val title = "${saga.bridgeProtocol} \u00b7 ${saga.routeLabel}"
        val rawBody = when {
            !reorgNotice.isNullOrBlank() -> reorgNotice
            isParkedLongHorizon -> "Parked to widget (<7h30m rule). Local alert scheduled for next signature milestone."
            else -> "${saga.phase.label} (${saga.confirmationsCurrent}/${saga.confirmationsTarget} ${saga.confirmationsChain})"
        }
        val body = GlacierAmountFormatter.redactMonetaryProse(rawBody, privacyRedacted)
        val chip = when {
            isComplete -> "Sealed"
            isParkedLongHorizon -> "Parked"
            else -> "${saga.confirmationsCurrent}/${saga.confirmationsTarget}"
        }
        val pending = deepLinkPendingIntent(context, "hpm://saga?id=${saga.sagaId}", NOTIF_ID_SAGA_BASE)
        val visibility = if (privacyRedacted) Notification.VISIBILITY_PRIVATE else Notification.VISIBILITY_PUBLIC

        val notification = if (Build.VERSION.SDK_INT >= 36) {
            val colors = (0 until 4).map { idx ->
                when {
                    idx < phaseIdx -> ARGB_LAGOON
                    idx == phaseIdx -> accent
                    else -> ARGB_WELL
                }
            }
            buildApi36ProgressNotification(
                context = context,
                channelId = CHANNEL_SAGA,
                title = title,
                body = body,
                shortCriticalText = chip,
                accentArgb = accent,
                segmentColors = colors,
                segmentLengths = listOf(25, 25, 25, 25),
                progress = phaseIdx * 25,
                ongoing = keepOngoing,
                whenUnixMs = nowUnixMs + saga.etaSeconds * 1000L,
                countdownChronometer = saga.etaSeconds > 0L && keepOngoing,
                visibility = visibility,
                contentIntent = pending,
            )
        } else {
            NotificationCompat.Builder(context, CHANNEL_SAGA)
                .setSmallIcon(R.drawable.ic_launcher_vector)
                .setContentTitle(title)
                .setContentText(body)
                .setColor(accent)
                .setOngoing(keepOngoing)
                .setOnlyAlertOnce(true)
                .setVisibility(visibility)
                .setProgress(4, phaseIdx, false)
                .setContentIntent(pending)
                .build()
        }

        NotificationManagerCompat.from(context).notify(
            NOTIF_ID_SAGA_BASE + (saga.sagaId.hashCode() and 0x3F),
            notification,
        )
    }

    /** Backwards-compatible alias for [postSagaProgress]. */
    fun postBridgeSagaChip(
        context: Context,
        saga: BridgeSaga,
        nowUnixMs: Long = System.currentTimeMillis(),
    ) = postSagaProgress(context, saga, nowUnixMs, privacyRedacted = false)

    /** Posts or updates Pending Transaction Inclusion progress (`0..settle_confirmations`). */
    fun postPendingTxChip(
        context: Context,
        chainLabel: String,
        txHashShort: String,
        nonce: Long,
        currentConfirmations: Int,
        targetConfirmations: Int,
        pinnedBlockDisplay: String,
    ) {
        if (!canPostNotifications(context)) return
        val safeTarget = targetConfirmations.coerceAtLeast(1)
        val clamped = currentConfirmations.coerceIn(0, safeTarget)
        val sealed = clamped >= safeTarget
        val accent = if (sealed) ARGB_LAGOON else ARGB_SIGNAL
        val title = if (sealed) "$chainLabel \u00b7 Final Sealed" else "$chainLabel \u00b7 Nonce #$nonce ($clamped/$safeTarget)"
        val body = "$txHashShort \u00b7 $pinnedBlockDisplay"
        val pending = deepLinkPendingIntent(context, "hpm://review", NOTIF_ID_TX_BASE)

        val notification = if (Build.VERSION.SDK_INT >= 36) {
            buildApi36ProgressNotification(
                context = context,
                channelId = CHANNEL_TX,
                title = title,
                body = body,
                shortCriticalText = if (sealed) "Sealed" else "$clamped/$safeTarget",
                accentArgb = accent,
                segmentColors = listOf(accent, ARGB_WELL),
                segmentLengths = listOf(clamped.coerceAtLeast(1), (safeTarget - clamped).coerceAtLeast(1)),
                progress = clamped,
                ongoing = !sealed,
                whenUnixMs = System.currentTimeMillis(),
                countdownChronometer = false,
                visibility = Notification.VISIBILITY_PRIVATE,
                contentIntent = pending,
            )
        } else {
            NotificationCompat.Builder(context, CHANNEL_TX)
                .setSmallIcon(R.drawable.ic_launcher_vector)
                .setContentTitle(title)
                .setContentText(body)
                .setColor(accent)
                .setOngoing(!sealed)
                .setOnlyAlertOnce(true)
                .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                .setProgress(safeTarget, clamped, false)
                .setContentIntent(pending)
                .build()
        }

        NotificationManagerCompat.from(context).notify(
            NOTIF_ID_TX_BASE + (txHashShort.hashCode() and 0x3F),
            notification,
        )
    }

    /** Posts or updates Sentinel Active Threat Live Chip (strictly zero PII / zero raw address). */
    fun postSentinelAlert(
        context: Context,
        alert: SentinelAlert,
        privacyRedacted: Boolean,
    ) {
        if (!canPostNotifications(context)) return
        val isCritical = alert.severity == SentinelSeverity.CRITICAL
        val accent = if (isCritical) ARGB_GARNET else ARGB_SAFFRON
        val impact = if (privacyRedacted) "High impact" else "Delta-L ${alert.deltaLossBps} bps"
        val title = GlacierAmountFormatter.redactMonetaryProse(
            "Sentinel \u00b7 ${alert.chainLabel} \u00b7 ${alert.triggerKind}",
            privacyRedacted,
        )
        val body = GlacierAmountFormatter.redactMonetaryProse(
            "${alert.stageLabel} \u00b7 $impact \u00b7 ${alert.custodyModeLabel}",
            privacyRedacted,
        )
        val pending = deepLinkPendingIntent(context, "hpm://sentinel?id=${alert.alertId}", NOTIF_ID_SENTINEL_BASE)

        val notification = if (Build.VERSION.SDK_INT >= 36) {
            buildApi36ProgressNotification(
                context = context,
                channelId = CHANNEL_SENTINEL,
                title = title,
                body = body,
                shortCriticalText = if (isCritical) "Threat" else "Alert",
                accentArgb = accent,
                segmentColors = listOf(accent, ARGB_SIGNAL, ARGB_WELL, ARGB_LAGOON),
                segmentLengths = listOf(25, 25, 25, 25),
                progress = if (alert.guardV2Verified) 50 else 25,
                ongoing = isCritical && !alert.acknowledged && !alert.resolved,
                whenUnixMs = System.currentTimeMillis(),
                countdownChronometer = false,
                visibility = Notification.VISIBILITY_PRIVATE,
                contentIntent = pending,
            )
        } else {
            NotificationCompat.Builder(context, CHANNEL_SENTINEL)
                .setSmallIcon(R.drawable.ic_launcher_vector)
                .setContentTitle(title)
                .setContentText(body)
                .setColor(accent)
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setCategory(if (isCritical) NotificationCompat.CATEGORY_ALARM else NotificationCompat.CATEGORY_STATUS)
                .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                .setProgress(4, if (alert.guardV2Verified) 2 else 1, false)
                .setContentIntent(pending)
                .build()
        }

        NotificationManagerCompat.from(context).notify(
            NOTIF_ID_SENTINEL_BASE + (alert.alertId.hashCode() and 0x3F),
            notification,
        )
    }

    /** Backwards-compatible alias for [postSentinelAlert]. */
    fun postSentinelThreatChip(
        context: Context,
        alert: SentinelAlert,
        privacyRedacted: Boolean,
    ) = postSentinelAlert(context, alert, privacyRedacted)

    /** Posts a generic local decrypted notification emitted by `ZeroPiiPushReceiver`. */
    fun postDecryptedNotification(
        context: Context,
        channelId: String,
        collapseId: String,
        title: String,
        body: String,
        deepLinkHost: String,
        tier: Int,
        privacyRedacted: Boolean = false,
    ) {
        if (!canPostNotifications(context)) return
        val notifId = 4500 + (collapseId.hashCode() and 0xFF)
        val pending = deepLinkPendingIntent(context, "hpm://$deepLinkHost", notifId)
        val priority = when {
            tier >= 3 -> NotificationCompat.PRIORITY_HIGH
            tier == 2 -> NotificationCompat.PRIORITY_DEFAULT
            else -> NotificationCompat.PRIORITY_MIN
        }
        val safeTitle = GlacierAmountFormatter.redactMonetaryProse(title, privacyRedacted)
        val safeBody = GlacierAmountFormatter.redactMonetaryProse(body, privacyRedacted)
        val notification = NotificationCompat.Builder(context, channelId)
            .setSmallIcon(R.drawable.ic_launcher_vector)
            .setContentTitle(safeTitle)
            .setContentText(safeBody)
            .setPriority(priority)
            .setAutoCancel(true)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setContentIntent(pending)
            .build()
        NotificationManagerCompat.from(context).notify(notifId, notification)
    }

    @RequiresApi(36)
    private fun buildApi36ProgressNotification(
        context: Context,
        channelId: String,
        title: String,
        body: String,
        shortCriticalText: String,
        accentArgb: Int,
        segmentColors: List<Int>,
        segmentLengths: List<Int>,
        progress: Int,
        ongoing: Boolean,
        whenUnixMs: Long,
        countdownChronometer: Boolean,
        visibility: Int,
        contentIntent: PendingIntent,
    ): Notification {
        val style = Notification.ProgressStyle()
            .setStyledByProgress(true)
            .setProgress(progress.coerceAtLeast(0))

        val segments = segmentColors.zip(segmentLengths).map { (color, len) ->
            Notification.ProgressStyle.Segment(len.coerceAtLeast(1)).setColor(color)
        }
        style.setProgressSegments(segments)

        val extras = Bundle().apply {
            putBoolean(EXTRA_REQUEST_PROMOTED_ONGOING, ongoing)
        }

        return Notification.Builder(context, channelId)
            .setSmallIcon(R.drawable.ic_launcher_vector)
            .setContentTitle(title)
            .setContentText(body)
            .setShortCriticalText(shortCriticalText.take(6))
            .setColor(accentArgb)
            .setOngoing(ongoing)
            .setVisibility(visibility)
            .setWhen(whenUnixMs)
            .setUsesChronometer(countdownChronometer)
            .setChronometerCountDown(countdownChronometer)
            .setStyle(style)
            .addExtras(extras)
            .setContentIntent(contentIntent)
            .build()
    }

    private fun deepLinkPendingIntent(context: Context, uri: String, reqCode: Int): PendingIntent {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(uri)).apply {
            setPackage(context.packageName)
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        return PendingIntent.getActivity(
            context,
            reqCode,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }

    private fun canPostNotifications(context: Context): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) return false
        }
        return NotificationManagerCompat.from(context).areNotificationsEnabled()
    }
}

data class SigningChipPresentation(
    val chipText: String,
    val shortCriticalText: String,
    val title: String,
    val body: String,
    val accentArgb: Int,
    val isOngoing: Boolean,
)
