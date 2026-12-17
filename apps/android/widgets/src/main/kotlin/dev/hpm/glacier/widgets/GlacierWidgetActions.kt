package dev.hpm.glacier.widgets

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.glance.GlanceId
import androidx.glance.action.Action
import androidx.glance.action.ActionParameters
import androidx.glance.appwidget.action.ActionCallback
import androidx.glance.appwidget.action.actionStartActivity
import androidx.glance.appwidget.updateAll

/**
 * Interactive Jetpack Glance `ActionCallback` toggling one-glance privacy blur (`••••`)
 * in-place with automatic 2-minute (`120 s`) re-hide scheduling (`SPEC-17 §3.2`, `NAT-008`).
 *
 * Strictly read-only presentation toggle — widgets NEVER expose sign or broadcast actions (`INV-CLI-06`).
 */
class TogglePrivacyActionCallback : ActionCallback {
    override suspend fun onAction(
        context: Context,
        glanceId: GlanceId,
        parameters: ActionParameters,
    ) {
        val isNowRedacted = WidgetSnapshotStore.togglePrivacyRedaction(context)
        if (isNowRedacted) {
            WidgetRefreshWorker.cancelPrivacyAutoRehide(context)
        } else {
            WidgetRefreshWorker.schedulePrivacyAutoRehide(context)
        }
        GlacierNavWidget().updateAll(context)
        GlacierSentinelWidget().updateAll(context)
    }
}

/** Triggers a bounded background snapshot refresh via AndroidX WorkManager. */
class RefreshWidgetActionCallback : ActionCallback {
    override suspend fun onAction(
        context: Context,
        glanceId: GlanceId,
        parameters: ActionParameters,
    ) {
        WidgetRefreshWorker.enqueueImmediate(context)
    }
}

/** Helper creating package-bound safe read/verify `hpm://` deep-link Actions (never blind-executes). */
object GlacierWidgetDeepLinks {
    fun openRoute(context: Context, host: String): Action {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse("hpm://$host")).apply {
            setPackage(context.packageName)
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        return actionStartActivity(intent)
    }

    fun openRoute(host: String): Action {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse("hpm://$host")).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        return actionStartActivity(intent)
    }
}
