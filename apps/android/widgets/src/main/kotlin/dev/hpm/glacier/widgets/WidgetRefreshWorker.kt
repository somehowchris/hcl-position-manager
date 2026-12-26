package dev.hpm.glacier.widgets

import android.content.Context
import androidx.glance.appwidget.updateAll
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import java.util.concurrent.TimeUnit

/**
 * WorkManager worker refreshing all three Jetpack Glance widgets strictly within the
 * `SPEC-17 §3.2` battery/session budget (`>= 15 min` periodic, `60 s` debounce gate)
 * and enforcing the `2 min` auto-rehide privacy timer.
 *
 * **`P2-14` Honest staleness guarantee:** `WidgetRefreshWorker` NEVER fabricates a fresh
 * `updatedAtUnixMs` / `staleAfterUnixMs` / `"as of now"` timestamp without real backend data.
 * It preserves the real data observation timestamp so aged snapshots display honest staleness.
 */
class WidgetRefreshWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val nowMs = System.currentTimeMillis()
        if (inputData.getBoolean(KEY_AUTO_REHIDE_PRIVACY, false)) {
            val didRehide = WidgetSnapshotStore.enforcePrivacyAutoRehide(applicationContext, nowMs)
            if (didRehide) {
                GlacierNavWidget().updateAll(applicationContext)
                GlacierSentinelWidget().updateAll(applicationContext)
            }
            return Result.success()
        }

        // Preserve real observation timestamp & staleAfterUnixMs — NEVER overwrite with nowMs (P2-14)!
        val current = WidgetSnapshotStore.read(applicationContext, nowMs)
        val honestLabel = current.honestFreshnessLabel(nowMs)
        val refreshed = current.copy(asOfLabel = honestLabel)
        val encoded = WidgetSnapshotStore.encodeSnapshot(refreshed)
        val shouldPush = WidgetSnapshotStore.writeEncoded(
            context = applicationContext,
            encoded = encoded,
            snapshot = refreshed,
            nowUnixMs = nowMs,
            forceImmediate = inputData.getBoolean(KEY_FORCE_IMMEDIATE, false),
        )
        if (shouldPush) {
            updateAllWidgets(applicationContext)
            WidgetSnapshotStore.markWidgetPushDelivered(
                context = applicationContext,
                snapshotJson = encoded,
                pushedAtEpochMs = System.currentTimeMillis(),
            )
        }
        return Result.success()
    }

    companion object {
        private const val PERIODIC_WORK_NAME = "glacier_widget_periodic_refresh"
        private const val IMMEDIATE_WORK_NAME = "glacier_widget_immediate_refresh"
        private const val AUTO_REHIDE_WORK_NAME = "glacier_widget_privacy_auto_rehide"
        const val KEY_FORCE_IMMEDIATE = "force_immediate"
        const val KEY_AUTO_REHIDE_PRIVACY = "auto_rehide_privacy"
        const val PRIVACY_AUTO_REHIDE_DELAY_MINUTES: Long = 2L

        fun schedulePeriodic(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()
            val request = PeriodicWorkRequestBuilder<WidgetRefreshWorker>(15L, TimeUnit.MINUTES)
                .setConstraints(constraints)
                .build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                PERIODIC_WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                request,
            )
        }

        fun enqueueImmediate(context: Context) {
            val request = OneTimeWorkRequestBuilder<WidgetRefreshWorker>()
                .setInputData(workDataOf(KEY_FORCE_IMMEDIATE to true))
                .build()
            WorkManager.getInstance(context).enqueueUniqueWork(
                IMMEDIATE_WORK_NAME,
                ExistingWorkPolicy.REPLACE,
                request,
            )
        }

        /** Schedules automatic privacy re-redaction exactly 2 minutes after an operator taps Show. */
        fun schedulePrivacyAutoRehide(context: Context) {
            val request = OneTimeWorkRequestBuilder<WidgetRefreshWorker>()
                .setInitialDelay(PRIVACY_AUTO_REHIDE_DELAY_MINUTES, TimeUnit.MINUTES)
                .setInputData(workDataOf(KEY_AUTO_REHIDE_PRIVACY to true))
                .build()
            WorkManager.getInstance(context).enqueueUniqueWork(
                AUTO_REHIDE_WORK_NAME,
                ExistingWorkPolicy.REPLACE,
                request,
            )
        }

        fun cancelPrivacyAutoRehide(context: Context) {
            WorkManager.getInstance(context).cancelUniqueWork(AUTO_REHIDE_WORK_NAME)
        }

        suspend fun updateAllWidgets(context: Context) {
            GlacierNavWidget().updateAll(context)
            GlacierHealthWidget().updateAll(context)
            GlacierSentinelWidget().updateAll(context)
        }
    }
}
