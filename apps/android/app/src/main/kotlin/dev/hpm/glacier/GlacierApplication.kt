package dev.hpm.glacier

import android.app.Application
import dev.hpm.glacier.notifications.LiveProgressNotifier
import dev.hpm.glacier.widgets.WidgetRefreshWorker

/**
 * Glacier Ledger native Android application entrypoint (`ADR-031`).
 *
 * Strictly zero third-party telemetry, zero crash-reporting SDKs, zero embedded browser engines,
 * and zero private-key custody (`INV-CLI-06`, `ADR-001`).
 */
class GlacierApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        LiveProgressNotifier.ensureChannels(this)
        WidgetRefreshWorker.schedulePeriodic(this)
    }
}
