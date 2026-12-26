package dev.hpm.glacier

import android.app.Application
import dev.hpm.glacier.bridge.AtomicFileSigningIntentStore
import dev.hpm.glacier.bridge.HpmCoreRepository
import dev.hpm.glacier.bridge.TestHarnessConfig
import dev.hpm.glacier.notifications.LiveProgressNotifier
import dev.hpm.glacier.runtime.HpmEffectCoordinator
import dev.hpm.glacier.widgets.WidgetRefreshWorker
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import java.io.File

/**
 * Glacier Ledger native Android application entrypoint (`ADR-031`, `P0-03`).
 *
 * Owns the lifecycle-independent [HpmCoreRepository] and [HpmEffectCoordinator] across
 * Activity configuration changes so rotations or external wallet switches never drop
 * durable journal commits, live simulations, SSE streams, or nonce reconciliations.
 *
 * Strictly zero third-party telemetry, zero crash-reporting SDKs, zero embedded browser engines,
 * and zero private-key custody (`INV-CLI-06`, `ADR-001`).
 */
class GlacierApplication : Application() {

    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val runtimeLock = Any()

    @Volatile
    private var activeConfig: TestHarnessConfig? = null

    @Volatile
    private var repository: HpmCoreRepository? = null

    @Volatile
    private var coordinator: HpmEffectCoordinator? = null

    override fun onCreate() {
        super.onCreate()
        LiveProgressNotifier.ensureChannels(this)
        val appContext = this
        appScope.launch(Dispatchers.IO) {
            WidgetRefreshWorker.schedulePeriodic(appContext)
        }
    }

    /**
     * Returns the Application-scoped [HpmCoreRepository] + started [HpmEffectCoordinator].
     * Reuses the active runtime across Activity recreations unless deterministic `HPM_TEST_*`
     * harness overrides changed (e.g., between instrumentation test launches).
     */
    fun obtainRepository(config: TestHarnessConfig): HpmCoreRepository = synchronized(runtimeLock) {
        val existingRepo = repository
        if (existingRepo != null && activeConfig == config) {
            return existingRepo
        }

        coordinator?.stop()

        val journalFile = File(filesDir, "glacier/signing_intent_journal.json")
        val nativeRedbPath = File(filesDir, "glacier/signing_intent_journal.redb").absolutePath
        val fallbackStore = AtomicFileSigningIntentStore(journalFile)
        val createdRepo = HpmCoreRepository.create(
            config = config,
            journalStore = fallbackStore,
            nativeJournalPath = nativeRedbPath,
            externalScope = appScope,
        )
        val createdCoordinator = HpmEffectCoordinator(
            appContext = applicationContext,
            repository = createdRepo,
            testConfig = config,
        )
        createdCoordinator.start()

        activeConfig = config
        repository = createdRepo
        coordinator = createdCoordinator
        createdRepo
    }
}
