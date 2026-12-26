package dev.hpm.glacier.bridge

/**
 * Offline stub factory compiled when `hpm.enableUniFfiNative=false` (default when
 * `hpm-app-ffi.aar` / `libhpm_app_ffi.so` has not yet been built via `cargo-ndk`).
 *
 * Causes [UniFfiHpmCoreClient.tryCreate] to return `null` cleanly so [HpmCoreRepository]
 * boots fail-closed in [OperatingMode.OFFLINE_UNCONFIGURED] (or [OperatingMode.DEMO_LOCKED]
 * when `fixtureMode=true`).
 */
internal object HpmCoreBridgeFactory {
    fun tryOpen(config: TestHarnessConfig): HpmCoreBridge? = null

    fun tryOpenJournal(path: String): HpmJournalBridge? = null
}
