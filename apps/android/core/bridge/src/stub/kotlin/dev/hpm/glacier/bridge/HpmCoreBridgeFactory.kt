package dev.hpm.glacier.bridge

/**
 * Offline stub factory compiled when `hpm.enableUniFfiNative=false` (default when
 * `hpm-app-ffi.aar` / `libhpm_app_ffi.so` has not yet been built via `cargo-ndk`).
 *
 * Causes [UniFfiHpmCoreClient.tryCreate] to return `null` cleanly so [HpmCoreRepository]
 * operates deterministically against [FixtureHpmCoreClient].
 */
internal object HpmCoreBridgeFactory {
    fun tryOpen(config: TestHarnessConfig): HpmCoreBridge? = null
}
