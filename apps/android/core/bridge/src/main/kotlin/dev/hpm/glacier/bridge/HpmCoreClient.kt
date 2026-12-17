package dev.hpm.glacier.bridge

/**
 * Clean abstraction over `crates/hpm-app-core` (`integrations/hpm-app-ffi` UniFFI bindings).
 *
 * Implemented by:
 * - [UniFfiHpmCoreClient] when the compiled `libhpm_app_ffi.so` / `hpm-app-ffi.aar` is staged.
 * - [FixtureHpmCoreClient] for deterministic offline previews, JVM unit tests, and `HPM_TEST_FIXTURE_MODE=1`.
 */
interface HpmCoreClient {
    val backendKind: String

    fun snapshot(): ViewModelSnapshot

    fun snapshotIfChanged(sinceRevision: Long): ViewModelSnapshot? {
        val current = snapshot()
        return if (current.revision > sinceRevision) current else null
    }

    fun dispatch(command: AppCommand): DispatchResult

    fun signGate(): SignGateState = snapshot().review.signGate

    fun analyzeHcl(source: String): List<HclDiagnostic>

    /** Derives the canonical 6-char BLAKE3 visual SAS for `HPM-LINK/1` pairing. */
    fun deriveHpmLinkSas(
        initiatorPk: ByteArray,
        responderPk: ByteArray,
        sasSalt: ByteArray,
    ): String = HpmLinkEnvelopeAuth.deriveVisualSas(initiatorPk, responderPk, sasSalt)

    /** Verifies an `HPM-LINK/1` authenticated envelope; returns `E8100` fail-closed on tamper. */
    fun verifyHpmLinkEnvelope(
        sharedKey: ByteArray,
        envelopeBytes: ByteArray,
        expectedDigestHex: String,
    ): HpmLinkVerifyResult

    /** Exports bounded `<= 16,384` byte companion/widget JSON snapshot. */
    fun exportCompactSnapshotBytes(): ByteArray

    /** Maps raw exit-gap bps (`0..10_000+`) onto shared log ruler (`0..10_000` bps). */
    fun logExitGapPositionBps(gapBps: Int): Int

    /** Classifies bridge/withdrawal saga into Active / ParkBeforeCutoff (`7h30m`) / MultiDayWidget. */
    fun classifySagaHorizon(startedAtUnixMs: Long, nowUnixMs: Long, remainingEtaSecs: Long): LiveActivityHorizon =
        SagaHorizonClassifier.classify(startedAtUnixMs, nowUnixMs, remainingEtaSecs)

    /** Evaluates alert-pipeline heartbeat silence (`600s` = `10m`, `86_400s` = `24h`). */
    fun evaluatePipelineHeartbeat(heartbeat: PipelineHeartbeat, nowUnixMs: Long): HeartbeatStatus =
        heartbeat.evaluate(nowUnixMs)

    /** Builds one calm morning [OvernightSummary] for handled Guardian events. */
    fun buildOvernightSummary(events: List<OvernightHandledEvent>, generatedAtUnixMs: Long): OvernightSummary =
        OvernightSummary.fromEvents(events, generatedAtUnixMs)
}

/**
 * Durable crash-safe unsigned intent journal (`NAT-004`).
 * Persists strictly unsigned intents — NEVER private keys or mnemonics (`INV-CLI-06`).
 */
interface SigningIntentJournalStore {
    fun saveIntent(intent: SigningIntent)
    fun loadIntent(intentId: String): SigningIntent?
    fun loadAll(): List<SigningIntent>
    fun loadPending(): List<SigningIntent> =
        loadAll().filter { it.status.blocksNewExport() }
    fun deleteIntent(intentId: String)
}
