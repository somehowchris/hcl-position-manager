package dev.hpm.glacier.bridge

import dev.hpm.glacier.ffi.FfiRevisionEvent
import dev.hpm.glacier.ffi.HpmCoreHandle
import dev.hpm.glacier.ffi.HpmFfiException
import dev.hpm.glacier.ffi.HpmJournalHandle
import dev.hpm.glacier.ffi.RevisionListener
import dev.hpm.glacier.ffi.classifySagaHorizonJson as ffiClassifySagaHorizonJson
import dev.hpm.glacier.ffi.deriveHpmLinkSas as ffiDeriveHpmLinkSas
import dev.hpm.glacier.ffi.evaluatePipelineHeartbeatJson as ffiEvaluatePipelineHeartbeatJson
import dev.hpm.glacier.ffi.ffiAbiVersion
import dev.hpm.glacier.ffi.journalOpen
import dev.hpm.glacier.ffi.logExitGapPositionBps as ffiLogExitGapPositionBps
import dev.hpm.glacier.ffi.overnightSummaryJson as ffiOvernightSummaryJson
import dev.hpm.glacier.ffi.validateZeroPiiPushJson as ffiValidateZeroPiiPushJson
import dev.hpm.glacier.ffi.verifyHpmLinkEnvelope as ffiVerifyHpmLinkEnvelope
import dev.hpm.glacier.ffi.watchSnapshotMaxBytes as ffiWatchSnapshotMaxBytes
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Strongly typed UniFFI 0.31.2 bridge factory compiled when `hpm.enableUniFfiNative=true`.
 *
 * Calls `integrations/hpm-app-ffi/generated/kotlin/dev/hpm/glacier/ffi/hpm_app_ffi.kt`
 * directly with zero reflection (`ULong`/`UShort`/`HpmFfiException`).
 */
internal object HpmCoreBridgeFactory {
    fun tryOpen(config: TestHarnessConfig): HpmCoreBridge? {
        return runCatching {
            val handle = if (config.fixtureMode) {
                HpmCoreHandle.newFixtureDemo(config.toRustCoreConfigJson())
            } else {
                HpmCoreHandle.newFromEnv()
            }
            DirectUniFfiCoreBridge(handle)
        }.getOrNull()
    }

    fun tryOpenJournal(path: String): HpmJournalBridge? {
        return runCatching {
            DirectUniFfiJournalBridge(journalOpen(path))
        }.getOrNull()
    }
}

private class DirectUniFfiCoreBridge(
    private val handle: HpmCoreHandle,
) : HpmCoreBridge {

    override val abiVersion: String
        get() = ffiAbiVersion()

    override val watchSnapshotMaxBytes: Int
        get() = ffiWatchSnapshotMaxBytes().toInt()

    override fun currentRevision(): Long = handle.currentRevision().toLong()

    override fun dispatchJson(commandJson: String): NativeDispatchOutput {
        val res = handle.dispatchJson(commandJson)
        return NativeDispatchOutput(
            revision = res.revision.toLong(),
            dirtyMask = res.dirtyMask.toInt(),
            dirtySlicesJson = res.dirtySlicesJson,
            effectsJson = res.effectsJson,
        )
    }

    override fun snapshotJson(): String = handle.snapshotJson()

    override fun snapshotIfChangedJson(sinceRevision: Long): String? =
        handle.snapshotIfChangedJson(sinceRevision.coerceAtLeast(0L).toULong())

    override fun sliceRevisionsJson(): String = handle.sliceRevisionsJson()

    override fun sliceJson(sliceName: String): String = handle.sliceJson(sliceName)

    override fun dirtySlicesPayloadJson(dirtyMask: Int): String =
        handle.dirtySlicesPayloadJson(dirtyMask.coerceIn(0, 0xFFFF).toUShort())

    override fun selectionSnapshotJson(positionId: String?): String = handle.selectionSnapshotJson(positionId)

    override fun dirtySlicesIfChangedJson(sinceRevision: Long, sinceSliceRevsJson: String): String? =
        handle.dirtySlicesIfChangedJson(
            sinceRevision.coerceAtLeast(0L).toULong(),
            sinceSliceRevsJson,
        )

    override fun signGateJson(): String = handle.signGateJson()

    override fun analyzeHclJson(source: String): String = handle.analyzeHclJson(source)

    override fun exportWatchSnapshotV1(): ByteArray = handle.exportWatchSnapshotV1()

    override fun subscribeRevisions(
        onRevision: (revision: Long, dirtyMask: Int, dirtySlicesJson: String) -> Unit,
    ): Long {
        val listener = object : RevisionListener {
            override fun onRevision(event: FfiRevisionEvent) {
                onRevision(
                    event.revision.toLong(),
                    event.dirtyMask.toInt(),
                    event.dirtySlicesJson,
                )
            }
        }
        return handle.subscribeRevisions(listener).toLong()
    }

    override fun unsubscribeRevisions(subscriptionId: Long): Boolean =
        handle.unsubscribeRevisions(subscriptionId.coerceAtLeast(0L).toULong())

    override fun openJournal(path: String): HpmJournalBridge =
        DirectUniFfiJournalBridge(journalOpen(path))

    override fun deriveHpmLinkSas(
        initiatorPk: ByteArray,
        responderPk: ByteArray,
        sasSalt: ByteArray,
    ): String = ffiDeriveHpmLinkSas(initiatorPk, responderPk, sasSalt)

    override fun verifyHpmLinkEnvelope(
        sharedKey: ByteArray,
        envelopeBytes: ByteArray,
        expectedDigestHex: String,
    ): HpmLinkVerifyResult {
        return try {
            val verifiedJson = ffiVerifyHpmLinkEnvelope(sharedKey, envelopeBytes, expectedDigestHex)
            val parsed = runCatching {
                DefaultBridgeJson.parseToJsonElement(verifiedJson) as? JsonObject
            }.getOrNull()
            val payloadObj = (parsed?.get("payload") as? JsonObject) ?: parsed
            val execId = (payloadObj?.get("execution_id") as? JsonPrimitive)?.content.orEmpty()
            val actualDigest = (payloadObj?.get("approval_digest") as? JsonPrimitive)?.content
                ?: expectedDigestHex
            val clean = actualDigest.trim().removePrefix("0x").removePrefix("0X").lowercase()
            HpmLinkVerifyResult.Verified(
                executionId = execId.ifBlank { "verified_envelope" },
                approvalDigestHex = if (clean.isNotEmpty()) "0x$clean" else "",
                digestFingerprint6 = clean.takeLast(6),
                payloadJson = verifiedJson,
            )
        } catch (err: HpmFfiException.E8100) {
            HpmLinkVerifyResult.Rejected(errorCode = err.code, reason = err.detail)
        } catch (err: HpmFfiException.E8101) {
            HpmLinkVerifyResult.Rejected(errorCode = err.code, reason = err.detail)
        } catch (err: HpmFfiException) {
            HpmLinkVerifyResult.Rejected(
                errorCode = HpmLinkEnvelopeAuth.ERROR_CODE_TAMPER,
                reason = err.message ?: "UniFFI envelope verification failed",
            )
        }
    }

    override fun validateZeroPiiPushJson(payloadJson: String): Result<String> =
        runCatching { ffiValidateZeroPiiPushJson(payloadJson) }

    override fun logExitGapPositionBps(gapBps: Int): Int =
        ffiLogExitGapPositionBps(gapBps.coerceAtLeast(0).toUInt()).toInt()

    override fun classifySagaHorizonJson(
        startedAtUnixMs: Long,
        nowUnixMs: Long,
        remainingEtaSecs: Long,
    ): String = ffiClassifySagaHorizonJson(
        startedAtUnixMs.coerceAtLeast(0L).toULong(),
        nowUnixMs.coerceAtLeast(0L).toULong(),
        remainingEtaSecs.coerceAtLeast(0L).toULong(),
    )

    override fun evaluatePipelineHeartbeatJson(
        lastHeartbeatUnixMs: Long,
        nowUnixMs: Long,
        priorWarnedStageJson: String?,
    ): String = ffiEvaluatePipelineHeartbeatJson(
        lastHeartbeatUnixMs.coerceAtLeast(0L).toULong(),
        nowUnixMs.coerceAtLeast(0L).toULong(),
        priorWarnedStageJson,
    )

    override fun overnightSummaryJson(
        eventsJson: String,
        generatedAtUnixMs: Long,
    ): String = ffiOvernightSummaryJson(
        eventsJson,
        generatedAtUnixMs.coerceAtLeast(0L).toULong(),
    )

    override fun close() {
        handle.close()
    }
}

private class DirectUniFfiJournalBridge(
    private val handle: HpmJournalHandle,
) : HpmJournalBridge {
    override fun recordPreparedJson(recordJson: String): String =
        handle.recordPreparedJson(recordJson)

    override fun recordHandoff(intentId: String, nowUnixMs: Long): String =
        handle.recordHandoff(intentId, nowUnixMs.coerceAtLeast(0L).toULong())

    override fun recordWalletRejected(intentId: String, nowUnixMs: Long, reason: String): String =
        handle.recordWalletRejected(intentId, nowUnixMs.coerceAtLeast(0L).toULong(), reason)

    override fun beginReconciliation(intentId: String, nowUnixMs: Long): String =
        handle.beginReconciliation(intentId, nowUnixMs.coerceAtLeast(0L).toULong())

    override fun reconcileNonceObservationJson(
        intentId: String,
        observationJson: String,
    ): NativeReconciliationOutput {
        val out = handle.reconcileNonceObservationJson(intentId, observationJson)
        return NativeReconciliationOutput(
            recordJson = out.recordJson,
            outcomeJson = out.outcomeJson,
            allowsRetry = out.allowsRetry,
        )
    }

    override fun markExpired(intentId: String, nowUnixMs: Long, reason: String): String =
        handle.markExpired(intentId, nowUnixMs.coerceAtLeast(0L).toULong(), reason)

    override fun assertSafeToRetry(intentId: String) =
        handle.assertSafeToRetry(intentId)

    override fun getIntentJson(intentId: String): String? =
        handle.getIntentJson(intentId)

    override fun listPendingIntentsJson(): String =
        handle.listPendingIntentsJson()

    override fun listAllIntentsJson(): String =
        handle.listAllIntentsJson()

    override fun close() {
        handle.close()
    }
}
