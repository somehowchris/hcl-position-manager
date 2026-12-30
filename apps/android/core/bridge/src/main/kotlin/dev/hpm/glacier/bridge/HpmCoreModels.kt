package dev.hpm.glacier.bridge

import androidx.compose.runtime.Immutable
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonClassDiscriminator

/** Canonical top-level routes aligned with `crates/hpm-app-core::Route`. */
@Serializable
enum class AppRoute(val pathHost: String, val label: String) {
    @SerialName("review") REVIEW("review", "Review"),
    @SerialName("rail_map") RAIL_MAP("railmap", "Rail Map"),
    @SerialName("strata") STRATA("strata", "Strata"),
    @SerialName("fleet") FLEET("fleet", "Fleet"),
    @SerialName("history") HISTORY("history", "History"),
    @SerialName("score") SCORE("score", "Score"),
    @SerialName("sentinel") SENTINEL("sentinel", "Sentinel"),
    @SerialName("sagas") SAGAS("saga", "Sagas");

    companion object {
        fun fromDeepLinkHost(host: String?): AppRoute? =
            entries.firstOrNull { it.pathHost.equals(host, ignoreCase = true) }
    }
}

/** Distinct namespace enums eliminating colliding "Tier N" labels (`Fable 5.2 C10`, `SPEC-17 §1.1`). */
@Serializable
enum class LatencyClass(val label: String) {
    @SerialName("instant_local") INSTANT_LOCAL("Instant local"),
    @SerialName("sync_rpc") SYNC_RPC("Sync RPC"),
    @SerialName("async_bridge") ASYNC_BRIDGE("Async bridge"),
    @SerialName("multi_day") MULTI_DAY("Multi-day"),
}

@Serializable
enum class AlertLevel(val label: String) {
    @SerialName("silent_sync") SILENT_SYNC("Silent sync"),
    @SerialName("passive") PASSIVE("Passive"),
    @SerialName("active") ACTIVE("Active"),
    @SerialName("time_sensitive") TIME_SENSITIVE("Time sensitive"),
    @SerialName("critical_shield") CRITICAL_SHIELD("Critical shield"),
}

@Serializable
enum class ConfirmationGate(val label: String) {
    @SerialName("read_only") READ_ONLY("Read-only"),
    @SerialName("hold_to_arm") HOLD_TO_ARM("Hold to arm"),
    @SerialName("caution_ack") CAUTION_ACK("Caution confirm"),
    @SerialName("blocked") BLOCKED("Blocked"),
}

@Serializable
enum class CustodyMode(val label: String) {
    @SerialName("external_wallet") EXTERNAL_WALLET("External wallet"),
    @SerialName("safe_multisig") SAFE_MULTISIG("Safe multi-sig"),
    @SerialName("airgap_qr") AIRGAP_QR("Air-gap QR"),
    @SerialName("guardian_shadow") GUARDIAN_SHADOW("Guardian shadow"),
    @SerialName("guardian_isolated") GUARDIAN_ISOLATED("Guardian isolated"),
}

/**
 * Authoritative operational provenance mode owned exclusively by core (`P0-01`).
 *
 * Only [LIVE] can ever unlock outbound signing, unsigned transaction export, QR signing,
 * or external wallet launch. [OFFLINE_UNCONFIGURED], [WATCH_ONLY], and [DEMO_LOCKED]
 * fail closed unconditionally.
 */
@Serializable
enum class OperatingMode(val label: String) {
    @SerialName("live") LIVE("Live"),
    @SerialName("offline_unconfigured") OFFLINE_UNCONFIGURED("Not connected"),
    @SerialName("watch_only") WATCH_ONLY("Watch-only"),
    @SerialName("demo_locked") DEMO_LOCKED("Demo (read-only)");

    val allowsLiveSigning: Boolean
        get() = this == LIVE

    val lockReason: String?
        get() = when (this) {
            LIVE -> null
            OFFLINE_UNCONFIGURED -> "No live hpm serve backend connected \u2014 signing and export are locked."
            WATCH_ONLY -> "Watch-only address mode \u2014 read-only; signing is locked."
            DEMO_LOCKED -> "Offline demo mode \u2014 signing and transaction export are permanently locked."
        }
}

/** Strict EVM address & 32-byte hash syntax validators (zero hardcoded benchmark addresses). */
object EvmFormatValidator {
    fun isValidAddress(raw: String): Boolean = isValidPrefixedHex(raw, expectedHexChars = 40)

    fun isValidB256Hex(raw: String): Boolean = isValidPrefixedHex(raw, expectedHexChars = 64)

    private fun isValidPrefixedHex(raw: String, expectedHexChars: Int): Boolean {
        var start = 0
        var end = raw.length
        while (start < end && raw[start].isWhitespace()) start++
        while (end > start && raw[end - 1].isWhitespace()) end--
        if (end - start != expectedHexChars + 2) return false
        if (raw[start] != '0') return false
        val x = raw[start + 1]
        if (x != 'x' && x != 'X') return false
        var i = start + 2
        while (i < end) {
            val c = raw[i]
            if (c !in '0'..'9' && c !in 'a'..'f' && c !in 'A'..'F') return false
            i++
        }
        return true
    }

    fun abbreviateHex(raw: String): String {
        val clean = raw.trim()
        return if (clean.length <= 14) clean else "${clean.take(6)}\u2026${clean.takeLast(6)}"
    }
}

/**
 * First-run `<60s` onboarding stage aligned 1:1 with `hpm_app_core::model::OnboardingStage`.
 * Eliminates cold `HPM-API-OFFLINE` dead ends on initial launch.
 */
@Serializable
enum class OnboardingStage(val label: String) {
    @SerialName("welcome") WELCOME("Welcome"),
    @SerialName("demo_portfolio") DEMO_PORTFOLIO("Demo portfolio"),
    @SerialName("watch_only_address") WATCH_ONLY_ADDRESS("Watch-only address"),
    @SerialName("discovering_local_node") DISCOVERING_LOCAL_NODE("Discovering local node"),
    @SerialName("paired_ready") PAIRED_READY("Connected"),
}

/**
 * Unambiguous 3:14 AM Sentinel responsibility badge aligned 1:1 with `hpm_app_core::model::WhoMustAct`.
 */
@Serializable
enum class WhoMustAct(val defaultOutcomeLabel: String) {
    @SerialName("guardian_handled") GUARDIAN_HANDLED("Handled by Guardian"),
    @SerialName("guardian_in_flight") GUARDIAN_IN_FLIGHT("Guardian rescue in flight"),
    @SerialName("user_action_required") USER_ACTION_REQUIRED("Your action needed"),
    @SerialName("multi_sig_co_sign_needed") MULTI_SIG_CO_SIGN_NEEDED("Co-signers needed"),
}

@Serializable
enum class ThemePreference {
    @SerialName("system") SYSTEM,
    @SerialName("light") LIGHT,
    @SerialName("dark") DARK,
}

@Serializable
enum class ContrastPreference {
    @SerialName("standard") STANDARD,
    @SerialName("more") MORE,
}

@Serializable
enum class CvdPreference {
    @SerialName("off") OFF,
    @SerialName("plus") PLUS,
}

@Serializable
enum class PrivacyMode {
    @SerialName("visible") VISIBLE,
    @SerialName("redacted") REDACTED,
}

@Serializable
enum class ConnectivityState {
    @SerialName("online") ONLINE,
    @SerialName("degraded") DEGRADED,
    @SerialName("offline503") OFFLINE_503,
}

@Serializable
enum class TtlBand {
    @SerialName("rest") REST,
    @SerialName("caution") CAUTION,
    @SerialName("expired") EXPIRED,
}

/**
 * Per-slice monotonic dirty revision counters (`ADR-031 §4`, `SPEC-17 §1.2`).
 * Enables 120Hz zero-jank selective recomposition via per-slice `StateFlow`s.
 */
@Immutable
@Serializable
data class SliceRevisions(
    val reviewRev: Long = 0L,
    val railMapRev: Long = 0L,
    val strataRev: Long = 0L,
    val fleetRev: Long = 0L,
    val historyRev: Long = 0L,
    val scoreRev: Long = 0L,
    val sentinelRev: Long = 0L,
    val sagaRev: Long = 0L,
    val handoffRev: Long = 0L,
    val shellRev: Long = 0L,
)

/**
 * Single authoritative fail-closed 6-state signing predicate (`NAT-002`, `INV-NAT-05`).
 *
 * UI shells NEVER recompute signing eligibility independently — Export, Copy, Download,
 * and External-Wallet Handoff all consume this exact sealed state.
 */
@OptIn(ExperimentalSerializationApi::class)
@Immutable
@Serializable
@JsonClassDiscriminator("state")
sealed interface SignGateState {
    val isArmed: Boolean
    val isGarnetAuthority: Boolean
    val lockReason: String?
    val recoveryHint: String?
    val stateLabel: String

    @Immutable
    @Serializable
    @SerialName("ready")
    data class Ready(
        val executionId: String,
        val approvalDigestHex: String,
        val digestFingerprint6: String,
        val expiresAtUnixMs: Long,
        val remainingSeconds: Long,
        val ttlBand: TtlBand,
        val requiresDigestEntry: Boolean = false,
        val digestVerified: Boolean = false,
    ) : SignGateState {
        override val isArmed: Boolean get() = remainingSeconds > 0L
        override val isGarnetAuthority: Boolean get() = false
        override val lockReason: String? get() = if (remainingSeconds <= 0L) "Certificate expired." else null
        override val recoveryHint: String? get() = if (remainingSeconds <= 0L) "Run a fresh local simulation." else null
        override val stateLabel: String get() = "Certified"
    }

    @Immutable
    @Serializable
    @SerialName("blocked_by_hazard")
    data class BlockedByHazard(
        val reasons: List<String>,
        val guardCode: String,
    ) : SignGateState {
        override val isArmed: Boolean get() = false
        override val isGarnetAuthority: Boolean get() = true
        override val lockReason: String get() = "Blocked by guard $guardCode (${reasons.firstOrNull() ?: "critical hazard"})."
        override val recoveryHint: String get() = "Inspect the blocking step in Score and re-simulate."
        override val stateLabel: String get() = "BlockedByHazard"
    }

    @Immutable
    @Serializable
    @SerialName("expired")
    data class Expired(
        val expiredAtUnixMs: Long,
    ) : SignGateState {
        override val isArmed: Boolean get() = false
        override val isGarnetAuthority: Boolean get() = true
        override val lockReason: String get() = "Expired \u2014 Do not sign."
        override val recoveryHint: String get() = "Re-simulate at the latest pinned block to issue a fresh certificate."
        override val stateLabel: String get() = "Expired"
    }

    @Immutable
    @Serializable
    @SerialName("stale_block_pin")
    data class StaleBlockPin(
        val pinAgeSeconds: Long,
        val maxGateAgeSeconds: Long = 120L,
        val offline: Boolean = false,
    ) : SignGateState {
        override val isArmed: Boolean get() = false
        override val isGarnetAuthority: Boolean get() = false
        override val lockReason: String
            get() = if (offline) {
                "Node offline \u2014 export locked."
            } else {
                "Block pin age ${pinAgeSeconds}s exceeds ${maxGateAgeSeconds}s gate ceiling."
            }
        override val recoveryHint: String
            get() = if (offline) {
                "Start local hpm serve or connect a watch-only node."
            } else {
                "Refresh the block pin and run local simulation."
            }
        override val stateLabel: String get() = "StaleBlockPin"
    }

    @Immutable
    @Serializable
    @SerialName("missing_certificate")
    data class MissingCertificate(
        val demoMode: Boolean = false,
        val detail: String = "No verified SimulationCertificate attached.",
    ) : SignGateState {
        override val isArmed: Boolean get() = false
        override val isGarnetAuthority: Boolean get() = false
        override val lockReason: String
            get() = if (demoMode) "Demo preview \u2014 export permanently locked." else detail
        override val recoveryHint: String
            get() = if (demoMode) {
                "Connect to your self-hosted hpm-api to simulate live strategies."
            } else {
                "Run local REVM simulation before exporting an unsigned payload."
            }
        override val stateLabel: String get() = "MissingCertificate"
    }

    @Immutable
    @Serializable
    @SerialName("simulation_pending")
    data class SimulationPending(
        val slotKey: String = "review_sim",
    ) : SignGateState {
        override val isArmed: Boolean get() = false
        override val isGarnetAuthority: Boolean get() = false
        override val lockReason: String get() = "Local REVM simulation in progress."
        override val recoveryHint: String get() = "Wait for the fresh SimulationCertificate before exporting."
        override val stateLabel: String get() = "SimulationPending"
    }
}

/**
 * Pure reference evaluator mirroring `hpm_app_core::evaluate_sign_gate` for fixture mode
 * and deterministic JVM unit tests (strictly zero floating-point arithmetic).
 */
object SignGateEvaluator {
    const val CAUTION_TTL_THRESHOLD_SECS: Long = 20L
    const val MAX_GATE_AGE_SECS: Long = 120L

    fun ttlBandFor(remainingSeconds: Long): TtlBand = when {
        remainingSeconds <= 0L -> TtlBand.EXPIRED
        remainingSeconds <= CAUTION_TTL_THRESHOLD_SECS -> TtlBand.CAUTION
        else -> TtlBand.REST
    }

    fun evaluate(
        connectivity: ConnectivityState,
        isDemoLocked: Boolean,
        isSimulating: Boolean,
        hasBlockingHazard: Boolean,
        hazardGuardCode: String,
        hazardReasons: List<String>,
        pinAgeSeconds: Long,
        executionId: String?,
        approvalDigestHex: String?,
        expiresAtUnixMs: Long?,
        nowUnixMs: Long,
        requiresDigestEntry: Boolean = false,
        digestVerified: Boolean = false,
        operatingMode: OperatingMode = if (isDemoLocked) OperatingMode.DEMO_LOCKED else OperatingMode.LIVE,
    ): SignGateState {
        if (hasBlockingHazard) {
            return SignGateState.BlockedByHazard(
                reasons = hazardReasons.ifEmpty { listOf("Post-condition guard rejected simulation") },
                guardCode = hazardGuardCode.ifBlank { "E7001" },
            )
        }
        if (connectivity == ConnectivityState.OFFLINE_503) {
            return SignGateState.StaleBlockPin(pinAgeSeconds = pinAgeSeconds, offline = true)
        }
        if (isDemoLocked || !operatingMode.allowsLiveSigning) {
            return SignGateState.MissingCertificate(
                demoMode = isDemoLocked || operatingMode == OperatingMode.DEMO_LOCKED,
                detail = operatingMode.lockReason ?: "Demo preview \u2014 export permanently locked.",
            )
        }
        if (isSimulating) {
            return SignGateState.SimulationPending()
        }
        if (executionId.isNullOrBlank() || approvalDigestHex.isNullOrBlank() || expiresAtUnixMs == null) {
            return SignGateState.MissingCertificate(demoMode = false)
        }
        val remainingMs = expiresAtUnixMs - nowUnixMs
        if (remainingMs <= 0L) {
            return SignGateState.Expired(expiredAtUnixMs = expiresAtUnixMs)
        }
        if (pinAgeSeconds > MAX_GATE_AGE_SECS) {
            return SignGateState.StaleBlockPin(
                pinAgeSeconds = pinAgeSeconds,
                maxGateAgeSeconds = MAX_GATE_AGE_SECS,
                offline = false,
            )
        }
        val remainingSecs = (remainingMs + 999L) / 1000L
        val cleanDigest = approvalDigestHex.removePrefix("0x").removePrefix("0X").lowercase()
        val fp6 = cleanDigest.takeLast(6)
        return SignGateState.Ready(
            executionId = executionId,
            approvalDigestHex = approvalDigestHex,
            digestFingerprint6 = fp6,
            expiresAtUnixMs = expiresAtUnixMs,
            remainingSeconds = remainingSecs,
            ttlBand = ttlBandFor(remainingSecs),
            requiresDigestEntry = requiresDigestEntry,
            digestVerified = digestVerified,
        )
    }
}

/**
 * Single authoritative export/signing authorization governing Copy, Download, QR,
 * and External Wallet Launch identically (`P0-02`, `P1-05`).
 */
@Immutable
@Serializable
data class ExportAuthorization(
    @SerialName("can_export_unsigned_json") val canExportUnsignedJson: Boolean = false,
    @SerialName("can_launch_wallet") val canLaunchWallet: Boolean = false,
    @SerialName("can_display_qr") val canDisplayQr: Boolean = false,
    @SerialName("requires_caution_confirmation") val requiresCautionConfirmation: Boolean = false,
    @SerialName("caution_confirmed") val cautionConfirmed: Boolean = false,
    @SerialName("lock_reason") val lockReason: String? = "No verified simulation certificate.",
)

/**
 * Typed workflow origin proving which workflow owns the active Review Desk plan (`P0-06`).
 */
@OptIn(ExperimentalSerializationApi::class)
@Immutable
@Serializable
@JsonClassDiscriminator("origin")
sealed interface ReviewOrigin {
    @Immutable
    @Serializable
    @SerialName("strategy")
    data class Strategy(
        @SerialName("file_path") val filePath: String = "positions/rebalance.hcl",
        @SerialName("source_blake3_hex") val sourceBlake3Hex: String = "",
    ) : ReviewOrigin

    @Immutable
    @Serializable
    @SerialName("sentinel_exit")
    data class SentinelExit(
        @SerialName("event_id") val eventId: String,
        @SerialName("policy_id") val policyId: String,
        @SerialName("chain_id") val chainId: Long,
    ) : ReviewOrigin

    @Immutable
    @Serializable
    @SerialName("saga_wave1")
    data class SagaWave1(
        @SerialName("saga_id") val sagaId: String,
        @SerialName("dst_chain_id") val dstChainId: Long,
        @SerialName("dst_block_hash") val dstBlockHash: String,
        @SerialName("actual_delivered_amount_raw") val actualDeliveredAmountRaw: String,
    ) : ReviewOrigin

    @Immutable
    @Serializable
    @SerialName("op_stack_step")
    data class OpStackStep(
        @SerialName("saga_id") val sagaId: String,
        val phase: OpStackWithdrawalPhase,
        @SerialName("chain_id") val chainId: Long,
    ) : ReviewOrigin
}

/**
 * Single immutable verified unsigned execution artifact (`P0-03`, `INV-CLI-06`).
 * Strictly zero private keys or custody inputs.
 */
@Immutable
@Serializable
data class VerifiedUnsignedExecution(
    @SerialName("execution_id") val executionId: String,
    @SerialName("approval_digest") val approvalDigest: String,
    @SerialName("plan_id") val planId: String,
    @SerialName("chain_id") val chainId: Long,
    val holder: String,
    val submitter: String,
    val to: String,
    val nonce: Long,
    @SerialName("value_wei") val valueWei: String,
    @SerialName("value_display") val valueDisplay: String,
    @SerialName("gas_ceiling") val gasCeiling: Long,
    @SerialName("max_fee_ceiling_wei") val maxFeeCeilingWei: String,
    @SerialName("calldata_keccak") val calldataKeccak: String,
    @SerialName("method_label") val methodLabel: String,
    @SerialName("operation_label") val operationLabel: String,
    @SerialName("safe_tx_hash") val safeTxHash: String? = null,
    @SerialName("eip712_domain_hash") val eip712DomainHash: String? = null,
    @SerialName("eip712_message_hash") val eip712MessageHash: String? = null,
    @SerialName("passkey_rp_id") val passkeyRpId: String? = null,
    @SerialName("unsigned_payload_json") val unsignedPayloadJson: String,
) {
    fun isCompleteAndValid(): Boolean {
        if (chainId <= 0L ||
            gasCeiling <= 0L ||
            planId.isBlank() ||
            methodLabel.isBlank() ||
            operationLabel.isBlank() ||
            unsignedPayloadJson.isBlank() ||
            maxFeeCeilingWei.isBlank() ||
            valueWei.isBlank()
        ) {
            return false
        }
        if (!EvmFormatValidator.isValidB256Hex(executionId) ||
            !EvmFormatValidator.isValidB256Hex(approvalDigest) ||
            !EvmFormatValidator.isValidB256Hex(calldataKeccak)
        ) {
            return false
        }
        if (!EvmFormatValidator.isValidAddress(holder) ||
            !EvmFormatValidator.isValidAddress(submitter) ||
            !EvmFormatValidator.isValidAddress(to)
        ) {
            return false
        }
        if (safeTxHash != null && !EvmFormatValidator.isValidB256Hex(safeTxHash)) return false
        return true
    }

    fun deriveWalletVerification(transport: SigningTransportKind): WalletVerificationView? {
        if (!isCompleteAndValid()) return null
        if (transport == SigningTransportKind.PASSKEY_SAFE_COSIGNER) {
            val safeHash = safeTxHash ?: return null
            val rp = passkeyRpId?.takeIf { it.isNotBlank() } ?: return null
            return WalletVerificationView.Passkey(
                rpId = rp,
                challengeShort = EvmFormatValidator.abbreviateHex(safeHash),
            )
        }
        if (safeTxHash != null) {
            return WalletVerificationView.Safe(
                safeTxHash = safeTxHash,
                toShort = EvmFormatValidator.abbreviateHex(to),
                nonce = nonce,
                operationLabel = operationLabel,
            )
        }
        if (eip712DomainHash != null &&
            eip712MessageHash != null &&
            EvmFormatValidator.isValidB256Hex(eip712DomainHash) &&
            EvmFormatValidator.isValidB256Hex(eip712MessageHash)
        ) {
            return WalletVerificationView.Eip712(
                domainHash = eip712DomainHash,
                messageHash = eip712MessageHash,
            )
        }
        return WalletVerificationView.Eoa(
            toShort = EvmFormatValidator.abbreviateHex(to),
            nonce = nonce,
            valueDisplay = valueDisplay,
            methodLabel = methodLabel,
        )
    }
}

/** Pure evaluator mirroring `hpm_app_core::model::evaluate_export_authorization`. */
object ExportAuthorizationEvaluator {
    fun evaluate(
        operatingMode: OperatingMode,
        gate: SignGateState,
        hasVerifiedUnsignedExecution: Boolean,
        requiresCautionConfirmation: Boolean,
        cautionConfirmed: Boolean,
        hasBlockingActiveIntent: Boolean,
        journalCommittedForQr: Boolean,
    ): ExportAuthorization {
        if (!operatingMode.allowsLiveSigning) {
            return ExportAuthorization(
                canExportUnsignedJson = false,
                canLaunchWallet = false,
                canDisplayQr = false,
                requiresCautionConfirmation = requiresCautionConfirmation,
                cautionConfirmed = false,
                lockReason = operatingMode.lockReason,
            )
        }
        if (!gate.isArmed) {
            return ExportAuthorization(
                canExportUnsignedJson = false,
                canLaunchWallet = false,
                canDisplayQr = false,
                requiresCautionConfirmation = requiresCautionConfirmation,
                cautionConfirmed = false,
                lockReason = gate.lockReason ?: gate.recoveryHint ?: gate.stateLabel,
            )
        }
        if (!hasVerifiedUnsignedExecution) {
            return ExportAuthorization(
                canExportUnsignedJson = false,
                canLaunchWallet = false,
                canDisplayQr = false,
                requiresCautionConfirmation = requiresCautionConfirmation,
                cautionConfirmed = cautionConfirmed,
                lockReason = "Verified unsigned transaction artifact is unavailable \u2014 re-simulate via hpm serve.",
            )
        }
        if (requiresCautionConfirmation && !cautionConfirmed) {
            return ExportAuthorization(
                canExportUnsignedJson = false,
                canLaunchWallet = false,
                canDisplayQr = false,
                requiresCautionConfirmation = true,
                cautionConfirmed = false,
                lockReason = "Enter the exact 6-character certificate confirmation tail to acknowledge advisory warnings.",
            )
        }
        if (hasBlockingActiveIntent) {
            return ExportAuthorization(
                canExportUnsignedJson = false,
                canLaunchWallet = false,
                canDisplayQr = journalCommittedForQr,
                requiresCautionConfirmation = requiresCautionConfirmation,
                cautionConfirmed = cautionConfirmed,
                lockReason = "An unresolved signing intent already locks this nonce \u2014 check wallet status on-chain before retrying.",
            )
        }
        return ExportAuthorization(
            canExportUnsignedJson = true,
            canLaunchWallet = true,
            canDisplayQr = journalCommittedForQr,
            requiresCautionConfirmation = requiresCautionConfirmation,
            cautionConfirmed = cautionConfirmed,
            lockReason = null,
        )
    }
}

// --- Slice 1: ReviewSlice ---

@Serializable
enum class VerdictKind {
    @SerialName("clean") CLEAN,
    @SerialName("caution") CAUTION,
    @SerialName("hazard") HAZARD,
}

@Immutable
@Serializable
data class DualValuationSummary(
    val scopeLabel: String,
    val markDisplay: String,
    val realizableDisplay: String,
    val gapBps: Int,
    val realizableRatioBps: Int,
    val exitUnavailable: Boolean = false,
    val mandateCapBps: Int = 120,
    val gapAmountDisplay: String? = null,
    val aggregateFrictionDisplay: String? = null,
)

@Immutable
@Serializable
data class ProceedsLine(
    val id: String,
    val label: String,
    val amountDisplay: String,
    val bpsDisplay: String? = null,
    val ratioBps: Int,
    val isDeduction: Boolean,
    val isNetTotal: Boolean = false,
)

@Immutable
@Serializable
data class GuardCheckRecord(
    val code: String,
    val label: String,
    val passed: Boolean,
    val blocksApproval: Boolean,
    val detail: String,
)

@Immutable
@Serializable
data class HazardDetails(
    val guardCode: String,
    val headline: String,
    val explanation: String,
    val decodedCall: String,
    val counterfactualLossDisplay: String,
    val focusScoreLine: Int,
)

@Immutable
@Serializable
data class UnsignedTxPreview(
    val chainId: Long,
    val chainLabel: String,
    val fromDisplay: String,
    val toDisplay: String,
    val nonce: Long,
    val valueDisplay: String,
    val maxFeeDisplay: String,
    val gasLimit: Long,
    val methodLabel: String = "execTransaction",
    val signingHashShort: String,
    val safeTxHash: String? = null,
    val approvalDigestHex: String,
    val digestFingerprint6: String,
    val isSafeBatch: Boolean,
    val unsignedJsonSnippet: String,
)

@Immutable
@Serializable
data class ReviewSlice(
    val strategyTitle: String,
    val verdictKind: VerdictKind,
    val verdictHeadline: String,
    val verdictSummary: String,
    val cautionReasons: List<String> = emptyList(),
    val hazard: HazardDetails? = null,
    val signGate: SignGateState,
    val exportAuthorization: ExportAuthorization = ExportAuthorization(),
    val reviewOrigin: ReviewOrigin = ReviewOrigin.Strategy(),
    val executionId: String,
    val planIdShort: String = "0x9c81\u202639b4f2",
    val sealEpoch: Int = 0,
    val certificateTotalSeconds: Long,
    val certificateRemainingSeconds: Long,
    val certificateSealed: Boolean,
    val hasActiveTtl: Boolean = false,
    val sourceStale: Boolean = false,
    val soloValuation: DualValuationSummary,
    val jointValuation: DualValuationSummary? = null,
    val proceedsBridge: List<ProceedsLine>,
    val guardChecks: List<GuardCheckRecord>,
    val unsignedTx: UnsignedTxPreview,
    val unsignedExecution: VerifiedUnsignedExecution? = null,
    val walletVerification: WalletVerificationView? = null,
    val typedDigestInput: String = "",
    val digestCheckMessage: String? = null,
    val hazardPreviewInjected: Boolean = false,
)

// --- Slice 2: RailMapSlice ---

@Immutable
@Serializable
data class RailMapStep(
    val stepId: String,
    val label: String,
    val chainLabel: String,
    val protocol: String,
    val laneIndex: Int,
    val columnIndex: Int,
    val glyphId: String,
    val isBridgeBoundary: Boolean = false,
    val bundleId: String? = null,
    val loweredSelector: String,
    val gasEstimate: Long,
    val summary: String,
    val abiPreview: String,
)

@Immutable
@Serializable
data class RailMapEdge(
    val fromStepId: String,
    val toStepId: String,
    val isAsyncBridge: Boolean = false,
)

@Immutable
@Serializable
data class RailMapBundle(
    val bundleId: String,
    val label: String,
    val laneIndex: Int,
    val startColumn: Int,
    val endColumn: Int,
)

@Immutable
@Serializable
data class RailMapSlice(
    val layoutHash: String,
    val executionMode: String,
    val lanes: List<String>,
    val steps: List<RailMapStep>,
    val edges: List<RailMapEdge>,
    val bundles: List<RailMapBundle>,
    val selectedStepId: String,
)

// --- Slice 3: StrataSlice ---

@Immutable
@Serializable
data class StrataMicrobar(
    @SerialName("cost_bps") val costBps: Int,
    @SerialName("earned_bps") val earnedBps: Int,
    @SerialName("incentive_bps") val incentiveBps: Int,
) {
    companion object {
        /** Matches `hpm_app_core::format::DEFAULT_MICROBAR_MIN_SLIVER_BPS` (`2px` on `120px` bar). */
        const val DEFAULT_MIN_SLIVER_BPS: Int = 167
    }
}

@Immutable
@Serializable
data class StrataNode(
    val positionId: String,
    val parentId: String? = null,
    val label: String,
    val protocol: String,
    val chainLabel: String,
    val depth: Int,
    val isLookThroughOnly: Boolean,
    val realizableDisplay: String,
    val markDisplay: String,
    val principalBps: Int,
    val yieldBps: Int,
    val incentivesBps: Int,
    val debtBps: Int,
    val expanded: Boolean = true,
    val hasChildren: Boolean = false,
)

@Immutable
@Serializable
data class StrataAttributionItem(
    val kind: String,
    val amountDisplay: String,
    val bpsDisplay: String,
    val isContribution: Boolean = false,
    val isDeduction: Boolean = false,
)

@Immutable
@Serializable
data class StrataSlice(
    val ownedTotalDisplay: String,
    val lookThroughExposureDisplay: String,
    val isPartialTotal: Boolean,
    val excludedLookThroughCount: Int = 0,
    val selectedNodeId: String? = null,
    val nodes: List<StrataNode>,
    val attribution: List<StrataAttributionItem>,
)

// --- Slice 4: FleetSlice ---

@Serializable
enum class FleetSortKey(val label: String) {
    @SerialName("value_desc") VALUE_DESC("Realizable"),
    @SerialName("gap_desc") GAP_DESC("Exit gap"),
    @SerialName("hf_asc") HF_ASC("Health factor"),
}

@Immutable
@Serializable
data class FleetPositionRow(
    val positionId: String,
    val label: String,
    val protocol: String,
    val chainLabel: String,
    val holderShort: String,
    val realizableDisplay: String,
    val realizableMinor: Long,
    val markDisplay: String,
    val delta24hDisplay: String,
    val exitGapBps: Int,
    val mandateCapBps: Int = 120,
    val healthFactorBps: Int? = null,
    val glyphId: String,
    val needsAttentionReason: String? = null,
    val exitUnavailable: Boolean = false,
    val pinned: Boolean = false,
    val silencedUntilLabel: String? = null,
)

@Immutable
@Serializable
data class FleetSlice(
    val totalPositions: Int,
    val netRealizableDisplay: String,
    val accountingMarkDisplay: String,
    @SerialName("in_transit_usdc_display") val inTransitUsdcDisplay: String = "0.00 USDC",
    @SerialName("awaiting_wave1_usdc_display") val awaitingWave1UsdcDisplay: String = "0.00 USDC",
    val delta24hDisplay: String,
    val weightedExitGapBps: Int,
    val defaultMandateCapBps: Int = 120,
    val minHealthFactorBps: Int? = null,
    val minHealthLiqDistanceText: String = "",
    val searchQuery: String = "",
    val selectedChainFilter: String = "All",
    val sortKey: FleetSortKey = FleetSortKey.VALUE_DESC,
    val rows: List<FleetPositionRow>,
)

// --- Slice 5: HistorySlice ---

@OptIn(ExperimentalSerializationApi::class)
@Immutable
@Serializable
@JsonClassDiscriminator("status")
sealed interface HistoryQueryStatus {
    @Immutable
    @Serializable @SerialName("idle")
    data object Idle : HistoryQueryStatus

    @Immutable
    @Serializable @SerialName("loading")
    data object Loading : HistoryQueryStatus

    @Immutable
    @Serializable @SerialName("loaded")
    data object Loaded : HistoryQueryStatus

    @Immutable
    @Serializable @SerialName("error")
    data class Error(val detail: String) : HistoryQueryStatus
}

@Immutable
@Serializable
data class HistoryPoint(
    val label: String,
    val timestampUnixMs: Long,
    val markMinor: Long? = null,
    val realizableMinor: Long? = null,
    val markDisplay: String? = null,
    val realizableDisplay: String? = null,
    val exitGapBps: Int? = null,
    val isUnpricedGap: Boolean = false,
)

@Immutable
@Serializable
data class PinnedChainCheckpoint(
    val chainLabel: String,
    val blockNumber: Long,
    val blockHashShort: String,
)

@Immutable
@Serializable
data class HistorySlice(
    val addressDisplay: String,
    val completedAddress: String? = null,
    val queryStatus: HistoryQueryStatus = HistoryQueryStatus.Idle,
    val isFixtureData: Boolean = false,
    val rangeLabel: String,
    val backfillCompleted: Int,
    val backfillTotal: Int,
    val backfillEtaText: String,
    val twrDisplay: String,
    val mwrDisplay: String,
    val unpricedCount: Int,
    val points: List<HistoryPoint>,
    val selectedPointIndex: Int,
    val pinnedCheckpoints: List<PinnedChainCheckpoint>,
    val exportReady: Boolean,
)

// --- Slice 6: ScoreSlice ---

@Serializable
enum class DiagnosticSeverity {
    @SerialName("error") ERROR,
    @SerialName("warning") WARNING,
    @SerialName("info") INFO,
}

@Immutable
@Serializable
data class HclDiagnostic(
    val code: String,
    val severity: DiagnosticSeverity,
    val line: Int,
    val column: Int,
    val message: String,
    val quickFixLabel: String? = null,
)

@Immutable
@Serializable
data class ProtocolModulePin(
    val moduleId: String,
    val protocolName: String,
    val sha256Short: String,
    val chainScope: String,
    val verified: Boolean = true,
)

@Immutable
@Serializable
data class ScoreSlice(
    val workspaceName: String,
    val fileRelPath: String,
    val isReadOnlyMobile: Boolean = true,
    val sourceHcl: String,
    val focusLine: Int? = null,
    val analyzeLatencyUs: Long,
    val diagnostics: List<HclDiagnostic>,
    val moduleCatalog: List<ProtocolModulePin>,
    val diffSummary: List<String>,
) {
    // Keep only offsets between visits. Delegated properties are outside the serialized model.
    private val sourceIndex by lazy { ScoreSourceIndex(sourceHcl) }

    /** Remember this view for one visit to Score. Its line strings can go away with the screen. */
    fun openSourceLines(): List<String> = sourceIndex.openLines()
}

// --- Slice 7: SentinelSlice (3:14 AM Triage, OvernightSummary & PipelineHeartbeat) ---

@Serializable
enum class SentinelSeverity(val level: Int, val label: String) {
    @SerialName("nominal") NOMINAL(0, "Shield OK"),
    @SerialName("caution") CAUTION(1, "Caution"),
    @SerialName("high") HIGH(2, "High Risk"),
    @SerialName("critical") CRITICAL(3, "Active Threat"),
}

@Serializable
enum class HeartbeatSilenceStage {
    @SerialName("ten_minutes") TEN_MINUTES,
    @SerialName("twenty_four_hours") TWENTY_FOUR_HOURS,
}

/** Evaluated alert-pipeline heartbeat status aligned 1:1 with `hpm_app_core::notify::HeartbeatStatus`. */
@OptIn(ExperimentalSerializationApi::class)
@Immutable
@Serializable
@JsonClassDiscriminator("status")
sealed interface HeartbeatStatus {
    val isUnwatched: Boolean
    val silenceSecs: Long

    @Immutable
    @Serializable
    @SerialName("healthy")
    data class Healthy(
        @SerialName("silence_secs") override val silenceSecs: Long,
    ) : HeartbeatStatus {
        override val isUnwatched: Boolean get() = false
    }

    @Immutable
    @Serializable
    @SerialName("emit_alert")
    data class EmitAlert(
        val label: String = PipelineHeartbeat.NOT_BEING_WATCHED_LABEL,
        @SerialName("silence_secs") override val silenceSecs: Long,
        val stage: HeartbeatSilenceStage,
    ) : HeartbeatStatus {
        override val isUnwatched: Boolean get() = true
    }

    @Immutable
    @Serializable
    @SerialName("silent_unwatched")
    data class SilentUnwatched(
        val label: String = PipelineHeartbeat.NOT_BEING_WATCHED_LABEL,
        @SerialName("silence_secs") override val silenceSecs: Long,
        val stage: HeartbeatSilenceStage,
    ) : HeartbeatStatus {
        override val isUnwatched: Boolean get() = true
    }
}

/** Alert-pipeline heartbeat monitor aligned 1:1 with `hpm_app_core::notify::PipelineHeartbeat`. */
@Immutable
@Serializable
data class PipelineHeartbeat(
    @SerialName("last_heartbeat_unix_ms") val lastHeartbeatUnixMs: Long,
    @SerialName("warned_10m_at_ms") val warned10mAtMs: Long? = null,
    @SerialName("warned_24h_at_ms") val warned24hAtMs: Long? = null,
) {
    fun priorWarnedStage(): HeartbeatSilenceStage? = when {
        warned24hAtMs != null -> HeartbeatSilenceStage.TWENTY_FOUR_HOURS
        warned10mAtMs != null -> HeartbeatSilenceStage.TEN_MINUTES
        else -> null
    }

    fun evaluate(nowUnixMs: Long): HeartbeatStatus {
        val silenceSecs = ((nowUnixMs - lastHeartbeatUnixMs).coerceAtLeast(0L)) / 1_000L
        val prior = priorWarnedStage()
        return when {
            silenceSecs >= REPEAT_SILENCE_SECS -> {
                if (prior == HeartbeatSilenceStage.TWENTY_FOUR_HOURS) {
                    HeartbeatStatus.SilentUnwatched(NOT_BEING_WATCHED_LABEL, silenceSecs, HeartbeatSilenceStage.TWENTY_FOUR_HOURS)
                } else {
                    HeartbeatStatus.EmitAlert(NOT_BEING_WATCHED_LABEL, silenceSecs, HeartbeatSilenceStage.TWENTY_FOUR_HOURS)
                }
            }
            silenceSecs >= INITIAL_SILENCE_SECS -> {
                if (prior == HeartbeatSilenceStage.TEN_MINUTES || prior == HeartbeatSilenceStage.TWENTY_FOUR_HOURS) {
                    HeartbeatStatus.SilentUnwatched(NOT_BEING_WATCHED_LABEL, silenceSecs, HeartbeatSilenceStage.TEN_MINUTES)
                } else {
                    HeartbeatStatus.EmitAlert(NOT_BEING_WATCHED_LABEL, silenceSecs, HeartbeatSilenceStage.TEN_MINUTES)
                }
            }
            else -> HeartbeatStatus.Healthy(silenceSecs)
        }
    }

    companion object {
        const val INITIAL_SILENCE_SECS: Long = 600L // 10 minutes
        const val REPEAT_SILENCE_SECS: Long = 86_400L // 24 hours
        const val NOT_BEING_WATCHED_LABEL: String = "Not being watched"
    }
}

/** One Guardian-handled overnight event aligned 1:1 with `hpm_app_core::notify::OvernightHandledEvent`. */
@Immutable
@Serializable
data class OvernightHandledEvent(
    @SerialName("event_id") val eventId: String,
    @SerialName("policy_id") val policyId: String,
    @SerialName("chain_label") val chainLabel: String,
    val summary: String,
    @SerialName("handled_at_unix_ms") val handledAtUnixMs: Long,
)

/** Quiet morning summary aligned 1:1 with `hpm_app_core::notify::OvernightSummary`. */
@Immutable
@Serializable
data class OvernightSummary(
    @SerialName("event_count") val eventCount: Int,
    @SerialName("handled_count") val handledCount: Int,
    @SerialName("generated_at_unix_ms") val generatedAtUnixMs: Long,
    val headline: String,
    val events: List<OvernightHandledEvent> = emptyList(),
) {
    companion object {
        fun fromEvents(events: List<OvernightHandledEvent>, generatedAtUnixMs: Long): OvernightSummary {
            val count = events.size
            val headline = when (count) {
                0 -> "Overnight: all quiet, zero events."
                1 -> "Overnight: 1 event, handled."
                else -> "Overnight: $count events, all handled."
            }
            return OvernightSummary(
                eventCount = count,
                handledCount = count,
                generatedAtUnixMs = generatedAtUnixMs,
                headline = headline,
                events = events,
            )
        }
    }
}

@Immutable
@Serializable
data class ExExChainFeed(
    val chainLabel: String,
    val cadenceLabel: String,
    val latestBlock: Long,
    val latencyMs: Int,
    val healthy: Boolean,
)

@Immutable
@Serializable
data class OnnxClassScore(
    val className: String,
    val probabilityBps: Int,
)

/** Confirmed remote policy pause lifecycle (`P0-08`, `P1-18`). */
@OptIn(ExperimentalSerializationApi::class)
@Immutable
@Serializable
@JsonClassDiscriminator("state")
sealed interface PolicyPauseState {
    @Immutable
    @Serializable @SerialName("active")
    data object Active : PolicyPauseState

    @Immutable
    @Serializable @SerialName("pending_confirmation")
    data object PendingConfirmation : PolicyPauseState

    @Immutable
    @Serializable @SerialName("paused_confirmed")
    data object PausedConfirmed : PolicyPauseState

    @Immutable
    @Serializable @SerialName("failed")
    data class Failed(val reason: String) : PolicyPauseState
}

@Immutable
@Serializable
data class SentinelAlert(
    val alertId: String,
    val policyId: String,
    @SerialName("position_id") val positionId: String = "pos_aero_4",
    val policyName: String,
    val chainLabel: String,
    val chainId: Long = 8453L,
    val blockNumber: Long,
    val triggerKind: String,
    val severity: SentinelSeverity,
    val stageLabel: String,
    @SerialName("plain_verdict") val plainVerdict: String = "",
    @SerialName("at_risk_display") val atRiskDisplay: String = "",
    @SerialName("who_must_act") val whoMustAct: WhoMustAct = WhoMustAct.USER_ACTION_REQUIRED,
    @SerialName("outcome_label") val outcomeLabel: String = whoMustAct.defaultOutcomeLabel,
    val deltaLossBps: Int,
    val totalCostBps: Int,
    val guardV2ContractShort: String,
    val guardV2Selector: String,
    val guardV2Verified: Boolean,
    val custodyModeLabel: String,
    val isAutonomousGuardian: Boolean,
    val onnxUncertaintyBps: Int,
    val onnxTopFrames: List<Int>,
    val onnxScores: List<OnnxClassScore>,
    val summary: String,
    val incidentCoalescedCount: Int = 1,
    val pauseDurationSeconds: Long = DEFAULT_PAUSE_DURATION_SECS,
    val pauseCancelsInFlightTx: Boolean = false,
    val acknowledged: Boolean = false,
    val resolved: Boolean = false,
    val policyPaused: Boolean = false,
    val pauseState: PolicyPauseState = PolicyPauseState.Active,
    val pausedUntilUnixMs: Long? = null,
    val silencedUntilUnixMs: Long? = null,
    val silencedLabel: String? = null,
) {
    companion object {
        /** Strict 1-position x 1h auto-resume pause ceiling (`PolicyPauseCapability`). */
        const val DEFAULT_PAUSE_DURATION_SECS: Long = 3_600L
    }
}

@Immutable
@Serializable
data class SentinelSlice(
    val overallSeverity: SentinelSeverity,
    val summaryText: String,
    val griefingBudgetUsedBps: Int,
    val griefingBudgetCapDisplay: String,
    val unresolvedCount: Int = 0,
    val suppressedOverCapCount: Int = 0,
    val wakeOnHandledGuardian: Boolean = false,
    val pipelineHeartbeat: PipelineHeartbeat = PipelineHeartbeat(lastHeartbeatUnixMs = TestHarnessConfig.DEFAULT_FIXTURE_CLOCK_MS - 12_000L),
    val heartbeatStatus: HeartbeatStatus? = null,
    val overnightSummary: OvernightSummary? = null,
    val chainFeeds: List<ExExChainFeed>,
    val alerts: List<SentinelAlert>,
)

// --- Slice 8: SagaSlice (Long-Horizon <7h30m Parking & OP Stack 3-Step Withdrawal) ---

/** OP Stack 3-signature canonical withdrawal phase aligned 1:1 with `hpm_app_core::saga::OpStackWithdrawalPhase`. */
@Serializable
enum class OpStackWithdrawalPhase(val stepNumber: Int, val label: String) {
    @SerialName("initiate") INITIATE(1, "Initiate (L2)"),
    @SerialName("prove") PROVE(2, "Prove (L1)"),
    @SerialName("finalize") FINALIZE(3, "Finalize (L1)"),
    @SerialName("proof_invalidated") PROOF_INVALIDATED(2, "Proof Invalidated \u2014 Re-Prove"),
    ;

    fun nextValidPhase(): OpStackWithdrawalPhase = when (this) {
        INITIATE -> PROVE
        PROVE -> FINALIZE
        PROOF_INVALIDATED -> PROVE
        FINALIZE -> FINALIZE
    }
}

/** Live Activity / ongoing chip horizon aligned 1:1 with `hpm_app_core::saga::LiveActivityHorizon`. */
@OptIn(ExperimentalSerializationApi::class)
@Immutable
@Serializable
@JsonClassDiscriminator("horizon")
sealed interface LiveActivityHorizon {
    val isParked: Boolean

    @Immutable
    @Serializable
    @SerialName("active_island")
    data object ActiveIsland : LiveActivityHorizon {
        override val isParked: Boolean get() = false
    }

    @Immutable
    @Serializable
    @SerialName("park_before_cutoff")
    data class ParkBeforeCutoff(
        @SerialName("park_at_unix_ms") val parkAtUnixMs: Long,
        @SerialName("park_reason") val parkReason: String,
    ) : LiveActivityHorizon {
        override val isParked: Boolean get() = true
    }

    @Immutable
    @Serializable
    @SerialName("multi_day_widget")
    data class MultiDayWidget(
        @SerialName("milestone_unix_ms") val milestoneUnixMs: Long,
    ) : LiveActivityHorizon {
        override val isParked: Boolean get() = true
    }
}

/** Pure integer horizon classifier matching `hpm_app_core::saga::classify_live_activity_horizon`. */
object SagaHorizonClassifier {
    /** Self-park threshold: `7h30m` (`27,000s`) preventing ongoing-chip fatigue & OS 8h kill cutoff. */
    const val ACTIVITY_KIT_SELF_PARK_SECS: Long = 27_000L
    const val MULTI_DAY_HORIZON_SECS: Long = 86_400L
    const val OP_STACK_CHALLENGE_WINDOW_SECS: Long = 604_800L

    fun classify(
        startedAtUnixMs: Long,
        nowUnixMs: Long,
        remainingEtaSecs: Long,
    ): LiveActivityHorizon {
        val elapsedSecs = ((nowUnixMs - startedAtUnixMs).coerceAtLeast(0L)) / 1_000L
        val safeRem = remainingEtaSecs.coerceAtLeast(0L)
        if (safeRem > MULTI_DAY_HORIZON_SECS) {
            return LiveActivityHorizon.MultiDayWidget(milestoneUnixMs = nowUnixMs + safeRem * 1_000L)
        }
        val parkAtMs = startedAtUnixMs + ACTIVITY_KIT_SELF_PARK_SECS * 1_000L
        if (elapsedSecs >= ACTIVITY_KIT_SELF_PARK_SECS) {
            return LiveActivityHorizon.ParkBeforeCutoff(
                parkAtUnixMs = parkAtMs,
                parkReason = "Parked at 7h30m to avoid ongoing notification fatigue; tracking in widget + local milestone alert.",
            )
        }
        if (elapsedSecs + safeRem > ACTIVITY_KIT_SELF_PARK_SECS) {
            return LiveActivityHorizon.ParkBeforeCutoff(
                parkAtUnixMs = parkAtMs,
                parkReason = "Wait exceeds 7h30m; will park cleanly into widget before 8h OS cutoff.",
            )
        }
        return LiveActivityHorizon.ActiveIsland
    }
}

@Serializable
enum class SagaPhase(val index: Int, val label: String, val glyphId: String) {
    @SerialName("wave0_pending") WAVE0_PENDING(0, "Wave 0 Pending", "hpm.status.live"),
    @SerialName("source_confirmed") SOURCE_CONFIRMED(1, "Bridge Transit", "hpm.status.bridge-pending"),
    @SerialName("dest_observed_unfinalized") DEST_OBSERVED_UNFINALIZED(2, "Awaiting Finality", "hpm.status.bridge-attested"),
    @SerialName("settled_reserved") SETTLED_RESERVED(3, "Settled Reserved", "hpm.status.bridge-finalized"),
    @SerialName("wave1_resim_required") WAVE1_RESIM_REQUIRED(3, "Re-Simulate Wave 1", "hpm.status.awaiting-approval"),
    @SerialName("wave1_approved") WAVE1_APPROVED(3, "Wave 1 Approved", "hpm.status.succeeded"),
    @SerialName("completed") COMPLETED(4, "Final Sealed", "hpm.status.final-sealed"),
    @SerialName("recoverable_custody_hold") RECOVERABLE_CUSTODY_HOLD(3, "Custody Hold", "hpm.status.caution"),
}

@Immutable
@Serializable
data class BridgeSaga(
    val sagaId: String,
    val sagaIdShort: String,
    val routeLabel: String,
    val bridgeProtocol: String,
    val executionMode: String,
    val phase: SagaPhase,
    val srcChainId: Long = 1L,
    val dstChainId: Long = 8453L,
    val confirmationsCurrent: Int,
    val confirmationsTarget: Int,
    val confirmationsChain: String,
    val startedAtUnixMs: Long = TestHarnessConfig.DEFAULT_FIXTURE_CLOCK_MS - 18_000L,
    val etaSeconds: Long,
    val expectedDeliveredDisplay: String,
    val actualDeliveredDisplay: String? = null,
    val actualDeliveredAmountRaw: String? = null,
    val wave1ResimVerified: Boolean = false,
    val wave1ApprovalDigest: String? = null,
    val reorgCount: Int = 0,
    val reorgNotice: String? = null,
    val statusNote: String? = null,
    val destBlockHashShort: String? = null,
    val destBlockHashFull: String? = null,
    @SerialName("op_stack_phase") val opStackPhase: OpStackWithdrawalPhase? = null,
    val opStackProvenAtUnixMs: Long? = null,
    val opStackInitiateTxHash: String? = null,
    val opStackProveTxHash: String? = null,
    val opStackFinalizeTxHash: String? = null,
    val challengeWindowLabel: String? = null,
) {
    fun horizon(nowUnixMs: Long): LiveActivityHorizon =
        SagaHorizonClassifier.classify(startedAtUnixMs, nowUnixMs, etaSeconds)
}

@Immutable
@Serializable
data class SagaSlice(
    @SerialName("in_transit_usdc_display") val inTransitUsdcDisplay: String = "0.00 USDC",
    @SerialName("awaiting_wave1_usdc_display") val awaitingWave1UsdcDisplay: String = "0.00 USDC",
    val selectedSagaId: String? = null,
    val activeSagas: List<BridgeSaga>,
    val completedSagas: List<BridgeSaga>,
)

// --- Slice 9: SigningHandoffSlice (Zero-Custody, Multi-Sig CollectingSignatures & WalletVerificationView) ---

/**
 * Exact wallet-visible verification fields rendered inside `"What your wallet will show"`,
 * aligned 1:1 with `hpm_app_core::signing_journal::WalletVerificationView`.
 *
 * External wallets NEVER compute HPM's internal BLAKE3 `approval_digest` (labeled `"Plan ID"`).
 */
@OptIn(ExperimentalSerializationApi::class)
@Immutable
@Serializable
@JsonClassDiscriminator("wallet_kind")
sealed interface WalletVerificationView {
    @Immutable
    @Serializable
    @SerialName("safe")
    data class Safe(
        @SerialName("safe_tx_hash") val safeTxHash: String,
        @SerialName("to_short") val toShort: String,
        val nonce: Long,
        @SerialName("operation_label") val operationLabel: String,
    ) : WalletVerificationView

    @Immutable
    @Serializable
    @SerialName("eoa")
    data class Eoa(
        @SerialName("to_short") val toShort: String,
        val nonce: Long,
        @SerialName("value_display") val valueDisplay: String,
        @SerialName("method_label") val methodLabel: String,
    ) : WalletVerificationView

    @Immutable
    @Serializable
    @SerialName("eip712")
    data class Eip712(
        @SerialName("domain_hash") val domainHash: String,
        @SerialName("message_hash") val messageHash: String,
    ) : WalletVerificationView

    @Immutable
    @Serializable
    @SerialName("passkey")
    data class Passkey(
        @SerialName("rp_id") val rpId: String,
        @SerialName("challenge_short") val challengeShort: String,
    ) : WalletVerificationView
}

/** Shareable zero-custody Safe co-signer brief aligned 1:1 with `hpm_app_core::signing_journal::CoSignerBrief`. */
@Immutable
@Serializable
data class CoSignerBrief(
    @SerialName("safe_url") val safeUrl: String,
    @SerialName("plain_summary") val plainSummary: String,
    @SerialName("safe_tx_hash") val safeTxHash: String,
    @SerialName("domain_hash") val domainHash: String,
    @SerialName("message_hash") val messageHash: String,
    @SerialName("fixed_nonce") val fixedNonce: Long,
    @SerialName("shelf_life_unix_ms") val shelfLifeUnixMs: Long,
) {
    fun toShareableText(): String = buildString {
        appendLine("Glacier Co-Signer Brief (zero custody)")
        appendLine(plainSummary)
        appendLine("Safe nonce: #$fixedNonce")
        appendLine("safeTxHash: $safeTxHash")
        appendLine("domainHash: $domainHash")
        appendLine("messageHash: $messageHash")
        append("Safe link: $safeUrl")
    }
}

/** Visual chip summarizing one collected Safe owner signature (`hpm_app_core::signing_journal::SignerSignatureChip`). */
@Immutable
@Serializable
data class SignerSignatureChip(
    val label: String,
    @SerialName("signer_short") val signerShort: String,
    @SerialName("signed_at_unix_ms") val signedAtUnixMs: Long,
)

@Serializable
enum class ExternalWalletKind(
    val displayName: String,
    val packageName: String,
    val deepLinkScheme: String,
    val supportsWalletConnect: Boolean = true,
) {
    SAFE_MOBILE("Safe{Mobile}", "io.gnosis.safe", "safe"),
    RABBY("Rabby Mobile", "com.debank.rabbymobile", "rabby"),
    METAMASK("MetaMask", "io.metamask", "metamask"),
    RAINBOW("Rainbow", "me.rainbow", "rainbow"),
    COINBASE_WALLET("Coinbase Wallet", "org.toshi", "cbwallet"),
    LEDGER_LIVE("Ledger Live", "com.ledger.live", "ledgerlive"),
    KEYSTONE_ERC4527("Keystone (ERC-4527 QR)", "", "ur", supportsWalletConnect = false),
}

@Serializable
enum class SigningTransportKind(val label: String) {
    @SerialName("wallet_intent") WALLET_INTENT("Android Intent Deep Link"),
    @SerialName("wallet_connect_v2") WALLET_CONNECT_V2("WalletConnect v2 Mailbox"),
    @SerialName("erc4527_qr") ERC4527_AIRGAP_QR("ERC-4527 Air-Gap QR"),
    @SerialName("passkey_safe_cosigner") PASSKEY_SAFE_COSIGNER("Android StrongBox P-256 Safe Co-Signer"),
    @SerialName("hpm_link_v1") HPM_LINK_V1("HPM-LINK/1 Desktop Handoff"),
}

/**
 * External signing intent states aligned 1:1 with `hpm_app_core::signing_journal::SigningIntentStatus`,
 * including multi-sig `CollectingSignatures` and plain-English ambiguous states.
 */
@Serializable
enum class SigningIntentStatus(val label: String, val plainEnglishLabel: String) {
    @SerialName("prepared") PREPARED("Prepared", "Prepared locally, not sent yet"),
    @SerialName("handed_off") HANDED_OFF_TO_EXTERNAL_WALLET("In External Wallet", "Waiting for your external wallet"),
    @SerialName("wallet_rejected") WALLET_REJECTED("Rejected in Wallet", "Rejected in external wallet"),
    @SerialName("reconciling_on_chain") RECONCILING_ON_CHAIN("Checking On-Chain", "Checking nonce via eRPC"),
    @SerialName("broadcast_confirmed") BROADCAST_CONFIRMED("Broadcast Confirmed", "Verified on-chain"),
    @SerialName("abandoned_safe_to_retry") ABANDONED_SAFE_TO_RETRY("Safe to Retry (Nonce Unused)", "Nonce unused \u2014 safe to retry"),
    @SerialName("nonce_consumed_mismatch") NONCE_CONSUMED_MISMATCH("Nonce Consumed", "A different transaction used this nonce"),
    @SerialName("expired") EXPIRED("Expired \u2014 Do not sign", "Expired \u2014 reject if still open in wallet"),
    @SerialName("signature_observed") SIGNATURE_OBSERVED("Signature Observed", "New co-signer signature recorded"),
    @SerialName("collecting_signatures") COLLECTING_SIGNATURES("Collecting Signatures", "Waiting for Safe co-signers"),
    @SerialName("threshold_met") THRESHOLD_MET("Threshold Met", "All required signatures collected"),
    @SerialName("shelf_life_expired") SHELF_LIFE_EXPIRED("Shelf-Life Expired", "Co-signing window ended before execution"),
    @SerialName("superseded_at_nonce") SUPERSEDED_AT_NONCE("Superseded at Nonce", "Replaced cleanly at the same nonce"),
    @SerialName("rejected_on_chain") REJECTED_ON_CHAIN("Rejected On-Chain", "On-chain rejection transaction consumed this nonce"),
    @SerialName("outcome_unknown_pending_rpc") OUTCOME_UNKNOWN_PENDING_RPC("Can't tell yet", "Can't tell yet \u2014 waiting on node"),
    @SerialName("nonce_consumed_by_external_tx") NONCE_CONSUMED_BY_EXTERNAL_TX("External Nonce Used", "A different transaction used this nonce"),
    @SerialName("broadcast_stuck_in_mempool") BROADCAST_STUCK_IN_MEMPOOL("Stuck in mempool", "Stuck in mempool"),
    ;

    fun allowsSameNonceReplacement(): Boolean = when (this) {
        COLLECTING_SIGNATURES,
        SIGNATURE_OBSERVED,
        SHELF_LIFE_EXPIRED,
        BROADCAST_STUCK_IN_MEMPOOL,
        -> true
        else -> false
    }

    /** True while this intent blocks launching a new export or dismissing the handoff sheet. */
    fun blocksNewExport(): Boolean = when (this) {
        PREPARED,
        HANDED_OFF_TO_EXTERNAL_WALLET,
        WALLET_REJECTED,
        RECONCILING_ON_CHAIN,
        SIGNATURE_OBSERVED,
        COLLECTING_SIGNATURES,
        THRESHOLD_MET,
        OUTCOME_UNKNOWN_PENDING_RPC,
        BROADCAST_STUCK_IN_MEMPOOL,
        -> true
        else -> false
    }
}

/**
 * Durable crash-safe unsigned intent record (`NAT-004` zero double-broadcast).
 * Strictly zero private keys, mnemonics, or secrets (`INV-CLI-06`).
 */
@Immutable
@Serializable
data class SigningIntent(
    val intentId: String,
    val runId: String = "",
    val executionId: String,
    val approvalDigestHex: String,
    val digestFingerprint6: String,
    val chainId: Long,
    val chainLabel: String,
    val holderFull: String = "",
    val submitterShort: String,
    val submitterFull: String = "",
    val nonce: Long,
    val safeTxHashShort: String? = null,
    val safeTxHashFull: String? = null,
    val expectedCalldataKeccak: String,
    val maxFeeCeilingWei: String = "0",
    val gasCeiling: Long = 0L,
    val exportedAtBlock: Long,
    val createdAtUnixMs: Long = 0L,
    val updatedAtUnixMs: Long = 0L,
    val expiresAtUnixMs: Long,
    val wallet: ExternalWalletKind,
    val transport: SigningTransportKind,
    val wcUri: String? = null,
    val erc4527UrPayload: String? = null,
    val status: SigningIntentStatus,
    val signedCount: Int = 0,
    val signatureThreshold: Int = 1,
    val shelfLifeUnixMs: Long? = null,
    val isMempoolStillSafe: Boolean = true,
    val observedTxHash: String? = null,
    val note: String? = null,
) {
    val isMultiSigCollecting: Boolean
        get() = status == SigningIntentStatus.COLLECTING_SIGNATURES ||
            status == SigningIntentStatus.SIGNATURE_OBSERVED ||
            status == SigningIntentStatus.THRESHOLD_MET
}

/** On-chain RPC observation fed into [SigningReconciler.reconcileNonceObservation]. */
@Immutable
@Serializable
data class NonceObservation(
    val pendingNonceOnChain: Long,
    val matchingTxHashFound: String? = null,
    val observedCalldataKeccak: String? = null,
    val conflictingTxHashAtNonce: String? = null,
    val safeExecutionSuccessTxHash: String? = null,
    val nowUnixMs: Long,
    val walletExplicitlyRejected: Boolean = false,
    val rpcUnavailablePending: Boolean = false,
    val stuckInMempool: Boolean = false,
    val stuckStillSafe: Boolean = true,
    val multisigSignedCount: Int? = null,
    val multisigThreshold: Int? = null,
    val multisigShelfLifeUnixMs: Long? = null,
    val supersededAtNonceTxHash: String? = null,
    val rejectedOnChainTxHash: String? = null,
)

/**
 * Deterministic `NAT-004` zero double-broadcast reconciler.
 * Handles multi-sig `CollectingSignatures` and plain-English ambiguous signing outcomes.
 */
object SigningReconciler {
    fun canSafelyRetry(intent: SigningIntent): Boolean =
        intent.status == SigningIntentStatus.ABANDONED_SAFE_TO_RETRY

    fun canReplaceAtSameNonce(intent: SigningIntent): Boolean =
        intent.status.allowsSameNonceReplacement()

    fun reconcileNonceObservation(
        intent: SigningIntent,
        observation: NonceObservation,
    ): SigningIntent {
        // 0. RPC cannot answer definitively yet -> honest "Can't tell yet" without allowing retry!
        if (observation.rpcUnavailablePending) {
            return intent.copy(
                status = SigningIntentStatus.OUTCOME_UNKNOWN_PENDING_RPC,
                note = "Can't tell yet \u2014 waiting on node to answer for nonce #${intent.nonce}. Retry stays locked.",
            )
        }

        // 1. Safe ExecutionSuccess log or identical-byte tx already mined/broadcast -> attach, NEVER re-broadcast!
        val matchedHash = observation.safeExecutionSuccessTxHash ?: observation.matchingTxHashFound
        if (!matchedHash.isNullOrBlank()) {
            return intent.copy(
                status = SigningIntentStatus.BROADCAST_CONFIRMED,
                observedTxHash = matchedHash,
                note = "Verified matching on-chain transaction $matchedHash. Zero re-broadcast.",
            )
        }

        // 2. Superseded cleanly or explicitly rejected on-chain at the same nonce
        if (!observation.supersededAtNonceTxHash.isNullOrBlank()) {
            return intent.copy(
                status = SigningIntentStatus.SUPERSEDED_AT_NONCE,
                observedTxHash = observation.supersededAtNonceTxHash,
                note = "Replaced cleanly at nonce #${intent.nonce} by ${observation.supersededAtNonceTxHash}.",
            )
        }
        if (!observation.rejectedOnChainTxHash.isNullOrBlank()) {
            return intent.copy(
                status = SigningIntentStatus.REJECTED_ON_CHAIN,
                observedTxHash = observation.rejectedOnChainTxHash,
                note = "On-chain rejection transaction consumed nonce #${intent.nonce}.",
            )
        }

        // 3. Broadcast observed in mempool but not yet included
        if (observation.stuckInMempool) {
            val safetyNote = if (observation.stuckStillSafe) {
                "Still inside safety bounds \u2014 you may replace at nonce #${intent.nonce} with a higher fee."
            } else {
                "Deadline or market bounds drifted \u2014 cancel or replace at nonce #${intent.nonce}."
            }
            return intent.copy(
                status = SigningIntentStatus.BROADCAST_STUCK_IN_MEMPOOL,
                isMempoolStillSafe = observation.stuckStillSafe,
                note = "Stuck in mempool at nonce #${intent.nonce}. $safetyNote",
            )
        }

        // 4. Nonce consumed by a DIFFERENT transaction -> abort fail-closed and require re-plan.
        if (!observation.conflictingTxHashAtNonce.isNullOrBlank() || observation.pendingNonceOnChain > intent.nonce) {
            return intent.copy(
                status = SigningIntentStatus.NONCE_CONSUMED_MISMATCH,
                observedTxHash = observation.conflictingTxHashAtNonce,
                note = "A different transaction used nonce #${intent.nonce}. Abort and re-plan.",
            )
        }

        // 5. Safe multi-sig below or at threshold (`k of n`)
        val k = observation.multisigSignedCount
        val n = observation.multisigThreshold
        if (k != null && n != null && n > 1) {
            val shelfLife = observation.multisigShelfLifeUnixMs ?: (intent.shelfLifeUnixMs ?: (observation.nowUnixMs + 86_400_000L))
            return when {
                k >= n -> intent.copy(
                    status = SigningIntentStatus.THRESHOLD_MET,
                    signedCount = k,
                    signatureThreshold = n,
                    shelfLifeUnixMs = shelfLife,
                    note = "$k of $n Safe co-signers signed. Ready to execute externally.",
                )
                observation.nowUnixMs >= shelfLife -> intent.copy(
                    status = SigningIntentStatus.SHELF_LIFE_EXPIRED,
                    signedCount = k,
                    signatureThreshold = n,
                    shelfLifeUnixMs = shelfLife,
                    note = "Co-signing shelf life elapsed at $k of $n. Replace at nonce #${intent.nonce} with a fresh plan.",
                )
                else -> intent.copy(
                    status = SigningIntentStatus.COLLECTING_SIGNATURES,
                    signedCount = k,
                    signatureThreshold = n,
                    shelfLifeUnixMs = shelfLife,
                    note = "$k of $n Safe signatures collected. Share co-signer brief or replace at nonce #${intent.nonce}.",
                )
            }
        }

        // 6. Certificate TTL elapsed while nonce stayed unused -> fail-closed Expired.
        if (observation.nowUnixMs >= intent.expiresAtUnixMs) {
            return intent.copy(
                status = SigningIntentStatus.EXPIRED,
                note = "Expired \u2014 Do not sign. Nonce #${intent.nonce} remains unused (reject any open wallet prompt).",
            )
        }

        // 7. Nonce verified strictly unused AND within validity window -> safe to retry cleanly.
        val reason = if (observation.walletExplicitlyRejected) {
            "Rejected in ${intent.wallet.displayName} (nonce #${intent.nonce} unused). Re-price within fee ceiling or retry."
        } else {
            "Verified nonce #${intent.nonce} unused via eRPC. Safe to retry or cancel."
        }
        return intent.copy(
            status = SigningIntentStatus.ABANDONED_SAFE_TO_RETRY,
            note = reason,
        )
    }
}

@Immutable
@Serializable
data class SigningHandoffSlice(
    val activeIntent: SigningIntent? = null,
    val journalHistory: List<SigningIntent> = emptyList(),
    val lastReconciliationMessage: String? = null,
    val selectedWallet: ExternalWalletKind = ExternalWalletKind.SAFE_MOBILE,
    val selectedTransport: SigningTransportKind = SigningTransportKind.WALLET_INTENT,
    @SerialName("plan_id") val planId: String = "",
    @SerialName("approval_digest") val approvalDigest: String? = null,
    @SerialName("wallet_verification") val walletVerification: WalletVerificationView? = null,
    @SerialName("co_signer_brief") val coSignerBrief: CoSignerBrief? = null,
    @SerialName("signer_chips") val signerChips: List<SignerSignatureChip> = emptyList(),
    @SerialName("can_retry") val canRetry: Boolean = true,
    @SerialName("can_replace") val canReplace: Boolean = false,
    @SerialName("can_dismiss") val canDismiss: Boolean = true,
    @SerialName("retry_block_reason") val retryBlockReason: String? = null,
    @SerialName("journal_committed") val journalCommitted: Boolean = false,
    @SerialName("pending_recovery_count") val pendingRecoveryCount: Int = 0,
    val sheetVisible: Boolean = false,
)

// --- Slice 10: ShellSlice & HPM-LINK/1 ---

@Serializable
enum class HpmLinkStatus(val label: String) {
    @SerialName("unpaired") UNPAIRED("Unpaired"),
    @SerialName("discovering") DISCOVERING("Scanning LAN (_hpm-link._tcp)"),
    @SerialName("awaiting_sas") AWAITING_SAS("Verify 6-char SAS"),
    @SerialName("paired_lan") PAIRED_LAN("Paired via Local LAN"),
    @SerialName("paired_relay") PAIRED_RELAY("Paired via Self-Hosted Relay"),
    @SerialName("tamper_rejected") TAMPER_REJECTED("Rejected (E8100)"),
}

@Immutable
@Serializable
data class HpmLinkSession(
    val sessionId: String,
    val peerDeviceName: String,
    val peerPlatform: String,
    val transportLabel: String,
    val serviceHost: String,
    val servicePort: Int,
    val sasCode6: String,
    val sasVerified: Boolean,
    val status: HpmLinkStatus,
    val activeEnvelopeDigest6: String? = null,
    val lastErrorCode: String? = null,
)

@Immutable
@Serializable
data class SnapshotPinInfo(
    val chainLabel: String,
    val blockNumber: Long,
    val blockHashShort: String,
    val ageSeconds: Long,
    val isRefreshing: Boolean = false,
)

@Immutable
@Serializable
data class ShellSlice(
    val activeRoute: AppRoute = AppRoute.REVIEW,
    @SerialName("onboarding_stage") val onboardingStage: OnboardingStage = OnboardingStage.WELCOME,
    @SerialName("operating_mode") val operatingMode: OperatingMode = OperatingMode.OFFLINE_UNCONFIGURED,
    @SerialName("api_base_url") val apiBaseUrl: String? = null,
    val watchOnlyAddress: String? = null,
    val connectivity: ConnectivityState = ConnectivityState.OFFLINE_503,
    val snapshotPin: SnapshotPinInfo,
    val privacyMode: PrivacyMode = PrivacyMode.VISIBLE,
    val themeMode: ThemePreference = ThemePreference.SYSTEM,
    val contrastMode: ContrastPreference = ContrastPreference.STANDARD,
    val cvdMode: CvdPreference = CvdPreference.OFF,
    val localeTag: String = "en-US",
    val baseCurrency: String = "USDC",
    val dynamicTypeOverride: String = "default",
    val fixtureMode: Boolean = false,
    val disableMotion: Boolean = false,
    val frozenMotionPhase: Float? = null,
    val nowUnixMs: Long,
    @SerialName("clock_anchor_server_ms") val clockAnchorServerMs: Long? = null,
    @SerialName("clock_anchor_monotonic_ms") val clockAnchorMonotonicMs: Long? = null,
    @SerialName("active_glow_target") val activeGlowTarget: String? = null,
    @SerialName("last_event_id") val lastEventId: String? = null,
    @SerialName("status_banner") val statusBanner: String? = null,
    val hpmLinkSessions: List<HpmLinkSession> = emptyList(),
    val unreadSentinelCount: Int = 0,
    val activeSagaCount: Int = 0,
    val activeTier2PushCountHour: Int = 0,
    val backendEndpointLabel: String = "Not connected",
)

/** Full immutable 10-slice snapshot projected by `hpm-app-core`. */
@Immutable
@Serializable
data class ViewModelSnapshot(
    val revision: Long,
    val sliceRevs: SliceRevisions,
    val review: ReviewSlice,
    val railMap: RailMapSlice,
    val strata: StrataSlice,
    val fleet: FleetSlice,
    val history: HistorySlice,
    val score: ScoreSlice,
    val sentinel: SentinelSlice,
    val sagas: SagaSlice,
    val handoff: SigningHandoffSlice,
    val shell: ShellSlice,
)

// --- Live Async Payload DTOs (aligned 1:1 with `crates/hpm-app-core/src/engine.rs`) ---

@Serializable
data class SimulationCertificateInput(
    @SerialName("execution_id") val executionId: String,
    @SerialName("approval_digest") val approvalDigest: String,
    @SerialName("expires_at_unix_ms") val expiresAtUnixMs: Long,
    @SerialName("chain_id") val chainId: Long,
    @SerialName("block_number") val blockNumber: Long,
    @SerialName("block_hash") val blockHash: String,
    @SerialName("block_observed_at_unix_ms") val blockObservedAtUnixMs: Long,
    @SerialName("guard_verified") val guardVerified: Boolean,
    @SerialName("source_blake3_hex") val sourceBlake3Hex: String? = null,
    @SerialName("unsigned_execution") val unsignedExecution: VerifiedUnsignedExecution? = null,
)

@Serializable
data class SimulationResultInput(
    @SerialName("request_seq") val requestSeq: Long,
    val certificate: SimulationCertificateInput? = null,
    @SerialName("guard_checks") val guardChecks: List<GuardCheckRecord> = emptyList(),
    @SerialName("hazards") val hazards: List<HazardDetails> = emptyList(),
    @SerialName("firn_mark_raw") val firnMarkRaw: Long,
    @SerialName("ice_realizable_raw") val iceRealizableRaw: Long,
    @SerialName("joint_realizable_raw") val jointRealizableRaw: Long? = null,
    @SerialName("gap_bps") val gapBps: Int,
    @SerialName("gas_cost_raw") val gasCostRaw: Long = 0L,
    @SerialName("protocol_exit_fees_raw") val protocolExitFeesRaw: Long = 0L,
    @SerialName("slippage_raw") val slippageRaw: Long = 0L,
    @SerialName("unexplained_leak_raw") val unexplainedLeakRaw: Long = 0L,
)

@Serializable
data class HistoryPointInput(
    @SerialName("timestamp_unix_ms") val timestampUnixMs: Long,
    @SerialName("date_label") val dateLabel: String,
    @SerialName("mark_raw") val markRaw: Long? = null,
    @SerialName("realizable_raw") val realizableRaw: Long? = null,
    @SerialName("exit_gap_bps") val exitGapBps: Int? = null,
)

@Serializable
data class HistoryQueryResultInput(
    @SerialName("request_seq") val requestSeq: Long,
    val address: String,
    @SerialName("window_days") val windowDays: Int = 90,
    @SerialName("twr_bps") val twrBps: Long = 0L,
    @SerialName("mwr_bps") val mwrBps: Long = 0L,
    @SerialName("snapshot_pin_label") val snapshotPinLabel: String = "",
    val points: List<HistoryPointInput> = emptyList(),
)

@Serializable
data class LiveFleetRowInput(
    val id: String,
    val label: String,
    val protocol: String,
    val chain: String,
    @SerialName("firn_mark_raw") val firnMarkRaw: Long,
    @SerialName("ice_realizable_raw") val iceRealizableRaw: Long,
    @SerialName("delta_24h_raw") val delta24hRaw: Long = 0L,
    @SerialName("exit_gap_bps") val exitGapBps: Int = 0,
    @SerialName("health_factor_bps") val healthFactorBps: Int? = null,
    @SerialName("needs_attention") val needsAttention: Boolean = false,
    @SerialName("attention_reason") val attentionReason: String? = null,
    val tone: String = "lagoon",
)

@Serializable
data class LiveSnapshotInput(
    @SerialName("server_now_unix_ms") val serverNowUnixMs: Long,
    @SerialName("chain_id") val chainId: Long,
    @SerialName("chain_label") val chainLabel: String,
    @SerialName("block_number") val blockNumber: Long,
    @SerialName("block_hash") val blockHash: String,
    @SerialName("fleet_rows") val fleetRows: List<LiveFleetRowInput> = emptyList(),
)

@Serializable
data class Wave1ResimReceiptInput(
    @SerialName("dst_block_number") val dstBlockNumber: Long,
    @SerialName("dst_block_hash") val dstBlockHash: String,
    @SerialName("simulated_input_amount_raw") val simulatedInputAmountRaw: Long,
    @SerialName("execution_id") val executionId: String,
    @SerialName("approval_digest") val approvalDigest: String,
    @SerialName("market_drift_bps") val marketDriftBps: Long = 0L,
    @SerialName("expires_at_unix_ms") val expiresAtUnixMs: Long,
)

// --- Commands & Effects ---

@OptIn(ExperimentalSerializationApi::class)
@Serializable
@JsonClassDiscriminator("cmd")
sealed interface AppCommand {
    @Serializable @SerialName("navigate")
    data class Navigate(val route: AppRoute) : AppCommand

    @Serializable @SerialName("set_onboarding_stage")
    data class SetOnboardingStage(val stage: OnboardingStage) : AppCommand

    @Serializable @SerialName("connect_live_backend")
    data class ConnectLiveBackend(@SerialName("api_base_url") val apiBaseUrl: String) : AppCommand

    @Serializable @SerialName("disconnect_backend")
    data class DisconnectBackend(val reason: String) : AppCommand

    @Serializable @SerialName("enter_demo_mode")
    data object EnterDemoMode : AppCommand

    @Serializable @SerialName("exit_demo_mode")
    data object ExitDemoMode : AppCommand

    @Serializable @SerialName("hydrate_live_snapshot")
    data class HydrateLiveSnapshot(val payload: LiveSnapshotInput) : AppCommand

    @Serializable @SerialName("set_watch_only_address")
    data class SetWatchOnlyAddress(val address: String) : AppCommand

    @Serializable @SerialName("set_theme")
    data class SetTheme(val theme: ThemePreference) : AppCommand

    @Serializable @SerialName("set_contrast")
    data class SetContrast(val contrast: ContrastPreference) : AppCommand

    @Serializable @SerialName("set_cvd")
    data class SetCvd(val cvd: CvdPreference) : AppCommand

    @Serializable @SerialName("toggle_privacy_mode")
    data object TogglePrivacy : AppCommand

    @Serializable @SerialName("set_locale")
    data class SetLocale(@SerialName("locale") val localeTag: String) : AppCommand

    @Serializable @SerialName("set_connectivity")
    data class SetConnectivity(val connectivity: ConnectivityState) : AppCommand

    @Serializable @SerialName("clear_status_banner")
    data object ClearStatusBanner : AppCommand

    @Serializable @SerialName("tick")
    data class Tick(@SerialName("now_unix_ms") val nowUnixMs: Long) : AppCommand

    @Serializable @SerialName("sync_clock")
    data class SyncClock(
        @SerialName("server_now_unix_ms") val serverNowUnixMs: Long,
        @SerialName("monotonic_elapsed_ms") val monotonicElapsedMs: Long,
    ) : AppCommand

    @Serializable @SerialName("refresh_snapshot")
    data object RefreshSnapshot : AppCommand

    @Serializable @SerialName("request_simulation")
    data object SimulateReview : AppCommand

    @Serializable @SerialName("simulation_completed")
    data class SimulationCompleted(val payload: SimulationResultInput) : AppCommand

    @Serializable @SerialName("simulation_failed")
    data class SimulationFailed(
        @SerialName("request_seq") val requestSeq: Long,
        val detail: String,
    ) : AppCommand

    @Serializable @SerialName("toggle_hazard_preview")
    data object ToggleHazardPreview : AppCommand

    @Serializable @SerialName("update_digest_input")
    data class UpdateDigestInput(val typedHex: String) : AppCommand

    @Serializable @SerialName("select_rail_node")
    data class SelectRailStep(val stepId: String) : AppCommand

    @Serializable @SerialName("toggle_strata_node")
    data class ToggleStrataNode(val positionId: String) : AppCommand

    @Serializable @SerialName("select_strata_node")
    data class SelectStrataNode(val positionId: String?) : AppCommand

    @Serializable @SerialName("update_fleet_filter")
    data class UpdateFleetFilter(
        val query: String? = null,
        val chain: String? = null,
        val sortKey: FleetSortKey? = null,
    ) : AppCommand

    @Serializable @SerialName("toggle_fleet_pin")
    data class ToggleFleetPin(val positionId: String) : AppCommand

    @Serializable @SerialName("select_history_point")
    data class SelectHistoryPoint(val index: Int) : AppCommand

    @Serializable @SerialName("query_history_address")
    data class QueryHistoryAddress(val address: String, val windowDays: Int = 90) : AppCommand

    @Serializable @SerialName("history_query_completed")
    data class HistoryQueryCompleted(val payload: HistoryQueryResultInput) : AppCommand

    @Serializable @SerialName("history_query_failed")
    data class HistoryQueryFailed(
        @SerialName("request_seq") val requestSeq: Long,
        val detail: String,
    ) : AppCommand

    @Serializable @SerialName("edit_hcl_buffer")
    data class EditHclBuffer(
        val buffer: String,
        @SerialName("cursor_utf16") val cursorUtf16: Int = 0,
    ) : AppCommand

    @Serializable @SerialName("focus_score_line")
    data class FocusScoreLine(val line: Int) : AppCommand

    @Serializable @SerialName("prepare_sentinel_exit")
    data class PrepareSentinelExit(@SerialName("event_id") val eventId: String) : AppCommand

    @Serializable @SerialName("acknowledge_sentinel_alert")
    data class AcknowledgeSentinelAlert(val alertId: String) : AppCommand

    @Serializable @SerialName("resolve_sentinel_alert")
    data class ResolveSentinelAlert(
        @SerialName("event_id") val eventId: String,
        @SerialName("resolution_tx_hash") val resolutionTxHash: String? = null,
        val note: String = "Resolved by operator verification",
    ) : AppCommand

    @Serializable @SerialName("silence_sentinel_alert")
    data class SilenceSentinelAlert(val alertId: String, val durationMinutes: Int = 60) : AppCommand

    @Serializable @SerialName("pause_automation_policy")
    data class PauseSentinelPolicy(
        val policyId: String,
        @SerialName("position_id") val positionId: String = "",
    ) : AppCommand

    @Serializable @SerialName("policy_pause_confirmed")
    data class PolicyPauseConfirmed(
        @SerialName("policy_id") val policyId: String,
        @SerialName("position_id") val positionId: String? = null,
        @SerialName("paused_until_unix_ms") val pausedUntilUnixMs: Long,
    ) : AppCommand

    @Serializable @SerialName("policy_pause_failed")
    data class PolicyPauseFailed(
        @SerialName("policy_id") val policyId: String,
        @SerialName("position_id") val positionId: String? = null,
        val reason: String,
    ) : AppCommand

    @Serializable @SerialName("record_heartbeat")
    data class RecordHeartbeat(@SerialName("observed_at_unix_ms") val observedAtUnixMs: Long) : AppCommand

    @Serializable @SerialName("toggle_wake_on_handled_guardian")
    data object ToggleWakeOnHandledGuardian : AppCommand

    @Serializable @SerialName("simulate_heartbeat_silence")
    data class SimulateHeartbeatSilence(val silenceSeconds: Long) : AppCommand

    @Serializable @SerialName("advance_saga_demo")
    data class AdvanceSagaDemo(val sagaId: String) : AppCommand

    @Serializable @SerialName("simulate_saga_reorg")
    data class SimulateSagaReorg(val sagaId: String) : AppCommand

    @Serializable @SerialName("resimulate_saga_wave1")
    data class ResimulateSagaWave1(val sagaId: String) : AppCommand

    @Serializable @SerialName("prepare_saga_wave1_review")
    data class PrepareSagaWave1Review(@SerialName("saga_id") val sagaId: String) : AppCommand

    @Serializable @SerialName("saga_record_wave1_resim")
    data class SagaRecordWave1Resim(
        @SerialName("saga_id") val sagaId: String,
        val receipt: Wave1ResimReceiptInput,
    ) : AppCommand

    @Serializable @SerialName("saga_approve_wave1")
    data class SagaApproveWave1(
        @SerialName("saga_id") val sagaId: String,
        @SerialName("approval_digest") val approvalDigest: String,
    ) : AppCommand

    @Serializable @SerialName("select_saga")
    data class SelectSaga(@SerialName("saga_id") val sagaId: String?) : AppCommand

    @Serializable @SerialName("transition_op_stack_phase")
    data class TransitionOpStackPhase(
        val sagaId: String,
        val nextPhase: OpStackWithdrawalPhase,
        val txHash: String? = null,
        val evidenceBlock: Long? = null,
    ) : AppCommand

    @Serializable @SerialName("set_signing_sheet_visibility")
    data class SetSigningSheetVisibility(val open: Boolean) : AppCommand

    @Serializable @SerialName("select_signing_wallet")
    data class SelectSigningWallet(
        val wallet: ExternalWalletKind,
        val transport: SigningTransportKind,
    ) : AppCommand

    @Serializable @SerialName("initiate_signing_handoff")
    data class InitiateSigningHandoff(
        val wallet: ExternalWalletKind,
        val transport: SigningTransportKind,
    ) : AppCommand

    @Serializable @SerialName("signing_intent_persisted")
    data class SigningIntentPersisted(@SerialName("intent_id") val intentId: String) : AppCommand

    @Serializable @SerialName("signing_intent_persist_failed")
    data class SigningIntentPersistFailed(
        @SerialName("intent_id") val intentId: String,
        val detail: String,
    ) : AppCommand

    @Serializable @SerialName("wallet_launch_failed")
    data class WalletLaunchFailed(
        @SerialName("intent_id") val intentId: String,
        val reason: String,
    ) : AppCommand

    @Serializable @SerialName("restore_pending_intents")
    data class RestorePendingIntents(val intents: List<SigningIntent>) : AppCommand

    @Serializable @SerialName("request_signing_reconciliation")
    data class RequestSigningReconciliation(@SerialName("intent_id") val intentId: String) : AppCommand

    @Serializable @SerialName("wallet_return_callback")
    data class WalletReturnCallback(
        val intentId: String,
        val rejected: Boolean = false,
        val returnedTxHash: String? = null,
    ) : AppCommand

    @Serializable @SerialName("reconcile_signing_intent")
    data class ReconcileSigningIntent(
        val intentId: String,
        val observation: NonceObservation,
    ) : AppCommand

    @Serializable @SerialName("record_multisig_progress")
    data class RecordMultisigProgress(
        val intentId: String,
        val signedCount: Int,
        val threshold: Int,
        val signerLabel: String = "Co-signer",
        val signerShort: String = "0x2222\u20264444",
    ) : AppCommand

    @Serializable @SerialName("replace_at_same_nonce")
    data class ReplaceAtSameNonce(
        val intentId: String,
        val reason: String = "Operator requested replacement at same nonce",
    ) : AppCommand

    @Serializable @SerialName("clear_signing_intent")
    data object ClearSigningIntent : AppCommand

    @Serializable @SerialName("register_hpm_link_peer")
    data class RegisterHpmLinkPeer(
        val peerName: String,
        val platform: String,
        val host: String,
        val port: Int,
        val sasCode6: String,
        val qrJson: String? = null,
        val responderDeviceId: String = "",
        val responderLabel: String = "Android",
        val responderPlatform: String = "android",
        val responderPkHex: String = "",
    ) : AppCommand

    @Serializable @SerialName("confirm_hpm_link_sas")
    data class ConfirmHpmLinkSas(val sessionId: String) : AppCommand

    @Serializable @SerialName("reject_hpm_link_tamper")
    data class RejectHpmLinkTamper(val sessionId: String, val errorCode: String) : AppCommand
}

@OptIn(ExperimentalSerializationApi::class)
@Serializable
@JsonClassDiscriminator("effect")
sealed interface AppEffect {
    @Serializable @SerialName("persist_signing_intent")
    data class PersistSigningIntent(val intent: SigningIntent) : AppEffect

    @Serializable @SerialName("launch_external_wallet")
    data class LaunchExternalWallet(
        val intent: SigningIntent,
        val deepLinkUri: String,
    ) : AppEffect

    @Serializable @SerialName("reconcile_nonce_on_chain")
    data class ReconcileNonceOnChain(
        val intentId: String,
        val chainId: Long,
        val submitter: String,
        val nonce: Long,
        val safeTxHash: String? = null,
    ) : AppEffect

    @Serializable @SerialName("cancel_request")
    data class CancelRequest(val requestSeq: Long) : AppEffect

    @Serializable @SerialName("simulate_strategy")
    data class SimulateStrategy(
        val requestSeq: Long,
        val filePath: String,
        val sourceBlake3Hex: String,
        val hclSource: String = "",
    ) : AppEffect

    @Serializable @SerialName("simulate_sentinel_exit")
    data class SimulateSentinelExit(
        val requestSeq: Long,
        val eventId: String,
        val policyId: String,
        val chainId: Long,
    ) : AppEffect

    @Serializable @SerialName("refresh_portfolio_snapshot")
    data class RefreshPortfolioSnapshot(val requestSeq: Long) : AppEffect

    @Serializable @SerialName("request_same_nonce_replacement")
    data class RequestSameNonceReplacement(
        val intentId: String,
        val chainId: Long,
        val submitter: String,
        val nonce: Long,
        val reason: String,
    ) : AppEffect

    @Serializable @SerialName("fetch_history_analytics")
    data class FetchHistoryAnalytics(
        val requestSeq: Long,
        val address: String,
        val windowDays: Int,
    ) : AppEffect

    @Serializable @SerialName("resync_sse_stream")
    data class ResyncSseStream(val lastEventId: String? = null) : AppEffect

    @Serializable @SerialName("request_wave1_resimulation")
    data class RequestWave1Resimulation(
        val sagaId: String,
        val dstChainId: Long,
        val dstBlockHash: String,
        val actualDeliveredAmountRaw: String,
    ) : AppEffect

    @Serializable @SerialName("pause_policy_remote")
    data class PausePolicyRemote(
        val policyId: String,
        val positionId: String? = null,
        val pauseTtlSecs: Long,
    ) : AppEffect

    @Serializable @SerialName("emit_companion_handoff")
    data class EmitCompanionHandoff(
        val activityType: String,
        val entityId: String,
    ) : AppEffect

    @Serializable @SerialName("display_link_pairing_qr")
    data class DisplayLinkPairingQr(val payloadJson: String) : AppEffect

    @Serializable @SerialName("send_link_handoff")
    data class SendLinkHandoff(
        val sessionId: String,
        val seq: Long,
        val intentId: String,
    ) : AppEffect

    @Serializable @SerialName("update_live_signing_chip")
    data class UpdateLiveSigningChip(
        val intent: SigningIntent,
        val remainingSeconds: Long,
        val ttlBand: TtlBand,
    ) : AppEffect

    @Serializable @SerialName("dismiss_live_signing_chip")
    data class DismissLiveSigningChip(val intentId: String) : AppEffect

    @Serializable @SerialName("update_live_saga_chip")
    data class UpdateLiveSagaChip(val saga: BridgeSaga) : AppEffect

    @Serializable @SerialName("update_live_sentinel_chip")
    data class UpdateLiveSentinelChip(val alert: SentinelAlert) : AppEffect

    @Serializable @SerialName("push_widget_snapshot")
    data object PushWidgetSnapshot : AppEffect

    @Serializable @SerialName("trigger_haptic")
    data class TriggerHaptic(val hapticName: String) : AppEffect

    @Serializable @SerialName("toast_notice")
    data class ToastNotice(val message: String) : AppEffect
}

@Serializable
data class DispatchResult(
    val revision: Long,
    val sliceRevs: SliceRevisions,
    val effects: List<AppEffect> = emptyList(),
)

/** Result of `HPM-LINK/1` envelope verification (`E8100` fail-closed on 1-byte tamper). */
@Serializable
sealed interface HpmLinkVerifyResult {
    @Serializable @SerialName("verified")
    data class Verified(
        val executionId: String,
        val approvalDigestHex: String,
        val digestFingerprint6: String,
        val payloadJson: String,
    ) : HpmLinkVerifyResult

    @Serializable @SerialName("rejected")
    data class Rejected(
        val errorCode: String,
        val reason: String,
    ) : HpmLinkVerifyResult
}
