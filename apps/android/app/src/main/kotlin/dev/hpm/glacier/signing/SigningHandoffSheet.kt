package dev.hpm.glacier.signing

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp
import dev.hpm.glacier.bridge.CoSignerBrief
import dev.hpm.glacier.bridge.EvmFormatValidator
import dev.hpm.glacier.bridge.ExternalWalletKind
import dev.hpm.glacier.bridge.ReviewSlice
import dev.hpm.glacier.bridge.SignerSignatureChip
import dev.hpm.glacier.bridge.SigningHandoffSlice
import dev.hpm.glacier.bridge.SigningIntent
import dev.hpm.glacier.bridge.SigningIntentStatus
import dev.hpm.glacier.bridge.SigningTransportKind
import dev.hpm.glacier.bridge.WalletVerificationView
import dev.hpm.glacier.design.GlacierAmountFormatter
import dev.hpm.glacier.design.GlacierPillTone
import dev.hpm.glacier.design.GlacierStatusGlyph
import dev.hpm.glacier.design.LocalGlacierColors
import dev.hpm.glacier.design.LocalGlacierSpacing
import dev.hpm.glacier.design.LocalGlacierType
import dev.hpm.glacier.design.MultiSigSignaturePips
import dev.hpm.glacier.design.StatusPill
import dev.hpm.glacier.design.TtlMeter
import dev.hpm.glacier.design.glacierMinTouchTarget
import dev.hpm.glacier.design.glacierTestTag

private val SIGNING_TRANSPORTS: List<SigningTransportKind> = listOf(
    SigningTransportKind.WALLET_INTENT,
    SigningTransportKind.WALLET_CONNECT_V2,
    SigningTransportKind.ERC4527_AIRGAP_QR,
    SigningTransportKind.PASSKEY_SAFE_COSIGNER,
)

/**
 * External-Wallet Signing Handoff Detent Sheet (`SPEC-17 §2.3`, `NAT-004`, `NAT-005`).
 *
 * Security & operational guarantees:
 * - Strictly governed by [ReviewSlice.exportAuthorization] (`canExportUnsignedJson`, `canLaunchWallet`,
 *   `canDisplayQr`) and [SigningHandoffSlice] (`canRetry`, `canReplace`, `canDismiss`, `journalCommitted`).
 * - Projects `"What your wallet will show"` and unsigned JSON export EXCLUSIVELY from
 *   [ReviewSlice.unsignedExecution] & [SigningHandoffSlice.walletVerification] (`P0-06`).
 * - Zero fabricated reconciliation buttons: single honest `"Check wallet status"` CTA dispatches
 *   `RequestSigningReconciliation` -> real on-chain eRPC query (`P0-04`).
 * - Renders real ISO/IEC 18004 [IsoQrCodeMatrix] ONLY after durable journal commit (`P0-09`).
 * - Strictly zero private keys, mnemonics, or secrets (`INV-CLI-06`).
 */
@Composable
fun SigningHandoffSheet(
    review: ReviewSlice,
    handoff: SigningHandoffSlice,
    nowUnixMs: Long,
    privacyRedacted: Boolean,
    onSelectWallet: (ExternalWalletKind, SigningTransportKind) -> Unit,
    onUpdateDigestInput: (String) -> Unit,
    onInitiateHandoff: (ExternalWalletKind, SigningTransportKind) -> Unit,
    onRequestReconciliation: (String) -> Unit,
    onReplaceAtSameNonce: (String) -> Unit,
    onShareCoSignerBrief: (CoSignerBrief) -> Unit,
    onClearIntent: () -> Unit,
    onDismiss: () -> Unit,
) {
    val nowUnixMsState = rememberUpdatedState(nowUnixMs)
    val nowUnixMsProvider = remember(nowUnixMsState) { { nowUnixMsState.value } }
    SigningHandoffSheet(
        review = review,
        handoff = handoff,
        nowUnixMsProvider = nowUnixMsProvider,
        privacyRedacted = privacyRedacted,
        onSelectWallet = onSelectWallet,
        onUpdateDigestInput = onUpdateDigestInput,
        onInitiateHandoff = onInitiateHandoff,
        onRequestReconciliation = onRequestReconciliation,
        onReplaceAtSameNonce = onReplaceAtSameNonce,
        onShareCoSignerBrief = onShareCoSignerBrief,
        onClearIntent = onClearIntent,
        onDismiss = onDismiss,
    )
}

/**
 * Provider-isolated overload of [SigningHandoffSheet] that restricts 1Hz clock reads to the
 * multi-sig [MultiSigShelfLifePips] leaf, avoiding full-sheet recomposition on every tick.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SigningHandoffSheet(
    review: ReviewSlice,
    handoff: SigningHandoffSlice,
    nowUnixMsProvider: () -> Long,
    privacyRedacted: Boolean,
    onSelectWallet: (ExternalWalletKind, SigningTransportKind) -> Unit,
    onUpdateDigestInput: (String) -> Unit,
    onInitiateHandoff: (ExternalWalletKind, SigningTransportKind) -> Unit,
    onRequestReconciliation: (String) -> Unit,
    onReplaceAtSameNonce: (String) -> Unit,
    onShareCoSignerBrief: (CoSignerBrief) -> Unit,
    onClearIntent: () -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val spacing = LocalGlacierSpacing.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val clipboard = LocalClipboardManager.current

    val auth = review.exportAuthorization
    val exec = review.unsignedExecution
    val activeIntent = handoff.activeIntent
    val verification = handoff.walletVerification ?: review.walletVerification
    val planIdDisplay = handoff.planId.ifBlank { review.planIdShort }.ifBlank { "\u2014" }
    val approvalTail6 = exec?.approvalDigest
        ?.removePrefix("0x")?.removePrefix("0X")?.lowercase()?.takeLast(6)
        ?: review.unsignedTx.digestFingerprint6
    var briefCopiedNotice by remember { mutableStateOf(false) }
    var unsignedCopiedNotice by remember { mutableStateOf(false) }

    ModalBottomSheet(
        onDismissRequest = {
            if (handoff.canDismiss) onDismiss()
        },
        sheetState = sheetState,
        containerColor = colors.surface,
        contentColor = colors.ink,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .glacierTestTag("hpm.signing.handoff-sheet", "External wallet signing handoff sheet")
                .padding(horizontal = spacing.md, vertical = spacing.xs),
            verticalArrangement = Arrangement.spacedBy(spacing.md),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "Export to wallet",
                    style = type.pageTitle,
                    color = colors.ink,
                )
                StatusPill(
                    glyph = GlacierStatusGlyph.AWAITING_APPROVAL,
                    label = "Zero custody",
                    tone = GlacierPillTone.ACTIVE,
                )
            }

            // Explicit fail-closed lock banner whenever export/signing is locked
            val lockReason = auth.lockReason
            if (!auth.canLaunchWallet && !lockReason.isNullOrBlank()) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(colors.well, RoundedCornerShape(10.dp))
                        .border(1.dp, colors.lineControl, RoundedCornerShape(10.dp))
                        .glacierTestTag("hpm.signing.lock-banner", lockReason)
                        .padding(spacing.sm),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(text = "Export locked", style = type.bodyMediumWeight, color = colors.ink)
                    Text(text = lockReason, style = type.body, color = colors.ink2)
                }
            }

            // "What your wallet will show" — strictly from VerifiedUnsignedExecution + WalletVerificationView (P0-06)
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(colors.well, RoundedCornerShape(10.dp))
                    .border(colors.controlBorderWidthDp.dp, colors.lineControl, RoundedCornerShape(10.dp))
                    .glacierTestTag("hpm.signing.wallet-preview", "What your wallet will show")
                    .padding(spacing.sm),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "What your wallet will show",
                        style = type.bodyMediumWeight,
                        color = colors.ink,
                    )
                    if (exec != null) {
                        Text(
                            text = "${review.unsignedTx.chainLabel} (${exec.chainId})",
                            style = type.axisTick,
                            color = colors.ink3,
                        )
                    }
                }
                HorizontalDivider(color = colors.lineHair)
                if (exec == null || !exec.isCompleteAndValid()) {
                    Text(
                        text = "Verified unsigned execution artifact is unavailable. Connect local hpm serve and run simulation.",
                        style = type.body,
                        color = colors.ink2,
                    )
                } else {
                    when (verification) {
                        is WalletVerificationView.Safe -> {
                            ClearSignRow("safeTxHash", EvmFormatValidator.abbreviateHex(verification.safeTxHash))
                            ClearSignRow("To", verification.toShort)
                            ClearSignRow("Fixed nonce", "#${verification.nonce}")
                            ClearSignRow("Operation", verification.operationLabel)
                        }
                        is WalletVerificationView.Eoa -> {
                            ClearSignRow("To", verification.toShort)
                            ClearSignRow("Nonce", "#${verification.nonce}")
                            ClearSignRow("Value", if (privacyRedacted) GlacierAmountFormatter.PRIVACY_MASK else verification.valueDisplay)
                            ClearSignRow("Method", verification.methodLabel)
                        }
                        is WalletVerificationView.Eip712 -> {
                            ClearSignRow("domainHash", EvmFormatValidator.abbreviateHex(verification.domainHash))
                            ClearSignRow("messageHash", EvmFormatValidator.abbreviateHex(verification.messageHash))
                        }
                        is WalletVerificationView.Passkey -> {
                            ClearSignRow("Relying party", verification.rpId)
                            ClearSignRow("Challenge", verification.challengeShort)
                        }
                        null -> {
                            ClearSignRow("To", EvmFormatValidator.abbreviateHex(exec.to))
                            ClearSignRow("Nonce", "#${exec.nonce}")
                            ClearSignRow("Value", if (privacyRedacted) GlacierAmountFormatter.PRIVACY_MASK else exec.valueDisplay)
                            ClearSignRow("Method", exec.methodLabel)
                        }
                    }
                    ClearSignRow("From (submitter)", EvmFormatValidator.abbreviateHex(exec.submitter))
                    ClearSignRow("Gas ceiling", exec.gasCeiling.toString())
                    ClearSignRow("Calldata keccak", EvmFormatValidator.abbreviateHex(exec.calldataKeccak))
                }
                HorizontalDivider(color = colors.lineHair)
                ClearSignRow("Plan ID (HPM)", planIdDisplay)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(text = "Approval digest tail", style = type.axisTick, color = colors.ink3)
                    Text(
                        text = approvalTail6.ifBlank { "\u2014" },
                        style = type.title,
                        color = colors.ink,
                        modifier = Modifier.glacierTestTag(
                            "hpm.signing.digest-fingerprint",
                            "Approval digest tail $approvalTail6",
                        ),
                    )
                }
                Text(
                    text = "External wallets display the native transaction fields above \u2014 Plan ID and Approval Digest are distinct HPM identifiers.",
                    style = type.axisTick,
                    color = colors.ink3,
                )
            }

            // Show live certificate TTL meter ONLY when a certificate countdown is active
            if (review.hasActiveTtl) {
                TtlMeter(
                    remainingSeconds = review.certificateRemainingSeconds,
                    totalSeconds = review.certificateTotalSeconds,
                    testTagId = "hpm.signing.ttl-meter",
                )
                Text(
                    text = "TTL expiry locks Glacier only \u2014 it does not void an already-open prompt in your external wallet. Reject expired prompts there.",
                    style = type.axisTick,
                    color = colors.ink3,
                )
            }

            // Active durable intent reconciliation card (zero fabricated buttons — P0-04!)
            if (activeIntent != null) {
                ActiveIntentReconciliationCard(
                    intent = activeIntent,
                    handoff = handoff,
                    coSignerBrief = handoff.coSignerBrief,
                    signerChips = handoff.signerChips,
                    briefCopied = briefCopiedNotice,
                    privacyRedacted = privacyRedacted,
                    nowUnixMsProvider = nowUnixMsProvider,
                    onRequestReconciliation = onRequestReconciliation,
                    onCopyBrief = { brief ->
                        clipboard.setText(AnnotatedString(brief.toShareableText()))
                        briefCopiedNotice = true
                    },
                    onShareBrief = onShareCoSignerBrief,
                    onReplaceAtSameNonce = onReplaceAtSameNonce,
                    onClearIntent = onClearIntent,
                )
            } else {
                val previewBrief = handoff.coSignerBrief
                if (exec?.safeTxHash != null && previewBrief != null) {
                    CoSignerBriefPanel(
                        brief = previewBrief,
                        copied = briefCopiedNotice,
                        privacyRedacted = privacyRedacted,
                        onCopy = {
                            clipboard.setText(AnnotatedString(previewBrief.toShareableText()))
                            briefCopiedNotice = true
                        },
                        onShare = { onShareCoSignerBrief(previewBrief) },
                    )
                }
            }

            // Transport selector
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(text = "Transport", style = type.title, color = colors.ink)
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    SIGNING_TRANSPORTS.forEach { transport ->
                        val selected = handoff.selectedTransport == transport
                        val shape = RoundedCornerShape(8.dp)
                        Box(
                            modifier = Modifier
                                .glacierMinTouchTarget()
                                .clip(shape)
                                .background(if (selected) colors.signalWash else colors.well)
                                .border(
                                    width = if (selected) 1.5.dp else 1.dp,
                                    color = if (selected) colors.signalInk else colors.lineHair,
                                    shape = shape,
                                )
                                .clickable {
                                    val wallet = if (transport == SigningTransportKind.ERC4527_AIRGAP_QR) {
                                        ExternalWalletKind.KEYSTONE_ERC4527
                                    } else if (handoff.selectedWallet == ExternalWalletKind.KEYSTONE_ERC4527) {
                                        ExternalWalletKind.SAFE_MOBILE
                                    } else {
                                        handoff.selectedWallet
                                    }
                                    onSelectWallet(wallet, transport)
                                }
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(text = transport.label, style = type.label, color = colors.ink)
                        }
                    }
                }
            }

            // Wallet chooser
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(text = "External wallet", style = type.title, color = colors.ink)
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    ExternalWalletKind.entries.forEach { wallet ->
                        val selected = handoff.selectedWallet == wallet
                        val shape = RoundedCornerShape(8.dp)
                        Box(
                            modifier = Modifier
                                .glacierMinTouchTarget()
                                .clip(shape)
                                .background(if (selected) colors.signalWash else colors.surface)
                                .border(
                                    width = if (selected) 1.5.dp else 1.dp,
                                    color = if (selected) colors.signalInk else colors.lineHair,
                                    shape = shape,
                                )
                                .clickable {
                                    val nextTransport = if (wallet == ExternalWalletKind.KEYSTONE_ERC4527) {
                                        SigningTransportKind.ERC4527_AIRGAP_QR
                                    } else if (handoff.selectedTransport == SigningTransportKind.ERC4527_AIRGAP_QR) {
                                        SigningTransportKind.WALLET_INTENT
                                    } else {
                                        handoff.selectedTransport
                                    }
                                    onSelectWallet(wallet, nextTransport)
                                }
                                .semantics {
                                    role = Role.RadioButton
                                    contentDescription = "Select external wallet ${wallet.displayName}"
                                }
                                .padding(horizontal = 12.dp, vertical = 12.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(text = wallet.displayName, style = type.label, color = colors.ink)
                        }
                    }
                }
            }

            // Genuine ISO/IEC 18004 Air-Gap QR — STRICTLY guarded behind exportAuthorization.canDisplayQr && journalCommitted (P0-09!)
            if (handoff.selectedTransport == SigningTransportKind.ERC4527_AIRGAP_QR) {
                val qrPayload = activeIntent?.erc4527UrPayload
                    ?: exec?.unsignedPayloadJson.orEmpty()
                val canRevealQr = auth.canDisplayQr && handoff.journalCommitted && qrPayload.isNotBlank()
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(colors.raised, RoundedCornerShape(10.dp))
                        .border(1.dp, colors.lineControl, RoundedCornerShape(10.dp))
                        .padding(spacing.md),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    if (canRevealQr) {
                        IsoQrCodeMatrix(
                            payload = qrPayload,
                            contentDescriptionText = "ISO 18004 unsigned signing QR code for digest $approvalTail6",
                            sizeDp = 216.dp,
                            modifier = Modifier.glacierTestTag(
                                "hpm.signing.qr-code",
                                "ISO 18004 unsigned air-gap QR code",
                            ),
                        )
                        Text(
                            text = "Scan with Keystone / AirGap Vault. Nonce #${activeIntent?.nonce ?: exec?.nonce ?: 0} durably journaled.",
                            style = type.axisTick,
                            color = colors.ink2,
                        )
                    } else {
                        Text(
                            text = if (auth.canLaunchWallet) {
                                "Air-gap QR is concealed until the signing intent is durably journaled. Tap 'Journal unsigned QR payload' below."
                            } else {
                                auth.lockReason ?: "Air-gap QR export is locked."
                            },
                            style = type.body,
                            color = colors.ink2,
                            modifier = Modifier.glacierTestTag(
                                "hpm.signing.qr-locked",
                                "Air-gap QR locked until durable journal commit",
                            ),
                        )
                    }
                }
            }

            // Caution-only confirmation input (wired directly to core UpdateDigestInput)
            if (auth.requiresCautionConfirmation) {
                OutlinedTextField(
                    value = review.typedDigestInput,
                    onValueChange = { onUpdateDigestInput(it.take(8)) },
                    label = { Text("Confirm Caution digest tail ($approvalTail6)") },
                    singleLine = true,
                    textStyle = type.code,
                    supportingText = {
                        val hint = when {
                            review.typedDigestInput.isBlank() -> "Paste allowed (WCAG 3.3.8). Required on advisory Caution verdicts."
                            auth.cautionConfirmed -> "Approval digest tail verified."
                            else -> "Does not match $approvalTail6."
                        }
                        Text(hint, color = if (auth.cautionConfirmed) colors.lagoonInk else colors.ink3)
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .glacierTestTag("hpm.signing.digest-confirm-input", "Confirm Caution approval digest"),
                )
            }

            // Primary handoff action strictly gated by ExportAuthorization + handoff.canRetry
            val canLaunch = auth.canLaunchWallet && handoff.canRetry
            Button(
                onClick = { onInitiateHandoff(handoff.selectedWallet, handoff.selectedTransport) },
                enabled = canLaunch,
                shape = RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.action,
                    contentColor = colors.onAction,
                    disabledContainerColor = colors.well,
                    disabledContentColor = colors.ink3,
                ),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 52.dp)
                    .glacierTestTag("hpm.signing.launch-wallet-btn", "Journal and open ${handoff.selectedWallet.displayName}"),
            ) {
                val label = when {
                    !handoff.canRetry -> "Check pending nonce first"
                    !auth.canLaunchWallet -> "Export locked"
                    handoff.selectedTransport == SigningTransportKind.ERC4527_AIRGAP_QR -> "Journal unsigned QR payload"
                    else -> "Journal & open ${handoff.selectedWallet.displayName}"
                }
                Text(label, style = type.bodyMediumWeight)
            }

            val retryBlockReason = handoff.retryBlockReason
            if (!handoff.canRetry && !retryBlockReason.isNullOrBlank()) {
                Text(
                    text = retryBlockReason,
                    style = type.axisTick,
                    color = colors.saffronInk,
                )
            }

            // Copy authentic unsigned payload JSON strictly gated by ExportAuthorization.canExportUnsignedJson
            val canCopyUnsigned = auth.canExportUnsignedJson && !exec?.unsignedPayloadJson.isNullOrBlank()
            OutlinedButton(
                onClick = {
                    val payload = exec?.unsignedPayloadJson
                    if (canCopyUnsigned && !payload.isNullOrBlank()) {
                        clipboard.setText(AnnotatedString(payload))
                        unsignedCopiedNotice = true
                    }
                },
                enabled = canCopyUnsigned,
                border = BorderStroke(1.dp, colors.lineControl),
                modifier = Modifier
                    .fillMaxWidth()
                    .glacierMinTouchTarget()
                    .glacierTestTag("hpm.signing.copy-unsigned-btn", "Copy unsigned payload JSON"),
            ) {
                Text(
                    text = if (unsignedCopiedNotice) "Unsigned payload JSON copied" else "Copy unsigned payload JSON",
                    style = type.label,
                    color = if (canCopyUnsigned) colors.ink else colors.ink3,
                )
            }

            Spacer(modifier = Modifier.height(spacing.lg))
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ActiveIntentReconciliationCard(
    intent: SigningIntent,
    handoff: SigningHandoffSlice,
    coSignerBrief: CoSignerBrief?,
    signerChips: List<SignerSignatureChip>,
    briefCopied: Boolean,
    privacyRedacted: Boolean,
    nowUnixMsProvider: () -> Long,
    onRequestReconciliation: (String) -> Unit,
    onCopyBrief: (CoSignerBrief) -> Unit,
    onShareBrief: (CoSignerBrief) -> Unit,
    onReplaceAtSameNonce: (String) -> Unit,
    onClearIntent: () -> Unit,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val tone = when (intent.status) {
        SigningIntentStatus.BROADCAST_CONFIRMED,
        SigningIntentStatus.THRESHOLD_MET,
        -> GlacierPillTone.SEALED
        SigningIntentStatus.EXPIRED,
        SigningIntentStatus.NONCE_CONSUMED_MISMATCH,
        SigningIntentStatus.NONCE_CONSUMED_BY_EXTERNAL_TX,
        SigningIntentStatus.SHELF_LIFE_EXPIRED,
        -> GlacierPillTone.CRITICAL
        SigningIntentStatus.WALLET_REJECTED,
        SigningIntentStatus.RECONCILING_ON_CHAIN,
        SigningIntentStatus.OUTCOME_UNKNOWN_PENDING_RPC,
        SigningIntentStatus.BROADCAST_STUCK_IN_MEMPOOL,
        -> GlacierPillTone.CAUTION
        SigningIntentStatus.ABANDONED_SAFE_TO_RETRY,
        SigningIntentStatus.SUPERSEDED_AT_NONCE,
        SigningIntentStatus.REJECTED_ON_CHAIN,
        -> GlacierPillTone.NEUTRAL
        SigningIntentStatus.COLLECTING_SIGNATURES,
        SigningIntentStatus.SIGNATURE_OBSERVED,
        SigningIntentStatus.HANDED_OFF_TO_EXTERNAL_WALLET,
        SigningIntentStatus.PREPARED,
        -> GlacierPillTone.ACTIVE
    }
    val glyph = when (intent.status) {
        SigningIntentStatus.BROADCAST_CONFIRMED -> GlacierStatusGlyph.FINAL_SEALED
        SigningIntentStatus.THRESHOLD_MET -> GlacierStatusGlyph.SUCCEEDED
        SigningIntentStatus.EXPIRED, SigningIntentStatus.SHELF_LIFE_EXPIRED -> GlacierStatusGlyph.CRITICAL
        SigningIntentStatus.NONCE_CONSUMED_MISMATCH, SigningIntentStatus.NONCE_CONSUMED_BY_EXTERNAL_TX -> GlacierStatusGlyph.FAILED
        SigningIntentStatus.WALLET_REJECTED, SigningIntentStatus.BROADCAST_STUCK_IN_MEMPOOL -> GlacierStatusGlyph.CAUTION
        SigningIntentStatus.OUTCOME_UNKNOWN_PENDING_RPC -> GlacierStatusGlyph.INCOMPLETE
        SigningIntentStatus.COLLECTING_SIGNATURES, SigningIntentStatus.SIGNATURE_OBSERVED -> GlacierStatusGlyph.AWAITING_APPROVAL
        else -> GlacierStatusGlyph.LIVE
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .glacierTestTag("hpm.signing.reconciliation-card", intent.status.plainEnglishLabel)
            .background(if (tone == GlacierPillTone.CRITICAL) colors.garnetWash else colors.well, RoundedCornerShape(10.dp))
            .border(
                width = if (tone == GlacierPillTone.CRITICAL) 2.dp else if (tone == GlacierPillTone.CAUTION && !colors.isDark) 1.5.dp else 1.dp,
                color = when (tone) {
                    GlacierPillTone.CRITICAL -> colors.garnetInk
                    GlacierPillTone.CAUTION -> colors.saffronInk
                    else -> colors.lineControl
                },
                shape = RoundedCornerShape(10.dp),
            )
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(text = intent.status.plainEnglishLabel, style = type.bodyMediumWeight, color = colors.ink)
                Text(text = "Nonce #${intent.nonce} \u00b7 ${intent.intentId}", style = type.axisTick, color = colors.ink3)
            }
            StatusPill(glyph = glyph, label = intent.status.label, tone = tone)
        }

        if (intent.signatureThreshold > 1 || intent.isMultiSigCollecting) {
            MultiSigShelfLifePips(
                signedCount = intent.signedCount,
                threshold = intent.signatureThreshold.coerceAtLeast(2),
                shelfLifeUnixMs = intent.shelfLifeUnixMs,
                nowUnixMsProvider = nowUnixMsProvider,
            )
            if (signerChips.isNotEmpty()) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    signerChips.forEach { chip ->
                        StatusPill(
                            glyph = GlacierStatusGlyph.SUCCEEDED,
                            label = "${chip.label} (${chip.signerShort})",
                            tone = GlacierPillTone.SEALED,
                        )
                    }
                }
            }
            if (coSignerBrief != null && intent.status == SigningIntentStatus.COLLECTING_SIGNATURES) {
                CoSignerBriefPanel(
                    brief = coSignerBrief,
                    copied = briefCopied,
                    privacyRedacted = privacyRedacted,
                    onCopy = { onCopyBrief(coSignerBrief) },
                    onShare = { onShareBrief(coSignerBrief) },
                )
            }
        }

        intent.note?.let {
            Text(text = it, style = type.body, color = colors.ink2)
        }

        HorizontalDivider(color = colors.lineHair)
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            // P0-04: Single honest on-chain check CTA (ZERO fabricated outcome buttons!)
            if (intent.status.blocksNewExport()) {
                Button(
                    onClick = { onRequestReconciliation(intent.intentId) },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colors.action,
                        contentColor = colors.onAction,
                    ),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                    modifier = Modifier
                        .glacierMinTouchTarget()
                        .glacierTestTag("hpm.signing.check-status-btn", "Check wallet status on-chain via eRPC"),
                ) {
                    Text(
                        text = if (intent.status == SigningIntentStatus.RECONCILING_ON_CHAIN) {
                            "Re-checking wallet status\u2026"
                        } else {
                            "Check wallet status"
                        },
                        style = type.label,
                    )
                }
            }

            if (handoff.canReplace) {
                OutlinedButton(
                    onClick = { onReplaceAtSameNonce(intent.intentId) },
                    border = BorderStroke(1.dp, colors.signalInk),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    modifier = Modifier
                        .glacierMinTouchTarget()
                        .glacierTestTag("hpm.signing.replace-nonce-btn", "Replace at same nonce #${intent.nonce}"),
                ) {
                    Text("Replace at nonce #${intent.nonce}", style = type.axisTick, color = colors.signalInk)
                }
            }

            if (handoff.canDismiss) {
                OutlinedButton(
                    onClick = onClearIntent,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    modifier = Modifier
                        .glacierMinTouchTarget()
                        .glacierTestTag("hpm.signing.clear-record-btn", "Clear reconciled record"),
                ) {
                    Text("Clear record", style = type.axisTick)
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CoSignerBriefPanel(
    brief: CoSignerBrief,
    copied: Boolean,
    privacyRedacted: Boolean,
    onCopy: () -> Unit,
    onShare: () -> Unit,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .glacierTestTag("hpm.signing.cosigner-brief", "Safe co-signer brief for nonce ${brief.fixedNonce}")
            .background(colors.canvas, RoundedCornerShape(8.dp))
            .border(1.dp, colors.lineHair, RoundedCornerShape(8.dp))
            .padding(10.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Text("Safe co-signer brief (fixed nonce #${brief.fixedNonce})", style = type.label, color = colors.ink)
        Text(
            text = if (privacyRedacted) "Summary redacted while Privacy Mode is enabled." else brief.plainSummary,
            style = type.axisTick,
            color = colors.ink2,
        )
        ClearSignRow("safeTxHash", EvmFormatValidator.abbreviateHex(brief.safeTxHash))
        ClearSignRow("domainHash", EvmFormatValidator.abbreviateHex(brief.domainHash))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(
                onClick = onCopy,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                modifier = Modifier
                    .glacierMinTouchTarget()
                    .glacierTestTag("hpm.signing.copy-brief-btn", "Copy co-signer brief"),
            ) {
                Text(if (copied) "Brief copied" else "Copy brief", style = type.axisTick, color = colors.ink)
            }
            OutlinedButton(
                onClick = onShare,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                modifier = Modifier
                    .glacierMinTouchTarget()
                    .glacierTestTag("hpm.signing.share-brief-btn", "Share co-signer brief"),
            ) {
                Text("Share brief", style = type.axisTick, color = colors.signalInk)
            }
        }
    }
}

@Composable
private fun MultiSigShelfLifePips(
    signedCount: Int,
    threshold: Int,
    shelfLifeUnixMs: Long?,
    nowUnixMsProvider: () -> Long,
) {
    val nowUnixMs = nowUnixMsProvider()
    val shelfRemSecs = shelfLifeUnixMs?.let { ((it - nowUnixMs).coerceAtLeast(0L)) / 1_000L } ?: 0L
    MultiSigSignaturePips(
        signedCount = signedCount,
        threshold = threshold,
        shelfLifeRemainingSeconds = shelfRemSecs,
    )
}

@Composable
private fun ClearSignRow(label: String, value: String) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(text = label, style = type.label, color = colors.ink3)
        Text(text = value, style = type.hash, color = colors.ink)
    }
}
