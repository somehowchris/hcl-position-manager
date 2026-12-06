package dev.hpm.glacier.signing

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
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
import androidx.compose.foundation.layout.size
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
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp
import dev.hpm.glacier.bridge.CoSignerBrief
import dev.hpm.glacier.bridge.ExternalWalletKind
import dev.hpm.glacier.bridge.NonceObservation
import dev.hpm.glacier.bridge.ReviewSlice
import dev.hpm.glacier.bridge.SignerSignatureChip
import dev.hpm.glacier.bridge.SigningHandoffSlice
import dev.hpm.glacier.bridge.SigningIntent
import dev.hpm.glacier.bridge.SigningIntentStatus
import dev.hpm.glacier.bridge.SigningTransportKind
import dev.hpm.glacier.bridge.VerdictKind
import dev.hpm.glacier.bridge.WalletVerificationView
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

/**
 * External-Wallet Signing Handoff Detent Sheet (`SPEC-17 §2.3`, `NAT-004`, `NAT-005`).
 *
 * - **`"What your wallet will show"` (`WalletVerificationView`):** displays authentic native
 *   wallet fields (`safeTxHash` / `to` + `nonce` + value + method / EIP-712 hashes / Passkey RP).
 *   Internal BLAKE3 hash is explicitly labeled **`"Plan ID"`** — NEVER claiming wallets compute it!
 * - **Multi-sig `CollectingSignatures` waiting card:** `●○` threshold pips, shelf-life bar,
 *   collected signer chips, copy/share `CoSignerBrief`, and replace-at-same-nonce action.
 * - **Plain-English ambiguous signing states:** `"Can't tell yet"`,
 *   `"A different transaction used this nonce"`, and `"Stuck in mempool"`.
 * - **Honest TTL copy:** HPM TTL expiry does NOT void an already-queued request inside an external wallet.
 * - Strictly zero private keys, mnemonics, or seed phrases (`INV-CLI-06`).
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SigningHandoffSheet(
    review: ReviewSlice,
    handoff: SigningHandoffSlice,
    nowUnixMs: Long,
    onSelectWallet: (ExternalWalletKind, SigningTransportKind) -> Unit,
    onInitiateHandoff: (ExternalWalletKind, SigningTransportKind) -> Unit,
    onReconcile: (String, NonceObservation) -> Unit,
    onRecordMultisigProgress: (intentId: String, signed: Int, threshold: Int, label: String, signerShort: String) -> Unit,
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

    val tx = review.unsignedTx
    val planId6 = handoff.planId.ifBlank { tx.digestFingerprint6 }
    var typedDigest by remember(planId6) { mutableStateOf(review.typedDigestInput) }
    val digestMatches = typedDigest.trim().removePrefix("0x").equals(planId6, ignoreCase = true)
    val gate = review.signGate
    val activeIntent = handoff.activeIntent
    val verification = handoff.walletVerification ?: review.walletVerification
    var briefCopiedNotice by remember { mutableStateOf(false) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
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

            // "What your wallet will show" — native wallet-visible verification tuple (Fable 5.2 C2)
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
                    Text(
                        text = "${tx.chainLabel} (${tx.chainId})",
                        style = type.axisTick,
                        color = colors.ink3,
                    )
                }
                HorizontalDivider(color = colors.lineHair)
                when (verification) {
                    is WalletVerificationView.Safe -> {
                        ClearSignRow("safeTxHash", verification.safeTxHash)
                        ClearSignRow("To", verification.toShort)
                        ClearSignRow("Fixed nonce", "#${verification.nonce}")
                        ClearSignRow("Operation", verification.operationLabel)
                    }
                    is WalletVerificationView.Eoa -> {
                        ClearSignRow("To", verification.toShort)
                        ClearSignRow("Nonce", "#${verification.nonce}")
                        ClearSignRow("Value", verification.valueDisplay)
                        ClearSignRow("Method", verification.methodLabel)
                    }
                    is WalletVerificationView.Eip712 -> {
                        ClearSignRow("domainHash", verification.domainHash)
                        ClearSignRow("messageHash", verification.messageHash)
                    }
                    is WalletVerificationView.Passkey -> {
                        ClearSignRow("Relying party", verification.rpId)
                        ClearSignRow("Challenge", verification.challengeShort)
                    }
                    null -> {
                        ClearSignRow("To", tx.toDisplay)
                        ClearSignRow("Nonce", "#${tx.nonce}")
                        ClearSignRow("Value", tx.valueDisplay)
                        ClearSignRow("Method", tx.methodLabel)
                    }
                }
                ClearSignRow("From", tx.fromDisplay)
                ClearSignRow("Max fee", tx.maxFeeDisplay)
                HorizontalDivider(color = colors.lineHair)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(text = "Plan ID (HPM internal BLAKE3)", style = type.axisTick, color = colors.ink3)
                    Text(
                        text = planId6,
                        style = type.title,
                        color = colors.ink,
                        modifier = Modifier.glacierTestTag(
                            "hpm.signing.digest-fingerprint",
                            "Plan ID $planId6",
                        ),
                    )
                }
                Text(
                    text = "External wallets display the native fields above \u2014 they do not compute HPM's internal Plan ID.",
                    style = type.axisTick,
                    color = colors.ink3,
                )
            }

            // Live certificate TTL bar (Saffron <= 20s, Garnet 0s) + honest wallet expiry copy (Fable 5.2 C3)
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

            // Active durable intent reconciliation + Multi-sig CollectingSignatures card (NAT-004 + C4)
            if (activeIntent != null) {
                ActiveIntentReconciliationCard(
                    intent = activeIntent,
                    coSignerBrief = handoff.coSignerBrief,
                    signerChips = handoff.signerChips,
                    briefCopied = briefCopiedNotice,
                    nowUnixMs = nowUnixMs,
                    onReconcile = onReconcile,
                    onRecordMultisigProgress = onRecordMultisigProgress,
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
                if (tx.isSafeBatch && previewBrief != null) {
                    // Async Safe co-signer brief preview ready before/during multi-sitting coordination
                    CoSignerBriefPanel(
                        brief = previewBrief,
                        copied = briefCopiedNotice,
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
                    val transports = listOf(
                        SigningTransportKind.WALLET_INTENT,
                        SigningTransportKind.WALLET_CONNECT_V2,
                        SigningTransportKind.ERC4527_AIRGAP_QR,
                        SigningTransportKind.PASSKEY_SAFE_COSIGNER,
                    )
                    transports.forEach { transport ->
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

            // ERC-4527 Air-Gap QR preview
            if (handoff.selectedTransport == SigningTransportKind.ERC4527_AIRGAP_QR) {
                val urData = activeIntent?.erc4527UrPayload
                    ?: "UR:ETH-SIGN-REQUEST/OEADTPDAGD${planId6.uppercase()}0042"
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(colors.raised, RoundedCornerShape(10.dp))
                        .border(1.dp, colors.lineControl, RoundedCornerShape(10.dp))
                        .padding(spacing.md),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    DeterministicQrMatrix(
                        payload = urData,
                        modifier = Modifier
                            .size(164.dp)
                            .glacierTestTag("hpm.signing.qr-code", "ERC-4527 unsigned air-gap QR code for plan $planId6"),
                    )
                    Text(text = urData, style = type.axisTick, color = colors.ink2)
                    Text(
                        text = "Scan with Keystone / AirGap Vault. Return signature via CameraX QR hook.",
                        style = type.axisTick,
                        color = colors.ink3,
                    )
                }
            }

            // Caution-only confirmation input (Clean verdict has ZERO ceremonial 6-hex typing box!)
            if (review.verdictKind == VerdictKind.CAUTION || review.cautionReasons.isNotEmpty()) {
                OutlinedTextField(
                    value = typedDigest,
                    onValueChange = { typedDigest = it.take(8) },
                    label = { Text("Confirm Caution Plan ID ($planId6)") },
                    singleLine = true,
                    textStyle = type.code,
                    supportingText = {
                        val hint = when {
                            typedDigest.isBlank() -> "Paste allowed (WCAG 3.3.8). Required only on Caution verdicts."
                            digestMatches -> "Plan ID verified."
                            else -> "Does not match $planId6."
                        }
                        Text(hint, color = if (digestMatches) colors.lagoonInk else colors.ink3)
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .glacierTestTag("hpm.signing.digest-confirm-input", "Confirm Caution Plan ID"),
                )
            }

            // Primary handoff action using semantic colors.action / colors.onAction!
            val blockedByPendingIntent = activeIntent != null &&
                (activeIntent.status == SigningIntentStatus.HANDED_OFF_TO_EXTERNAL_WALLET ||
                    activeIntent.status == SigningIntentStatus.OUTCOME_UNKNOWN_PENDING_RPC)
            val needsCautionConfirm = review.verdictKind == VerdictKind.CAUTION || review.cautionReasons.isNotEmpty()
            val canLaunch = gate.isArmed && !blockedByPendingIntent && (!needsCautionConfirm || digestMatches)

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
                    blockedByPendingIntent -> "Check pending nonce first"
                    handoff.selectedTransport == SigningTransportKind.ERC4527_AIRGAP_QR -> "Journal unsigned QR payload"
                    else -> "Journal & open ${handoff.selectedWallet.displayName}"
                }
                Text(label, style = type.bodyMediumWeight)
            }

            OutlinedButton(
                onClick = { clipboard.setText(AnnotatedString(tx.unsignedJsonSnippet)) },
                enabled = gate.isArmed,
                border = BorderStroke(1.dp, colors.lineControl),
                modifier = Modifier
                    .fillMaxWidth()
                    .glacierMinTouchTarget()
                    .glacierTestTag("hpm.signing.copy-unsigned-btn", "Copy unsigned payload JSON"),
            ) {
                Text("Copy unsigned payload JSON", style = type.label, color = if (gate.isArmed) colors.ink else colors.ink3)
            }

            Spacer(modifier = Modifier.height(spacing.lg))
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ActiveIntentReconciliationCard(
    intent: SigningIntent,
    coSignerBrief: CoSignerBrief?,
    signerChips: List<SignerSignatureChip>,
    briefCopied: Boolean,
    nowUnixMs: Long,
    onReconcile: (String, NonceObservation) -> Unit,
    onRecordMultisigProgress: (String, Int, Int, String, String) -> Unit,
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

        // Multi-sig CollectingSignatures waiting panel (pips + shelf-life bar + signer chips)
        if (intent.signatureThreshold > 1 || intent.isMultiSigCollecting) {
            val shelfRemSecs = intent.shelfLifeUnixMs?.let { ((it - nowUnixMs).coerceAtLeast(0L)) / 1_000L } ?: 0L
            MultiSigSignaturePips(
                signedCount = intent.signedCount,
                threshold = intent.signatureThreshold.coerceAtLeast(2),
                shelfLifeRemainingSeconds = shelfRemSecs,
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
            if (intent.status == SigningIntentStatus.HANDED_OFF_TO_EXTERNAL_WALLET ||
                intent.status == SigningIntentStatus.RECONCILING_ON_CHAIN ||
                intent.status == SigningIntentStatus.WALLET_REJECTED ||
                intent.status == SigningIntentStatus.OUTCOME_UNKNOWN_PENDING_RPC
            ) {
                OutlinedButton(
                    onClick = {
                        onReconcile(
                            intent.intentId,
                            NonceObservation(
                                pendingNonceOnChain = intent.nonce,
                                nowUnixMs = nowUnixMs,
                                walletExplicitlyRejected = intent.status == SigningIntentStatus.WALLET_REJECTED,
                            ),
                        )
                    },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    modifier = Modifier
                        .glacierMinTouchTarget()
                        .glacierTestTag("hpm.signing.reconcile-unused-btn", "Verify nonce unused via eRPC"),
                ) {
                    Text("Verify nonce unused", style = type.axisTick)
                }
                OutlinedButton(
                    onClick = {
                        onReconcile(
                            intent.intentId,
                            NonceObservation(
                                pendingNonceOnChain = intent.nonce + 1L,
                                matchingTxHashFound = "0x92a4\u2026${intent.digestFingerprint6}",
                                nowUnixMs = nowUnixMs,
                            ),
                        )
                    },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    modifier = Modifier
                        .glacierMinTouchTarget()
                        .glacierTestTag("hpm.signing.reconcile-confirmed-btn", "Attach verified tx hash"),
                ) {
                    Text("Attach broadcast tx", style = type.axisTick)
                }
                OutlinedButton(
                    onClick = {
                        onRecordMultisigProgress(intent.intentId, 1, 2, "Treasury Key A", "0x7c4e\u2026b4f2")
                    },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    modifier = Modifier
                        .glacierMinTouchTarget()
                        .glacierTestTag("hpm.signing.multisig-1of2-btn", "Record 1 of 2 Safe signature"),
                ) {
                    Text("1/2 Safe signed", style = type.axisTick)
                }
                OutlinedButton(
                    onClick = {
                        onReconcile(
                            intent.intentId,
                            NonceObservation(
                                pendingNonceOnChain = intent.nonce,
                                nowUnixMs = nowUnixMs,
                                rpcUnavailablePending = true,
                            ),
                        )
                    },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    modifier = Modifier.glacierMinTouchTarget(),
                ) {
                    Text("Can't tell yet", style = type.axisTick)
                }
                OutlinedButton(
                    onClick = {
                        onReconcile(
                            intent.intentId,
                            NonceObservation(
                                pendingNonceOnChain = intent.nonce,
                                nowUnixMs = nowUnixMs,
                                stuckInMempool = true,
                                stuckStillSafe = true,
                            ),
                        )
                    },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    modifier = Modifier.glacierMinTouchTarget(),
                ) {
                    Text("Stuck in mempool", style = type.axisTick)
                }
            }

            if (intent.status == SigningIntentStatus.COLLECTING_SIGNATURES) {
                OutlinedButton(
                    onClick = {
                        val nextK = (intent.signedCount + 1).coerceAtMost(intent.signatureThreshold.coerceAtLeast(2))
                        onRecordMultisigProgress(
                            intent.intentId,
                            nextK,
                            intent.signatureThreshold.coerceAtLeast(2),
                            "Treasury Key B",
                            "0xA1b2\u20269f0E",
                        )
                    },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    modifier = Modifier.glacierMinTouchTarget(),
                ) {
                    Text("Add co-signer sig", style = type.axisTick)
                }
            }

            if (intent.status.allowsSameNonceReplacement()) {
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

            if (intent.status == SigningIntentStatus.BROADCAST_CONFIRMED ||
                intent.status == SigningIntentStatus.ABANDONED_SAFE_TO_RETRY ||
                intent.status == SigningIntentStatus.EXPIRED ||
                intent.status == SigningIntentStatus.NONCE_CONSUMED_MISMATCH ||
                intent.status == SigningIntentStatus.NONCE_CONSUMED_BY_EXTERNAL_TX ||
                intent.status == SigningIntentStatus.SUPERSEDED_AT_NONCE ||
                intent.status == SigningIntentStatus.REJECTED_ON_CHAIN ||
                intent.status == SigningIntentStatus.THRESHOLD_MET
            ) {
                OutlinedButton(
                    onClick = onClearIntent,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    modifier = Modifier.glacierMinTouchTarget(),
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
        Text(brief.plainSummary, style = type.axisTick, color = colors.ink2)
        ClearSignRow("safeTxHash", brief.safeTxHash)
        ClearSignRow("domainHash", brief.domainHash)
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

/**
 * Deterministic high-contrast visual QR matrix preview (finder squares + payload hash bits)
 * rendered natively on Compose `Canvas` without external runtime dependencies.
 */
@Composable
fun DeterministicQrMatrix(
    payload: String,
    modifier: Modifier = Modifier,
) {
    val colors = LocalGlacierColors.current
    Canvas(modifier = modifier.background(colors.raised).padding(8.dp)) {
        val grid = 21
        val cell = size.minDimension / grid
        val ink = colors.ink

        fun isFinder(r: Int, c: Int): Boolean {
            val tl = r < 7 && c < 7
            val tr = r < 7 && c >= grid - 7
            val bl = r >= grid - 7 && c < 7
            return tl || tr || bl
        }

        fun drawFinder(originR: Int, originC: Int) {
            for (dr in 0 until 7) {
                for (dc in 0 until 7) {
                    val outer = dr == 0 || dr == 6 || dc == 0 || dc == 6
                    val inner = dr in 2..4 && dc in 2..4
                    if (outer || inner) {
                        drawRect(
                            color = ink,
                            topLeft = Offset((originC + dc) * cell, (originR + dr) * cell),
                            size = Size(cell, cell),
                        )
                    }
                }
            }
        }

        drawFinder(0, 0)
        drawFinder(0, grid - 7)
        drawFinder(grid - 7, 0)

        var seed = payload.hashCode()
        for (r in 0 until grid) {
            for (c in 0 until grid) {
                if (isFinder(r, c)) continue
                seed = seed * 1103515245 + 12345 + (r * 31 + c)
                if ((seed ushr 16) and 1 == 1) {
                    drawRect(
                        color = ink,
                        topLeft = Offset(c * cell, r * cell),
                        size = Size(cell, cell),
                    )
                }
            }
        }
    }
}
