package dev.hpm.glacier.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.dp
import dev.hpm.glacier.bridge.EvmFormatValidator
import dev.hpm.glacier.bridge.OperatingMode
import dev.hpm.glacier.bridge.ReviewOrigin
import dev.hpm.glacier.bridge.ReviewSlice
import dev.hpm.glacier.bridge.SignGateState
import dev.hpm.glacier.bridge.VerdictKind
import dev.hpm.glacier.bridge.WalletVerificationView
import dev.hpm.glacier.design.FirnIceBar
import dev.hpm.glacier.design.GlacierAmountFormatter
import dev.hpm.glacier.design.GlacierBrandMark
import dev.hpm.glacier.design.GlacierPillTone
import dev.hpm.glacier.design.GlacierStatusGlyph
import dev.hpm.glacier.design.GlacierStatusGlyphView
import dev.hpm.glacier.design.HazardSlab
import dev.hpm.glacier.design.LocalGlacierColors
import dev.hpm.glacier.design.LocalGlacierRadii
import dev.hpm.glacier.design.LocalGlacierSpacing
import dev.hpm.glacier.design.LocalGlacierType
import dev.hpm.glacier.design.PrivacyRedactedText
import dev.hpm.glacier.design.ProceedsWaterfallRow
import dev.hpm.glacier.design.SeatedCardConnectorRules
import dev.hpm.glacier.design.SignGateButton
import dev.hpm.glacier.design.SignGateUiModel
import dev.hpm.glacier.design.StatusPill
import dev.hpm.glacier.design.TheLatchRing
import dev.hpm.glacier.design.TtlMeter
import dev.hpm.glacier.design.VerdictBand
import dev.hpm.glacier.design.glacierMinTouchTarget
import dev.hpm.glacier.design.glacierTestTag
import kotlinx.coroutines.launch

/**
 * Review Desk — Primary Pre-Execution Safety Gate (`P0-01`, `P0-06`, `P0-07`, `P1-11`).
 *
 * - Strictly governed by [ReviewSlice.exportAuthorization] for every export/signing CTA.
 * - Surfaces typed [ReviewOrigin] (`Strategy`, `SentinelExit`, `SagaWave1`, `OpStackStep`).
 * - Renders `jointValuation` (`27 bps`) distinctly from Solo (`41 bps`) without mixing Solo's
 *   itemized proceeds waterfall into Joint (`P1-11`).
 * - Hides `TtlMeter` when `!slice.hasActiveTtl` and hides `"Inspect hazard"` outside `DEMO_LOCKED`.
 */
@OptIn(ExperimentalLayoutApi::class, ExperimentalFoundationApi::class)
@Composable
fun ReviewScreen(
    slice: ReviewSlice,
    operatingMode: OperatingMode,
    pinnedBlockDisplay: String,
    pinnedChainLabel: String,
    privacyRedacted: Boolean,
    localeTag: String,
    logExitGapPositionBps: (Int) -> Int,
    onOpenSigningHandoff: () -> Unit,
    onToggleHazardPreview: () -> Unit,
    onSimulate: () -> Unit,
    onDigestInputChange: (String) -> Unit,
    onOpenStepInScore: (Int) -> Unit,
    onOpenRailMap: () -> Unit,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val spacing = LocalGlacierSpacing.current
    val radii = LocalGlacierRadii.current
    val certBringIntoView = remember { BringIntoViewRequester() }
    val scope = rememberCoroutineScope()

    var showJoint by remember { mutableStateOf(false) }
    var showCertificateDetails by remember { mutableStateOf(false) }
    val activeValuation = if (showJoint) slice.jointValuation ?: slice.soloValuation else slice.soloValuation
    val auth = slice.exportAuthorization
    val gateUi = slice.signGate.toUiModel(
        fallbackDigest6 = slice.unsignedTx.digestFingerprint6,
        authCanLaunch = auth.canLaunchWallet,
        authLockReason = auth.lockReason,
    )

    val ttlShort = GlacierAmountFormatter.formatCountdownSeconds(slice.certificateRemainingSeconds)
    val provenanceLine = buildString {
        if (slice.planIdShort.isNotBlank()) {
            append("Plan ${slice.planIdShort}")
            append("  \u00b7  ")
        }
        if (slice.hasActiveTtl) {
            append("expires in $ttlShort  \u00b7  ")
        }
        append("Pinned $pinnedChainLabel $pinnedBlockDisplay")
    }
    val passedGuards = slice.guardChecks.count { it.passed }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
    ) {
        item(key = "verdict_or_hazard", contentType = "verdict") {
            val hazard = slice.hazard
            if (slice.verdictKind == VerdictKind.HAZARD && hazard != null) {
                HazardSlab(
                    headline = hazard.headline,
                    guardCode = hazard.guardCode,
                    decodedCall = hazard.decodedCall,
                    counterfactualLossDisplay = hazard.counterfactualLossDisplay,
                    explanation = hazard.explanation,
                    privacyRedacted = privacyRedacted,
                    onOpenStepInScore = { onOpenStepInScore(hazard.focusScoreLine) },
                )
            } else {
                VerdictBand(
                    headline = slice.verdictHeadline,
                    summary = if (privacyRedacted) {
                        "Amounts hidden \u00b7 ${activeValuation.gapBps} bps exit spread (${activeValuation.scopeLabel})."
                    } else {
                        slice.verdictSummary
                    },
                    isCaution = slice.verdictKind == VerdictKind.CAUTION,
                    cautionReasons = slice.cautionReasons,
                    certificateSealed = slice.certificateSealed,
                    executionIdShort = slice.executionId,
                    provenanceLine = provenanceLine,
                    remainingSeconds = slice.certificateRemainingSeconds,
                    totalSeconds = slice.certificateTotalSeconds,
                    sealEpoch = slice.sealEpoch,
                    primaryCtaLabel = if (auth.canLaunchWallet) "Export unsigned payload" else gateUi.primaryLabel,
                    fingerprint6 = slice.unsignedTx.digestFingerprint6,
                    primaryCtaEnabled = auth.canLaunchWallet,
                    isGarnetLocked = slice.signGate.isGarnetAuthority,
                    lockReason = auth.lockReason ?: slice.signGate.lockReason,
                    recoveryHint = slice.signGate.recoveryHint,
                    onArmPrimaryCta = onOpenSigningHandoff,
                    onViewCertificate = {
                        showCertificateDetails = true
                        scope.launch { certBringIntoView.bringIntoView() }
                    },
                    showContourHorizon = true,
                    showProvenanceStrip = true,
                    privacyRedacted = privacyRedacted,
                )
            }
        }

        item(key = "connector_rules", contentType = "connector") {
            Column(modifier = Modifier.fillMaxWidth()) {
                Spacer(modifier = Modifier.height(spacing.xs))
                SeatedCardConnectorRules(
                    leftLabel = "Pinned $pinnedChainLabel $pinnedBlockDisplay",
                    rightLabel = "Gas & L1 \u00b7 ${if (privacyRedacted) GlacierAmountFormatter.PRIVACY_MASK else slice.unsignedTx.maxFeeDisplay}",
                )
                Spacer(modifier = Modifier.height(spacing.xs))
            }
        }

        // ONE centered seated focal surface (e1): Unsigned export card
        item(key = "focal_card", contentType = "focal_card") {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = spacing.md),
                contentAlignment = Alignment.Center,
            ) {
                Surface(
                    shape = RoundedCornerShape(radii.card),
                    color = colors.surface,
                    shadowElevation = if (colors.isDark) 0.dp else 3.dp,
                    border = BorderStroke(
                        width = if (slice.signGate.isGarnetAuthority) 2.dp else colors.controlBorderWidthDp.dp,
                        color = if (slice.signGate.isGarnetAuthority) colors.garnetInk else colors.lineHair,
                    ),
                    modifier = Modifier
                        .widthIn(max = 560.dp)
                        .fillMaxWidth()
                        .glacierTestTag("hpm.review.sign-rail", "Unsigned export focal card"),
                ) {
                    Column(
                        modifier = Modifier.padding(spacing.md),
                        verticalArrangement = Arrangement.spacedBy(spacing.md),
                    ) {
                        // Typed ReviewOrigin provenance badge (P0-07)
                        val originBadge = when (val origin = slice.reviewOrigin) {
                            is ReviewOrigin.SentinelExit -> "Sentinel incident exit \u00b7 ${origin.eventId} (${origin.policyId})"
                            is ReviewOrigin.SagaWave1 -> "Saga Wave-1 destination \u00b7 ${origin.sagaId}"
                            is ReviewOrigin.OpStackStep -> "OP Stack ${origin.phase.label} \u00b7 ${origin.sagaId}"
                            is ReviewOrigin.Strategy -> null
                        }
                        if (originBadge != null) {
                            StatusPill(
                                glyph = GlacierStatusGlyph.LIVE,
                                label = originBadge,
                                tone = GlacierPillTone.ACTIVE,
                                testTagId = "hpm.review.origin-badge",
                            )
                        }
                        if (slice.sourceStale) {
                            StatusPill(
                                glyph = GlacierStatusGlyph.CAUTION,
                                label = "HCL edited since last simulation \u2014 re-simulate required",
                                tone = GlacierPillTone.CAUTION,
                                testTagId = "hpm.review.source-stale-badge",
                            )
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                                modifier = Modifier.weight(1f),
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(34.dp)
                                        .clip(RoundedCornerShape(8.dp))
                                        .background(colors.well),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    GlacierBrandMark(size = 18.dp)
                                }
                                Column {
                                    Text("Unsigned export", style = type.bodyMediumWeight, color = colors.ink)
                                    Text(
                                        text = "${activeValuation.scopeLabel} \u00b7 $passedGuards/${slice.guardChecks.size} guards",
                                        style = type.axisTick,
                                        color = colors.ink3,
                                    )
                                }
                            }
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                if (slice.hasActiveTtl) {
                                    TheLatchRing(
                                        certificateSealed = slice.certificateSealed,
                                        remainingSeconds = slice.certificateRemainingSeconds,
                                        totalSeconds = slice.certificateTotalSeconds,
                                        sealEpoch = slice.sealEpoch,
                                        size = 24.dp,
                                    )
                                }
                                StatusPill(
                                    glyph = when {
                                        auth.canLaunchWallet -> GlacierStatusGlyph.FINAL_SEALED
                                        slice.signGate.isGarnetAuthority -> GlacierStatusGlyph.CRITICAL
                                        else -> GlacierStatusGlyph.CAUTION
                                    },
                                    label = if (operatingMode == OperatingMode.DEMO_LOCKED) "Demo locked" else slice.signGate.stateLabel,
                                    tone = when {
                                        auth.canLaunchWallet -> GlacierPillTone.SEALED
                                        slice.signGate.isGarnetAuthority -> GlacierPillTone.CRITICAL
                                        else -> GlacierPillTone.CAUTION
                                    },
                                )
                            }
                        }

                        HorizontalDivider(color = colors.lineHair)

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.Bottom,
                        ) {
                            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    text = "Plan ID ${slice.planIdShort.ifBlank { "\u2014" }} \u00b7 $pinnedChainLabel $pinnedBlockDisplay",
                                    style = type.hash,
                                    color = colors.ink3,
                                )
                                Text("Realizable Exit", style = type.label, color = colors.ink2)
                                PrivacyRedactedText(
                                    value = activeValuation.realizableDisplay,
                                    redacted = privacyRedacted,
                                    style = type.figure,
                                )
                            }
                            Text(
                                text = "${activeValuation.gapBps} bps gap",
                                style = type.hash,
                                color = colors.ink2,
                            )
                        }

                        // Show TTL countdown ONLY when a live certificate countdown is active (P2-08)
                        if (slice.hasActiveTtl) {
                            TtlMeter(
                                remainingSeconds = slice.certificateRemainingSeconds,
                                totalSeconds = slice.certificateTotalSeconds,
                            )
                        }

                        // Collapsible certificate & wallet-visible verification preview (P0-06 + BringIntoViewRequester)
                        if (showCertificateDetails) {
                            val exec = slice.unsignedExecution
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .bringIntoViewRequester(certBringIntoView)
                                    .clip(RoundedCornerShape(radii.concentricInner(radii.card, 4.dp)))
                                    .background(colors.well)
                                    .border(1.dp, colors.lineHair, RoundedCornerShape(radii.concentricInner(radii.card, 4.dp)))
                                    .glacierTestTag("hpm.review.certificate-panel", "What your wallet will show")
                                    .padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Text("What your wallet will show", style = type.label, color = colors.ink)
                                if (exec == null || !exec.isCompleteAndValid()) {
                                    Text(
                                        text = "No verified unsigned execution artifact attached. Run local simulation against hpm serve.",
                                        style = type.body,
                                        color = colors.ink2,
                                    )
                                } else {
                                    when (val view = slice.walletVerification) {
                                        is WalletVerificationView.Safe -> {
                                            CertKeyValue("safeTxHash", EvmFormatValidator.abbreviateHex(view.safeTxHash))
                                            CertKeyValue("To", view.toShort)
                                            CertKeyValue("Nonce", "#${view.nonce}")
                                            CertKeyValue("Operation", view.operationLabel)
                                        }
                                        is WalletVerificationView.Eoa -> {
                                            CertKeyValue("To", view.toShort)
                                            CertKeyValue("Nonce", "#${view.nonce}")
                                            CertKeyValue("Value", if (privacyRedacted) GlacierAmountFormatter.PRIVACY_MASK else view.valueDisplay)
                                            CertKeyValue("Method", view.methodLabel)
                                        }
                                        is WalletVerificationView.Eip712 -> {
                                            CertKeyValue("domainHash", EvmFormatValidator.abbreviateHex(view.domainHash))
                                            CertKeyValue("messageHash", EvmFormatValidator.abbreviateHex(view.messageHash))
                                        }
                                        is WalletVerificationView.Passkey -> {
                                            CertKeyValue("RP ID", view.rpId)
                                            CertKeyValue("Challenge", view.challengeShort)
                                        }
                                        null -> {
                                            CertKeyValue("To", EvmFormatValidator.abbreviateHex(exec.to))
                                            CertKeyValue("Nonce", "#${exec.nonce}")
                                            CertKeyValue("Method", exec.methodLabel)
                                        }
                                    }
                                    CertKeyValue("From (submitter)", EvmFormatValidator.abbreviateHex(exec.submitter))
                                    CertKeyValue("Gas ceiling", exec.gasCeiling.toString())
                                }
                                HorizontalDivider(color = colors.lineHair)
                                CertKeyValue("Plan ID (HPM)", slice.planIdShort.ifBlank { "\u2014" })
                                CertKeyValue("Approval digest tail", slice.unsignedTx.digestFingerprint6.ifBlank { "\u2014" })
                                Text(
                                    text = "External wallets verify the native fields above, not HPM's internal Plan ID or Approval Digest.",
                                    style = type.axisTick,
                                    color = colors.ink3,
                                )
                            }
                        }

                        // Advisory caution confirmation input (only when required by core)
                        if (auth.requiresCautionConfirmation) {
                            OutlinedTextField(
                                value = slice.typedDigestInput,
                                onValueChange = onDigestInputChange,
                                label = { Text("Confirm Caution digest tail (${slice.unsignedTx.digestFingerprint6})") },
                                singleLine = true,
                                textStyle = type.code,
                                supportingText = slice.digestCheckMessage?.let { msg -> { Text(msg) } },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .glacierTestTag("hpm.review.digest-input", "Caution digest confirmation input"),
                            )
                        }

                        SignGateButton(
                            gate = gateUi,
                            onClick = onOpenSigningHandoff,
                            useHoldToArm = true,
                            testTagId = "hpm.review.handoff-wallet-btn",
                        )

                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            OutlinedButton(
                                onClick = onOpenSigningHandoff,
                                enabled = auth.canExportUnsignedJson || auth.canLaunchWallet,
                                border = BorderStroke(1.dp, colors.lineControl),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                                modifier = Modifier
                                    .glacierMinTouchTarget()
                                    .glacierTestTag("hpm.review.export-cta", "Export unsigned payload"),
                            ) {
                                Text(
                                    text = "Export unsigned",
                                    style = type.label,
                                    color = if (auth.canExportUnsignedJson || auth.canLaunchWallet) colors.ink else colors.ink3,
                                )
                            }
                            OutlinedButton(
                                onClick = { showCertificateDetails = !showCertificateDetails },
                                border = BorderStroke(1.dp, colors.lineHair),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                                modifier = Modifier.glacierMinTouchTarget(),
                            ) {
                                Text(if (showCertificateDetails) "Hide wallet fields" else "Wallet fields", style = type.label, color = colors.ink2)
                            }
                            if (operatingMode == OperatingMode.LIVE) {
                                OutlinedButton(
                                    onClick = onSimulate,
                                    border = BorderStroke(1.dp, colors.lineControl),
                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                                    modifier = Modifier
                                        .glacierMinTouchTarget()
                                        .glacierTestTag("hpm.review.resimulate-btn", "Re-simulate locally"),
                                ) {
                                    Text("Re-simulate", style = type.label, color = colors.ink)
                                }
                            }
                            if (operatingMode == OperatingMode.DEMO_LOCKED) {
                                OutlinedButton(
                                    onClick = onToggleHazardPreview,
                                    border = BorderStroke(1.dp, if (slice.hazardPreviewInjected) colors.garnetInk else colors.lineHair),
                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                                    modifier = Modifier
                                        .glacierMinTouchTarget()
                                        .glacierTestTag("hpm.review.inspect-hazard-btn", "Inspect Hazard"),
                                ) {
                                    Text(
                                        text = if (slice.hazardPreviewInjected) "Dismiss hazard" else "Inspect hazard",
                                        style = type.label,
                                        color = if (slice.hazardPreviewInjected) colors.garnetInk else colors.ink2,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        item(key = "strategy_title", contentType = "section_header") {
            Text(
                text = slice.strategyTitle,
                style = type.title,
                color = colors.ink,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = spacing.md, end = spacing.md, top = spacing.lg),
            )
        }

        // Evidence Section 1: Dual Valuation (Solo vs Joint cleanly separated — P1-11!)
        item(key = "dual_valuation", contentType = "dual_valuation") {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = spacing.md, end = spacing.md, top = spacing.lg)
                    .glacierTestTag("hpm.review.dual-valuation", "Dual valuation comparator"),
                verticalArrangement = Arrangement.spacedBy(spacing.sm),
            ) {
                HorizontalDivider(thickness = 1.dp, color = colors.lineHair)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(text = "Dual valuation", style = type.title, color = colors.ink)
                    val jointVal = slice.jointValuation
                    if (jointVal != null) {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedButton(
                                onClick = { showJoint = false },
                                border = BorderStroke(if (!showJoint) 1.5.dp else 1.dp, if (!showJoint) colors.signalInk else colors.lineHair),
                                modifier = Modifier
                                    .glacierMinTouchTarget(minWidth = 56.dp)
                                    .glacierTestTag("hpm.review.valuation-solo-btn", "Solo valuation (${slice.soloValuation.gapBps} bps)"),
                            ) {
                                Text("Solo (${slice.soloValuation.gapBps} bps)", style = type.label, color = colors.ink)
                            }
                            OutlinedButton(
                                onClick = { showJoint = true },
                                border = BorderStroke(if (showJoint) 1.5.dp else 1.dp, if (showJoint) colors.signalInk else colors.lineHair),
                                modifier = Modifier
                                    .glacierMinTouchTarget(minWidth = 56.dp)
                                    .glacierTestTag("hpm.review.valuation-joint-btn", "Joint valuation (${jointVal.gapBps} bps)"),
                            ) {
                                Text("Joint (${jointVal.gapBps} bps)", style = type.label, color = colors.ink)
                            }
                        }
                    }
                }

                FirnIceBar(
                    markDisplay = activeValuation.markDisplay,
                    realizableDisplay = activeValuation.realizableDisplay,
                    gapBps = activeValuation.gapBps,
                    realizableRatioBps = activeValuation.realizableRatioBps,
                    exitUnavailable = activeValuation.exitUnavailable,
                    privacyRedacted = privacyRedacted,
                    mandateCapBps = activeValuation.mandateCapBps,
                    gapPositionBpsOverride = logExitGapPositionBps(activeValuation.gapBps),
                    localeTag = localeTag,
                    title = activeValuation.scopeLabel,
                )

                // Separate reconciled Joint comparison readout (P1-11)
                val joint = slice.jointValuation
                if (showJoint && joint != null) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(colors.well, RoundedCornerShape(8.dp))
                            .border(1.dp, colors.lineHair, RoundedCornerShape(8.dp))
                            .glacierTestTag("hpm.review.joint-summary", "Joint exit aggregate friction ${joint.gapBps} bps")
                            .padding(10.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "Aggregate joint friction (${joint.gapBps} bps vs Solo ${slice.soloValuation.gapBps} bps)",
                            style = type.axisTick,
                            color = colors.ink2,
                            modifier = Modifier.weight(1f),
                        )
                        PrivacyRedactedText(
                            value = joint.aggregateFrictionDisplay ?: joint.gapAmountDisplay ?: "\u2014",
                            redacted = privacyRedacted,
                            style = type.hash,
                        )
                    }
                }
            }
        }

        // Evidence Section 2: Solo Proceeds Bridge Waterfall (flat e0, lazily virtualized)
        item(key = "proceeds_header", contentType = "section_header") {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = spacing.md, end = spacing.md, top = spacing.lg)
                    .glacierTestTag("hpm.review.proceeds-bridge", "Proceeds bridge waterfall"),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                HorizontalDivider(thickness = 1.dp, color = colors.lineHair)
                Spacer(modifier = Modifier.height(6.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(text = "Proceeds bridge (Solo plan)", style = type.title, color = colors.ink)
                    OutlinedButton(
                        onClick = onOpenRailMap,
                        border = BorderStroke(1.dp, colors.lineHair),
                        modifier = Modifier
                            .glacierMinTouchTarget()
                            .glacierTestTag("hpm.review.open-railmap-btn", "Open execution route map"),
                    ) {
                        Text("Inspect route", style = type.label, color = colors.ink)
                    }
                }
            }
        }

        itemsIndexed(
            items = slice.proceedsBridge,
            key = { index, line -> "proceeds:${line.id}#$index" },
            contentType = { _, _ -> "proceeds_row" },
        ) { _, line ->
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = spacing.md, end = spacing.md, top = 4.dp),
            ) {
                ProceedsWaterfallRow(
                    label = line.label,
                    amountDisplay = line.amountDisplay,
                    bpsDisplay = line.bpsDisplay,
                    barFraction = line.ratioBps / 10_000f,
                    isDeduction = line.isDeduction,
                    isNetTotal = line.isNetTotal,
                    privacyRedacted = privacyRedacted,
                )
            }
        }

        // Evidence Section 3: HpmPostConditionGuardV2 Checks (flat e0, lazily virtualized)
        item(key = "guards_header", contentType = "section_header") {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = spacing.md, end = spacing.md, top = spacing.lg),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                HorizontalDivider(thickness = 1.dp, color = colors.lineHair)
                Spacer(modifier = Modifier.height(2.dp))
                Text(text = "Post-condition guards", style = type.title, color = colors.ink)
            }
        }

        itemsIndexed(
            items = slice.guardChecks,
            key = { index, check -> "guard:${check.code}#$index" },
            contentType = { _, _ -> "guard_check" },
        ) { _, check ->
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = spacing.md, end = spacing.md, top = 8.dp)
                    .padding(vertical = 4.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                val glyph = when {
                    check.blocksApproval -> GlacierStatusGlyph.CRITICAL
                    check.passed -> GlacierStatusGlyph.SUCCEEDED
                    else -> GlacierStatusGlyph.CAUTION
                }
                GlacierStatusGlyphView(glyph = glyph, size = 18.dp)
                Column(modifier = Modifier.weight(1f)) {
                    Text(text = "${check.code} \u00b7 ${check.label}", style = type.bodyMediumWeight, color = colors.ink)
                    Text(text = check.detail, style = type.hash, color = colors.ink3)
                }
            }
        }

        item(key = "bottom_spacer", contentType = "spacer") {
            Spacer(modifier = Modifier.height(spacing.lg + spacing.md + spacing.lg))
        }
    }
}

@Composable
private fun CertKeyValue(label: String, value: String) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(text = label, style = type.axisTick, color = colors.ink3)
        Text(text = value, style = type.hash, color = colors.ink)
    }
}

private fun SignGateState.toUiModel(
    fallbackDigest6: String,
    authCanLaunch: Boolean,
    authLockReason: String?,
): SignGateUiModel = when (this) {
    is SignGateState.Ready -> SignGateUiModel(
        isArmed = isArmed && authCanLaunch,
        stateName = stateLabel,
        primaryLabel = if (authCanLaunch) "Hold to arm wallet export" else "Confirmation required",
        lockReason = authLockReason ?: lockReason,
        recoveryHint = recoveryHint,
        digestFingerprint6 = digestFingerprint6.ifBlank { fallbackDigest6 },
        isGarnetAuthority = false,
    )
    is SignGateState.BlockedByHazard -> SignGateUiModel(
        isArmed = false,
        stateName = stateLabel,
        primaryLabel = "Export blocked \u2014 Do not sign",
        lockReason = lockReason,
        recoveryHint = recoveryHint,
        isGarnetAuthority = true,
    )
    is SignGateState.Expired -> SignGateUiModel(
        isArmed = false,
        stateName = stateLabel,
        primaryLabel = "Expired \u2014 Do not sign",
        lockReason = lockReason,
        recoveryHint = recoveryHint,
        isGarnetAuthority = true,
    )
    is SignGateState.StaleBlockPin -> SignGateUiModel(
        isArmed = false,
        stateName = stateLabel,
        primaryLabel = if (offline) "Offline \u2014 Export locked" else "Stale block pin",
        lockReason = lockReason,
        recoveryHint = recoveryHint,
        isGarnetAuthority = false,
    )
    is SignGateState.MissingCertificate -> SignGateUiModel(
        isArmed = false,
        stateName = stateLabel,
        primaryLabel = if (demoMode) "Demo preview \u2014 Export locked" else "Simulation required",
        lockReason = authLockReason ?: lockReason,
        recoveryHint = recoveryHint,
        isGarnetAuthority = false,
    )
    is SignGateState.SimulationPending -> SignGateUiModel(
        isArmed = false,
        stateName = stateLabel,
        primaryLabel = "Simulating locally\u2026",
        lockReason = lockReason,
        recoveryHint = recoveryHint,
        isGarnetAuthority = false,
    )
}
