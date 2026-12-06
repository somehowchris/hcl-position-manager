package dev.hpm.glacier.ui.screens

import androidx.compose.foundation.BorderStroke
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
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
 * Review Desk — Primary Pre-Execution Safety Gate (`ui-v3` panorama + Fable 5.2 upgrades).
 *
 * - Full-bleed dark `glacierField` [VerdictBand] (`#211120` Light / `#381e31` Dark w/ 1.dp poppy rules),
 *   [TheLatchRing] (`340ms` draw + `120ms` pulse -> counterclockwise TTL), centered verdict lead,
 *   `HoldToArmButton` (`colors.action`/`colors.onAction`) + `"View certificate"`, seamless
 *   `review_contour_field.webp` monolith horizon, and protocol provenance strip.
 * - **One-Card Ceiling:** ONE centered seated `Unsigned export` focal card (`e1`, `12.dp` radius)
 *   with subtle diagonal hairline connectors (`Pinned <chain> #<block>` / `Gas & L1 · <fee>`).
 * - **Clean verdict has ZERO 6-hex input box** (Fable 5.2 C2: external wallets never compute BLAKE3!).
 * - When `hazard != null` (`blocks_approval == true`), the 4-sided Garnet [HazardSlab]
 *   **replaces** [VerdictBand] at top level and locks every signing/export CTA.
 * - **Single bottom dock:** zero floating bottom bars stacked inside this screen.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ReviewScreen(
    slice: ReviewSlice,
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
    val scrollState = rememberScrollState()
    val scope = rememberCoroutineScope()

    var showJoint by remember { mutableStateOf(false) }
    var showCertificateDetails by remember { mutableStateOf(false) }
    val activeValuation = if (showJoint && slice.jointValuation != null) slice.jointValuation else slice.soloValuation
    val gateUi = slice.signGate.toUiModel(slice.unsignedTx.digestFingerprint6)

    val ttlShort = GlacierAmountFormatter.formatCountdownSeconds(slice.certificateRemainingSeconds)
    val provenanceLine = "Plan ${slice.planIdShort}  \u00b7  expires in $ttlShort  \u00b7  Pinned $pinnedChainLabel $pinnedBlockDisplay"
    val passedGuards = slice.guardChecks.count { it.passed }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scrollState),
    ) {
        // Top-level full-bleed Verdict Panorama OR 4-sided Garnet Hazard Slab (never nested!)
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
                primaryCtaLabel = if (slice.signGate.isArmed) "Export unsigned payload" else gateUi.primaryLabel,
                fingerprint6 = slice.unsignedTx.digestFingerprint6,
                primaryCtaEnabled = slice.signGate.isArmed,
                isGarnetLocked = slice.signGate.isGarnetAuthority,
                lockReason = slice.signGate.lockReason,
                recoveryHint = slice.signGate.recoveryHint,
                onArmPrimaryCta = onOpenSigningHandoff,
                onViewCertificate = {
                    showCertificateDetails = true
                    scope.launch { scrollState.animateScrollTo(480) }
                },
                showContourHorizon = true,
                showProvenanceStrip = true,
            )
        }

        // Subtle hairline connectors flanking the centered seated Unsigned export focal card
        Spacer(modifier = Modifier.height(spacing.xs))
        SeatedCardConnectorRules(
            leftLabel = "Pinned $pinnedChainLabel $pinnedBlockDisplay",
            rightLabel = "Gas & L1 \u00b7 ${if (privacyRedacted) GlacierAmountFormatter.PRIVACY_MASK else slice.unsignedTx.maxFeeDisplay}",
        )
        Spacer(modifier = Modifier.height(spacing.xs))

        // ONE centered seated focal surface (e1): Unsigned export card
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
                            TheLatchRing(
                                certificateSealed = slice.certificateSealed,
                                remainingSeconds = slice.certificateRemainingSeconds,
                                totalSeconds = slice.certificateTotalSeconds,
                                sealEpoch = slice.sealEpoch,
                                size = 24.dp,
                            )
                            StatusPill(
                                glyph = when {
                                    slice.signGate.isArmed -> GlacierStatusGlyph.FINAL_SEALED
                                    slice.signGate.isGarnetAuthority -> GlacierStatusGlyph.CRITICAL
                                    else -> GlacierStatusGlyph.CAUTION
                                },
                                label = slice.signGate.stateLabel,
                                tone = when {
                                    slice.signGate.isArmed -> GlacierPillTone.SEALED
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
                                text = "Plan ID ${slice.planIdShort} \u00b7 $pinnedChainLabel $pinnedBlockDisplay",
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

                    TtlMeter(
                        remainingSeconds = slice.certificateRemainingSeconds,
                        totalSeconds = slice.certificateTotalSeconds,
                    )

                    // Collapsible certificate & wallet-visible verification preview (Fable 5.2 C2)
                    if (showCertificateDetails) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(radii.concentricInner(radii.card, 4.dp)))
                                .background(colors.well)
                                .border(1.dp, colors.lineHair, RoundedCornerShape(radii.concentricInner(radii.card, 4.dp)))
                                .glacierTestTag("hpm.review.certificate-panel", "What your wallet will show")
                                .padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text("What your wallet will show", style = type.label, color = colors.ink)
                            when (val view = slice.walletVerification) {
                                is WalletVerificationView.Safe -> {
                                    CertKeyValue("safeTxHash", view.safeTxHash)
                                    CertKeyValue("To", view.toShort)
                                    CertKeyValue("Nonce", "#${view.nonce}")
                                    CertKeyValue("Operation", view.operationLabel)
                                }
                                is WalletVerificationView.Eoa -> {
                                    CertKeyValue("To", view.toShort)
                                    CertKeyValue("Nonce", "#${view.nonce}")
                                    CertKeyValue("Value", view.valueDisplay)
                                    CertKeyValue("Method", view.methodLabel)
                                }
                                is WalletVerificationView.Eip712 -> {
                                    CertKeyValue("domainHash", view.domainHash)
                                    CertKeyValue("messageHash", view.messageHash)
                                }
                                is WalletVerificationView.Passkey -> {
                                    CertKeyValue("RP ID", view.rpId)
                                    CertKeyValue("Challenge", view.challengeShort)
                                }
                                null -> {
                                    CertKeyValue("To", slice.unsignedTx.toDisplay)
                                    CertKeyValue("Nonce", "#${slice.unsignedTx.nonce}")
                                    CertKeyValue("Method", slice.unsignedTx.methodLabel)
                                }
                            }
                            HorizontalDivider(color = colors.lineHair)
                            CertKeyValue("Plan ID (internal BLAKE3)", slice.unsignedTx.digestFingerprint6)
                            Text(
                                text = "External wallets verify the native fields above, not HPM's internal Plan ID.",
                                style = type.axisTick,
                                color = colors.ink3,
                            )
                        }
                    }

                    // Clean verdict has NO 6-hex input box — shown strictly on Caution verdicts
                    if (slice.verdictKind == VerdictKind.CAUTION) {
                        OutlinedTextField(
                            value = slice.typedDigestInput,
                            onValueChange = onDigestInputChange,
                            label = { Text("Confirm Caution Plan ID (${slice.unsignedTx.digestFingerprint6})") },
                            singleLine = true,
                            textStyle = type.code,
                            supportingText = slice.digestCheckMessage?.let { msg -> { Text(msg) } },
                            modifier = Modifier
                                .fillMaxWidth()
                                .glacierTestTag("hpm.review.digest-input", "Caution plan ID confirmation input"),
                        )
                    }

                    // Primary external-wallet handoff Hold-to-Arm CTA (canonical hpm.review.handoff-wallet-btn)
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
                            enabled = slice.signGate.isArmed,
                            border = BorderStroke(1.dp, colors.lineControl),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                            modifier = Modifier
                                .glacierMinTouchTarget()
                                .glacierTestTag("hpm.review.export-cta", "Export unsigned payload"),
                        ) {
                            Text("Export unsigned", style = type.label, color = if (slice.signGate.isArmed) colors.ink else colors.ink3)
                        }
                        OutlinedButton(
                            onClick = { showCertificateDetails = !showCertificateDetails },
                            border = BorderStroke(1.dp, colors.lineHair),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                            modifier = Modifier.glacierMinTouchTarget(),
                        ) {
                            Text(if (showCertificateDetails) "Hide wallet fields" else "Wallet fields", style = type.label, color = colors.ink2)
                        }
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

        // Open editorial evidence sections sitting flat on canvas (e0 + 1.dp lineHair rules)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = spacing.md, vertical = spacing.lg),
            verticalArrangement = Arrangement.spacedBy(spacing.lg),
        ) {
            Text(
                text = slice.strategyTitle,
                style = type.title,
                color = colors.ink,
            )

            // Evidence Section 1: Dual Valuation + Shared Log Exit-Gap Ruler (1bp - 100%)
            Column(
                modifier = Modifier
                    .fillMaxWidth()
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
                    if (slice.jointValuation != null) {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedButton(
                                onClick = { showJoint = false },
                                border = BorderStroke(if (!showJoint) 1.5.dp else 1.dp, if (!showJoint) colors.signalInk else colors.lineHair),
                                modifier = Modifier.glacierMinTouchTarget(minWidth = 56.dp),
                            ) {
                                Text("Solo", style = type.label, color = colors.ink)
                            }
                            OutlinedButton(
                                onClick = { showJoint = true },
                                border = BorderStroke(if (showJoint) 1.5.dp else 1.dp, if (showJoint) colors.signalInk else colors.lineHair),
                                modifier = Modifier.glacierMinTouchTarget(minWidth = 56.dp),
                            ) {
                                Text("Joint", style = type.label, color = colors.ink)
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
            }

            // Evidence Section 2: Proceeds Bridge Waterfall (flat e0)
            Column(
                modifier = Modifier
                    .fillMaxWidth()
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
                    Text(text = "Proceeds bridge", style = type.title, color = colors.ink)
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
                slice.proceedsBridge.forEach { line ->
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

            // Evidence Section 3: HpmPostConditionGuardV2 Checks (flat e0)
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                HorizontalDivider(thickness = 1.dp, color = colors.lineHair)
                Spacer(modifier = Modifier.height(2.dp))
                Text(text = "Post-condition guards", style = type.title, color = colors.ink)
                slice.guardChecks.forEach { check ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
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
            }

            Spacer(modifier = Modifier.height(spacing.md))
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

private fun SignGateState.toUiModel(fallbackDigest6: String): SignGateUiModel = when (this) {
    is SignGateState.Ready -> SignGateUiModel(
        isArmed = isArmed,
        stateName = stateLabel,
        primaryLabel = "Hold to arm wallet export",
        lockReason = lockReason,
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
        lockReason = lockReason,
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
