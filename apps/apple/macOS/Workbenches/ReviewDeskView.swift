import AppKit
import HpmGlacierKit
import SwiftUI

/// macOS `ui-v3` Review Desk workbench (`hpm.review.*`).
/// - Full-bleed dark `glacierField` panoramic `VerdictBandView` showcasing `review-contour-field` monolith horizon,
///   `TheLatchRingView`, `HoldToArmButton`, protocol provenance strip, and centered seated `Unsigned export` card
///   with architectural hairline connectors (ZERO inline scenario pill spam — scenarios live in `View` menu & `Cmd+K`!).
/// - Replaces `VerdictBandView` completely with Garnet `HazardSlabView` when `blocksApproval == true` or `expired`.
/// - Open hairline-divided evidence sections below the fold (strict One-Card Ceiling, `maxWidth: 960`).
/// - Calm bottom-docked Sign Rail (`Net exit | Latch + TTL | Export for signing…`).
struct ReviewDeskView: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore

    var body: some View {
        ScrollView {
            VStack(alignment: .center, spacing: 0) {
                // Full-bleed Top-level Panoramic Verdict Hero OR Garnet Hazard Slab (NEVER nested!)
                if let hazard = store.review.blockingHazard {
                    HazardSlabView(hazard: hazard, redacted: store.shell.privacyMode.isRedacted) {
                        store.dispatch(.focusHclLine(hazard.scoreFocusLine))
                        store.dispatch(.selectRoute(.score))
                    }
                    .padding(GlacierSpacing.lg)
                    .frame(maxWidth: 960)
                } else if store.review.verdictKind == .expired {
                    HazardSlabView(expiredExecutionId: store.review.executionId) {
                        store.dispatch(.requestSimulation)
                    }
                    .padding(GlacierSpacing.lg)
                    .frame(maxWidth: 960)
                } else {
                    VerdictBandView(
                        review: store.review,
                        locale: store.shell.locale,
                        redacted: store.shell.privacyMode.isRedacted,
                        glowWinner: store.shell.activeGlowWinner,
                        compact: false,
                        heroCtaAccessibilityId: "hpm.review.hero-export-cta",
                        onDigestInputChanged: { store.dispatch(.updateTypedDigest($0)) },
                        onResimulate: { store.dispatch(.requestSimulation) },
                        onExportUnsigned: { store.dispatch(.presentSigningSheet(true)) },
                        onViewCertificate: {
                            if !store.shell.inspectorVisible {
                                store.dispatch(.toggleInspector)
                            }
                        }
                    )
                }

                // Open hairline-divided evidence sections below the horizon (zero nested cards)
                VStack(alignment: .leading, spacing: GlacierSpacing.xl) {
                    // Strategy provenance subtitle line
                    HStack(alignment: .firstTextBaseline) {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: GlacierSpacing.xs) {
                                Text(store.review.strategyTitle)
                                    .glacierText(.title)
                                    .foregroundStyle(theme.ink)
                                StatusPillView(
                                    symbol: store.review.sourceStale ? .caution : .simulated,
                                    label: store.review.sourceStale ? "Edited · Re-simulate" : store.review.reviewOrigin.badgeLabel,
                                    compact: true
                                )
                            }
                            Text("Plan \(store.review.planId.isEmpty ? "—" : store.review.planId) · Execution \(store.review.executionId.isEmpty ? "—" : store.review.executionId) · Nonce #\(store.review.nonce)")
                                .glacierText(.hash)
                                .foregroundStyle(theme.ink3)
                            if let simErr = store.review.simulationError {
                                Text(simErr)
                                    .glacierText(.axisTick)
                                    .foregroundStyle(theme.garnetInk)
                            }
                        }
                        Spacer()
                        Button(store.review.isSimulating ? "Simulating…" : "Re-simulate") {
                            store.dispatch(.requestSimulation)
                        }
                        .glacierText(.label)
                        .foregroundStyle(theme.signalInk)
                        .buttonStyle(.plain)
                        .disabled(store.review.isSimulating)
                    }
                    .padding(.top, GlacierSpacing.md)
                    .glacierHairlineTop()

                    // Active Multi-Sig Safe queue when signatures are being collected
                    if let intent = store.handoff.activeIntent,
                       let brief = intent.coSignerBrief,
                       intent.signatureThreshold > 1 {
                        let shelfRem = intent.shelfLifeUnixMs > store.shell.nowUnixMs
                            ? Int((intent.shelfLifeUnixMs - store.shell.nowUnixMs) / 1000)
                            : 0
                        #if DEBUG || HPM_ALLOW_TEST_HARNESS
                        let simulateCoSignAction: (() -> Void)? = {
                            store.dispatch(.recordMultiSigSignature)
                        }
                        #else
                        let simulateCoSignAction: (() -> Void)? = nil
                        #endif
                        CollectingSignaturesView(
                            signedCount: intent.signedCount,
                            threshold: intent.signatureThreshold,
                            totalOwners: max(intent.signatureThreshold, intent.signers.count),
                            shelfLifeRemainingSecs: shelfRem,
                            signers: intent.signers,
                            brief: brief,
                            canShareBrief: store.review.exportAuthorization.canShareCosignerBrief,
                            canReplace: intent.canReplace,
                            onCopyBrief: { text in
                                guard store.review.exportAuthorization.canShareCosignerBrief else { return }
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(text, forType: .string)
                            },
                            onReplaceAtSameNonce: {
                                store.dispatch(.replaceMultiSigAtSameNonce)
                            },
                            onSimulateCoSign: simulateCoSignAction
                        )
                    }

                    // Dual Valuation: Firn & Ice Comparator + Shared Log Exit-Gap Ruler (1bp–100%)
                    VStack(alignment: .leading, spacing: GlacierSpacing.sm) {
                        HStack {
                            Text("Dual valuation")
                                .glacierText(.title)
                                .foregroundStyle(theme.ink)
                            Spacer()
                            Picker(
                                "Scope",
                                selection: Binding(
                                    get: { store.review.showJointView },
                                    set: { store.dispatch(.toggleJointValuation($0)) }
                                )
                            ) {
                                Text("Solo exit").tag(false)
                                Text("Joint fleet").tag(true)
                            }
                            .pickerStyle(.segmented)
                            .frame(width: 200)
                        }

                        FirnIceBarView(
                            valuation: store.review.activeValuation,
                            mandateLimitBps: store.review.mandateLimitBps,
                            locale: store.shell.locale,
                            redacted: store.shell.privacyMode.isRedacted
                        )
                    }
                    .padding(.top, GlacierSpacing.sm)
                    .glacierHairlineTop()

                    // Signed Proceeds Bridge waterfall
                    ProceedsBridgeView(
                        rows: store.review.proceedsBridge,
                        locale: store.shell.locale,
                        redacted: store.shell.privacyMode.isRedacted
                    )
                    .padding(.top, GlacierSpacing.sm)
                    .glacierHairlineTop()

                    // HpmPostConditionGuardV2 checks (open hairline rows)
                    VStack(alignment: .leading, spacing: 0) {
                        HStack {
                            Text("HpmPostConditionGuardV2 verification")
                                .glacierText(.title)
                                .foregroundStyle(theme.ink)
                            Spacer()
                            StatusPillView(
                                symbol: store.review.blockingHazard == nil ? .succeeded : .critical,
                                label: store.review.blockingHazard == nil ? "\(store.review.guardChecks.count)/\(store.review.guardChecks.count) passed" : "Blocked",
                                compact: true
                            )
                        }
                        .padding(.bottom, GlacierSpacing.sm)

                        ForEach(store.review.guardChecks) { check in
                            HStack(spacing: GlacierSpacing.sm) {
                                GlacierStatusGlyphView(check.passed ? .succeeded : .critical, size: 15)
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(check.label)
                                        .glacierText(.bodyMedium)
                                        .foregroundStyle(theme.ink)
                                    Text(check.detail)
                                        .glacierText(.axisTick)
                                        .foregroundStyle(theme.ink3)
                                }
                                Spacer()
                                Text(check.selector)
                                    .glacierText(.hash)
                                    .foregroundStyle(theme.ink3)
                            }
                            .padding(.vertical, 8)
                            .glacierHairlineTop()
                        }
                    }
                    .padding(.top, GlacierSpacing.sm)
                    .glacierHairlineTop()

                    // Wallet-visible side-by-side verification (demotes BLAKE3 to internal Plan ID)
                    WalletVerificationCardView(
                        verification: store.review.walletVerification,
                        planIdHex6: store.review.planId,
                        approvalDigestHex6: store.review.approvalDigestHex6,
                        chainLabel: store.review.chainLabel,
                        maxFeeCeilingDisplay: store.review.maxFeeCeilingDisplay
                    )
                }
                .padding(.horizontal, GlacierSpacing.xl)
                .padding(.bottom, GlacierSpacing.xl)
                .frame(maxWidth: 960, alignment: .leading)
            }
        }
        .glacierScrollEdgeHardTop()
        .background(theme.canvas)
        // Bottom-docked calm Sign Rail (Net exit | TTL | Export for signing…)
        .safeAreaInset(edge: .bottom, spacing: 0) {
            bottomDockedSignRail
        }
    }

    private var bottomDockedSignRail: some View {
        let canCopy = store.review.exportAuthorization.canCopy && !store.review.unsignedPayloadJson.isEmpty
        return HStack(spacing: GlacierSpacing.lg) {
            // 1. Frame-0 certified Solo Net realizable exit (NEVER bound to Joint fleet valuation, `P1-09`!)
            VStack(alignment: .leading, spacing: 1) {
                Text("Certified solo exit · Zero custody")
                    .glacierText(.axisTick)
                    .foregroundStyle(theme.ink3)
                FormattedAmountText(
                    rawUnits: store.review.soloValuation.realizableUnits,
                    scale: store.review.soloValuation.scale,
                    symbol: store.review.soloValuation.symbol,
                    availability: store.review.soloValuation.availability,
                    locale: store.shell.locale,
                    redacted: store.shell.privacyMode.isRedacted,
                    role: .title
                )
            }

            if store.review.hasActiveTtl {
                Divider().frame(height: 28).overlay(theme.lineHair)

                // 2. Live The Latch ring + Saffron-Clock TTL meter (only when an active certificate exists, `P1-04`)
                HStack(spacing: GlacierSpacing.xs) {
                    TheLatchRingView(
                        sealSequence: store.review.sealSequence,
                        remainingSeconds: store.review.certRemainingSecs,
                        totalSeconds: store.review.certTotalDurationSecs,
                        size: 28
                    )
                    TtlMeterView(
                        remainingSeconds: store.review.certRemainingSecs,
                        totalSeconds: store.review.certTotalDurationSecs,
                        label: "TTL",
                        compact: true
                    )
                    .frame(width: 150)
                }
            }

            Spacer(minLength: GlacierSpacing.sm)

            // 3. Calm secondary copy JSON button (strictly bound to `exportAuthorization.canCopy`, `P1-03`)
            Button {
                guard canCopy else { return }
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(store.review.unsignedPayloadJson, forType: .string)
                GlacierHaptics.shared.play(.confirm, disabled: store.testConfig.disableMotion)
            } label: {
                Text("Copy JSON")
                    .glacierText(.label)
                    .foregroundStyle(canCopy ? theme.ink : theme.ink3)
                    .padding(.horizontal, 12)
                    .frame(minHeight: 38)
                    .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.well))
                    .overlay(RoundedRectangle(cornerRadius: GlacierRadius.input).strokeBorder(theme.lineControl, lineWidth: 1))
            }
            .buttonStyle(.plain)
            .disabled(!canCopy)

            // 4. Primary Hold-to-Arm CTA (`hpm.review.export-cta`, palette.action / onAction)
            HoldToArmButton(
                state: store.review.signGate,
                title: "Export for signing…",
                fingerprintHex6: store.review.walletVerification.shortFingerprintHex6(fallback: store.review.approvalDigestHex6),
                walletVisibleSummary: store.review.walletVerification.voiceOverSummary,
                glowWinner: nil,
                accessibilityId: "hpm.review.export-cta"
            ) {
                store.dispatch(.presentSigningSheet(true))
            }
        }
        .padding(.horizontal, GlacierSpacing.lg)
        .padding(.vertical, 12)
        .frame(maxWidth: .infinity)
        .background(theme.surface)
        .glacierHairlineTop()
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("hpm.review.sign-rail")
    }
}
