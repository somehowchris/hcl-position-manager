import HpmGlacierKit
import SwiftUI
import UIKit

/// iOS/iPadOS `ui-v3` Review Desk screen (`hpm.review.*`).
/// - **Single bottom layer (Fable 5.2 P0 fix!):** NEVER stacks a floating `56pt` Export pill bar
///   above the floating Liquid Glass `TabView`! When browsing with the tab bar visible, `HoldToArmButton`
///   sits directly inside the full-bleed `VerdictBandView` hero and inline TTL `SignRail` card.
///   Inside focused export mode (`isExportDockFocused`), `.toolbar(.hidden, for: .tabBar)` hides the tab bar
///   so the Review Export dock is the **sole** bottom layer!
/// - Showcases real `review-contour-field` WebP monolith horizon, `TheLatchRingView`, `HoldToArmButton`,
///   protocol provenance strip, and seated `Unsigned export` card.
/// - Zero inline scenario pill spam on canvas — scenarios live cleanly in the top-bar menu!
struct IOSReviewScreen: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore
    let liveActivities: LiveActivityManager
    var onOpenSettings: (() -> Void)? = nil

    @State private var isExportDockFocused: Bool = false
    @State private var showCertificateSheet: Bool = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                if let banner = store.shell.handoffMismatchBanner {
                    HStack(spacing: GlacierSpacing.xs) {
                        GlacierStatusGlyphView(.caution, size: 14, color: theme.saffronInk)
                        Text(banner)
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink)
                        Spacer()
                        Button("Dismiss") {
                            store.dispatch(.setHandoffMismatchBanner(nil))
                        }
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.signalInk)
                        .buttonStyle(.plain)
                    }
                    .padding(GlacierSpacing.sm)
                    .background(theme.saffronWash)
                }

                // Top-level Panoramic Verdict Hero OR Garnet Hazard Slab (NEVER nested inside a card!)
                if let hazard = store.review.blockingHazard {
                    HazardSlabView(hazard: hazard, redacted: store.shell.privacyMode.isRedacted) {
                        store.dispatch(.focusHclLine(hazard.scoreFocusLine))
                        store.dispatch(.selectRoute(.score))
                    }
                    .padding(GlacierSpacing.md)
                } else if store.review.verdictKind == .expired {
                    HazardSlabView(
                        expiredExecutionId: store.review.executionId,
                        redacted: store.shell.privacyMode.isRedacted
                    ) {
                        store.dispatch(.requestSimulation)
                    }
                    .padding(GlacierSpacing.md)
                } else {
                    VerdictBandView(
                        review: store.review,
                        locale: store.shell.locale,
                        redacted: store.shell.privacyMode.isRedacted,
                        glowWinner: store.shell.activeGlowWinner,
                        compact: true,
                        heroCtaAccessibilityId: "hpm.review.hero-export-cta",
                        onDigestInputChanged: { store.dispatch(.updateTypedDigest($0)) },
                        onResimulate: { store.dispatch(.requestSimulation) },
                        onExportUnsigned: { store.dispatch(.presentSigningSheet(true)) },
                        onViewCertificate: { showCertificateSheet = true }
                    )
                }

                VStack(alignment: .leading, spacing: GlacierSpacing.md) {
                    SnapshotPinPill(
                        chainLabel: store.shell.pinnedChainLabel,
                        blockNumber: store.shell.pinnedBlock,
                        ageSeconds: store.shell.pinnedBlockAgeSecs,
                        connectivity: store.shell.connectivity,
                        isRefreshing: store.shell.isRefreshing,
                        locale: store.shell.locale
                    )

                    // Inline Certificate TTL & single authoritative Hold-to-Arm CTA (`hpm.review.sign-rail`)
                    VStack(alignment: .leading, spacing: GlacierSpacing.sm) {
                        if store.review.hasActiveTtl {
                            HStack(spacing: GlacierSpacing.sm) {
                                TheLatchRingView(
                                    sealSequence: store.review.sealSequence,
                                    remainingSeconds: store.review.certRemainingSecs,
                                    totalSeconds: store.review.certTotalDurationSecs,
                                    size: 34
                                )
                                TtlMeterView(
                                    remainingSeconds: store.review.certRemainingSecs,
                                    totalSeconds: store.review.certTotalDurationSecs,
                                    label: "Simulation certificate TTL"
                                )
                            }
                        } else {
                            HStack(spacing: GlacierSpacing.xs) {
                                GlacierStatusGlyphView(.incomplete, size: 15, color: theme.ink3)
                                Text(store.review.simulationError ?? store.review.signGate.recoverySentence)
                                    .glacierText(.axisTick)
                                    .foregroundStyle(theme.ink2)
                            }
                        }

                        if !isExportDockFocused {
                            HoldToArmButton(
                                state: store.review.signGate,
                                title: "Export unsigned payload",
                                fingerprintHex6: store.review.walletVerification.shortFingerprintHex6(fallback: store.review.approvalDigestHex6),
                                walletVisibleSummary: store.review.walletVerification.voiceOverSummary,
                                glowWinner: nil,
                                accessibilityId: "hpm.review.export-cta"
                            ) {
                                store.dispatch(.presentSigningSheet(true))
                            }
                            .frame(maxWidth: .infinity)
                        }
                    }
                    .padding(GlacierSpacing.md)
                    .glacierDataSurface(.e1SeatedFocalCard, cornerRadius: GlacierRadius.card)
                    .accessibilityElement(children: .contain)
                    .accessibilityIdentifier("hpm.review.sign-rail")

                    // Multi-sig `CollectingSignatures` waiting card when Safe co-signatures are pending
                    if let intent = store.handoff.activeIntent,
                       let brief = intent.coSignerBrief,
                       intent.signatureThreshold > 1 {
                        let shelfRem = intent.shelfLifeUnixMs > store.shell.nowUnixMs
                            ? Int((intent.shelfLifeUnixMs - store.shell.nowUnixMs) / 1000)
                            : 0
                        #if DEBUG || HPM_ALLOW_TEST_HARNESS
                        let debugCoSign: (() -> Void)? = { store.dispatch(.recordMultiSigSignature) }
                        #else
                        let debugCoSign: (() -> Void)? = nil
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
                                UIPasteboard.general.string = text
                            },
                            onReplaceAtSameNonce: {
                                store.dispatch(.replaceMultiSigAtSameNonce)
                            },
                            onSimulateCoSign: debugCoSign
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
                                Text("Solo").tag(false)
                                Text("Joint").tag(true)
                            }
                            .pickerStyle(.segmented)
                            .frame(width: 140)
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

                    // Proceeds Bridge waterfall
                    ProceedsBridgeView(
                        rows: store.review.proceedsBridge,
                        locale: store.shell.locale,
                        redacted: store.shell.privacyMode.isRedacted
                    )
                    .padding(.top, GlacierSpacing.sm)
                    .glacierHairlineTop()

                    // GuardV2 checklist
                    VStack(alignment: .leading, spacing: 0) {
                        Text("GuardV2 post-conditions")
                            .glacierText(.title)
                            .foregroundStyle(theme.ink)
                            .padding(.bottom, GlacierSpacing.xs)

                        ForEach(store.review.guardChecks) { check in
                            HStack(spacing: GlacierSpacing.sm) {
                                GlacierStatusGlyphView(check.passed ? .succeeded : .critical, size: 15)
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(check.label)
                                        .glacierText(.bodyMedium)
                                        .foregroundStyle(theme.ink)
                                    Text("\(check.selector) · \(check.detail)")
                                        .glacierText(.axisTick)
                                        .foregroundStyle(theme.ink3)
                                }
                                Spacer()
                            }
                            .padding(.vertical, 8)
                            .glacierHairlineTop()
                        }
                    }
                    .padding(.top, GlacierSpacing.sm)
                    .glacierHairlineTop()

                    // Side-by-side "What your wallet will show" card
                    WalletVerificationCardView(
                        verification: store.review.walletVerification,
                        planIdHex6: store.review.planId,
                        approvalDigestHex6: store.review.approvalDigestHex6,
                        chainLabel: store.review.chainLabel,
                        maxFeeCeilingDisplay: store.review.maxFeeCeilingDisplay
                    )
                }
                .padding(GlacierSpacing.md)
                .padding(.bottom, isExportDockFocused ? 84 : 24)
            }
        }
        .glacierScrollEdgeHardTop()
        .background(theme.canvas)
        .refreshable {
            await store.send(.refreshSnapshot)
        }
        // Single bottom layer guarantee: dock ONLY appears when TabBar is explicitly hidden!
        .safeAreaInset(edge: .bottom) {
            if isExportDockFocused {
                focusedSingleBottomExportDock
            }
        }
        .toolbar((isExportDockFocused || store.handoff.isSheetPresented) ? .hidden : .visible, for: .tabBar)
        .navigationTitle("Review")
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(
            (store.review.blockingHazard == nil && store.review.verdictKind != .expired && (store.review.verdictKind == .clean || store.review.verdictKind == .demoReadOnly))
                ? theme.glacierField
                : theme.canvas,
            for: .navigationBar
        )
        .toolbarColorScheme(
            (store.review.blockingHazard == nil && store.review.verdictKind != .expired && (store.review.verdictKind == .clean || store.review.verdictKind == .demoReadOnly))
                ? .dark
                : theme.colorScheme,
            for: .navigationBar
        )
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button {
                    store.dispatch(.togglePrivacy)
                } label: {
                    Image(systemName: store.shell.privacyMode.isRedacted ? "eye.slash" : "eye")
                }
                .accessibilityLabel("Toggle privacy redaction")
            }

            ToolbarItem(placement: .topBarTrailing) {
                Menu {
                    #if DEBUG || HPM_ALLOW_TEST_HARNESS
                    Picker(
                        "Scenario",
                        selection: Binding(
                            get: { store.review.simulationScenario },
                            set: { store.dispatch(.selectReviewScenario($0)) }
                        )
                    ) {
                        ForEach(ReviewSlice.ReviewScenarioPreset.allCases, id: \.self) { preset in
                            Text(preset.rawValue).tag(preset)
                        }
                    }
                    .pickerStyle(.inline)
                    Divider()
                    #endif
                    Button(isExportDockFocused ? "Exit focus export dock" : "Focus export dock") {
                        isExportDockFocused.toggle()
                    }
                    Button("Welcome & Setup (<60s)…") {
                        store.dispatch(.setOnboardingPresented(true))
                    }
                    if let onOpenSettings {
                        Button("Display & Accessibility…", action: onOpenSettings)
                    }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                .accessibilityLabel("Review options")
            }
        }
        .sheet(isPresented: $showCertificateSheet) {
            NavigationStack {
                List {
                    Section("Simulation certificate provenance") {
                        LabeledContent("Operating mode", value: store.shell.operatingMode.badgeLabel)
                        LabeledContent("Origin", value: store.review.reviewOrigin.badgeLabel)
                        LabeledContent("Plan ID", value: store.review.planId.isEmpty ? "—" : store.review.planId)
                        LabeledContent("Execution ID", value: store.review.executionId.isEmpty ? "—" : store.review.executionId)
                        LabeledContent("Approval digest", value: store.review.approvalDigestHex6.isEmpty ? "—" : store.review.approvalDigestHex6)
                        LabeledContent("Pinned block", value: "\(store.review.chainLabel) \(GlacierNumberFormatter.formatBlockPin(store.review.pinnedBlock, locale: store.shell.locale))")
                        LabeledContent("Block hash", value: store.review.pinnedBlockHashShort)
                    }
                    Section("Wallet-visible fields") {
                        WalletVerificationCardView(
                            verification: store.review.walletVerification,
                            planIdHex6: store.review.planId,
                            approvalDigestHex6: store.review.approvalDigestHex6,
                            chainLabel: store.review.chainLabel,
                            maxFeeCeilingDisplay: store.review.maxFeeCeilingDisplay,
                            compact: true
                        )
                        .listRowInsets(EdgeInsets())
                    }
                }
                .navigationTitle("Certificate")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button("Done") { showCertificateSheet = false }
                    }
                }
            }
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.visible)
        }
    }

    /// Sole bottom dock shown ONLY when `isExportDockFocused == true` (TabBar hidden — zero stacked bars!).
    /// Always displays certified Solo execution proceeds (NEVER Joint portfolio total, `P1-09`).
    private var focusedSingleBottomExportDock: some View {
        HStack(spacing: GlacierSpacing.sm) {
            VStack(alignment: .leading, spacing: 1) {
                Text("Digest \(store.review.approvalDigestHex6) · #\(store.review.nonce) · Solo")
                    .glacierText(.axisTick)
                    .foregroundStyle(theme.ink3)
                FormattedAmountText(
                    rawUnits: store.review.soloValuation.realizableUnits,
                    scale: store.review.soloValuation.scale,
                    symbol: store.review.soloValuation.symbol,
                    availability: store.review.soloValuation.availability,
                    locale: store.shell.locale,
                    redacted: store.shell.privacyMode.isRedacted,
                    role: .bodySemibold
                )
            }
            Spacer(minLength: 6)
            HoldToArmButton(
                state: store.review.signGate,
                title: "Export…",
                fingerprintHex6: store.review.walletVerification.shortFingerprintHex6(fallback: store.review.approvalDigestHex6),
                walletVisibleSummary: store.review.walletVerification.voiceOverSummary,
                glowWinner: nil,
                accessibilityId: "hpm.review.export-cta"
            ) {
                store.dispatch(.presentSigningSheet(true))
            }
            Button {
                isExportDockFocused = false
            } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(theme.ink2)
                    .frame(width: 32, height: 32)
                    .background(Circle().fill(theme.well))
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Show tab bar")
        }
        .padding(.horizontal, GlacierSpacing.md)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, minHeight: GlacierSpacing.mobileExportBarMinPt)
        .background(theme.surface)
        .glacierHairlineTop()
    }
}
