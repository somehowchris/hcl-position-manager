import SwiftUI

/// Primary watchOS glance stack (SPEC-16 §5.2.4 / SPEC-17 §3.3).
/// - True `#000000` bezel background + `#21151e` (`glacierSurface`) 14pt cards.
/// - Digital Crown vertical position scrubber with `.sensoryFeedback(.selection)` detent ticks.
/// - Double Tap (`.handGestureShortcut(.primaryAction)`) executes strictly read-only advance/Handoff
///   actions with a `1,000ms` post-alert guard (NEVER bound to `SilencePassiveAlert` — silencing requires touch).
/// - `.privacySensitive()` automatically redacts monetary figures on wrist-down Always-On Display!
/// - ZERO signing or broadcast controls anywhere on watchOS (`NAT-007`).
struct WatchRootView: View {
    let store: WatchConnectivityStore

    @State private var crownSelection: Double = 0
    @State private var selectedCardIndex: Int = 0

    private let cardCount = 4

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 8) {
                    // 1. Sentinel Shield Status Card (`hpm.watch.shield-glance`)
                    NavigationLink {
                        WatchSentinelDetailView(store: store)
                    } label: {
                        sentinelGlanceCard
                    }
                    .buttonStyle(.plain)

                    // 2. Physical Second-Screen Wallet-Visible Hash (shown ONLY when authentic wallet hash exists, with `.privacySensitive()`, `P1-23`)
                    if let walletHash = store.snapshot.activeSigningWalletHash, !walletHash.isEmpty {
                        VStack(alignment: .leading, spacing: 4) {
                            Label(
                                "Verify in \(store.snapshot.activeSigningWalletName ?? "Wallet")",
                                image: "hpm.status.awaiting-approval"
                            )
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(HpmAmbientColors.darkSignalCore)
                            Text(walletHash)
                                .font(.system(size: 17, weight: .bold, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(HpmAmbientColors.darkInk)
                                .minimumScaleFactor(0.75)
                                .lineLimit(2)
                                .privacySensitive()
                            if let toShort = store.snapshot.activeSigningToShort {
                                let nonceStr = store.snapshot.activeSigningNonce.map { " · #\($0)" } ?? ""
                                Text("To \(toShort)\(nonceStr)")
                                    .font(.system(size: 10, design: .monospaced))
                                    .foregroundStyle(HpmAmbientColors.darkInk2)
                                    .lineLimit(1)
                                    .privacySensitive()
                            }
                            if let planId = store.snapshot.activeSigningDigestTail {
                                Text("Plan \(planId) · Second screen · 0 keys")
                                    .font(.system(size: 9.5, design: .monospaced))
                                    .foregroundStyle(HpmAmbientColors.darkInk3)
                            }
                        }
                        .padding(11)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(RoundedRectangle(cornerRadius: 14, style: .continuous).fill(HpmAmbientColors.darkSurface))
                        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(HpmAmbientColors.darkSignalCore, lineWidth: 1.5))
                        .accessibilityIdentifier("hpm.watch.second-screen-hash")
                    }

                    // 3. Active Bridge Saga Countdown
                    if let saga = store.snapshot.activeSagas.first {
                        NavigationLink {
                            WatchSagaDetailView(saga: saga, store: store)
                        } label: {
                            sagaGlanceCard(saga)
                        }
                        .buttonStyle(.plain)
                    }

                    // 4. Net Realizable & Minimum Health Factor (wrist-down `.privacySensitive()`!)
                    portfolioHealthCard

                    // 5. Quick Disarm-Only Policy Pause
                    NavigationLink {
                        WatchPolicyPauseView(store: store)
                    } label: {
                        HStack {
                            Image("hpm.status.caution")
                                .renderingMode(.template)
                                .resizable()
                                .frame(width: 14, height: 14)
                                .foregroundStyle(HpmAmbientColors.darkSaffronInk)
                            Text("Pause policy")
                                .font(.system(size: 13, weight: .medium))
                                .foregroundStyle(HpmAmbientColors.darkInk)
                            Spacer()
                            Text("Disarm")
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(HpmAmbientColors.darkInk3)
                        }
                        .padding(11)
                        .frame(minHeight: 44)
                        .background(RoundedRectangle(cornerRadius: 14, style: .continuous).fill(HpmAmbientColors.darkSurface))
                    }
                    .buttonStyle(.plain)

                    // Safe Double Tap primary wrist action
                    Button {
                        performPrimaryWristGesture()
                    } label: {
                        Label(primaryDoubleTapTitle, image: store.snapshot.statusGlyphId)
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(HpmAmbientColors.darkInk)
                            .frame(maxWidth: .infinity, minHeight: 44)
                            .background(Capsule().fill(HpmAmbientColors.darkWell))
                            .overlay(Capsule().strokeBorder(HpmAmbientColors.darkLineControl, lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                    .handGestureShortcut(.primaryAction)

                    if let note = store.lastStatusNote {
                        Text(note)
                            .font(.system(size: 10))
                            .foregroundStyle(HpmAmbientColors.darkLagoonInk)
                            .padding(.top, 2)
                    }

                    if store.isSnapshotStale {
                        Text("Stale · \(HpmAmbientColors.asOfLabel(unixMs: store.snapshot.generatedAtUnixMs))")
                            .font(.system(size: 9.5, design: .monospaced))
                            .foregroundStyle(HpmAmbientColors.darkInk3)
                            .padding(.top, 2)
                    }
                }
                .opacity(store.isSnapshotStale ? 0.65 : 1.0)
                .padding(.horizontal, 6)
                .padding(.vertical, 4)
            }
            .background(Color.black.ignoresSafeArea())
            .focusable(true)
            .digitalCrownRotation(
                $crownSelection,
                from: 0,
                through: Double(cardCount - 1),
                by: 1.0,
                sensitivity: .medium,
                isContinuous: false,
                isHapticFeedbackEnabled: true
            )
            .onChange(of: crownSelection) { _, newValue in
                let idx = Int(newValue.rounded())
                if idx != selectedCardIndex {
                    selectedCardIndex = idx
                    store.playHaptic(.tick)
                }
            }
            .sensoryFeedback(.selection, trigger: selectedCardIndex)
            .navigationTitle("Glacier")
        }
    }

    private var sentinelGlanceCard: some View {
        let isCritical = store.snapshot.sentinelSeverity >= 3
        let accent = HpmAmbientColors.toneColor(store.snapshot.tone, scheme: .dark)
        return VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 6) {
                Image(store.snapshot.statusGlyphId)
                    .renderingMode(.template)
                    .resizable()
                    .frame(width: 15, height: 15)
                    .foregroundStyle(accent)
                Text(store.snapshot.statusLabel)
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(accent)
                Spacer()
                Text("R\(Int(store.snapshot.smartStackRelevanceScore))")
                    .font(.system(size: 9, design: .monospaced))
                    .foregroundStyle(HpmAmbientColors.darkInk3)
            }
            Text(store.snapshot.sentinelSummary)
                .font(.system(size: 12))
                .foregroundStyle(HpmAmbientColors.darkInk)
                .lineLimit(2)
        }
        .padding(11)
        .frame(maxWidth: .infinity, minHeight: 54, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(isCritical ? HpmAmbientColors.darkGarnetWash : HpmAmbientColors.darkSurface)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(isCritical ? HpmAmbientColors.darkGarnetInk : HpmAmbientColors.darkLineHair, lineWidth: isCritical ? 1.6 : 0.8)
        )
        .accessibilityIdentifier("hpm.watch.shield-glance")
    }

    private func sagaGlanceCard(_ saga: WatchSagaSummary) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack {
                Image(saga.glyphId)
                    .renderingMode(.template)
                    .resizable()
                    .frame(width: 13, height: 13)
                    .foregroundStyle(HpmAmbientColors.darkSignalInk)
                Text(saga.routeLabel)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(HpmAmbientColors.darkInk)
                Spacer()
                Text("\(saga.etaSeconds)s")
                    .font(.system(size: 11, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(HpmAmbientColors.darkSignalCore)
            }
            ProgressView(value: Double(saga.phaseIndex), total: Double(max(1, saga.totalPhases)))
                .tint(HpmAmbientColors.darkSignalInk)
            Text("\(saga.phaseLabel) · \(saga.confirmationsText)")
                .font(.system(size: 10))
                .foregroundStyle(HpmAmbientColors.darkInk2)
                .lineLimit(1)
        }
        .padding(11)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 14, style: .continuous).fill(HpmAmbientColors.darkSurface))
    }

    private var portfolioHealthCard: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Realizable exit (Ice)")
                .font(.system(size: 10, weight: .medium))
                .foregroundStyle(HpmAmbientColors.darkInk3)
            Text(store.snapshot.privacyRedacted ? "••••" : store.snapshot.netRealizableDisplay)
                .font(.system(size: 18, weight: .medium))
                .monospacedDigit()
                .foregroundStyle(HpmAmbientColors.darkInk)
                .lineLimit(1)
                .minimumScaleFactor(0.75)
                .privacySensitive()
                .environment(\.layoutDirection, .leftToRight)
            HStack {
                Text("HF \(store.snapshot.minHealthFactorDisplay)")
                    .font(.system(size: 11, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(HpmAmbientColors.darkLagoonInk)
                Spacer()
                Text("Gap \(store.snapshot.exitGapBps) bp")
                    .font(.system(size: 10, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(HpmAmbientColors.darkInk3)
            }
        }
        .padding(11)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 14, style: .continuous).fill(HpmAmbientColors.darkSurface))
    }

    private var primaryDoubleTapTitle: String {
        if store.snapshot.sentinelSeverity >= 2 {
            return "Open Triage on iPhone"
        }
        return "Open Review on iPhone"
    }

    /// Double Tap NEVER binds to `SilencePassiveAlert` (silencing requires explicit touch).
    /// Enforces a `1,000ms` post-alert arrival guard before opening detail / companion Handoff.
    private func performPrimaryWristGesture() {
        guard !store.isDoubleTapGuarded else { return }
        if let urgent = store.snapshot.activeAlerts.first(where: { $0.severity >= 2 }) {
            store.handoffToCompanion(
                activityType: "org.hpm.glacier.activity.triage-sentinel",
                entityId: urgent.id,
                policyId: urgent.policyId,
                title: "Sentinel Triage"
            )
        } else {
            selectedCardIndex = (selectedCardIndex + 1) % cardCount
            crownSelection = Double(selectedCardIndex)
            store.handoffToCompanion(
                activityType: "org.hpm.glacier.activity.review-plan",
                entityId: "plan_current",
                title: "Review Desk"
            )
        }
    }
}
