#if os(iOS) && canImport(ActivityKit)
import ActivityKit
import SwiftUI
import WidgetKit

/// Live Activity #3: External-Wallet Signing Handoff Countdown (NAT-005 / SPEC-17 §3.1).
/// Stays pinned in Dynamic Island OVER Safe{Mobile}, Rabby, MetaMask, Rainbow, or Coinbase Wallet:
/// - Bold tabular 6-hex `approval_digest` anti-phishing fingerprint (`39b4f2`)
/// - Hardware-clock local `Text(timerInterval:countsDown: true)` (ZERO per-second APNs pushes!)
/// - Shifts strictly to **Saffron** at `<= 20s` and **Garnet** (`"Expired — Do not sign"`) at `0s`!
struct SigningHandoffLiveActivity: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: HpmSigningHandoffActivityAttributes.self) { context in
            signingLockScreenBanner(context: context)
                .activityBackgroundTint(
                    context.state.effectiveTone(at: Date()) == .critical ? HpmAmbientColors.darkGarnetWash : HpmAmbientColors.darkSurface
                )
                .activitySystemActionForegroundColor(HpmAmbientColors.darkInk)
        } dynamicIsland: { context in
            DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    Text("Verify in \(context.attributes.targetWalletName)")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(HpmAmbientColors.darkInk)
                        .lineLimit(1)
                        .opacity(context.isStale ? 0.78 : 1.0)
                }
                DynamicIslandExpandedRegion(.trailing) {
                    VStack(alignment: .trailing, spacing: 1) {
                        ttlClockView(state: context.state, compact: false)
                        if context.isStale {
                            Text(HpmAmbientColors.asOfLabel(date: context.state.startedAt))
                                .font(.system(size: 9, design: .monospaced))
                                .foregroundStyle(HpmAmbientColors.darkInk2)
                        }
                    }
                    .opacity(context.isStale ? 0.78 : 1.0)
                }
                DynamicIslandExpandedRegion(.center) {
                    let tone = context.state.effectiveTone(at: Date())
                    VStack(spacing: 3) {
                        Text("Plan ID \u{2026}\(context.attributes.approvalDigestHex6)")
                            .font(.system(size: 18, weight: .semibold, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(tone == .critical ? HpmAmbientColors.darkGarnetInk : HpmAmbientColors.darkInk)
                            .privacySensitive()
                        Text("\(context.attributes.chainLabel) · verify wallet fields")
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundStyle(HpmAmbientColors.darkInk3)
                    }
                    .opacity(context.isStale ? 0.78 : 1.0)
                    .accessibilityIdentifier("hpm.island.expanded")
                }
                DynamicIslandExpandedRegion(.bottom) {
                    let tone = context.state.effectiveTone(at: Date())
                    VStack(spacing: 6) {
                        if tone == .critical {
                            Text("Expired — Do not sign")
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundStyle(HpmAmbientColors.darkGarnetInk)
                        } else if context.state.expiresAt > context.state.startedAt {
                            ProgressView(
                                timerInterval: context.state.startedAt...context.state.expiresAt,
                                countsDown: true
                            ) {
                                EmptyView()
                            } currentValueLabel: {
                                EmptyView()
                            }
                            .tint(tone == .caution ? HpmAmbientColors.darkSaffronMark : HpmAmbientColors.darkGlacier)
                        }
                        HStack {
                            Label(context.state.statusLabel, image: context.state.statusGlyphId)
                                .font(.system(size: 11, weight: .medium))
                                .foregroundStyle(HpmAmbientColors.toneColor(tone.ambientTone, scheme: .dark))
                            Spacer()
                            Link(destination: URL(string: "hpm://review") ?? URL(fileURLWithPath: "/")) {
                                Text("Return to Glacier")
                                    .font(.system(size: 11, weight: .medium))
                                    .foregroundStyle(HpmAmbientColors.darkInk)
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 3)
                                    .background(Capsule().fill(HpmAmbientColors.darkWell))
                            }
                        }
                    }
                }
            } compactLeading: {
                // Strictly <= 5 chars — NEVER ellipsizes 6-hex digests inside the compact Dynamic Island slot!
                let tone = context.state.effectiveTone(at: Date())
                HStack(spacing: 3) {
                    Image(context.state.statusGlyphId)
                        .renderingMode(.template)
                        .resizable()
                        .frame(width: 11, height: 11)
                        .foregroundStyle(HpmAmbientColors.toneColor(tone.ambientTone, scheme: .dark))
                    Text(HpmAmbientColors.compactSlot5(tone == .critical ? "EXPRD" : "SIGN"))
                        .font(.system(size: 11, weight: .bold, design: .monospaced))
                        .foregroundStyle(tone == .critical ? HpmAmbientColors.darkGarnetInk : HpmAmbientColors.darkInk)
                        .lineLimit(1)
                }
                .opacity(context.isStale ? 0.58 : 1.0)
                .accessibilityIdentifier("hpm.island.compact-leading")
            } compactTrailing: {
                Group {
                    if context.isStale {
                        Text("STALE")
                            .font(.system(size: 10, weight: .semibold, design: .monospaced))
                            .foregroundStyle(HpmAmbientColors.darkInk3)
                    } else {
                        ttlClockView(state: context.state, compact: true)
                    }
                }
                .opacity(context.isStale ? 0.58 : 1.0)
                .accessibilityIdentifier("hpm.island.compact-trailing")
            } minimal: {
                let tone = context.state.effectiveTone(at: Date())
                Image(tone == .critical ? "hpm.status.critical" : "hpm.status.awaiting-approval")
                    .renderingMode(.template)
                    .resizable()
                    .frame(width: 12, height: 12)
                    .foregroundStyle(HpmAmbientColors.toneColor(tone.ambientTone, scheme: .dark))
            }
            .widgetURL(URL(string: "hpm://review"))
        }
        .supplementalActivityFamilies([.small])
    }

    @ViewBuilder
    private func ttlClockView(state: HpmSigningHandoffActivityAttributes.ContentState, compact: Bool) -> some View {
        let now = Date()
        let tone = state.effectiveTone(at: now)
        let color: Color = {
            switch tone {
            case .critical: return HpmAmbientColors.darkGarnetInk
            case .caution: return HpmAmbientColors.darkSaffronInk
            default: return HpmAmbientColors.darkInk
            }
        }()

        if tone == .critical || now >= state.expiresAt {
            Text(compact ? "00:00" : "Expired")
                .font(.system(size: compact ? 11 : 12, weight: .semibold, design: .monospaced))
                .monospacedDigit()
                .foregroundStyle(HpmAmbientColors.darkGarnetInk)
        } else {
            Text(timerInterval: now...state.expiresAt, countsDown: true)
                .font(.system(size: compact ? 11 : 12, weight: .semibold, design: .monospaced))
                .monospacedDigit()
                .foregroundStyle(color)
                .frame(width: compact ? 42 : 52, alignment: .trailing)
        }
    }

    @ViewBuilder
    private func signingLockScreenBanner(context: ActivityViewContext<HpmSigningHandoffActivityAttributes>) -> some View {
        let now = Date()
        let tone = context.state.effectiveTone(at: now)
        let isExpired = (tone == .critical)

        VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Label(
                        isExpired ? "Expired — Do not sign" : "Verify wallet fields in \(context.attributes.targetWalletName)",
                        image: isExpired ? "hpm.status.critical" : context.state.statusGlyphId
                    )
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(isExpired ? HpmAmbientColors.darkGarnetInk : HpmAmbientColors.darkInk)
                    Spacer()
                    ttlClockView(state: context.state, compact: false)
                }

                HStack(alignment: .firstTextBaseline) {
                    Text("Plan ID \u{2026}\(context.attributes.approvalDigestHex6)")
                        .font(.system(size: 20, weight: .semibold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(isExpired ? HpmAmbientColors.darkGarnetInk : HpmAmbientColors.darkInk)
                        .privacySensitive()
                    Spacer()
                    Text("\(context.attributes.chainLabel) · \(context.attributes.executionIdShort)")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(HpmAmbientColors.darkInk3)
                        .privacySensitive()
                }

            if !isExpired && context.state.expiresAt > context.state.startedAt {
                ProgressView(
                    timerInterval: context.state.startedAt...context.state.expiresAt,
                    countsDown: true
                ) {
                    EmptyView()
                } currentValueLabel: {
                    EmptyView()
                }
                .tint(tone == .caution ? HpmAmbientColors.darkSaffronMark : HpmAmbientColors.darkGlacier)
            } else {
                Text("Expired — Do not sign in external wallet. Return to Glacier to re-simulate.")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(HpmAmbientColors.darkGarnetInk)
            }
        }
        .padding(14)
        .opacity(context.isStale ? 0.78 : 1.0)
        .overlay(alignment: .bottomTrailing) {
            if context.isStale {
                Text(HpmAmbientColors.asOfLabel(date: context.state.startedAt))
                    .font(.system(size: 9, design: .monospaced))
                    .foregroundStyle(HpmAmbientColors.darkInk2)
                    .padding(8)
            }
        }
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .strokeBorder(isExpired ? HpmAmbientColors.darkGarnetInk : (tone == .caution ? HpmAmbientColors.darkSaffronMark : .clear), lineWidth: isExpired ? 2 : 1)
        )
    }
}
#endif
