#if os(iOS) && canImport(ActivityKit)
import ActivityKit
import SwiftUI
import WidgetKit

/// Consolidated ONE Morphing Execution Live Activity (`Signing -> "Signed ✓" -> Confirming -> Bridging -> Sealed`).
/// - Renders opaque `#000000` Dynamic Island with Dark Glacier tokens unconditionally (zero material!).
/// - Compact slots are strictly bounded to **`<= 5` chars** so zero hex strings ever ellipsize!
/// - Displays **wallet-visible hash** (`safeTxHash` / `to` + `#nonce`) in expanded/Lock Screen views
///   and demotes BLAKE3 `approval_digest` to `"Plan ID"`.
/// - Explicit **`context.isStale` dimming** with `"as of HH:mm"` timestamp so stale states never masquerade as live.
/// - **ActivityKit timer tint caveat (`F13`):** relies on explicit scheduled `T-20s` (saffron) and `T+0s` (garnet)
///   state updates from `LiveActivityManager` rather than assuming SwiftUI recolors `Text(timerInterval:)` itself!
struct HpmExecutionActivity: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: HpmExecutionActivityAttributes.self) { context in
            lockScreenBanner(context: context)
                .activityBackgroundTint(
                    context.state.tone == .critical ? HpmAmbientColors.darkGarnetWash : HpmAmbientColors.darkSurface
                )
                .activitySystemActionForegroundColor(HpmAmbientColors.darkInk)
        } dynamicIsland: { context in
            let accent = HpmAmbientColors.toneColor(context.state.tone.ambientTone, scheme: .dark)
            let isStale = context.isStale
            let isDeadlineExpired = (context.state.stage == .signing && context.state.deadlineAt.map { $0 <= Date() } == true)
            let dim: Double = (isStale && !isDeadlineExpired) ? 0.72 : 1.0

            return DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    HStack(spacing: 5) {
                        Image(context.state.stage.glyphId)
                            .renderingMode(.template)
                            .resizable()
                            .frame(width: 13, height: 13)
                            .foregroundStyle(accent)
                        Text(context.state.stage.headline)
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(context.state.tone == .critical ? HpmAmbientColors.darkGarnetInk : HpmAmbientColors.darkInk)
                            .lineLimit(1)
                    }
                    .opacity(dim)
                }
                DynamicIslandExpandedRegion(.trailing) {
                    VStack(alignment: .trailing, spacing: 1) {
                        if let deadline = context.state.deadlineAt, context.state.stage == .signing, deadline > Date() {
                            Text(timerInterval: Date()...deadline, countsDown: true)
                                .font(.system(size: 12, weight: .semibold, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(accent)
                                .frame(width: 48, alignment: .trailing)
                        } else {
                            Text(context.state.confirmationsText)
                                .font(.system(size: 11, weight: .medium, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(accent)
                        }
                        if isStale {
                            Text(HpmAmbientColors.asOfLabel(date: context.state.updatedAt))
                                .font(.system(size: 9, design: .monospaced))
                                .foregroundStyle(HpmAmbientColors.darkInk3)
                        }
                    }
                    .opacity(dim)
                }
                DynamicIslandExpandedRegion(.center) {
                    VStack(spacing: 4) {
                        if context.state.stage == .signing || context.state.stage == .collectingSignatures {
                            Text(context.state.walletHashGrouped)
                                .font(.system(size: 15, weight: .semibold, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(HpmAmbientColors.darkInk)
                                .lineLimit(1)
                                .minimumScaleFactor(0.75)
                            Text("\(context.attributes.targetWalletName) · \(context.attributes.nonceDisplay) · Plan \(context.attributes.planIdHex6)")
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(HpmAmbientColors.darkInk3)
                                .lineLimit(1)
                        } else {
                            stageBar(step: context.state.stage.progressStep, accent: accent)
                            Text("\(context.attributes.routeShort) · \(context.state.statusLine)")
                                .font(.system(size: 11, weight: .medium))
                                .foregroundStyle(HpmAmbientColors.darkInk2)
                                .lineLimit(1)
                        }
                    }
                    .opacity(dim)
                    .accessibilityIdentifier("hpm.island.expanded")
                }
                DynamicIslandExpandedRegion(.bottom) {
                    HStack {
                        if let park = context.state.parkReason {
                            Text(park)
                                .font(.system(size: 10))
                                .foregroundStyle(HpmAmbientColors.darkInk2)
                                .lineLimit(1)
                        } else if context.state.stage == .expired || isDeadlineExpired {
                            Text("Expired — Do not sign in wallet")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(HpmAmbientColors.darkGarnetInk)
                        } else if isStale {
                            Text("Stale · \(HpmAmbientColors.asOfLabel(date: context.state.updatedAt))")
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(HpmAmbientColors.darkInk2)
                        } else {
                            Text(context.state.stage == .signedCheck ? "Safe to stay in wallet · tracking live" : context.state.statusLine)
                                .font(.system(size: 11))
                                .foregroundStyle(HpmAmbientColors.darkInk2)
                                .lineLimit(1)
                        }
                        Spacer()
                        Link(destination: URL(string: context.state.stage == .wave1Ready ? "hpm://sagas" : "hpm://review") ?? URL(fileURLWithPath: "/")) {
                            Text(context.state.stage == .wave1Ready ? "Wave 1" : "Open")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(HpmAmbientColors.darkOnAction)
                                .padding(.horizontal, 9)
                                .padding(.vertical, 3)
                                .background(Capsule().fill(HpmAmbientColors.darkAction))
                        }
                    }
                    .opacity(dim)
                }
            } compactLeading: {
                // Strictly <= 5 chars — NEVER ellipsizes hex digests!
                HStack(spacing: 3) {
                    Image(context.state.stage.glyphId)
                        .renderingMode(.template)
                        .resizable()
                        .frame(width: 11, height: 11)
                        .foregroundStyle(accent)
                    Text(HpmAmbientColors.compactSlot5(context.state.compactLead5))
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .foregroundStyle(HpmAmbientColors.darkInk)
                        .lineLimit(1)
                }
                .opacity(dim)
                .accessibilityIdentifier("hpm.island.compact-leading")
            } compactTrailing: {
                // Strictly <= 5 chars
                Group {
                    if let deadline = context.state.deadlineAt, context.state.stage == .signing, deadline > Date(), !isStale {
                        Text(timerInterval: Date()...deadline, countsDown: true)
                            .font(.system(size: 11, weight: .semibold, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(accent)
                            .frame(width: 38, alignment: .trailing)
                    } else {
                        Text(HpmAmbientColors.compactSlot5(isStale ? "STALE" : context.state.compactTrail5))
                            .font(.system(size: 11, weight: .semibold, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(accent)
                            .lineLimit(1)
                    }
                }
                .opacity(dim)
                .accessibilityIdentifier("hpm.island.compact-trailing")
            } minimal: {
                Image(context.state.stage.glyphId)
                    .renderingMode(.template)
                    .resizable()
                    .frame(width: 12, height: 12)
                    .foregroundStyle(accent)
                    .opacity(dim)
            }
            .widgetURL(URL(string: "hpm://review"))
        }
        .supplementalActivityFamilies([.small])
    }

    private func stageBar(step: Int, accent: Color) -> some View {
        HStack(spacing: 4) {
            ForEach(0..<4, id: \.self) { idx in
                Capsule()
                    .fill(idx < step ? HpmAmbientColors.darkLagoonMark : (idx == step ? accent : HpmAmbientColors.darkWell))
                    .frame(height: 5)
            }
        }
    }

    @ViewBuilder
    private func lockScreenBanner(context: ActivityViewContext<HpmExecutionActivityAttributes>) -> some View {
        let accent = HpmAmbientColors.toneColor(context.state.tone.ambientTone, scheme: .dark)
        let isStale = context.isStale

        VStack(alignment: .leading, spacing: 7) {
            HStack {
                Label(context.state.stage.headline, image: context.state.stage.glyphId)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(context.state.tone == .critical ? HpmAmbientColors.darkGarnetInk : HpmAmbientColors.darkInk)
                Spacer()
                if isStale {
                    Text(HpmAmbientColors.asOfLabel(date: context.state.updatedAt))
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(HpmAmbientColors.darkInk3)
                } else if let deadline = context.state.deadlineAt, context.state.stage == .signing, deadline > Date() {
                    Text(timerInterval: Date()...deadline, countsDown: true)
                        .font(.system(size: 12, weight: .semibold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(accent)
                } else {
                    Text(context.state.confirmationsText)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(accent)
                }
            }

            if context.state.stage == .signing || context.state.stage == .collectingSignatures {
                if let deadline = context.state.deadlineAt, context.state.stage == .signing, deadline <= Date() {
                    Text("Expired — Do not sign in external wallet")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(HpmAmbientColors.darkGarnetInk)
                } else {
                    Text(context.state.walletHashGrouped)
                        .font(.system(size: 16, weight: .semibold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(HpmAmbientColors.darkInk)
                        .privacySensitive()
                }
            } else {
                stageBar(step: context.state.stage.progressStep, accent: accent)
            }

            HStack {
                Text("\(context.attributes.routeShort) · \(context.attributes.nonceDisplay)")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(HpmAmbientColors.darkInk2)
                    .privacySensitive()
                Spacer()
                Text("Plan \(context.attributes.planIdHex6)")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(HpmAmbientColors.darkInk3)
            }
        }
        .padding(14)
        .opacity(isStale ? 0.78 : 1.0)
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .strokeBorder(
                    context.state.tone == .critical ? HpmAmbientColors.darkGarnetInk : (context.state.tone == .caution ? HpmAmbientColors.darkSaffronMark : .clear),
                    lineWidth: context.state.tone == .critical ? 2 : 1
                )
        )
    }
}
#endif
