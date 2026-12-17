#if os(iOS) && canImport(ActivityKit)
import ActivityKit
import SwiftUI
import WidgetKit

/// Live Activity #4: Sentinel Active Threat / Autonomous Guardian Unwind Progress (SPEC-17 §3.1 / Journey B).
struct SentinelThreatLiveActivity: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: HpmSentinelActivityAttributes.self) { context in
            sentinelLockScreenBanner(context: context)
                .activityBackgroundTint(
                    context.state.tone == .critical ? HpmAmbientColors.darkGarnetWash : HpmAmbientColors.darkSurface
                )
                .activitySystemActionForegroundColor(HpmAmbientColors.darkInk)
        } dynamicIsland: { context in
            let accent = HpmAmbientColors.toneColor(context.state.tone.ambientTone, scheme: .dark)

            return DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    HStack(spacing: 5) {
                        Image(context.state.statusGlyphId)
                            .renderingMode(.template)
                            .resizable()
                            .frame(width: 14, height: 14)
                            .foregroundStyle(accent)
                        Text("Sentinel · \(context.attributes.compactChain)")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(HpmAmbientColors.darkInk)
                    }
                }
                DynamicIslandExpandedRegion(.trailing) {
                    Text(context.state.redacted ? "High Impact" : context.state.avoidedLossBpsText)
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(accent)
                }
                DynamicIslandExpandedRegion(.center) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(context.state.triggerKind)
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(HpmAmbientColors.darkInk)
                            .lineLimit(1)
                        Text("\(context.state.stageLabel) · \(context.attributes.policyName)")
                            .font(.system(size: 11))
                            .foregroundStyle(HpmAmbientColors.darkInk2)
                            .lineLimit(1)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .accessibilityIdentifier("hpm.island.expanded")
                }
                DynamicIslandExpandedRegion(.bottom) {
                    HStack {
                        Text(context.state.custodyModeLabel)
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(HpmAmbientColors.darkInk2)
                        Spacer()
                        // Zero direct signing from Live Activity — strictly opens triage!
                        Link(destination: URL(string: "hpm://sentinel/\(context.attributes.eventIdShort)") ?? URL(fileURLWithPath: "/")) {
                            Text("Open Triage")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(HpmAmbientColors.darkInk)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 4)
                                .background(Capsule().fill(HpmAmbientColors.darkGarnetWash))
                                .overlay(Capsule().strokeBorder(HpmAmbientColors.darkGarnetInk, lineWidth: 1))
                        }
                    }
                }
            } compactLeading: {
                // Strictly <= 5 chars
                HStack(spacing: 3) {
                    Image(context.state.statusGlyphId)
                        .renderingMode(.template)
                        .resizable()
                        .frame(width: 11, height: 11)
                        .foregroundStyle(accent)
                    Text(HpmAmbientColors.compactSlot5(context.attributes.compactChain))
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .foregroundStyle(HpmAmbientColors.darkInk)
                        .lineLimit(1)
                }
                .opacity(context.isStale ? 0.58 : 1.0)
                .accessibilityIdentifier("hpm.island.compact-leading")
            } compactTrailing: {
                let trail = context.isStale
                    ? "STALE"
                    : (context.state.tone == .sealed ? "SAFE" : (context.state.custodyModeLabel.contains("Guardian") ? "AUTO" : "ACT"))
                Text(HpmAmbientColors.compactSlot5(trail))
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    .foregroundStyle(context.isStale ? HpmAmbientColors.darkInk3 : (context.state.custodyModeLabel.contains("Guardian") ? HpmAmbientColors.darkSignalCore : accent))
                    .opacity(context.isStale ? 0.58 : 1.0)
                    .accessibilityIdentifier("hpm.island.compact-trailing")
            } minimal: {
                Image(context.state.statusGlyphId)
                    .renderingMode(.template)
                    .resizable()
                    .frame(width: 13, height: 13)
                    .foregroundStyle(accent)
            }
            .widgetURL(URL(string: "hpm://sentinel/\(context.attributes.eventIdShort)"))
        }
        .supplementalActivityFamilies([.small])
    }

    @ViewBuilder
    private func sentinelLockScreenBanner(context: ActivityViewContext<HpmSentinelActivityAttributes>) -> some View {
        let isCritical = context.state.tone == .critical
        let isProtected = context.state.tone == .sealed
        let border = isCritical ? HpmAmbientColors.darkGarnetInk : (isProtected ? HpmAmbientColors.darkLagoonInk : HpmAmbientColors.darkSaffronMark)

        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Label(
                    isProtected ? "Position Protected · Final Sealed" : "Sentinel · \(context.attributes.chainLabel)",
                    image: context.state.statusGlyphId
                )
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(border)
                Spacer()
                Text(context.state.redacted ? "High Impact" : context.state.avoidedLossBpsText)
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(HpmAmbientColors.darkInk)
            }
            Text(context.state.triggerKind)
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(HpmAmbientColors.darkInk)
            HStack {
                Text(context.state.stageLabel)
                    .font(.system(size: 11))
                    .foregroundStyle(HpmAmbientColors.darkInk2)
                Spacer()
                Text(context.isStale ? HpmAmbientColors.asOfLabel(date: context.state.observedAt) : context.state.custodyModeLabel)
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(context.isStale ? HpmAmbientColors.darkInk2 : border)
            }
        }
        .padding(14)
        .opacity(context.isStale ? 0.78 : 1.0)
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .strokeBorder(border, lineWidth: isCritical ? 2 : 1)
        )
    }
}
#endif
