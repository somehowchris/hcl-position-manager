#if os(iOS) && canImport(ActivityKit)
import ActivityKit
import SwiftUI
import WidgetKit

/// Live Activity #1: Cross-Chain Bridge Saga Progress (Wave 0 -> Transit ETA -> Finality -> Wave 1 Ready -> Settled).
/// Adopts `.supplementalActivityFamilies([.small])` for watchOS Smart Stack mirroring (SPEC-17 §3.1).
struct BridgeSagaLiveActivity: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: HpmSagaActivityAttributes.self) { context in
            lockScreenBanner(context: context)
                .activityBackgroundTint(HpmAmbientColors.darkSurface)
                .activitySystemActionForegroundColor(HpmAmbientColors.darkInk)
        } dynamicIsland: { context in
            DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    HStack(spacing: 6) {
                        Image("hpm.brand.alpine-peak")
                            .renderingMode(.template)
                            .resizable()
                            .frame(width: 14, height: 14)
                            .foregroundStyle(HpmAmbientColors.darkGlacier)
                        Text("\(context.attributes.bridgeProtocol) · \(context.attributes.compactRoute)")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(HpmAmbientColors.darkInk)
                            .lineLimit(1)
                    }
                }
                DynamicIslandExpandedRegion(.trailing) {
                    Text(context.state.confirmationsText)
                        .font(.system(size: 12, weight: .medium, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(HpmAmbientColors.toneColor(context.state.tone.ambientTone, scheme: .dark))
                }
                DynamicIslandExpandedRegion(.center) {
                    pearlChainStrip(
                        phaseIndex: context.state.phaseIndex,
                        totalPhases: max(1, context.state.totalPhases),
                        tone: context.state.tone
                    )
                    .padding(.vertical, 4)
                    .accessibilityIdentifier("hpm.island.expanded")
                }
                DynamicIslandExpandedRegion(.bottom) {
                    HStack {
                        Image(context.state.statusGlyphId)
                            .renderingMode(.template)
                            .resizable()
                            .frame(width: 13, height: 13)
                            .foregroundStyle(HpmAmbientColors.toneColor(context.state.tone.ambientTone, scheme: .dark))
                        Text(context.state.phaseLabel)
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(HpmAmbientColors.darkInk)
                        Spacer()
                        if context.state.phaseIndex == 3 {
                            Link(destination: URL(string: "hpm://sagas/\(context.attributes.sagaIdShort)") ?? URL(fileURLWithPath: "/")) {
                                Text("Review Wave 1")
                                    .font(.system(size: 11, weight: .medium))
                                    .foregroundStyle(HpmAmbientColors.darkCanvas)
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 4)
                                    .background(Capsule().fill(HpmAmbientColors.darkSaffronMark))
                            }
                        } else if let range = context.state.etaRange {
                            Text(timerInterval: range, countsDown: true)
                                .font(.system(size: 12, weight: .medium, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(HpmAmbientColors.darkInk2)
                                .frame(maxWidth: 56, alignment: .trailing)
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
                        .foregroundStyle(HpmAmbientColors.toneColor(context.state.tone.ambientTone, scheme: .dark))
                    Text(HpmAmbientColors.compactSlot5(context.attributes.compactRoute))
                        .font(.system(size: 11, weight: .medium, design: .monospaced))
                        .foregroundStyle(HpmAmbientColors.darkInk)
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
                    } else if context.state.phaseIndex == 3 {
                        Text("W1")
                            .font(.system(size: 11, weight: .semibold, design: .monospaced))
                            .foregroundStyle(HpmAmbientColors.darkSaffronInk)
                    } else if let range = context.state.etaRange {
                        Text(timerInterval: range, countsDown: true)
                            .font(.system(size: 11, weight: .medium, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(HpmAmbientColors.darkInk)
                            .frame(width: 38, alignment: .trailing)
                    } else {
                        Text(HpmAmbientColors.compactSlot5("\(context.state.phaseIndex)/\(context.state.totalPhases)"))
                            .font(.system(size: 11, weight: .medium, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(HpmAmbientColors.darkLagoonInk)
                    }
                }
                .opacity(context.isStale ? 0.58 : 1.0)
                .accessibilityIdentifier("hpm.island.compact-trailing")
            } minimal: {
                Gauge(
                    value: Double(context.state.phaseIndex),
                    in: 0...Double(max(1, context.state.totalPhases))
                ) {
                    Image(context.state.statusGlyphId)
                        .renderingMode(.template)
                        .resizable()
                        .frame(width: 10, height: 10)
                }
                .gaugeStyle(.accessoryCircularCapacity)
                .tint(HpmAmbientColors.toneColor(context.state.tone.ambientTone, scheme: .dark))
            }
            .widgetURL(URL(string: "hpm://sagas/\(context.attributes.sagaIdShort)"))
        }
        .supplementalActivityFamilies([.small])
    }

    @ViewBuilder
    private func lockScreenBanner(context: ActivityViewContext<HpmSagaActivityAttributes>) -> some View {
        let accent = HpmAmbientColors.toneColor(context.state.tone.ambientTone, scheme: .dark)
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Image("hpm.brand.alpine-peak")
                    .renderingMode(.template)
                    .resizable()
                    .frame(width: 14, height: 14)
                    .foregroundStyle(HpmAmbientColors.darkGlacier)
                Text(context.state.redacted ? "\(context.attributes.compactRoute) · ••••" : context.attributes.routeLabel)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(HpmAmbientColors.darkInk)
                    .lineLimit(1)
                Spacer()
                Text(context.state.confirmationsText)
                    .font(.system(size: 11, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(accent)
            }

            pearlChainStrip(
                phaseIndex: context.state.phaseIndex,
                totalPhases: max(1, context.state.totalPhases),
                tone: context.state.tone
            )

            HStack {
                Label(context.state.phaseLabel, image: context.state.statusGlyphId)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(HpmAmbientColors.darkInk2)
                Spacer()
                if context.isStale {
                    Text(HpmAmbientColors.asOfLabel(date: context.state.etaRange?.lowerBound ?? Date()))
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(HpmAmbientColors.darkInk3)
                } else if let range = context.state.etaRange, context.state.phaseIndex < 3 {
                    Text(timerInterval: range, countsDown: true)
                        .font(.system(size: 12, weight: .medium, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(HpmAmbientColors.darkInk)
                } else if context.state.phaseIndex == 3 {
                    Text("Tap to approve Wave 1")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(HpmAmbientColors.darkSaffronInk)
                }
            }
        }
        .padding(14)
        .opacity(context.isStale ? 0.60 : 1.0)
    }

    private func pearlChainStrip(phaseIndex: Int, totalPhases: Int, tone: HpmActivityTone) -> some View {
        let accent = HpmAmbientColors.toneColor(tone.ambientTone, scheme: .dark)
        return HStack(spacing: 4) {
            Text("W0")
                .font(.system(size: 10, design: .monospaced))
                .foregroundStyle(HpmAmbientColors.darkInk3)
            ForEach(0..<totalPhases, id: \.self) { step in
                let done = step < phaseIndex
                let active = step == phaseIndex
                Capsule()
                    .fill(done ? HpmAmbientColors.darkLagoonMark : (active ? accent : HpmAmbientColors.darkWell))
                    .frame(height: 5)
                    .overlay(Capsule().strokeBorder(HpmAmbientColors.darkLineHair, lineWidth: 0.7))
            }
            Text("W1")
                .font(.system(size: 10, design: .monospaced))
                .foregroundStyle(HpmAmbientColors.darkInk3)
        }
    }
}
#endif
