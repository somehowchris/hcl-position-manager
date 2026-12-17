#if os(iOS) && canImport(ActivityKit)
import ActivityKit
import SwiftUI
import WidgetKit

/// Live Activity #2: Pending Transaction Inclusion & Confirmation Counter (SPEC-17 §3.1).
struct PendingTxLiveActivity: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: HpmTxInclusionActivityAttributes.self) { context in
            lockScreenBanner(context: context)
                .activityBackgroundTint(HpmAmbientColors.darkSurface)
                .activitySystemActionForegroundColor(HpmAmbientColors.darkInk)
        } dynamicIsland: { context in
            let isSealed = context.state.currentConfirmations >= context.state.targetConfirmations
            let accent = HpmAmbientColors.toneColor(context.state.tone.ambientTone, scheme: .dark)

            return DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    Text("\(context.attributes.chainLabel) · Nonce \(context.attributes.nonceDisplay)")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(HpmAmbientColors.darkInk)
                }
                DynamicIslandExpandedRegion(.trailing) {
                    Text(context.attributes.txHashShort)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(HpmAmbientColors.darkInk2)
                }
                DynamicIslandExpandedRegion(.center) {
                    VStack(alignment: .leading, spacing: 5) {
                        HStack {
                            Text("\(context.state.currentConfirmations) / \(context.state.targetConfirmations) \(context.attributes.chainLabel) blocks")
                                .font(.system(size: 12, weight: .medium, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(HpmAmbientColors.darkInk)
                            Spacer()
                            Text(context.state.pinnedBlockDisplay)
                                .font(.system(size: 11, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(HpmAmbientColors.darkInk3)
                        }
                        ProgressView(
                            value: Double(context.state.currentConfirmations),
                            total: Double(max(1, context.state.targetConfirmations))
                        )
                        .tint(isSealed ? HpmAmbientColors.darkLagoonMark : HpmAmbientColors.darkSignalCore)
                    }
                    .accessibilityIdentifier("hpm.island.expanded")
                }
                DynamicIslandExpandedRegion(.bottom) {
                    Label(
                        isSealed ? "Final sealed on canonical head" : "Finalizing settlement — safe to close app",
                        image: context.state.statusGlyphId
                    )
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(isSealed ? HpmAmbientColors.darkLagoonInk : HpmAmbientColors.darkInk2)
                }
            } compactLeading: {
                // Strictly <= 5 chars
                HStack(spacing: 3) {
                    Image(context.state.statusGlyphId)
                        .renderingMode(.template)
                        .resizable()
                        .frame(width: 11, height: 11)
                        .foregroundStyle(isSealed ? HpmAmbientColors.darkLagoonInk : HpmAmbientColors.darkSignalCore)
                    Text(HpmAmbientColors.compactSlot5(context.attributes.chainLabel.uppercased()))
                        .font(.system(size: 11, weight: .medium, design: .monospaced))
                        .foregroundStyle(HpmAmbientColors.darkInk)
                        .lineLimit(1)
                }
                .opacity(context.isStale ? 0.58 : 1.0)
                .accessibilityIdentifier("hpm.island.compact-leading")
            } compactTrailing: {
                Text(HpmAmbientColors.compactSlot5(context.isStale ? "STALE" : (isSealed ? "DONE" : "\(context.state.currentConfirmations)/\(context.state.targetConfirmations)")))
                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(context.isStale ? HpmAmbientColors.darkInk3 : (isSealed ? HpmAmbientColors.darkLagoonInk : accent))
                    .opacity(context.isStale ? 0.58 : 1.0)
                    .accessibilityIdentifier("hpm.island.compact-trailing")
            } minimal: {
                Gauge(
                    value: Double(context.state.currentConfirmations),
                    in: 0...Double(max(1, context.state.targetConfirmations))
                ) {
                    Image(context.state.statusGlyphId)
                        .renderingMode(.template)
                        .resizable()
                        .frame(width: 10, height: 10)
                }
                .gaugeStyle(.accessoryCircularCapacity)
                .tint(isSealed ? HpmAmbientColors.darkLagoonMark : HpmAmbientColors.darkSignalCore)
            }
            .widgetURL(URL(string: "hpm://review"))
        }
        .supplementalActivityFamilies([.small])
    }

    @ViewBuilder
    private func lockScreenBanner(context: ActivityViewContext<HpmTxInclusionActivityAttributes>) -> some View {
        let isSealed = context.state.currentConfirmations >= context.state.targetConfirmations
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Label("\(context.attributes.chainLabel) · \(context.state.stage)", image: context.state.statusGlyphId)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(isSealed ? HpmAmbientColors.darkLagoonInk : HpmAmbientColors.darkInk)
                Spacer()
                Text(context.state.pinnedBlockDisplay)
                    .font(.system(size: 11, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(HpmAmbientColors.darkInk3)
            }
            ProgressView(
                value: Double(context.state.currentConfirmations),
                total: Double(max(1, context.state.targetConfirmations))
            )
            .tint(isSealed ? HpmAmbientColors.darkLagoonMark : HpmAmbientColors.darkSignalCore)
            HStack {
                Text("\(context.attributes.txHashShort) · Nonce \(context.attributes.nonceDisplay)")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(HpmAmbientColors.darkInk2)
                Spacer()
                Text(context.isStale ? HpmAmbientColors.asOfLabel(date: context.state.observedAt) : "\(context.state.currentConfirmations)/\(context.state.targetConfirmations)")
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(context.isStale ? HpmAmbientColors.darkInk2 : HpmAmbientColors.darkInk)
            }
        }
        .padding(14)
        .opacity(context.isStale ? 0.78 : 1.0)
    }
}
#endif
