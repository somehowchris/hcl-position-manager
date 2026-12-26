import AppIntents
import SwiftUI
import WidgetKit

/// Large (`4x4`) Institutional Desk Digest widget (`hpm.widget.desk-digest`, SPEC-17 §3.2).
/// Interactive zero-custody currency toggle (`USDC`/`ETH`/`cbBTC`), privacy blur (`••••`),
/// top 3 "Needs You" / active sagas, and 4-chain Sentinel heartbeat strip. NEVER exposes a Sign button!
struct DeskDigestWidget: Widget {
    let kind: String = "org.hpm.glacier.widget.desk-digest"

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: kind, provider: GlacierWidgetTimelineProvider()) { entry in
            DeskDigestWidgetView(entry: entry)
                .containerBackground(for: .widget) {
                    DeskDigestBackground()
                }
        }
        .configurationDisplayName("Institutional Desk Digest")
        .description("Net realizable exit, active sagas, top exceptions, and 4-chain ExEx Sentinel strip.")
        .supportedFamilies([.systemLarge])
    }
}

private struct DeskDigestBackground: View {
    @Environment(\.colorScheme) private var scheme
    var body: some View {
        scheme == .dark ? HpmAmbientColors.darkSurface : HpmAmbientColors.lightSurface
    }
}

private struct DeskDigestWidgetView: View {
    @Environment(\.colorScheme) private var scheme
    let entry: GlacierWidgetEntry

    private var ink: Color { scheme == .dark ? HpmAmbientColors.darkInk : HpmAmbientColors.lightInk }
    private var ink2: Color { scheme == .dark ? HpmAmbientColors.darkInk2 : HpmAmbientColors.lightInk2 }
    private var ink3: Color { scheme == .dark ? HpmAmbientColors.darkInk3 : HpmAmbientColors.lightInk3 }
    private var well: Color { scheme == .dark ? HpmAmbientColors.darkWell : HpmAmbientColors.lightWell }
    private var lineHair: Color { scheme == .dark ? HpmAmbientColors.darkLineHair : HpmAmbientColors.lightLineHair }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            // Header: Net Realizable + Base Currency toggle + Privacy toggle
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 5) {
                        Image("hpm.brand.alpine-peak")
                            .renderingMode(.template)
                            .resizable()
                            .frame(width: 13, height: 13)
                            .foregroundStyle(scheme == .dark ? HpmAmbientColors.darkGlacier : HpmAmbientColors.lightGlacier)
                        Text("Glacier Desk · Realizable Exit")
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(ink2)
                    }
                    Text(entry.snapshot.netRealizableDisplay)
                        .font(.system(size: 24, weight: .medium))
                        .monospacedDigit()
                        .foregroundStyle(ink)
                        .privacySensitive()
                        .environment(\.layoutDirection, .leftToRight)
                    Text(entry.snapshot.delta24hDisplay)
                        .font(.system(size: 11, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(ink2)
                        .privacySensitive()
                        .environment(\.layoutDirection, .leftToRight)
                }
                Spacer()
                HStack(spacing: 6) {
                    if entry.snapshot.netRealizableByCurrency.count > 1 {
                        Button(intent: SwitchBaseCurrencyIntent()) {
                            Text(entry.snapshot.baseCurrency)
                                .font(.system(size: 10, weight: .semibold, design: .monospaced))
                                .foregroundStyle(ink)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 5)
                                .background(Capsule().fill(well))
                        }
                        .buttonStyle(.plain)
                    } else {
                        Text(entry.snapshot.baseCurrency)
                            .font(.system(size: 10, weight: .semibold, design: .monospaced))
                            .foregroundStyle(ink2)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 5)
                            .background(Capsule().fill(well))
                    }

                    Button(intent: TogglePrivacyRedactionIntent()) {
                        Image(systemName: entry.snapshot.privacyRedacted ? "eye.slash" : "eye")
                            .font(.system(size: 11))
                            .foregroundStyle(ink2)
                            .frame(width: 26, height: 26)
                            .background(Circle().fill(well))
                    }
                    .buttonStyle(.plain)
                }
            }

            Rectangle().fill(lineHair).frame(height: 1)

            // Top 3 Needs You / Active Sagas
            Text("Needs you & active sagas")
                .font(.system(size: 10, weight: .semibold))
                .foregroundStyle(ink3)

            VStack(spacing: 8) {
                if !entry.snapshot.isAvailable {
                    Text("Open Glacier Ledger and connect a local hpm serve node to populate live portfolio telemetry.")
                        .font(.system(size: 11))
                        .foregroundStyle(ink3)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.vertical, 12)
                } else if entry.snapshot.digestItems.isEmpty {
                    Text("No active sagas or exceptions requiring attention.")
                        .font(.system(size: 11))
                        .foregroundStyle(ink3)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.vertical, 12)
                }
                ForEach(entry.snapshot.digestItems.prefix(3)) { item in
                    let toneColor = HpmAmbientColors.toneColor(item.tone, scheme: scheme)
                    HStack(spacing: 8) {
                        Image(item.glyphId)
                            .renderingMode(.template)
                            .resizable()
                            .frame(width: 14, height: 14)
                            .foregroundStyle(toneColor)
                        Link(destination: URL(string: item.deepLinkUrl) ?? URL(fileURLWithPath: "/")) {
                            VStack(alignment: .leading, spacing: 1) {
                                Text(item.title)
                                    .font(.system(size: 12, weight: .medium))
                                    .foregroundStyle(ink)
                                    .lineLimit(1)
                                Text(item.subtitle)
                                    .font(.system(size: 10))
                                    .foregroundStyle(ink3)
                                    .lineLimit(1)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        Text(item.gapBpsText)
                            .font(.system(size: 10, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(toneColor)
                        if item.isPassive {
                            Button(intent: SilencePassiveAlertIntent(itemId: item.id)) {
                                Image(systemName: "bell.slash")
                                    .font(.system(size: 10))
                                    .foregroundStyle(ink3)
                                    .frame(width: 22, height: 22)
                                    .background(Circle().fill(well))
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                    .background(RoundedRectangle(cornerRadius: 8).fill(well.opacity(0.7)))
                }
            }

            Spacer(minLength: 4)

            Rectangle().fill(lineHair).frame(height: 1)

            // Footer: 4-chain Sentinel strip + Snapshot Pin
            HStack {
                HStack(spacing: 8) {
                    ForEach(entry.snapshot.chainFeeds) { feed in
                        let c = HpmAmbientColors.toneColor(feed.tone, scheme: scheme)
                        HStack(spacing: 3) {
                            Circle().fill(c).frame(width: 5, height: 5)
                            Text("\(feed.shortName) \(feed.cadenceLabel)")
                                .font(.system(size: 9.5, design: .monospaced))
                                .foregroundStyle(ink2)
                        }
                    }
                }
                Spacer()
                Text(
                    !entry.snapshot.isAvailable
                        ? "Not connected"
                        : (entry.isStale
                            ? HpmAmbientColors.asOfLabel(unixMs: entry.snapshot.generatedAtUnixMs)
                            : entry.snapshot.pinnedBlockLabel)
                )
                .font(.system(size: 9.5, design: .monospaced))
                .monospacedDigit()
                .foregroundStyle(ink2)
            }
        }
        .opacity(entry.isStale ? 0.78 : 1.0)
        .accessibilityIdentifier("hpm.widget.desk-digest")
    }
}
