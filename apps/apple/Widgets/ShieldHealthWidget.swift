import SwiftUI
import WidgetKit

/// Small (`2x2`), StandBy, macOS Desktop & Lock Screen (`accessoryCircular`, `accessoryRectangular`, `accessoryInline`)
/// Shield & Health widget (`hpm.widget.shield`, SPEC-17 §3.2).
/// Zero monetary amounts shown on the default Small card (safe on shared macOS desktops & StandBy!).
/// Uses native `Label(..., image: "hpm.status.*")` — ZERO emojis or Unicode pictographs!
struct ShieldHealthWidget: Widget {
    let kind: String = "org.hpm.glacier.widget.shield"

    private var families: [WidgetFamily] {
        #if os(iOS)
        return [.systemSmall, .accessoryCircular, .accessoryRectangular, .accessoryInline]
        #else
        return [.systemSmall]
        #endif
    }

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: kind, provider: GlacierWidgetTimelineProvider()) { entry in
            ShieldHealthWidgetView(entry: entry)
                .containerBackground(for: .widget) {
                    ShieldWidgetBackground()
                }
        }
        .configurationDisplayName("Shield & Health")
        .description("Live ExEx Sentinel shield status and minimum lending health factor (zero raw balances).")
        .supportedFamilies(families)
    }
}

private struct ShieldWidgetBackground: View {
    @Environment(\.colorScheme) private var scheme
    var body: some View {
        scheme == .dark ? HpmAmbientColors.darkSurface : HpmAmbientColors.lightSurface
    }
}

private struct ShieldHealthWidgetView: View {
    @Environment(\.widgetFamily) private var family
    @Environment(\.colorScheme) private var scheme

    let entry: GlacierWidgetEntry

    private var ink: Color { scheme == .dark ? HpmAmbientColors.darkInk : HpmAmbientColors.lightInk }
    private var ink2: Color { scheme == .dark ? HpmAmbientColors.darkInk2 : HpmAmbientColors.lightInk2 }
    private var ink3: Color { scheme == .dark ? HpmAmbientColors.darkInk3 : HpmAmbientColors.lightInk3 }
    private var well: Color { scheme == .dark ? HpmAmbientColors.darkWell : HpmAmbientColors.lightWell }
    private var accent: Color { HpmAmbientColors.toneColor(entry.snapshot.shieldTone, scheme: scheme) }

    private var hfFraction: Double {
        let bps = Double(entry.snapshot.minHealthFactorBps ?? 10_000)
        return min(max((bps - 10_000.0) / 20_000.0, 0.0), 1.0)
    }

    var body: some View {
        switch family {
        #if os(iOS)
        case .accessoryCircular:
            Gauge(value: hfFraction, in: 0...1) {
                Image(entry.snapshot.shieldGlyphId)
                    .renderingMode(.template)
            } currentValueLabel: {
                Text(entry.isStale ? "—" : entry.snapshot.minHealthFactorDisplay)
                    .font(.system(size: 12, weight: .semibold))
                    .monospacedDigit()
            }
            .gaugeStyle(.accessoryCircularCapacity)
            .tint(accent)
            .widgetURL(URL(string: "hpm://sentinel"))

        case .accessoryRectangular:
            VStack(alignment: .leading, spacing: 2) {
                Label(
                    entry.isStale ? "Glacier · Stale" : "Glacier · \(entry.snapshot.shieldStatusLabel)",
                    image: entry.snapshot.shieldGlyphId
                )
                    .font(.system(size: 12, weight: .semibold))
                    .lineLimit(1)
                Text(entry.snapshot.netRealizableDisplay)
                    .font(.system(size: 13, weight: .medium))
                    .monospacedDigit()
                    .privacySensitive()
                    .lineLimit(1)
                Text(entry.isStale
                    ? HpmAmbientColors.asOfLabel(unixMs: entry.snapshot.generatedAtUnixMs)
                    : "HF \(entry.snapshot.minHealthFactorDisplay) · Gap \(entry.snapshot.exitGapBps) bps")
                    .font(.system(size: 10, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .widgetURL(URL(string: "hpm://sentinel"))

        case .accessoryInline:
            Label(
                entry.isStale
                    ? "Glacier · Stale"
                    : "\(entry.snapshot.shieldStatusLabel) · HF \(entry.snapshot.minHealthFactorDisplay)",
                image: entry.snapshot.shieldGlyphId
            )
            .widgetURL(URL(string: "hpm://sentinel"))
        #endif

        default:
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 5) {
                    Image("hpm.brand.alpine-peak")
                        .renderingMode(.template)
                        .resizable()
                        .frame(width: 14, height: 14)
                        .foregroundStyle(scheme == .dark ? HpmAmbientColors.darkGlacier : HpmAmbientColors.lightGlacier)
                    Spacer()
                    Image(entry.snapshot.shieldGlyphId)
                        .renderingMode(.template)
                        .resizable()
                        .frame(width: 14, height: 14)
                        .foregroundStyle(accent)
                }

                Text(entry.snapshot.shieldStatusLabel)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(accent)
                    .padding(.top, 6)

                Spacer()

                Text("Min health factor")
                    .font(.system(size: 10, weight: .medium))
                    .foregroundStyle(ink3)

                Text(entry.isStale ? "—" : entry.snapshot.minHealthFactorDisplay)
                    .font(.system(size: 28, weight: .medium))
                    .monospacedDigit()
                    .foregroundStyle(ink)
                    .environment(\.layoutDirection, .leftToRight)

                GeometryReader { geo in
                    ZStack(alignment: .leading) {
                        RoundedRectangle(cornerRadius: 2).fill(well)
                        RoundedRectangle(cornerRadius: 2)
                            .fill(accent)
                            .frame(width: max(3, geo.size.width * hfFraction))
                    }
                }
                .frame(height: 5)
                .padding(.top, 4)

                Text(entry.isStale ? "Stale · \(HpmAmbientColors.asOfLabel(unixMs: entry.snapshot.generatedAtUnixMs))" : entry.snapshot.blockAgeLabel)
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(entry.isStale ? ink3 : ink2)
                    .lineLimit(1)
                    .padding(.top, 8)
            }
            .opacity(entry.isStale ? 0.62 : 1.0)
            .accessibilityIdentifier("hpm.widget.shield")
            .widgetURL(URL(string: "hpm://sentinel"))
        }
    }
}
