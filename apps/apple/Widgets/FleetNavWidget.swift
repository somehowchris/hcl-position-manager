import AppIntents
import SwiftUI
import WidgetKit

/// Medium (`4x2`) Glacier Net Realizable & Sagas widget (`hpm.widget.fleet-nav`, SPEC-17 §3.2).
/// Features interactive zero-custody `TogglePrivacyRedactionIntent` (`••••`) and `RefreshSnapshotIntent`.
struct FleetNavWidget: Widget {
    let kind: String = "org.hpm.glacier.widget.fleet-nav"

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: kind, provider: GlacierWidgetTimelineProvider()) { entry in
            FleetNavWidgetView(entry: entry)
                .containerBackground(for: .widget) {
                    FleetNavWidgetBackground()
                }
        }
        .configurationDisplayName("Glacier Net Realizable")
        .description("Realizable Ice exit value, Firn/Ice friction gap, active bridge sagas, and 1-tap privacy blur.")
        .supportedFamilies([.systemMedium])
    }
}

private struct FleetNavWidgetBackground: View {
    @Environment(\.colorScheme) private var scheme
    var body: some View {
        scheme == .dark ? HpmAmbientColors.darkSurface : HpmAmbientColors.lightSurface
    }
}

private struct FleetNavWidgetView: View {
    @Environment(\.colorScheme) private var scheme
    let entry: GlacierWidgetEntry

    private var ink: Color { scheme == .dark ? HpmAmbientColors.darkInk : HpmAmbientColors.lightInk }
    private var ink2: Color { scheme == .dark ? HpmAmbientColors.darkInk2 : HpmAmbientColors.lightInk2 }
    private var ink3: Color { scheme == .dark ? HpmAmbientColors.darkInk3 : HpmAmbientColors.lightInk3 }
    private var well: Color { scheme == .dark ? HpmAmbientColors.darkWell : HpmAmbientColors.lightWell }
    private var lineHair: Color { scheme == .dark ? HpmAmbientColors.darkLineHair : HpmAmbientColors.lightLineHair }
    private var lagoonMark: Color { scheme == .dark ? HpmAmbientColors.darkLagoonMark : HpmAmbientColors.lightLagoonMark }
    private var shieldAccent: Color { HpmAmbientColors.toneColor(entry.snapshot.shieldTone, scheme: scheme) }

    var body: some View {
        HStack(spacing: 14) {
            // Left column: Net Realizable (Ice) + 24h delta + mini Firn-vs-Ice bar
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 5) {
                    Image("hpm.brand.alpine-peak")
                        .renderingMode(.template)
                        .resizable()
                        .frame(width: 12, height: 12)
                        .foregroundStyle(scheme == .dark ? HpmAmbientColors.darkGlacier : HpmAmbientColors.lightGlacier)
                    Text("Realizable Exit")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(ink2)
                }

                Spacer(minLength: 2)

                Text(entry.snapshot.netRealizableDisplay)
                    .font(.system(size: 20, weight: .medium))
                    .monospacedDigit()
                    .foregroundStyle(ink)
                    .lineLimit(1)
                    .minimumScaleFactor(0.75)
                    .privacySensitive()
                    .environment(\.layoutDirection, .leftToRight)

                Text(entry.snapshot.delta24hDisplay)
                    .font(.system(size: 10, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(ink2)
                    .lineLimit(1)
                    .privacySensitive()
                    .environment(\.layoutDirection, .leftToRight)

                // Mini Firn-vs-Ice bar (zero stipple behind text!)
                GeometryReader { geo in
                    let iceFrac = min(1.0, max(0.05, Double(entry.snapshot.iceRatioBps) / 10_000.0))
                    ZStack(alignment: .leading) {
                        RoundedRectangle(cornerRadius: 2).fill(well)
                        RoundedRectangle(cornerRadius: 2)
                            .fill(lagoonMark)
                            .frame(width: geo.size.width * iceFrac)
                    }
                }
                .frame(height: 6)
                .padding(.top, 4)

                Text(!entry.snapshot.isAvailable
                    ? "Connect local hpm serve"
                    : (entry.isStale
                        ? "Stale · \(HpmAmbientColors.asOfLabel(unixMs: entry.snapshot.generatedAtUnixMs))"
                        : "Gap \(entry.snapshot.exitGapBps) bps · \(entry.snapshot.pinnedBlockLabel)"))
                    .font(.system(size: 9.5, design: .monospaced))
                    .foregroundStyle(ink3)
                    .lineLimit(1)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            Rectangle()
                .fill(lineHair)
                .frame(width: 1)

            // Right column: Interactive zero-custody buttons + Active Sagas + Shield badge
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    Spacer()
                    Button(intent: TogglePrivacyRedactionIntent()) {
                        Image(systemName: entry.snapshot.privacyRedacted ? "eye.slash" : "eye")
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(ink2)
                            .frame(width: 26, height: 26)
                            .background(Circle().fill(well))
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Toggle privacy redaction")

                    Button(intent: RefreshSnapshotIntent()) {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(ink2)
                            .frame(width: 26, height: 26)
                            .background(Circle().fill(well))
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Refresh snapshot")
                }

                Label(entry.snapshot.shieldStatusLabel, image: entry.snapshot.shieldGlyphId)
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(shieldAccent)
                    .lineLimit(1)

                Spacer()

                VStack(alignment: .leading, spacing: 3) {
                    if let route = entry.snapshot.parkedSagaRoute, let dayLabel = entry.snapshot.parkedSagaDayLabel {
                        // Self-parked multi-day bridge day-ring (<7h30m ActivityKit handoff)
                        HStack(spacing: 6) {
                            ZStack {
                                Circle()
                                    .stroke(well, lineWidth: 2.5)
                                Circle()
                                    .trim(from: 0, to: entry.snapshot.parkedSagaDayFraction)
                                    .stroke(
                                        scheme == .dark ? HpmAmbientColors.darkSignalInk : HpmAmbientColors.lightSignalInk,
                                        style: StrokeStyle(lineWidth: 2.5, lineCap: .round)
                                    )
                                    .rotationEffect(.degrees(-90))
                            }
                            .frame(width: 18, height: 18)
                            VStack(alignment: .leading, spacing: 0) {
                                Text(route)
                                    .font(.system(size: 9.5, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(ink)
                                Text(dayLabel)
                                    .font(.system(size: 9, design: .monospaced))
                                    .foregroundStyle(ink3)
                            }
                        }
                    } else {
                        Text("\(entry.snapshot.activeSagaCount) active saga\(entry.snapshot.activeSagaCount == 1 ? "" : "s")")
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(ink)
                        if let eta = entry.snapshot.nextSagaEtaLabel {
                            Label("Next ETA \(eta)", image: "hpm.status.bridge-attested")
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(ink2)
                        } else if !entry.snapshot.isAvailable {
                            Text("Not connected")
                                .font(.system(size: 10))
                                .foregroundStyle(ink3)
                        } else if entry.snapshot.activeSagaCount > 0 {
                            Text("Awaiting finality")
                                .font(.system(size: 10))
                                .foregroundStyle(ink2)
                        } else {
                            Text("All settled")
                                .font(.system(size: 10))
                                .foregroundStyle(ink3)
                        }
                    }
                }
            }
            .frame(width: 118)
        }
        .opacity(entry.isStale ? 0.62 : 1.0)
        .accessibilityIdentifier("hpm.widget.fleet-nav")
        .widgetURL(URL(string: "hpm://fleet"))
    }
}
