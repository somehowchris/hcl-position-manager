import SwiftUI
import WidgetKit

struct WatchComplicationEntry: TimelineEntry {
    let date: Date
    let snapshot: WatchSnapshotV1
    let isStale: Bool
    let relevance: TimelineEntryRelevance?
}

struct WatchComplicationProvider: TimelineProvider {
    func placeholder(in context: Context) -> WatchComplicationEntry {
        makeEntry(date: Date(), snapshot: .placeholder, isStale: false)
    }

    func getSnapshot(in context: Context, completion: @escaping (WatchComplicationEntry) -> Void) {
        let snap = context.isPreview ? WatchSnapshotV1.placeholder : HpmAppGroupStore.readWatchSnapshot()
        completion(makeEntry(date: Date(), snapshot: snap, isStale: false))
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<WatchComplicationEntry>) -> Void) {
        let now = Date()
        let snap = HpmAppGroupStore.readWatchSnapshot()
        var entries: [WatchComplicationEntry] = []
        for step in 0..<4 {
            let entryDate = now.addingTimeInterval(TimeInterval(step * 15 * 60))
            let ms = UInt64(max(0, entryDate.timeIntervalSince1970 * 1000))
            let stale = ms > snap.staleAfterUnixMs
            entries.append(makeEntry(date: entryDate, snapshot: snap, isStale: stale))
        }
        completion(Timeline(entries: entries, policy: .after(now.addingTimeInterval(60 * 60))))
    }

    /// Smart Stack dynamic relevance scoring (`10..100`, SPEC-17 §3.3):
    /// Nominal = 10, Active Saga = 70, Active Signing Handoff = 85, Caution/High = 90, Critical = 100.
    private func makeEntry(date: Date, snapshot: WatchSnapshotV1, isStale: Bool) -> WatchComplicationEntry {
        let score: Float = isStale ? 10 : snapshot.smartStackRelevanceScore
        let rel = TimelineEntryRelevance(score: score, duration: 900)
        return WatchComplicationEntry(date: date, snapshot: snapshot, isStale: isStale, relevance: rel)
    }
}

/// All 4 watchOS complication families (`accessoryCorner`, `accessoryCircular`, `accessoryRectangular`,
/// `accessoryInline`) + Smart Stack live card (`hpm.watch.complication`).
/// Uses native `Label(..., image: "hpm.status.*")` — ZERO emojis or Unicode pictographs!
struct HpmWatchComplications: Widget {
    let kind: String = "org.hpm.glacier.watch.complication"

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: kind, provider: WatchComplicationProvider()) { entry in
            WatchComplicationView(entry: entry)
                .containerBackground(for: .widget) {
                    Color.black
                }
        }
        .configurationDisplayName("Glacier Shield")
        .description("Sentinel shield status, minimum health factor, active bridge saga ETA, and wrist-down redacted exit value.")
        .supportedFamilies([
            .accessoryCircular,
            .accessoryCorner,
            .accessoryRectangular,
            .accessoryInline,
        ])
    }
}

private struct WatchComplicationView: View {
    @Environment(\.widgetFamily) private var family
    let entry: WatchComplicationEntry

    private var accent: Color {
        HpmAmbientColors.toneColor(entry.snapshot.tone, scheme: .dark)
    }

    private var hfFraction: Double {
        let bps = Double(entry.snapshot.minHealthFactorBps ?? 10_000)
        return min(max((bps - 10_000.0) / 20_000.0, 0.0), 1.0)
    }

    var body: some View {
        switch family {
        case .accessoryCorner:
            Image(entry.snapshot.statusGlyphId)
                .renderingMode(.template)
                .resizable()
                .frame(width: 20, height: 20)
                .foregroundStyle(accent)
                .widgetLabel {
                    Text(entry.isStale ? "Stale" : "HF \(entry.snapshot.minHealthFactorDisplay)")
                        .monospacedDigit()
                }
                .accessibilityIdentifier("hpm.watch.complication")

        case .accessoryCircular:
            Gauge(value: entry.isStale ? 0 : hfFraction, in: 0...1) {
                Image(entry.snapshot.statusGlyphId)
                    .renderingMode(.template)
            } currentValueLabel: {
                Text(entry.isStale ? "—" : entry.snapshot.minHealthFactorDisplay)
                    .font(.system(size: 11, weight: .semibold))
                    .monospacedDigit()
            }
            .gaugeStyle(.accessoryCircularCapacity)
            .tint(accent)
            .accessibilityIdentifier("hpm.watch.complication")

        case .accessoryRectangular:
            VStack(alignment: .leading, spacing: 2) {
                Label(
                    "Glacier · \(entry.snapshot.statusLabel)",
                    image: entry.snapshot.statusGlyphId
                )
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(accent)
                .lineLimit(1)

                if let walletHash = entry.snapshot.activeSigningWalletHash, !walletHash.isEmpty {
                    Text(walletHash)
                        .font(.system(size: 12.5, weight: .bold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(HpmAmbientColors.darkInk)
                        .privacySensitive()
                        .lineLimit(1)
                        .minimumScaleFactor(0.72)
                } else {
                    Text(entry.snapshot.privacyRedacted ? "••••" : entry.snapshot.netRealizableDisplay)
                        .font(.system(size: 13, weight: .medium))
                        .monospacedDigit()
                        .foregroundStyle(HpmAmbientColors.darkInk)
                        .privacySensitive()
                        .lineLimit(1)
                }

                // Compact Firn-vs-Ice gap bar OR explicit stale `"as of HH:mm"` label
                if entry.isStale {
                    Text(HpmAmbientColors.asOfLabel(unixMs: entry.snapshot.generatedAtUnixMs))
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundStyle(HpmAmbientColors.darkInk3)
                } else {
                    HStack(spacing: 4) {
                        ProgressView(
                            value: Double(max(0, 10_000 - Int(entry.snapshot.exitGapBps))),
                            total: 10_000
                        )
                        .tint(HpmAmbientColors.darkLagoonMark)
                        Text("\(entry.snapshot.exitGapBps)bp")
                            .font(.system(size: 9, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(HpmAmbientColors.darkInk3)
                    }
                }
            }
            .opacity(entry.isStale ? 0.62 : 1.0)
            .frame(maxWidth: .infinity, alignment: .leading)
            .accessibilityIdentifier("hpm.watch.complication")

        case .accessoryInline:
            if !entry.snapshot.isAvailable {
                Label("Glacier · Offline", image: "hpm.status.incomplete")
                    .accessibilityIdentifier("hpm.watch.complication")
            } else if entry.snapshot.sentinelSeverity >= 3 {
                Label("Threat · \(entry.snapshot.sentinelSummary)", image: "hpm.status.critical")
                    .accessibilityIdentifier("hpm.watch.complication")
            } else if entry.snapshot.sentinelSeverity >= 1 {
                Label("\(entry.snapshot.statusLabel) · HF \(entry.snapshot.minHealthFactorDisplay)", image: "hpm.status.caution")
                    .accessibilityIdentifier("hpm.watch.complication")
            } else if let saga = entry.snapshot.activeSagas.first {
                Label("Bridge \(saga.etaSeconds)s", image: "hpm.status.bridge-pending")
                    .accessibilityIdentifier("hpm.watch.complication")
            } else {
                Label("Shield OK · HF \(entry.snapshot.minHealthFactorDisplay)", image: "hpm.status.succeeded")
                    .accessibilityIdentifier("hpm.watch.complication")
            }

        default:
            Label("Glacier", image: entry.snapshot.statusGlyphId)
                .accessibilityIdentifier("hpm.watch.complication")
        }
    }
}
