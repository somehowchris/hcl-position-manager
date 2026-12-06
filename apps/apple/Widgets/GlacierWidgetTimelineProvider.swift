import Foundation
import WidgetKit

struct GlacierWidgetEntry: TimelineEntry {
    let date: Date
    let snapshot: WidgetSnapshotV1
    let isStale: Bool
}

/// Respects Apple's 40–70 timeline reloads/24h budget by generating 4 deterministic entries
/// spaced 15 minutes apart (SPEC-17 §3.2) with an honest staleness flag once `staleAfterUnixMs` passes.
struct GlacierWidgetTimelineProvider: TimelineProvider {
    func placeholder(in context: Context) -> GlacierWidgetEntry {
        GlacierWidgetEntry(date: Date(), snapshot: .placeholder, isStale: false)
    }

    func getSnapshot(in context: Context, completion: @escaping (GlacierWidgetEntry) -> Void) {
        let snapshot = context.isPreview ? WidgetSnapshotV1.placeholder : HpmAppGroupStore.readWidgetSnapshot()
        completion(GlacierWidgetEntry(date: Date(), snapshot: snapshot, isStale: false))
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<GlacierWidgetEntry>) -> Void) {
        let now = Date()
        let snapshot = HpmAppGroupStore.readWidgetSnapshot()
        var entries: [GlacierWidgetEntry] = []
        entries.reserveCapacity(4)

        for step in 0..<4 {
            let entryDate = now.addingTimeInterval(TimeInterval(step * 15 * 60))
            let entryMs = UInt64(max(0, entryDate.timeIntervalSince1970 * 1000))
            let stale = entryMs > snapshot.staleAfterUnixMs
            entries.append(GlacierWidgetEntry(date: entryDate, snapshot: snapshot, isStale: stale))
        }

        let nextReload = now.addingTimeInterval(60 * 60)
        completion(Timeline(entries: entries, policy: .after(nextReload)))
    }
}
