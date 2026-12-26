import Foundation
import WidgetKit

struct GlacierWidgetEntry: TimelineEntry {
    let date: Date
    let snapshot: WidgetSnapshotV1
    let isStale: Bool
}

/// Respects Apple's 40–70 timeline reloads/24h budget while preserving genuine observation timestamps
/// and transitioning explicitly to stale at `staleAfterUnixMs` (`P1-21`).
struct GlacierWidgetTimelineProvider: TimelineProvider {
    func placeholder(in context: Context) -> GlacierWidgetEntry {
        GlacierWidgetEntry(date: Date(), snapshot: .placeholder, isStale: false)
    }

    func getSnapshot(in context: Context, completion: @escaping (GlacierWidgetEntry) -> Void) {
        let now = Date()
        if context.isPreview {
            completion(GlacierWidgetEntry(date: now, snapshot: .placeholder, isStale: false))
            return
        }
        let snapshot = HpmAppGroupStore.readWidgetSnapshot()
        let nowMs = UInt64(max(0, now.timeIntervalSince1970 * 1000))
        let stale = !snapshot.isAvailable || nowMs > snapshot.staleAfterUnixMs
        completion(GlacierWidgetEntry(date: now, snapshot: snapshot, isStale: stale))
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<GlacierWidgetEntry>) -> Void) {
        let now = Date()
        let snapshot = HpmAppGroupStore.readWidgetSnapshot()
        var candidateDates: [Date] = [now]

        if snapshot.isAvailable && snapshot.staleAfterUnixMs > 0 {
            let staleDate = Date(timeIntervalSince1970: TimeInterval(snapshot.staleAfterUnixMs) / 1000.0)
            if staleDate > now && staleDate < now.addingTimeInterval(60 * 60) {
                candidateDates.append(staleDate)
            }
        }
        for step in 1..<4 {
            candidateDates.append(now.addingTimeInterval(TimeInterval(step * 15 * 60)))
        }
        candidateDates.sort()

        let entries: [GlacierWidgetEntry] = candidateDates.map { entryDate in
            let entryMs = UInt64(max(0, entryDate.timeIntervalSince1970 * 1000))
            let stale = !snapshot.isAvailable || entryMs >= snapshot.staleAfterUnixMs
            return GlacierWidgetEntry(date: entryDate, snapshot: snapshot, isStale: stale)
        }

        let nextReload = now.addingTimeInterval(60 * 60)
        completion(Timeline(entries: entries, policy: .after(nextReload)))
    }
}
