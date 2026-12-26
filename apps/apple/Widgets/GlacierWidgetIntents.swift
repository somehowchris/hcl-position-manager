import AppIntents
import Foundation
import WidgetKit

/// Strictly zero-custody interactive `AppIntent` toggling `••••` privacy redaction in-place (< 16 ms).
struct TogglePrivacyRedactionIntent: AppIntent {
    static let title: LocalizedStringResource = "Toggle Privacy Redaction"
    static let description = IntentDescription("Hides or reveals monetary balances in Glacier Ledger widgets.")

    func perform() async throws -> some IntentResult {
        var prefs = HpmAppGroupStore.readPreferences()
        prefs.privacyRedacted.toggle()
        HpmAppGroupStore.writePreferences(prefs)
        WidgetCenter.shared.reloadAllTimelines()
        return .result()
    }
}

/// Strictly zero-custody `AppIntent` triggering a bounded widget snapshot timeline reload.
struct RefreshSnapshotIntent: AppIntent {
    static let title: LocalizedStringResource = "Refresh Glacier Snapshot"
    static let description = IntentDescription("Reloads the latest pinned-block snapshot from App Group storage.")

    func perform() async throws -> some IntentResult {
        WidgetCenter.shared.reloadAllTimelines()
        return .result()
    }
}

/// Cycles widget base denomination across currencies actually present in the snapshot (never fabricated).
struct SwitchBaseCurrencyIntent: AppIntent {
    static let title: LocalizedStringResource = "Switch Base Currency"
    static let description = IntentDescription("Cycles displayed widget currency across available denominations.")

    func perform() async throws -> some IntentResult {
        let snap = HpmAppGroupStore.readWidgetSnapshot()
        let available = snap.netRealizableByCurrency.keys.sorted()
        guard available.count > 1 else {
            return .result()
        }
        var prefs = HpmAppGroupStore.readPreferences()
        if let idx = available.firstIndex(of: prefs.baseCurrency) {
            prefs.baseCurrency = available[(idx + 1) % available.count]
        } else if let first = available.first {
            prefs.baseCurrency = first
        }
        HpmAppGroupStore.writePreferences(prefs)
        WidgetCenter.shared.reloadAllTimelines()
        return .result()
    }
}

/// Silences a passive non-critical digest row locally for 1 hour (`NAT-010`).
struct SilencePassiveAlertIntent: AppIntent {
    static let title: LocalizedStringResource = "Silence Passive Alert (1h)"
    static let description = IntentDescription("Hides a passive non-critical notice from the widget digest for 1 hour.")

    @Parameter(title: "Item Identifier")
    var itemId: String

    init() {
        self.itemId = ""
    }

    init(itemId: String) {
        self.itemId = itemId
    }

    func perform() async throws -> some IntentResult {
        guard !itemId.isEmpty else { return .result() }
        var prefs = HpmAppGroupStore.readPreferences()
        let untilMs = UInt64(max(0, Date().addingTimeInterval(3600).timeIntervalSince1970 * 1000))
        prefs.silencedAlertIds[itemId] = untilMs
        HpmAppGroupStore.writePreferences(prefs)
        WidgetCenter.shared.reloadAllTimelines()
        return .result()
    }
}
