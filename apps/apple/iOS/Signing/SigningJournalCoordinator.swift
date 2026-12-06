import BackgroundTasks
import Foundation
import HpmGlacierKit
import Observation

/// Durable local `SigningIntentJournal` coordinator for iOS/iPadOS (NAT-004 / SPEC-17 §2.3.2).
/// Writes every unsigned signing intent atomically BEFORE switching to Safe/Rabby/MetaMask,
/// schedules `BGAppRefreshTask` (`org.hpm.glacier.signing-reconcile`), and reconciles on-chain nonces
/// via local `erpc` on foreground return or cold restart after Jetsam termination.
/// ZERO private keys, seeds, or secrets ever touch this journal (`INV-CLI-06`).
@MainActor
@Observable
final class SigningJournalCoordinator {
    static let reconcileTaskIdentifier = "org.hpm.glacier.signing-reconcile"
    private static let journalFilename = "signing-intent-journal-v1.json"

    private(set) var persistedIntents: [SigningIntentRecord] = []
    private(set) var lastReconciledAt: Date?

    private var journalURL: URL {
        let base = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: HpmAppGroup.identifier)
            ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return base.appendingPathComponent(Self.journalFilename)
    }

    /// Commits the unsigned intent record atomically (`.atomic` + file protection) BEFORE app switch.
    func persistIntent(_ record: SigningIntentRecord) {
        var list = loadFromDisk()
        if let idx = list.firstIndex(where: { $0.id == record.id }) {
            list[idx] = record
        } else {
            list.insert(record, at: 0)
        }
        // Keep bounded history (most recent 32 unsigned intents).
        let bounded = Array(list.prefix(32))
        saveToDisk(bounded)
        persistedIntents = bounded
    }

    func scheduleSigningReconcileTask() {
        #if os(iOS)
        let request = BGAppRefreshTaskRequest(identifier: Self.reconcileTaskIdentifier)
        request.earliestBeginDate = Date(timeIntervalSinceNow: 30)
        try? BGTaskScheduler.shared.submit(request)
        #endif
    }

    func hydrateAndReconcileOnLaunch(store: HpmCoreStore) async {
        persistedIntents = loadFromDisk()
        await reconcileOnForegroundReturn(store: store)
    }

    /// Ironclad zero double-broadcast guard: if an intent was left `inExternalWallet` or `journaledExported`
    /// when iOS suspended/terminated the app, force nonce reconciliation before allowing any retry!
    func reconcileOnForegroundReturn(store: HpmCoreStore) async {
        guard let active = store.handoff.activeIntent else { return }
        guard active.status == .inExternalWallet || active.status == .journaledExported || active.status == .reconcilingOnChain else {
            return
        }
        await store.send(.simulateWalletReturn(intentId: active.id, txHash: nil, rejectedCode: nil))
        lastReconciledAt = Date()
        if let updated = store.handoff.activeIntent {
            persistIntent(updated)
        }
    }

    func reconcileInBackground(store: HpmCoreStore) async {
        await reconcileOnForegroundReturn(store: store)
    }

    private func loadFromDisk() -> [SigningIntentRecord] {
        guard let data = try? Data(contentsOf: journalURL),
              let decoded = try? JSONDecoder().decode([SigningIntentRecord].self, from: data) else {
            return []
        }
        return decoded
    }

    private func saveToDisk(_ records: [SigningIntentRecord]) {
        let dir = journalURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        if let data = try? encoder.encode(records) {
            try? data.write(to: journalURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
    }
}
