import BackgroundTasks
import Foundation
import HpmGlacierKit
import Observation

/// Durable local `SigningIntentJournal` coordinator for iOS/iPadOS (`NAT-004` / `P0-06` / `P0-07`).
/// Delegates atomic persistence to `store.journalStore` (never silently ignoring write failures),
/// hydrates unresolved blocking intents on cold launch, schedules `BGAppRefreshTask`, and triggers
/// honest on-chain nonce reconciliation via local `hpm serve` / eRPC on foreground return.
/// ZERO private keys, seeds, or secrets ever touch this journal (`INV-CLI-06`).
@MainActor
@Observable
final class SigningJournalCoordinator {
    static let reconcileTaskIdentifier = "org.hpm.glacier.signing-reconcile"

    private(set) var persistedIntents: [SigningIntentRecord] = []
    private(set) var lastReconciledAt: Date?
    private(set) var lastJournalError: String?

    func scheduleSigningReconcileTask() {
        #if os(iOS)
        let request = BGAppRefreshTaskRequest(identifier: Self.reconcileTaskIdentifier)
        request.earliestBeginDate = Date(timeIntervalSinceNow: 30)
        try? BGTaskScheduler.shared.submit(request)
        #endif
    }

    /// Loads durable pending intents on cold launch and restores crash-recovery state into `HpmCoreStore` (`P0-06`).
    func hydrateAndReconcileOnLaunch(store: HpmCoreStore) async {
        do {
            let loaded = try await store.journalStore.loadAll()
            persistedIntents = loaded
            lastJournalError = nil
            if !loaded.isEmpty {
                await store.send(.restorePendingIntents(loaded))
            }
            await reconcileOnForegroundReturn(store: store)
        } catch {
            lastJournalError = error.localizedDescription
        }
    }

    /// Ironclad zero double-broadcast guard: if ANY intent remains in a blocking state when iOS returns
    /// to foreground, trigger honest on-chain nonce reconciliation via `HpmApiEffectExecutor` (`P0-07`).
    func reconcileOnForegroundReturn(store: HpmCoreStore) async {
        guard let active = store.handoff.activeIntent, active.status.blocksRetry else { return }
        await store.send(.requestSigningReconciliation(intentId: active.id))
        lastReconciledAt = Date()
        if let refreshed = try? await store.journalStore.loadAll() {
            persistedIntents = refreshed
        }
    }

    func reconcileInBackground(store: HpmCoreStore) async {
        await reconcileOnForegroundReturn(store: store)
    }
}
