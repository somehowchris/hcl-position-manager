import Foundation
import Observation
#if canImport(WatchConnectivity)
import WatchConnectivity
#endif
#if os(watchOS) && canImport(WatchKit)
import WatchKit
#endif
#if canImport(WidgetKit)
import WidgetKit
#endif

/// Pure-SwiftUI watchOS state store (`NAT-007`).
/// Strictly enforces:
/// 1. `WatchSnapshotV1 <= 16,384` bytes wire cap (`HpmAppGroup.maxWatchSnapshotBytes`).
/// 2. Zero key custody — only closed `WatchActionIntent` non-custodial mutations may be sent to iPhone.
/// 3. Tiered `WKInterfaceDevice` haptic escalation ladder (`SPEC-16 §6.3` / `SPEC-17 §3.3`).
@MainActor
@Observable
final class WatchConnectivityStore {
    private(set) var snapshot: WatchSnapshotV1 = HpmAppGroupStore.readWatchSnapshot()
    private(set) var lastStatusNote: String?
    private(set) var pausedPolicyIds: Set<String> = []
    private(set) var silencedAlertIds: Set<String> = []
    private(set) var acknowledgedAlertIds: Set<String> = []
    private(set) var activeHandoffActivity: NSUserActivity?
    private(set) var lastAlertArrivedAt: Date = .distantPast
    private(set) var pendingUndoSilencedAlertId: String?

    @ObservationIgnored
    private var undoExpiryTask: Task<Void, Never>?

    /// Explicit staleness indicator so stale Watch data dims with `"as of HH:mm"`.
    var isSnapshotStale: Bool {
        let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000))
        return nowMs > snapshot.staleAfterUnixMs
    }

    /// Safety guard preventing accidental Double Tap right after an alert lands (1,000ms window).
    var isDoubleTapGuarded: Bool {
        Date().timeIntervalSince(lastAlertArrivedAt) < 1.0
    }

    #if canImport(WatchConnectivity)
    @ObservationIgnored
    private var delegateBridge: WatchSessionDelegateBridge?
    #endif

    func activate() {
        snapshot = HpmAppGroupStore.readWatchSnapshot()
        #if canImport(WatchConnectivity)
        guard WCSession.isSupported(), delegateBridge == nil else { return }
        let bridge = WatchSessionDelegateBridge { [weak self] data in
            Task { @MainActor in
                self?.ingestSnapshotData(data)
            }
        }
        delegateBridge = bridge
        WCSession.default.delegate = bridge
        WCSession.default.activate()
        #endif
    }

    /// Accepts ONLY bounded `WatchSnapshotV1 <= 16,384 bytes` payloads.
    func ingestSnapshotData(_ data: Data) {
        guard data.count <= HpmAppGroup.maxWatchSnapshotBytes,
              let decoded = try? JSONDecoder().decode(WatchSnapshotV1.self, from: data),
              decoded.schemaVersion == 1 else {
            return
        }
        let prevSeverity = snapshot.sentinelSeverity
        snapshot = decoded
        HpmAppGroupStore.writeWatchSnapshot(decoded)
        #if canImport(WidgetKit)
        WidgetCenter.shared.reloadAllTimelines()
        #endif

        if decoded.sentinelSeverity >= 3 && prevSeverity < 3 {
            lastAlertArrivedAt = Date()
            playHaptic(.urgentThreat)
        } else if decoded.sentinelSeverity >= 1 && prevSeverity == 0 {
            lastAlertArrivedAt = Date()
            playHaptic(.sentinelWarning)
        }
    }

    // MARK: - Closed Zero-Custody WatchActionIntent Dispatch (NAT-007)

    func silencePassiveAlert(alertId: String, durationSecs: UInt64 = 3600) {
        silencedAlertIds.insert(alertId)
        acknowledgedAlertIds.insert(alertId)
        pendingUndoSilencedAlertId = alertId
        transmitIntent(.silencePassiveAlert(alertId: alertId, durationSecs: durationSecs))
        playHaptic(.confirm)
        lastStatusNote = "Silenced 1h · Undo (6s)"
        undoExpiryTask?.cancel()
        undoExpiryTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(6))
            guard !Task.isCancelled, let self else { return }
            if self.pendingUndoSilencedAlertId == alertId {
                self.pendingUndoSilencedAlertId = nil
            }
        }
    }

    func undoSilencePassiveAlert(alertId: String) {
        undoExpiryTask?.cancel()
        silencedAlertIds.remove(alertId)
        pendingUndoSilencedAlertId = nil
        playHaptic(.tick)
        lastStatusNote = "Silence undone"
    }

    func acknowledgeSentinelEvent(eventId: String) {
        acknowledgedAlertIds.insert(eventId)
        transmitIntent(.acknowledgeSentinelEvent(eventId: eventId))
        playHaptic(.confirm)
        lastStatusNote = "Sentinel alert acknowledged"
    }

    /// Disarm-only automation pause using the iPhone-provisioned revocable non-EVM capability nonce.
    /// Structurally incapable of resuming a policy, altering recipients, or signing any transaction!
    func pauseAutomationPolicy(policyId: String, pauseTtlSecs: UInt64 = 3600) {
        let clampedTtl = min(max(pauseTtlSecs, 3600), 86_400)
        let nonce = snapshot.pauseCapabilityNonce ?? 0
        let capabilityToken = "cap_disarm_v1_\(policyId)_\(nonce)"
        pausedPolicyIds.insert(policyId)
        transmitIntent(.pauseAutomationPolicy(policyId: policyId, pauseTtlSecs: clampedTtl, capabilityToken: capabilityToken))
        playHaptic(.confirm)
        lastStatusNote = "Paused \(policyId) (\(clampedTtl / 3600)h)"
    }

    /// Triggers native Apple `NSUserActivity` Handoff to open the exact screen on iPhone or Mac (zero PII!).
    func handoffToCompanion(activityType: String, entityId: String, title: String) {
        let activity = NSUserActivity(activityType: activityType)
        activity.title = title
        activity.isEligibleForHandoff = true
        let safeEntity = String(entityId.prefix(48))
        let info: [String: String] = [
            "sentinel_event_id": safeEntity,
            "saga_id": safeEntity,
            "plan_id": safeEntity,
            "chain_id": "8453",
            "block_hash": "7c4eb4f2",
            "policy_id": "base_clmm_shield",
        ]
        activity.userInfo = info
        activity.requiredUserInfoKeys = Set(info.keys)
        activity.becomeCurrent()
        activeHandoffActivity = activity

        transmitIntent(.handoffToCompanion(activityType: activityType, entityId: safeEntity))
        playHaptic(.confirm)
        lastStatusNote = "Continue on iPhone"
    }

    private func transmitIntent(_ intent: WatchActionIntent) {
        #if canImport(WatchConnectivity)
        guard WCSession.isSupported(),
              WCSession.default.activationState == .activated,
              let data = try? JSONEncoder().encode(intent) else {
            return
        }
        WCSession.default.transferUserInfo(["watch_action_intent_v1": data])
        #else
        _ = intent
        #endif
    }

    enum WatchHaptic {
        case tick
        case confirm
        case sentinelWarning
        case urgentThreat
        case settlementComplete
    }

    func playHaptic(_ cue: WatchHaptic) {
        #if os(watchOS) && canImport(WatchKit)
        let device = WKInterfaceDevice.current()
        switch cue {
        case .tick: device.play(.click)
        case .confirm: device.play(.directionUp)
        case .sentinelWarning: device.play(.notification)
        case .urgentThreat: device.play(.failure)
        case .settlementComplete: device.play(.success)
        }
        #else
        _ = cue
        #endif
    }
}

#if canImport(WatchConnectivity)
private final class WatchSessionDelegateBridge: NSObject, WCSessionDelegate, @unchecked Sendable {
    let onSnapshotData: @Sendable (Data) -> Void

    init(onSnapshotData: @escaping @Sendable (Data) -> Void) {
        self.onSnapshotData = onSnapshotData
    }

    func session(_ session: WCSession, activationDidCompleteWith activationState: WCSessionActivationState, error: (any Error)?) {
        if let data = session.receivedApplicationContext["watch_snapshot_v1"] as? Data {
            onSnapshotData(data)
        }
    }

    func session(_ session: WCSession, didReceiveApplicationContext applicationContext: [String: Any]) {
        if let data = applicationContext["watch_snapshot_v1"] as? Data {
            onSnapshotData(data)
        }
    }

    func session(_ session: WCSession, didReceiveUserInfo userInfo: [String: Any]) {
        if let data = userInfo["watch_snapshot_v1"] as? Data {
            onSnapshotData(data)
        }
    }
}
#endif
