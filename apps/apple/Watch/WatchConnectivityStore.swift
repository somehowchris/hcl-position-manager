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

/// Confirmed policy pause state on watchOS — NEVER fakes a confirmed pause locally before companion ack (`P1-22`).
enum WatchPolicyPauseState: Equatable, Sendable {
    case active
    case pendingConfirmation
    case pausedConfirmed(untilUnixMs: UInt64)
    case failed(String)

    func isPausedConfirmed(nowMs: UInt64) -> Bool {
        if case let .pausedConfirmed(until) = self {
            return nowMs < until
        }
        return false
    }
}

/// Pure-SwiftUI watchOS state store (`NAT-007`).
/// Strictly enforces:
/// 1. `WatchSnapshotV1 <= 16,384` bytes wire cap (`HpmAppGroup.maxWatchSnapshotBytes`).
/// 2. Zero key custody — only closed `WatchActionIntent` non-custodial mutations may be sent to iPhone.
/// 3. Tiered `WKInterfaceDevice` haptic escalation ladder (`SPEC-16 §6.3` / `SPEC-17 §3.3`).
/// 4. Honest confirmation lifecycle for disarm-only policy pauses (`P1-22`).
@MainActor
@Observable
final class WatchConnectivityStore {
    private(set) var snapshot: WatchSnapshotV1 = HpmAppGroupStore.readWatchSnapshot()
    private(set) var lastStatusNote: String?
    private(set) var pauseStates: [String: WatchPolicyPauseState] = [:]
    private(set) var silencedAlertIds: Set<String> = []
    private(set) var acknowledgedAlertIds: Set<String> = []
    private(set) var activeHandoffActivity: NSUserActivity?
    private(set) var lastAlertArrivedAt: Date = .distantPast
    private(set) var pendingUndoSilencedAlertId: String?

    @ObservationIgnored
    private var undoExpiryTask: Task<Void, Never>?

    @ObservationIgnored
    private let jsonDecoder = JSONDecoder()

    @ObservationIgnored
    private let jsonEncoder = JSONEncoder()

    @ObservationIgnored
    private var lastIngestedSnapshotData: Data?

    /// Explicit staleness indicator so stale Watch data dims with `"as of HH:mm"`.
    var isSnapshotStale: Bool {
        guard snapshot.isAvailable else { return true }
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
        let bridge = WatchSessionDelegateBridge(
            onSnapshotData: { [weak self] data in
                Task { @MainActor in
                    self?.ingestSnapshotData(data)
                }
            },
            onActionAckData: { [weak self] data in
                Task { @MainActor in
                    self?.ingestActionAckData(data)
                }
            }
        )
        delegateBridge = bridge
        WCSession.default.delegate = bridge
        WCSession.default.activate()
        #endif
    }

    /// Accepts ONLY bounded `WatchSnapshotV1 <= 16,384 bytes` payloads.
    func ingestSnapshotData(_ data: Data) {
        guard data.count <= HpmAppGroup.maxWatchSnapshotBytes else {
            return
        }
        if let lastData = lastIngestedSnapshotData, lastData == data {
            return
        }
        guard let decoded = try? jsonDecoder.decode(WatchSnapshotV1.self, from: data),
              decoded.schemaVersion == 1 else {
            return
        }
        let hadPriorIngest = lastIngestedSnapshotData != nil
        lastIngestedSnapshotData = data
        if hadPriorIngest && decoded == snapshot {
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

    func ingestActionAckData(_ data: Data) {
        guard let ack = try? jsonDecoder.decode(WatchActionAck.self, from: data) else { return }
        if ack.confirmed, let until = ack.pausedUntilUnixMs {
            pauseStates[ack.policyId] = .pausedConfirmed(untilUnixMs: until)
            lastStatusNote = "Paused \(ack.policyId) (1h confirmed)"
            playHaptic(.confirm)
        } else {
            let reason = ack.errorReason ?? "Companion could not confirm pause."
            pauseStates[ack.policyId] = .failed(reason)
            lastStatusNote = "Pause failed: \(reason)"
            playHaptic(.sentinelWarning)
        }
    }

    // MARK: - Closed Zero-Custody WatchActionIntent Dispatch (NAT-007)

    /// Defers transmitting `.silencePassiveAlert` until the 6-second Undo window closes so Undo genuinely cancels it (`P2-14`).
    func silencePassiveAlert(alertId: String, durationSecs: UInt64 = 3600) {
        silencedAlertIds.insert(alertId)
        acknowledgedAlertIds.insert(alertId)
        pendingUndoSilencedAlertId = alertId
        playHaptic(.confirm)
        lastStatusNote = "Silencing in 6s · Tap Undo to cancel"
        undoExpiryTask?.cancel()
        undoExpiryTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(6))
            guard !Task.isCancelled, let self else { return }
            if self.pendingUndoSilencedAlertId == alertId {
                self.pendingUndoSilencedAlertId = nil
                self.transmitIntent(.silencePassiveAlert(alertId: alertId, durationSecs: durationSecs))
                self.lastStatusNote = "Silenced 1h"
            }
        }
    }

    func undoSilencePassiveAlert(alertId: String) {
        undoExpiryTask?.cancel()
        undoExpiryTask = nil
        silencedAlertIds.remove(alertId)
        pendingUndoSilencedAlertId = nil
        playHaptic(.tick)
        lastStatusNote = "Silence cancelled"
    }

    func acknowledgeSentinelEvent(eventId: String) {
        acknowledgedAlertIds.insert(eventId)
        transmitIntent(.acknowledgeSentinelEvent(eventId: eventId))
        playHaptic(.confirm)
        lastStatusNote = "Sentinel alert acknowledged"
    }

    /// Disarm-only automation pause using the iPhone-provisioned revocable non-EVM capability nonce.
    /// Enters `.pendingConfirmation` until companion confirms via `watch_action_ack_v1` — NEVER claims paused locally (`P1-22`)!
    func pauseAutomationPolicy(policyId: String, pauseTtlSecs: UInt64 = 3600) {
        guard snapshot.isAvailable else {
            pauseStates[policyId] = .failed("Open Glacier on iPhone first.")
            lastStatusNote = "Companion not connected"
            return
        }
        let clampedTtl = min(max(pauseTtlSecs, 3600), 3600)
        let nonce = snapshot.pauseCapabilityNonce ?? 0
        let capabilityToken = "cap_disarm_v1_\(policyId)_\(nonce)"
        pauseStates[policyId] = .pendingConfirmation
        lastStatusNote = "Awaiting iPhone confirmation…"
        playHaptic(.tick)
        transmitIntent(
            .pauseAutomationPolicy(policyId: policyId, pauseTtlSecs: clampedTtl, capabilityToken: capabilityToken),
            expectAckPolicyId: policyId
        )
    }

    /// Triggers native Apple `NSUserActivity` Handoff matching `HpmHandoffPayload.decode` schemas (zero PII, `P1-23`).
    func handoffToCompanion(activityType: String, entityId: String, policyId: String = "", title: String) {
        let activity = NSUserActivity(activityType: activityType)
        activity.title = title
        activity.isEligibleForHandoff = true
        let safeEntity = String(entityId.prefix(48))
        let safePolicy = String((policyId.isEmpty ? "sentinel" : policyId).prefix(48))
        let tail = snapshot.activeSigningDigestTail ?? "000000"

        let info: [String: String]
        switch activityType {
        case "org.hpm.glacier.activity.triage-sentinel":
            info = [
                "sentinel_event_id": safeEntity,
                "chain_id": "8453",
                "block_hash": "00000000",
                "policy_id": safePolicy,
            ]
        case "org.hpm.glacier.activity.track-saga":
            info = [
                "saga_id": safeEntity,
                "run_id": "run_\(safeEntity)",
                "focused_wave": "0",
            ]
        default:
            info = [
                "plan_id": safeEntity,
                "execution_id": safeEntity,
                "approval_digest_tail": tail,
                "block_pin_hash": "00000000",
                "solo_or_joint": "solo",
            ]
        }
        activity.userInfo = info
        activity.requiredUserInfoKeys = Set(info.keys)
        activity.becomeCurrent()
        activeHandoffActivity = activity

        transmitIntent(.handoffToCompanion(activityType: activityType, entityId: safeEntity))
        playHaptic(.confirm)
        lastStatusNote = "Continue on iPhone"
    }

    private func transmitIntent(_ intent: WatchActionIntent, expectAckPolicyId: String? = nil) {
        #if canImport(WatchConnectivity)
        guard WCSession.isSupported(),
              WCSession.default.activationState == .activated,
              let data = try? jsonEncoder.encode(intent) else {
            if let policyId = expectAckPolicyId {
                pauseStates[policyId] = .failed("WatchConnectivity session unavailable.")
                lastStatusNote = "Cannot reach iPhone"
            }
            return
        }
        if WCSession.default.isReachable {
            WCSession.default.sendMessage(
                ["watch_action_intent_v1": data],
                replyHandler: { [weak self] reply in
                    if let ackData = reply["watch_action_ack_v1"] as? Data {
                        Task { @MainActor in
                            self?.ingestActionAckData(ackData)
                        }
                    }
                },
                errorHandler: { [weak self, data] error in
                    // Fall back to queued background delivery while keeping pendingConfirmation honest.
                    WCSession.default.transferUserInfo(["watch_action_intent_v1": data])
                    if expectAckPolicyId != nil {
                        let desc = error.localizedDescription
                        Task { @MainActor in
                            self?.lastStatusNote = "Queued for iPhone (\(desc))"
                        }
                    }
                }
            )
        } else {
            WCSession.default.transferUserInfo(["watch_action_intent_v1": data])
            if expectAckPolicyId != nil {
                lastStatusNote = "Queued — waiting for iPhone reachability"
            }
        }
        #else
        if let policyId = expectAckPolicyId {
            pauseStates[policyId] = .failed("WatchConnectivity unsupported on this build.")
        }
        let _ = intent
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
    let onActionAckData: @Sendable (Data) -> Void

    init(
        onSnapshotData: @escaping @Sendable (Data) -> Void,
        onActionAckData: @escaping @Sendable (Data) -> Void
    ) {
        self.onSnapshotData = onSnapshotData
        self.onActionAckData = onActionAckData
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
        if let ack = userInfo["watch_action_ack_v1"] as? Data {
            onActionAckData(ack)
        }
    }

    func session(_ session: WCSession, didReceiveMessage message: [String: Any]) {
        if let data = message["watch_snapshot_v1"] as? Data {
            onSnapshotData(data)
        }
        if let ack = message["watch_action_ack_v1"] as? Data {
            onActionAckData(ack)
        }
    }
}
#endif
