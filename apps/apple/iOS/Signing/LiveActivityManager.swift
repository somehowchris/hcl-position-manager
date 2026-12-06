import Foundation
import HpmGlacierKit
import Observation
import UserNotifications
#if os(iOS) && canImport(ActivityKit)
import ActivityKit
#endif

/// Manages lifecycle, 3-lane arbitration (`Critical Alert > Active Signing > Active Saga`),
/// Push-to-Start tokens, explicit `T-20s`/`T+0s` timer-tint updates (`F13`), and **`< 7h30m` (`27,000s`)
/// long-horizon self-parking** for Glacier Ledger `ActivityKit` Live Activities:
/// - **Primary consolidated morphing activity:** `HpmExecutionActivityAttributes`
///   (`Signing -> "Signed ✓" -> Confirming -> Bridging -> Wave 1 -> Sealed` right over Safe/Rabby/MetaMask!)
/// - Specialized backward-compatible activities (`HpmSagaActivityAttributes`, `HpmTxInclusionActivityAttributes`,
///   `HpmSigningHandoffActivityAttributes`, `HpmSentinelActivityAttributes`).
///
/// **ActivityKit timer tint caveat (`F13`):** SwiftUI `Text(timerInterval:)` counts down locally with zero
/// per-second APNs pushes, but does **NOT** automatically recolor itself when crossing `T-20s` (Saffron)
/// or `T+0s` (Garnet expired). Therefore we explicitly schedule local `activity.update(...)` transitions
/// at `T-20s` and `T+0s`!
///
/// **Zero-PII invariant (`C8`):** ActivityKit APNs pushes bypass `UNNotificationServiceExtension`.
/// All attributes & content states hold strictly opaque short labels (never addresses or USD balances).
@MainActor
@Observable
final class LiveActivityManager {
    enum LanePriority: Int, Comparable {
        case activeSaga = 1
        case activeSigning = 2
        case criticalAlert = 3

        static func < (lhs: LanePriority, rhs: LanePriority) -> Bool {
            lhs.rawValue < rhs.rawValue
        }
    }

    private(set) var activeExecutionId: String?
    private(set) var activeSigningId: String?
    private(set) var activeSagaId: String?
    private(set) var activeTxId: String?
    private(set) var activeSentinelId: String?
    private(set) var highestActiveLane: LanePriority?
    private(set) var lastPushToStartTokenHexPrefix: String?
    private(set) var lastParkedNotice: String?

    @ObservationIgnored
    private var ttlThresholdTask: Task<Void, Never>?

    func observePushToStartTokens() {
        #if os(iOS) && canImport(ActivityKit)
        Task { [weak self] in
            for await tokenData in Activity<HpmSentinelActivityAttributes>.pushToStartTokenUpdates {
                let hex = tokenData.map { String(format: "%02x", $0) }.joined()
                self?.lastPushToStartTokenHexPrefix = String(hex.prefix(12))
            }
        }
        #endif
    }

    // MARK: - Consolidated Morphing Execution Live Activity

    /// Starts or updates ONE morphing `HpmExecutionActivity` in `signing` / `collectingSignatures` stage.
    /// Explicitly schedules `T-20s` Saffron & `T+0s` Garnet state updates (`F13`).
    func startOrMorphExecutionSigning(
        intent: SigningIntentRecord,
        remainingSeconds: Int
    ) {
        #if os(iOS) && canImport(ActivityKit)
        guard ActivityAuthorizationInfo().areActivitiesEnabled else { return }
        // 3-lane arbitration: never displace a Critical Sentinel Alert!
        if highestActiveLane == .criticalAlert { return }
        highestActiveLane = .activeSigning

        let now = Date()
        let expiresAt = now.addingTimeInterval(TimeInterval(max(0, remainingSeconds)))
        let isMultiSig = intent.signatureThreshold > 1 && intent.status == .collectingSignatures
        let stage: HpmExecutionStage = remainingSeconds <= 0 ? .expired : (isMultiSig ? .collectingSignatures : .signing)
        let tone: HpmActivityTone = remainingSeconds <= 0 ? .critical : (remainingSeconds <= 20 ? .caution : .active)
        let lead5 = shortWalletCode(intent.targetWallet)
        let trail5 = isMultiSig ? "\(intent.signedCount)/\(intent.signatureThreshold)" : (remainingSeconds <= 0 ? "00:00" : "Sign")
        let statusLine = isMultiSig
            ? "\(intent.signedCount) of \(intent.signatureThreshold) signed · #\(intent.nonce)"
            : (remainingSeconds <= 0 ? "Expired — Do not sign" : (remainingSeconds <= 20 ? "Expiring soon" : "Match hash in \(intent.targetWallet.rawValue)"))

        let state = HpmExecutionActivityAttributes.ContentState(
            stage: stage,
            compactLead5: lead5,
            compactTrail5: trail5,
            statusLine: statusLine,
            walletHashGrouped: intent.walletVerification.watchGroupedHash,
            confirmationsText: isMultiSig ? "\(intent.signedCount)/\(intent.signatureThreshold) sigs" : "#\(intent.nonce)",
            startedAt: now,
            deadlineAt: isMultiSig ? nil : expiresAt,
            updatedAt: now,
            tone: tone
        )
        let staleAt = isMultiSig ? now.addingTimeInterval(300) : expiresAt.addingTimeInterval(15)
        let content = ActivityContent(state: state, staleDate: staleAt)

        if let existing = Activity<HpmExecutionActivityAttributes>.activities.first {
            let existingId = existing.id
            Task {
                for live in Activity<HpmExecutionActivityAttributes>.activities where live.id == existingId {
                    await live.update(content)
                }
            }
            activeExecutionId = existingId
        } else {
            let attrs = HpmExecutionActivityAttributes(
                planIdHex6: intent.approvalDigestHex6,
                targetWalletName: intent.targetWallet.rawValue,
                routeShort: intent.chainLabel,
                nonceDisplay: "#\(intent.nonce)"
            )
            if let created = try? Activity.request(attributes: attrs, content: content, pushType: .token) {
                activeExecutionId = created.id
            }
        }

        if !isMultiSig {
            scheduleTtlThresholdUpdates(intent: intent, startedAt: now, expiresAt: expiresAt, remainingSeconds: remainingSeconds)
        }
        #endif
    }

    /// Smoothly morphs the SAME Dynamic Island activity: `Signing -> "Signed ✓" -> Confirming`
    /// right over Safe/Rabby/MetaMask so returning via iOS breadcrumb is optional!
    func morphExecutionSignedAndConfirming(
        chainShort: String,
        walletHashGrouped: String,
        planIdHex6: String,
        nonce: UInt64,
        currentConfirmations: Int,
        targetConfirmations: Int
    ) {
        ttlThresholdTask?.cancel()
        #if os(iOS) && canImport(ActivityKit)
        guard let existingId = Activity<HpmExecutionActivityAttributes>.activities.first?.id else { return }
        let now = Date()
        let lead5 = HpmAmbientColors.compactSlot5(chainShort.uppercased())
        let signedState = HpmExecutionActivityAttributes.ContentState(
            stage: .signedCheck,
            compactLead5: lead5,
            compactTrail5: "OK \u{2713}",
            statusLine: "Signed \u{2713} — broadcast verified via eRPC",
            walletHashGrouped: walletHashGrouped,
            confirmationsText: "#\(nonce)",
            startedAt: now,
            deadlineAt: nil,
            updatedAt: now,
            tone: .sealed
        )
        Task {
            for live in Activity<HpmExecutionActivityAttributes>.activities where live.id == existingId {
                await live.update(ActivityContent(state: signedState, staleDate: now.addingTimeInterval(180)))
            }
            try? await Task.sleep(for: .milliseconds(1_600))
            let isSealed = currentConfirmations >= targetConfirmations
            let nextStage: HpmExecutionStage = isSealed ? .sealed : .confirming
            let confirmState = HpmExecutionActivityAttributes.ContentState(
                stage: nextStage,
                compactLead5: lead5,
                compactTrail5: isSealed ? "DONE" : "\(currentConfirmations)/\(targetConfirmations)",
                statusLine: isSealed ? "Final sealed on canonical head" : "Confirming \(currentConfirmations)/\(targetConfirmations) blocks",
                walletHashGrouped: walletHashGrouped,
                confirmationsText: "\(currentConfirmations)/\(targetConfirmations)",
                startedAt: now,
                deadlineAt: nil,
                updatedAt: Date(),
                tone: isSealed ? .sealed : .active
            )
            let updatedAt = Date()
            if isSealed {
                for live in Activity<HpmExecutionActivityAttributes>.activities where live.id == existingId {
                    await live.end(
                        ActivityContent(state: confirmState, staleDate: updatedAt.addingTimeInterval(60)),
                        dismissalPolicy: .after(updatedAt.addingTimeInterval(20))
                    )
                }
                activeExecutionId = nil
                if highestActiveLane == .activeSigning { highestActiveLane = nil }
            } else {
                for live in Activity<HpmExecutionActivityAttributes>.activities where live.id == existingId {
                    await live.update(ActivityContent(state: confirmState, staleDate: updatedAt.addingTimeInterval(180)))
                }
            }
        }
        #endif
        _ = planIdHex6
    }

    /// Explicit `T-20s` Saffron & `T+0s` Garnet state update scheduler (ActivityKit timer tint caveat `F13`).
    private func scheduleTtlThresholdUpdates(
        intent: SigningIntentRecord,
        startedAt: Date,
        expiresAt: Date,
        remainingSeconds: Int
    ) {
        ttlThresholdTask?.cancel()
        #if os(iOS) && canImport(ActivityKit)
        ttlThresholdTask = Task { [weak self] in
            if remainingSeconds > 20 {
                let waitToWarn = remainingSeconds - 20
                try? await Task.sleep(for: .seconds(waitToWarn))
                guard !Task.isCancelled, let self,
                      let existing = Activity<HpmExecutionActivityAttributes>.activities.first else { return }
                let warnState = HpmExecutionActivityAttributes.ContentState(
                    stage: .signing,
                    compactLead5: self.shortWalletCode(intent.targetWallet),
                    compactTrail5: "20s",
                    statusLine: "Expiring soon — verify before 00:00",
                    walletHashGrouped: intent.walletVerification.watchGroupedHash,
                    confirmationsText: "#\(intent.nonce)",
                    startedAt: startedAt,
                    deadlineAt: expiresAt,
                    updatedAt: Date(),
                    tone: .caution
                )
                await existing.update(ActivityContent(state: warnState, staleDate: expiresAt.addingTimeInterval(15)))
            }
            let waitToExpire = min(remainingSeconds, 20)
            if waitToExpire > 0 {
                try? await Task.sleep(for: .seconds(waitToExpire))
            }
            guard !Task.isCancelled, let self,
                  let existing = Activity<HpmExecutionActivityAttributes>.activities.first else { return }
            let expState = HpmExecutionActivityAttributes.ContentState(
                stage: .expired,
                compactLead5: self.shortWalletCode(intent.targetWallet),
                compactTrail5: "00:00",
                statusLine: "Expired — Do not sign in external wallet",
                walletHashGrouped: intent.walletVerification.watchGroupedHash,
                confirmationsText: "EXPRD",
                startedAt: startedAt,
                deadlineAt: nil,
                updatedAt: Date(),
                tone: .critical
            )
            await existing.update(ActivityContent(state: expState, staleDate: Date()))
        }
        #endif
    }

    /// Self-parks bridges exceeding `45m` (`2,700s`) or approaching Apple's `7h30m` (`27,000s`) cutoff
    /// into the Widget day-ring + schedules a calm local offline milestone notification!
    func parkLongHorizonSagaWithNotification(_ saga: BridgeSagaRecord) {
        let reason = "Self-parked before Apple's 7h30m ActivityKit limit. Tracked in Widget day-ring."
        lastParkedNotice = "\(saga.compactRoute): \(reason)"

        #if os(iOS) && canImport(ActivityKit)
        Task {
            for activity in Activity<HpmExecutionActivityAttributes>.activities {
                let now = Date()
                let dayText = saga.dayRingCurrentDay.flatMap { cur in
                    saga.dayRingTotalDays.map { "Day \(cur)/\($0)" }
                } ?? "Parked"
                let parked = HpmExecutionActivityAttributes.ContentState(
                    stage: .parkedToWidget,
                    compactLead5: shortRouteCode(saga.compactRoute),
                    compactTrail5: "PARK",
                    statusLine: dayText,
                    walletHashGrouped: saga.id,
                    confirmationsText: dayText,
                    startedAt: now,
                    deadlineAt: nil,
                    updatedAt: now,
                    tone: .neutral,
                    parkReason: reason
                )
                await activity.end(
                    ActivityContent(state: parked, staleDate: now.addingTimeInterval(60)),
                    dismissalPolicy: .after(now.addingTimeInterval(20))
                )
            }
        }
        #endif

        // Schedule zero-PII local offline milestone notification (survives 7-day OP Stack wait without APNs!).
        let content = UNMutableNotificationContent()
        content.title = "Glacier · Bridge milestone ready"
        content.body = "\(saga.bridgeProtocol) (\(saga.compactRoute)) reached its next checkpoint. Open Glacier to verify."
        content.sound = .default
        content.interruptionLevel = .active
        let triggerSecs = TimeInterval(max(60, min(saga.etaP50Secs, 7 * 86_400)))
        let trigger = UNTimeIntervalNotificationTrigger(timeInterval: triggerSecs, repeats: false)
        let req = UNNotificationRequest(identifier: "org.hpm.glacier.milestone.\(saga.id)", content: content, trigger: trigger)
        UNUserNotificationCenter.current().add(req)
    }

    // MARK: - Backward-Compatible Individual Activities

    func startOrUpdateSigningHandoff(
        intent: SigningIntentRecord,
        remainingSeconds: Int
    ) {
        startOrMorphExecutionSigning(intent: intent, remainingSeconds: remainingSeconds)
    }

    func endSigningHandoff(finalLabel: String = "Returned to Glacier") {
        ttlThresholdTask?.cancel()
        #if os(iOS) && canImport(ActivityKit)
        Task {
            for activity in Activity<HpmExecutionActivityAttributes>.activities {
                let now = Date()
                let state = HpmExecutionActivityAttributes.ContentState(
                    stage: .sealed,
                    compactLead5: "DONE",
                    compactTrail5: "OK \u{2713}",
                    statusLine: finalLabel,
                    walletHashGrouped: "",
                    confirmationsText: "OK",
                    startedAt: now,
                    deadlineAt: nil,
                    updatedAt: now,
                    tone: .sealed
                )
                await activity.end(ActivityContent(state: state, staleDate: now), dismissalPolicy: .after(now.addingTimeInterval(15)))
            }
            for activity in Activity<HpmSigningHandoffActivityAttributes>.activities {
                let now = Date()
                let state = HpmSigningHandoffActivityAttributes.ContentState(
                    statusLabel: finalLabel,
                    statusGlyphId: "hpm.status.succeeded",
                    startedAt: now,
                    expiresAt: now,
                    cautionThresholdAt: now,
                    tone: .sealed
                )
                await activity.end(ActivityContent(state: state, staleDate: now), dismissalPolicy: .after(now.addingTimeInterval(15)))
            }
            activeExecutionId = nil
            activeSigningId = nil
            if highestActiveLane == .activeSigning { highestActiveLane = nil }
        }
        #endif
    }

    func startOrUpdateSaga(_ saga: BridgeSagaRecord, redacted: Bool) {
        // Auto-park bridges > 45m / approaching 7h30m (`27,000s`) cutoff!
        if saga.horizon.isParked || saga.etaP50Secs > GlacierHorizonConstants.activityKitSelfParkSecs {
            parkLongHorizonSagaWithNotification(saga)
            return
        }
        #if os(iOS) && canImport(ActivityKit)
        guard ActivityAuthorizationInfo().areActivitiesEnabled else { return }
        if let lane = highestActiveLane, lane > .activeSaga { return }
        highestActiveLane = .activeSaga

        let now = Date()
        let etaRange: ClosedRange<Date>? = saga.etaP50Secs > 0
            ? now...now.addingTimeInterval(TimeInterval(saga.etaP50Secs))
            : nil
        let tone: HpmActivityTone = {
            switch saga.phase {
            case .completed: return .sealed
            case .settledReserved, .recoverableCustodyHold: return .caution
            default: return .active
            }
        }()
        let glyph: String = {
            switch saga.phase {
            case .completed: return "hpm.status.final-sealed"
            case .settledReserved: return "hpm.status.awaiting-approval"
            case .destObservedUnfinalized: return "hpm.status.bridge-attested"
            default: return "hpm.status.bridge-pending"
            }
        }()
        let state = HpmSagaActivityAttributes.ContentState(
            phaseIndex: saga.phase.index,
            totalPhases: 4,
            statusGlyphId: glyph,
            phaseLabel: saga.phase == .settledReserved ? "Approve Wave 1" : "\(saga.bridgeProtocol) · \(saga.phase.rawValue)",
            confirmationsText: "\(saga.currentConfirmations)/\(saga.targetConfirmations) \(saga.dstChainLabel)",
            etaRange: etaRange,
            tone: tone,
            redacted: redacted
        )
        let content = ActivityContent(state: state, staleDate: now.addingTimeInterval(180))

        if let existing = Activity<HpmSagaActivityAttributes>.activities.first(where: { $0.attributes.sagaIdShort == saga.id }) {
            let existingId = existing.id
            Task {
                for live in Activity<HpmSagaActivityAttributes>.activities where live.id == existingId {
                    await live.update(content)
                }
            }
            activeSagaId = existingId
            return
        }

        let attrs = HpmSagaActivityAttributes(
            sagaIdShort: saga.id,
            routeLabel: redacted ? "\(saga.compactRoute) · ••••" : saga.routeLabel,
            compactRoute: shortRouteCode(saga.compactRoute),
            bridgeProtocol: saga.bridgeProtocol
        )
        if let created = try? Activity.request(attributes: attrs, content: content, pushType: .token) {
            activeSagaId = created.id
        }
        #endif
    }

    func startOrUpdatePendingTx(chain: String, txHashShort: String, nonce: UInt64, current: Int, target: Int, blockDisplay: String) {
        #if os(iOS) && canImport(ActivityKit)
        guard ActivityAuthorizationInfo().areActivitiesEnabled else { return }
        let isSealed = current >= target
        let state = HpmTxInclusionActivityAttributes.ContentState(
            stage: isSealed ? "Final Sealed" : (current > 0 ? "Confirming" : "Broadcast"),
            statusGlyphId: isSealed ? "hpm.status.final-sealed" : "hpm.status.live",
            currentConfirmations: current,
            targetConfirmations: target,
            pinnedBlockDisplay: blockDisplay,
            tone: isSealed ? .sealed : .active
        )
        let content = ActivityContent(state: state, staleDate: Date().addingTimeInterval(180))
        let attrs = HpmTxInclusionActivityAttributes(chainLabel: chain, txHashShort: txHashShort, nonceDisplay: "#\(nonce)")
        if let created = try? Activity.request(attributes: attrs, content: content, pushType: .token) {
            activeTxId = created.id
        }
        #endif
    }

    func startOrUpdateSentinel(_ threat: SentinelThreatEvent, redacted: Bool) {
        #if os(iOS) && canImport(ActivityKit)
        guard ActivityAuthorizationInfo().areActivitiesEnabled else { return }
        highestActiveLane = .criticalAlert
        let state = HpmSentinelActivityAttributes.ContentState(
            stageLabel: threat.stageLabel,
            statusGlyphId: threat.severity >= 3 ? "hpm.status.critical" : "hpm.status.caution",
            triggerKind: threat.triggerKind,
            avoidedLossBpsText: redacted ? "High Impact" : "\u{0394}L \(GlacierNumberFormatter.formatBps(threat.deltaLossBps, locale: .enUS))",
            custodyModeLabel: threat.whoMustAct.rawValue,
            tone: threat.severity >= 3 ? .critical : .caution,
            redacted: redacted
        )
        let content = ActivityContent(state: state, staleDate: Date().addingTimeInterval(180))
        let attrs = HpmSentinelActivityAttributes(
            chainLabel: threat.chainName,
            compactChain: HpmAmbientColors.compactSlot5(String(threat.chainName.split(separator: " ").first ?? "Base").uppercased()),
            policyName: threat.policyId,
            eventIdShort: String(threat.id.prefix(12))
        )
        if let created = try? Activity.request(attributes: attrs, content: content, pushType: .token) {
            activeSentinelId = created.id
        }
        #endif
    }

    private func shortWalletCode(_ target: ExternalWalletTarget) -> String {
        switch target {
        case .safeMobile: return "SAFE"
        case .rabby: return "RABBY"
        case .metaMask: return "MMASK"
        case .rainbow: return "RNBW"
        case .coinbaseWallet: return "CBW"
        case .ledgerLive: return "LEDGR"
        case .walletConnectV2: return "WCv2"
        case .keystoneErc4527: return "KEYST"
        case .passkeySafeCosigner: return "PKEY"
        }
    }

    private func shortRouteCode(_ compactRoute: String) -> String {
        let upper = compactRoute.uppercased()
        if upper.contains("ETH") && upper.contains("BASE") { return "E\u{2192}B" }
        if upper.contains("OP") && upper.contains("BASE") { return "O\u{2192}B" }
        if upper.contains("OP") && upper.contains("ETH") { return "O\u{2192}E" }
        if upper.contains("ARB") && upper.contains("ETH") { return "A\u{2192}E" }
        return HpmAmbientColors.compactSlot5(upper)
    }
}
