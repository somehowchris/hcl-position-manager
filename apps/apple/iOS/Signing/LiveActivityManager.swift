import Foundation
import HpmGlacierKit
import Observation
import UserNotifications
#if os(iOS) && canImport(ActivityKit)
import ActivityKit
#endif

/// Manages entity-keyed lifecycle, 3-lane arbitration (`Critical Alert > Active Signing > Active Saga`),
/// Push-to-Start tokens, explicit `T-20s`/`T+0s` timer-tint updates (`F13`), privacy scrubbing (`P1-20`),
/// and exact `7h30m` (`27,000s`) long-horizon self-parking from immutable `startedAtUnixMs` (`P1-17`–`P1-19`).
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

    /// Immediately updates all live Saga & Sentinel activities when privacy mode toggles (`P1-20`).
    func refreshPrivacy(redacted: Bool) {
        #if os(iOS) && canImport(ActivityKit)
        Task {
            await Self.refreshPrivacyNonisolated(redacted: redacted)
        }
        #else
        let _ = redacted
        #endif
    }

    // MARK: - Consolidated Morphing Execution Live Activity (Entity-Keyed by `intent.id`, `P1-17`)

    func startOrMorphExecutionSigning(
        intent: SigningIntentRecord,
        remainingSeconds: Int
    ) {
        #if os(iOS) && canImport(ActivityKit)
        guard ActivityAuthorizationInfo().areActivitiesEnabled else { return }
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
            walletHashGrouped: intent.walletVerification.watchGroupedHashOptional ?? "",
            confirmationsText: isMultiSig ? "\(intent.signedCount)/\(intent.signatureThreshold) sigs" : "#\(intent.nonce)",
            startedAt: now,
            deadlineAt: isMultiSig ? nil : expiresAt,
            updatedAt: now,
            tone: tone
        )
        // Exact fail-closed staleDate == expiresAt (zero +15s grace window past deadline, `P1-19`)!
        let staleAt = isMultiSig ? now.addingTimeInterval(300) : expiresAt
        let content = ActivityContent(state: state, staleDate: staleAt)

        if let existing = Activity<HpmExecutionActivityAttributes>.activities.first(where: { $0.attributes.entityId == intent.id }) {
            let existingId = existing.id
            Task {
                await Self.updateExecutionActivity(id: existingId, state: state, staleDate: staleAt)
            }
            activeExecutionId = existingId
        } else {
            let attrs = HpmExecutionActivityAttributes(
                entityId: intent.id,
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
        #else
        let _ = (intent, remainingSeconds)
        #endif
    }

    func morphExecutionSignedAndConfirming(
        entityId: String? = nil,
        chainShort: String,
        walletHashGrouped: String,
        planIdHex6: String,
        nonce: UInt64,
        currentConfirmations: Int,
        targetConfirmations: Int
    ) {
        ttlThresholdTask?.cancel()
        #if os(iOS) && canImport(ActivityKit)
        let targetActivity: Activity<HpmExecutionActivityAttributes>?
        if let entityId {
            targetActivity = Activity<HpmExecutionActivityAttributes>.activities.first(where: { $0.attributes.entityId == entityId })
        } else {
            targetActivity = Activity<HpmExecutionActivityAttributes>.activities.first(where: { $0.attributes.planIdHex6 == planIdHex6 })
        }
        guard let existingId = targetActivity?.id else { return }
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
        Task { [weak self] in
            await Self.updateExecutionActivity(id: existingId, state: signedState, staleDate: now.addingTimeInterval(180))
            try? await Task.sleep(for: .milliseconds(1_600))
            let isSealed = currentConfirmations >= targetConfirmations
            let nextStage: HpmExecutionStage = isSealed ? .sealed : .confirming
            let updatedAt = Date()
            let confirmState = HpmExecutionActivityAttributes.ContentState(
                stage: nextStage,
                compactLead5: lead5,
                compactTrail5: isSealed ? "DONE" : "\(currentConfirmations)/\(targetConfirmations)",
                statusLine: isSealed ? "Final sealed on canonical head" : "Confirming \(currentConfirmations)/\(targetConfirmations) blocks",
                walletHashGrouped: walletHashGrouped,
                confirmationsText: "\(currentConfirmations)/\(targetConfirmations)",
                startedAt: now,
                deadlineAt: nil,
                updatedAt: updatedAt,
                tone: isSealed ? .sealed : .active
            )
            if isSealed {
                await Self.endExecutionActivity(
                    id: existingId,
                    state: confirmState,
                    staleDate: updatedAt.addingTimeInterval(60),
                    dismissalAfterSeconds: 20
                )
                if self?.activeExecutionId == existingId { self?.activeExecutionId = nil }
                if self?.highestActiveLane == .activeSigning { self?.highestActiveLane = nil }
            } else {
                await Self.updateExecutionActivity(id: existingId, state: confirmState, staleDate: updatedAt.addingTimeInterval(180))
            }
        }
        #else
        let _ = (entityId, chainShort, walletHashGrouped, planIdHex6, nonce, currentConfirmations, targetConfirmations)
        #endif
    }

    private func scheduleTtlThresholdUpdates(
        intent: SigningIntentRecord,
        startedAt: Date,
        expiresAt: Date,
        remainingSeconds: Int
    ) {
        ttlThresholdTask?.cancel()
        #if os(iOS) && canImport(ActivityKit)
        let targetEntityId = intent.id
        let walletCode = shortWalletCode(intent.targetWallet)
        let walletHash = intent.walletVerification.watchGroupedHashOptional ?? ""
        let nonce = intent.nonce
        ttlThresholdTask = Task {
            if remainingSeconds > 20 {
                let waitToWarn = remainingSeconds - 20
                try? await Task.sleep(for: .seconds(waitToWarn))
                guard !Task.isCancelled else { return }
                let warnState = HpmExecutionActivityAttributes.ContentState(
                    stage: .signing,
                    compactLead5: walletCode,
                    compactTrail5: "20s",
                    statusLine: "Expiring soon — verify before 00:00",
                    walletHashGrouped: walletHash,
                    confirmationsText: "#\(nonce)",
                    startedAt: startedAt,
                    deadlineAt: expiresAt,
                    updatedAt: Date(),
                    tone: .caution
                )
                await Self.updateExecutionActivity(entityId: targetEntityId, state: warnState, staleDate: expiresAt)
            }
            let waitToExpire = min(remainingSeconds, 20)
            if waitToExpire > 0 {
                try? await Task.sleep(for: .seconds(waitToExpire))
            }
            guard !Task.isCancelled else { return }
            let expState = HpmExecutionActivityAttributes.ContentState(
                stage: .expired,
                compactLead5: walletCode,
                compactTrail5: "00:00",
                statusLine: "Expired — Do not sign in external wallet",
                walletHashGrouped: walletHash,
                confirmationsText: "EXPRD",
                startedAt: startedAt,
                deadlineAt: nil,
                updatedAt: Date(),
                tone: .critical
            )
            await Self.updateExecutionActivity(entityId: targetEntityId, state: expState, staleDate: Date())
        }
        #else
        let _ = (intent, startedAt, expiresAt, remainingSeconds)
        #endif
    }

    /// Self-parks ONLY the matching long-horizon saga (`> 7h30m` / `> 24h`) without terminating unrelated signing activities (`P1-18`)!
    func parkLongHorizonSagaWithNotification(_ saga: BridgeSagaRecord) {
        let reason = "Self-parked before Apple's 7h30m ActivityKit limit. Tracked in Widget day-ring."
        lastParkedNotice = "\(saga.compactRoute): \(reason)"

        #if os(iOS) && canImport(ActivityKit)
        let targetSagaId = saga.id
        let dayText = saga.dayRingCurrentDay.flatMap { cur in
            saga.dayRingTotalDays.map { "Day \(cur)/\($0)" }
        } ?? "Parked"
        let parkedExecState = HpmExecutionActivityAttributes.ContentState(
            stage: .parkedToWidget,
            compactLead5: shortRouteCode(saga.compactRoute),
            compactTrail5: "PARK",
            statusLine: dayText,
            walletHashGrouped: saga.id,
            confirmationsText: dayText,
            startedAt: Date(timeIntervalSince1970: TimeInterval(saga.startedAtUnixMs) / 1_000.0),
            deadlineAt: nil,
            updatedAt: Date(),
            tone: .neutral,
            parkReason: reason
        )
        Task {
            let now = Date()
            // End ONLY the matching `HpmSagaActivityAttributes` for `saga.id`!
            await Self.endSagaActivity(
                sagaIdShort: targetSagaId,
                staleDate: now.addingTimeInterval(60),
                dismissalAfterSeconds: 20
            )
            // Also end matching execution activity ONLY if its entityId matches this sagaId (never unrelated signing!).
            await Self.endExecutionActivity(
                entityId: targetSagaId,
                state: parkedExecState,
                staleDate: now.addingTimeInterval(60),
                dismissalAfterSeconds: 20
            )
        }
        #endif

        // Schedule zero-PII local offline milestone notification.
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

    func endSigningHandoff(entityId: String? = nil, finalLabel: String = "Returned to Glacier") {
        ttlThresholdTask?.cancel()
        #if os(iOS) && canImport(ActivityKit)
        Task { [weak self] in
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
            await Self.endExecutionActivity(
                entityId: entityId,
                state: state,
                staleDate: now,
                dismissalAfterSeconds: 15
            )
            self?.activeExecutionId = nil
            self?.activeSigningId = nil
            if self?.highestActiveLane == .activeSigning { self?.highestActiveLane = nil }
        }
        #else
        let _ = (entityId, finalLabel)
        #endif
    }

    func startOrUpdateSaga(_ saga: BridgeSagaRecord, redacted: Bool) {
        let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1_000))
        let classified = LiveActivityHorizon.classify(
            startedAtUnixMs: saga.startedAtUnixMs,
            nowUnixMs: nowMs,
            remainingEtaSecs: saga.etaP50Secs
        )
        if classified.isParked {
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
            observedAt: now,
            tone: tone,
            redacted: redacted
        )
        let staleDate = now.addingTimeInterval(180)
        let content = ActivityContent(state: state, staleDate: staleDate)

        if let existing = Activity<HpmSagaActivityAttributes>.activities.first(where: { $0.attributes.sagaIdShort == saga.id }) {
            let existingId = existing.id
            Task {
                await Self.updateSagaActivity(id: existingId, state: state, staleDate: staleDate)
            }
            activeSagaId = existingId
            return
        }

        // Attributes NEVER hold raw monetary amounts (zero-PII even if privacy toggles later, `P1-20`)!
        let attrs = HpmSagaActivityAttributes(
            sagaIdShort: saga.id,
            routeLabel: "\(saga.compactRoute) · \(saga.bridgeProtocol)",
            compactRoute: shortRouteCode(saga.compactRoute),
            bridgeProtocol: saga.bridgeProtocol
        )
        if let created = try? Activity.request(attributes: attrs, content: content, pushType: .token) {
            activeSagaId = created.id
        }
        #else
        let _ = (saga, redacted)
        #endif
    }

    func startOrUpdateSentinel(_ threat: SentinelThreatEvent, redacted: Bool) {
        #if os(iOS) && canImport(ActivityKit)
        guard ActivityAuthorizationInfo().areActivitiesEnabled else { return }
        highestActiveLane = .criticalAlert
        let now = Date()
        let eventShort = String(threat.id.prefix(12))
        let state = HpmSentinelActivityAttributes.ContentState(
            stageLabel: threat.stageLabel,
            statusGlyphId: threat.severity >= 3 ? "hpm.status.critical" : "hpm.status.caution",
            triggerKind: threat.triggerKind,
            avoidedLossBpsText: redacted ? "High Impact" : "\u{0394}L \(GlacierNumberFormatter.formatBps(threat.deltaLossBps, locale: .enUS))",
            custodyModeLabel: threat.whoMustAct.rawValue,
            observedAt: now,
            tone: threat.severity >= 3 ? .critical : .caution,
            redacted: redacted
        )
        let staleDate = now.addingTimeInterval(180)
        let content = ActivityContent(state: state, staleDate: staleDate)

        if let existing = Activity<HpmSentinelActivityAttributes>.activities.first(where: { $0.attributes.eventIdShort == eventShort }) {
            let existingId = existing.id
            Task {
                await Self.updateSentinelActivity(id: existingId, state: state, staleDate: staleDate)
            }
            activeSentinelId = existingId
            return
        }

        let attrs = HpmSentinelActivityAttributes(
            chainLabel: threat.chainName,
            compactChain: HpmAmbientColors.compactSlot5(String(threat.chainName.split(separator: " ").first ?? "Base").uppercased()),
            policyName: threat.policyId,
            eventIdShort: eventShort
        )
        if let created = try? Activity.request(attributes: attrs, content: content, pushType: .token) {
            activeSentinelId = created.id
        }
        #else
        let _ = (threat, redacted)
        #endif
    }

    #if os(iOS) && canImport(ActivityKit)
    // Nonisolated ActivityKit helpers ensure non-Sendable `Activity<T>` instances never cross
    // `@MainActor` isolation boundaries under Swift 6 strict concurrency.

    private nonisolated static func refreshPrivacyNonisolated(redacted: Bool) async {
        for activity in Activity<HpmSagaActivityAttributes>.activities {
            var next = activity.content.state
            next.redacted = redacted
            next.observedAt = Date()
            await activity.update(ActivityContent(state: next, staleDate: activity.content.staleDate))
        }
        for activity in Activity<HpmSentinelActivityAttributes>.activities {
            var next = activity.content.state
            next.redacted = redacted
            if redacted {
                next.avoidedLossBpsText = "High Impact"
            }
            next.observedAt = Date()
            await activity.update(ActivityContent(state: next, staleDate: activity.content.staleDate))
        }
    }

    private nonisolated static func updateExecutionActivity(
        id: String? = nil,
        entityId: String? = nil,
        state: HpmExecutionActivityAttributes.ContentState,
        staleDate: Date?
    ) async {
        let content = ActivityContent(state: state, staleDate: staleDate)
        for live in Activity<HpmExecutionActivityAttributes>.activities {
            if let id, live.id != id { continue }
            if let entityId, live.attributes.entityId != entityId { continue }
            await live.update(content)
        }
    }

    private nonisolated static func endExecutionActivity(
        id: String? = nil,
        entityId: String? = nil,
        state: HpmExecutionActivityAttributes.ContentState,
        staleDate: Date?,
        dismissalAfterSeconds: TimeInterval
    ) async {
        let content = ActivityContent(state: state, staleDate: staleDate)
        let dismissal = Date().addingTimeInterval(dismissalAfterSeconds)
        for live in Activity<HpmExecutionActivityAttributes>.activities {
            if let id, live.id != id { continue }
            if let entityId, live.attributes.entityId != entityId { continue }
            await live.end(content, dismissalPolicy: .after(dismissal))
        }
    }

    private nonisolated static func updateSagaActivity(
        id: String,
        state: HpmSagaActivityAttributes.ContentState,
        staleDate: Date?
    ) async {
        let content = ActivityContent(state: state, staleDate: staleDate)
        for live in Activity<HpmSagaActivityAttributes>.activities where live.id == id {
            await live.update(content)
        }
    }

    private nonisolated static func endSagaActivity(
        sagaIdShort: String,
        staleDate: Date?,
        dismissalAfterSeconds: TimeInterval
    ) async {
        let now = Date()
        let dismissal = now.addingTimeInterval(dismissalAfterSeconds)
        for activity in Activity<HpmSagaActivityAttributes>.activities where activity.attributes.sagaIdShort == sagaIdShort {
            var parked = activity.content.state
            parked.phaseLabel = "Parked to Widget day-ring"
            parked.tone = .neutral
            parked.observedAt = now
            await activity.end(ActivityContent(state: parked, staleDate: staleDate), dismissalPolicy: .after(dismissal))
        }
    }

    private nonisolated static func updateSentinelActivity(
        id: String,
        state: HpmSentinelActivityAttributes.ContentState,
        staleDate: Date?
    ) async {
        let content = ActivityContent(state: state, staleDate: staleDate)
        for live in Activity<HpmSentinelActivityAttributes>.activities where live.id == id {
            await live.update(content)
        }
    }
    #endif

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
