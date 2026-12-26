import BackgroundTasks
import HpmGlacierKit
import SwiftUI
#if canImport(WatchConnectivity)
import WatchConnectivity
#endif

@main
struct HpmIOSApp: App {
    @State private var store = HpmCoreStore()
    @State private var journalCoordinator = SigningJournalCoordinator()
    @State private var liveActivities = LiveActivityManager()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            ZStack {
                IOSShellView(
                    store: store,
                    journalCoordinator: journalCoordinator,
                    liveActivities: liveActivities
                )
                .glacierThemed(
                    schemeOverride: store.shell.themeMode.preferredColorScheme,
                    contrastOverride: store.shell.contrastOverride,
                    cvdOverride: store.shell.cvdOverride,
                    disableMotion: store.testConfig.disableMotion,
                    motionPhase: store.testConfig.motionPhase
                )
                .modifier(DynamicTypeOverrideModifier(override: store.shell.dynamicTypeOverride))

                // Privacy veil covering app-switcher snapshots when inactive or backgrounded (`P1-12`).
                if scenePhase != .active && store.testConfig.frozenClockMs == nil {
                    GlacierAppSwitcherPrivacyCover()
                        .transition(.opacity)
                        .zIndex(999)
                }
            }
            .task {
                registerBackgroundTasks()
                configureAmbientAndWatchSync()
                liveActivities.observePushToStartTokens()
                await journalCoordinator.hydrateAndReconcileOnLaunch(store: store)
                store.startLiveClockIfUnfrozen()
            }
            .onChange(of: store.shell.privacyMode) { _, mode in
                HpmAppGroupStore.syncPrivacyRedactedAsync(mode.isRedacted)
                liveActivities.refreshPrivacy(redacted: mode.isRedacted)
            }
            .onChange(of: scenePhase) { _, newPhase in
                switch newPhase {
                case .background:
                    if let active = store.handoff.activeIntent, active.status.blocksRetry {
                        journalCoordinator.scheduleSigningReconcileTask()
                    }
                case .active:
                    store.reconcileClockOnForegroundReturn()
                    Task {
                        await journalCoordinator.reconcileOnForegroundReturn(store: store)
                    }
                case .inactive:
                    break
                @unknown default:
                    break
                }
            }
            .onOpenURL { url in
                store.handleDeepLink(url)
            }
            .onContinueUserActivity(HpmActivityType.reviewPlan.rawValue) { store.handleUserActivity($0) }
            .onContinueUserActivity(HpmActivityType.signHandoff.rawValue) { store.handleUserActivity($0) }
            .onContinueUserActivity(HpmActivityType.triageSentinel.rawValue) { store.handleUserActivity($0) }
            .onContinueUserActivity(HpmActivityType.trackSaga.rawValue) { store.handleUserActivity($0) }
            .onContinueUserActivity(HpmActivityType.inspectStrata.rawValue) { store.handleUserActivity($0) }
            .onContinueUserActivity(HpmActivityType.editScore.rawValue) { store.handleUserActivity($0) }
            .userActivity(store.currentHandoffPayload().activityType.rawValue) { activity in
                let payload = store.currentHandoffPayload()
                let info = payload.toSanitizedUserInfo()
                guard !HpmHandoffPayload.containsForbiddenPii(info) else {
                    activity.isEligibleForHandoff = false
                    activity.userInfo = [:]
                    return
                }
                activity.title = payload.title
                activity.isEligibleForHandoff = true
                activity.userInfo = info
                activity.requiredUserInfoKeys = Set(info.keys)
            }
        }
    }

    private func registerBackgroundTasks() {
        #if os(iOS)
        BGTaskScheduler.shared.register(
            forTaskWithIdentifier: SigningJournalCoordinator.reconcileTaskIdentifier,
            using: nil
        ) { task in
            guard let refresh = task as? BGAppRefreshTask else {
                task.setTaskCompleted(success: false)
                return
            }
            let reconcileWork = Task { @MainActor in
                await journalCoordinator.reconcileInBackground(store: store)
                refresh.setTaskCompleted(success: true)
            }
            refresh.expirationHandler = {
                reconcileWork.cancel()
            }
        }
        #endif
    }

    private func configureAmbientAndWatchSync() {
        #if canImport(WatchConnectivity)
        IOSWatchSessionRelay.shared.onReceiveActionIntent = { [store] intent, reply in
            Task { @MainActor in
                switch intent {
                case let .silencePassiveAlert(alertId, _):
                    await store.send(.silenceSentinelThreat(alertId))
                    reply(nil)
                case let .acknowledgeSentinelEvent(eventId):
                    await store.send(.acknowledgeSentinelThreat(eventId))
                    reply(nil)
                case let .pauseAutomationPolicy(policyId, pauseTtlSecs, _):
                    let posId = store.sentinel.threats.first(where: { $0.policyId == policyId })?.positionId ?? "pos-primary"
                    await store.send(.pauseAutomationPolicy(policyId: policyId, positionId: posId, durationSecs: pauseTtlSecs))
                    // Wait briefly for remote confirmation or failure from `HpmApiEffectExecutor` (`P1-22`).
                    try? await Task.sleep(for: .milliseconds(350))
                    let state = store.sentinel.pauseState(for: policyId, nowUnixMs: store.clockUnixMs)
                    let ack: WatchActionAck
                    switch state {
                    case let .pausedConfirmed(until):
                        ack = WatchActionAck(policyId: policyId, confirmed: true, pausedUntilUnixMs: until, errorReason: nil)
                    case let .failed(reason):
                        ack = WatchActionAck(policyId: policyId, confirmed: false, pausedUntilUnixMs: nil, errorReason: reason)
                    case .pendingConfirmation:
                        ack = WatchActionAck(policyId: policyId, confirmed: false, pausedUntilUnixMs: nil, errorReason: "Node did not confirm pause yet.")
                    case .active:
                        ack = WatchActionAck(policyId: policyId, confirmed: false, pausedUntilUnixMs: nil, errorReason: "Pause rejected.")
                    }
                    reply(ack)
                case let .handoffToCompanion(activityType, entityId):
                    if activityType.contains("sentinel") {
                        await store.send(.selectRoute(.sentinel))
                        await store.send(.selectSentinelThreat(entityId))
                    } else if activityType.contains("saga") {
                        await store.send(.selectRoute(.sagas))
                        await store.send(.selectSaga(entityId))
                    } else {
                        await store.send(.selectRoute(.review))
                    }
                    reply(nil)
                }
            }
        }
        if WCSession.isSupported() {
            WCSession.default.delegate = IOSWatchSessionRelay.shared
            WCSession.default.activate()
        }
        #endif

        store.onAmbientSync = { snapshot in
            HpmAppGroupStore.syncPrivacyRedactedAsync(snapshot.shell.privacyMode.isRedacted)

            let isAvailable = snapshot.shell.operatingMode == .live || snapshot.shell.operatingMode == .demoLocked
            let observedMs: UInt64 = isAvailable ? (snapshot.fleet.lastObservedAtUnixMs ?? snapshot.shell.nowUnixMs) : 0
            let staleAfterMs: UInt64 = (isAvailable && observedMs > 0) ? (observedMs &+ 900_000) : 0
            let sev = snapshot.sentinel.highestSeverity
            let tone: HpmAmbientTone = !isAvailable ? .neutral : (sev >= 3 ? .critical : (sev >= 1 ? .caution : .sealed))
            let statusLabel: String = {
                if !isAvailable { return "Not connected" }
                switch sev {
                case 3: return "Threat"
                case 2: return "High Alert"
                case 1: return "Caution"
                default: return "Shield OK"
                }
            }()
            let glyph = !isAvailable ? "hpm.status.incomplete" : (sev >= 3 ? "hpm.status.critical" : (sev >= 1 ? "hpm.status.caution" : "hpm.status.succeeded"))

            let baseSymbol = snapshot.fleet.baseCurrency
            let formattedTotal = GlacierNumberFormatter.formatSignedScaled(
                snapshot.fleet.totalRealizableUnits,
                scale: 2,
                symbol: baseSymbol,
                incomplete: snapshot.fleet.isPartialTotal,
                locale: snapshot.shell.locale
            )
            let formattedDelta = GlacierNumberFormatter.formatSignedScaled(
                snapshot.fleet.totalDelta24hUnits,
                scale: 2,
                symbol: baseSymbol,
                showPlus: true,
                locale: snapshot.shell.locale
            )

            // Build real digest items & chain feeds strictly from live/active snapshot (ZERO placeholder mixing, `P1-21`)!
            let realDigestItems: [WidgetDigestItem] = snapshot.fleet.needsYouRows.prefix(3).map { row in
                WidgetDigestItem(
                    id: row.id,
                    title: row.name,
                    subtitle: row.attentionReason ?? row.statusLabel,
                    glyphId: row.statusSymbol.rawValue,
                    gapBpsText: row.availability == .priced ? "\(row.exitGapBps) bps" : "—",
                    tone: row.availability == .priced ? .caution : .neutral,
                    isPassive: true,
                    deepLinkUrl: "hpm://strata/\(row.id)"
                )
            }
            let realChainFeeds: [WidgetChainFeed] = snapshot.sentinel.feeds.prefix(4).map { feed in
                WidgetChainFeed(
                    id: feed.id,
                    shortName: String(feed.chainName.split(separator: " ").first ?? Substring(feed.chainName)),
                    cadenceLabel: feed.cadenceLabel,
                    tone: feed.symbol == .critical ? .critical : (feed.symbol == .caution ? .caution : .sealed)
                )
            }
            let parkedSaga = snapshot.sagas.activeSagas.first(where: { $0.horizon.isParked })

            let widgetSnapshot = WidgetSnapshotV1(
                schemaVersion: 1,
                isAvailable: isAvailable,
                generatedAtUnixMs: observedMs,
                staleAfterUnixMs: staleAfterMs,
                privacyRedacted: snapshot.shell.privacyMode.isRedacted,
                baseCurrency: baseSymbol,
                netRealizableByCurrency: isAvailable ? [baseSymbol: formattedTotal] : [:],
                delta24hByCurrency: isAvailable ? [baseSymbol: formattedDelta] : [:],
                firnRatioBps: isAvailable ? 10_000 : 0,
                iceRatioBps: isAvailable ? UInt32(max(0, 10_000 - snapshot.fleet.fleetGapBps)) : 0,
                exitGapBps: UInt32(max(0, snapshot.fleet.fleetGapBps)),
                minHealthFactorBps: snapshot.fleet.minHealthFactorBps > 0 ? UInt32(snapshot.fleet.minHealthFactorBps) : nil,
                policyFloorHfBps: 15_000,
                shieldStatusLabel: statusLabel,
                shieldGlyphId: glyph,
                shieldTone: tone,
                pinnedBlockLabel: snapshot.shell.pinnedBlock > 0
                    ? GlacierNumberFormatter.formatBlockPin(snapshot.shell.pinnedBlock, locale: snapshot.shell.locale)
                    : "—",
                blockAgeLabel: isAvailable
                    ? "\(snapshot.shell.pinnedChainLabel) · \(snapshot.shell.pinnedBlockAgeSecs)s"
                    : "No node connected",
                activeSagaCount: snapshot.sagas.activeSagas.count,
                nextSagaEtaLabel: snapshot.sagas.activeSagas.first(where: { $0.etaP50Secs > 0 }).map {
                    GlacierNumberFormatter.formatCountdown(seconds: $0.etaP50Secs)
                },
                digestItems: realDigestItems,
                chainFeeds: realChainFeeds,
                parkedSagaRoute: parkedSaga?.compactRoute,
                parkedSagaDayLabel: parkedSaga.flatMap { s in
                    s.dayRingCurrentDay.flatMap { cur in s.dayRingTotalDays.map { "Day \(cur)/\($0)" } }
                },
                parkedSagaDayCurrent: parkedSaga?.dayRingCurrentDay,
                parkedSagaDayTotal: parkedSaga?.dayRingTotalDays
            )
            HpmAppGroupStore.writeWidgetSnapshotIfChangedAsync(widgetSnapshot)

            let watchSummary: String = {
                if !isAvailable { return "Open Glacier on iPhone to connect" }
                if let threat = snapshot.sentinel.threats.first(where: { !$0.silenced && !$0.resolved }) {
                    return threat.triggerKind
                }
                return "\(snapshot.sentinel.feeds.count) chains pinned · ExEx live"
            }()

            let watchSnapshot = WatchSnapshotV1(
                isAvailable: isAvailable,
                generatedAtUnixMs: observedMs,
                staleAfterUnixMs: staleAfterMs,
                privacyRedacted: snapshot.shell.privacyMode.isRedacted,
                baseCurrency: baseSymbol,
                netRealizableDisplay: !isAvailable ? "Not connected" : (snapshot.shell.privacyMode.isRedacted ? "••••" : formattedTotal),
                delta24hDisplay: !isAvailable ? "—" : (snapshot.shell.privacyMode.isRedacted ? "••••" : formattedDelta),
                exitGapBps: UInt32(max(0, snapshot.fleet.fleetGapBps)),
                minHealthFactorBps: snapshot.fleet.minHealthFactorBps > 0 ? UInt32(snapshot.fleet.minHealthFactorBps) : nil,
                sentinelSeverity: sev,
                sentinelSummary: watchSummary,
                activeAlerts: snapshot.sentinel.threats.prefix(4).map { t in
                    WatchAlertSummary(
                        id: t.id,
                        title: t.triggerKind,
                        chainLabel: t.chainName,
                        severity: t.severity,
                        glyphId: t.severity >= 3 ? "hpm.status.critical" : "hpm.status.caution",
                        avoidedLossBpsText: snapshot.shell.privacyMode.isRedacted
                            ? "High Impact"
                            : "\u{0394}L \(GlacierNumberFormatter.formatBps(t.deltaLossBps, locale: snapshot.shell.locale))",
                        policyId: t.policyId,
                        isPassive: t.severity < 2,
                        acknowledged: t.acknowledged
                    )
                },
                activeSagas: snapshot.sagas.activeSagas.prefix(3).map { s in
                    WatchSagaSummary(
                        id: s.id,
                        routeLabel: s.compactRoute,
                        phaseLabel: s.phase.rawValue,
                        phaseIndex: s.phase.index,
                        totalPhases: 4,
                        etaSeconds: s.etaP50Secs,
                        confirmationsText: "\(s.currentConfirmations)/\(s.targetConfirmations) \(s.dstChainLabel)",
                        glyphId: s.phase == .completed ? "hpm.status.final-sealed" : "hpm.status.bridge-attested",
                        checkpoints: s.checkpoints
                    )
                },
                activeSigningDigestTail: snapshot.handoff.liveActivityActive ? snapshot.review.approvalDigestHex6 : nil,
                activeSigningWalletHash: snapshot.handoff.liveActivityActive ? snapshot.review.walletVerification.watchGroupedHashOptional : nil,
                activeSigningToShort: snapshot.handoff.liveActivityActive ? snapshot.review.recipientDisplay : nil,
                activeSigningNonce: snapshot.handoff.liveActivityActive ? snapshot.review.nonce : nil,
                activeSigningWalletName: snapshot.handoff.liveActivityActive ? snapshot.handoff.selectedWallet.rawValue : nil,
                pauseCapabilityNonce: isAvailable ? 17 : nil
            )
            HpmAppGroupStore.writeWatchSnapshotIfChangedAsync(watchSnapshot)
            #if canImport(WatchConnectivity)
            IOSWatchSessionRelay.shared.pushSnapshot(watchSnapshot, urgent: sev >= 3)
            #endif
        }
    }
}

private struct GlacierAppSwitcherPrivacyCover: View {
    var body: some View {
        ZStack {
            HpmAmbientColors.darkGlacierField.ignoresSafeArea()
            VStack(spacing: 10) {
                Image("hpm.brand.alpine-peak")
                    .renderingMode(.template)
                    .resizable()
                    .scaledToFit()
                    .frame(width: 44, height: 44)
                    .foregroundStyle(HpmAmbientColors.darkGlacier)
                Text("Glacier Ledger")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(GlacierRawTokens.Dark.onGlacierField.displayP3Color)
            }
        }
        .accessibilityHidden(true)
    }
}

private struct DynamicTypeOverrideModifier: ViewModifier {
    let override: HpmDynamicTypeOverride

    func body(content: Content) -> some View {
        if let size = override.swiftUISize {
            content.dynamicTypeSize(size)
        } else {
            content
        }
    }
}

#if canImport(WatchConnectivity)
/// Single-use Sendable adapter around `WCSessionDelegate`'s non-Sendable Obj-C replyHandler (`Swift 6`).
private final class WatchReplyBox: @unchecked Sendable {
    private let handler: ([String: Any]) -> Void

    init(_ handler: @escaping ([String: Any]) -> Void) {
        self.handler = handler
    }

    func send(_ reply: [String: Any]) {
        handler(reply)
    }
}

/// Bidirectional WatchConnectivity relay: sends bounded `WatchSnapshotV1 <= 16 KiB` to Apple Watch
/// AND receives `watch_action_intent_v1` commands from Watch, returning confirmed `WatchActionAck` (`P1-22`).
final class IOSWatchSessionRelay: NSObject, WCSessionDelegate, @unchecked Sendable {
    static let shared = IOSWatchSessionRelay()

    private let syncQueue = DispatchQueue(label: "org.hpm.glacier.watch-relay", qos: .utility)
    private var stateMachine = HpmWatchRelayStateMachine<WatchSnapshotV1, WatchSnapshotV1.ContentDigest>()

    var onReceiveActionIntent: (@Sendable (WatchActionIntent, @escaping @Sendable (WatchActionAck?) -> Void) -> Void)?

    /// Diffs `WatchSnapshotV1.ContentDigest` and observation freshness off `@MainActor`, queues
    /// snapshots arriving before `WCSession` finishes activating, commits deduplication state
    /// strictly AFTER successful submission, and only spends watchOS's 50/day complication budget
    /// when a critical (`severity >= 3`) alert newly escalates or changes.
    func pushSnapshot(_ snapshot: WatchSnapshotV1, urgent: Bool) {
        let delivery = HpmPendingWatchDelivery(
            snapshot: snapshot,
            digest: snapshot.contentDigest,
            isAvailable: snapshot.isAvailable,
            staleAfterUnixMs: snapshot.staleAfterUnixMs,
            urgent: urgent,
            criticalSeverity: snapshot.sentinelSeverity,
            criticalAlertIds: snapshot.activeAlerts.filter { $0.severity >= 3 }.map(\.id)
        )
        syncQueue.async { [self] in
            let isActivated = WCSession.isSupported() && WCSession.default.activationState == .activated
            let plan = stateMachine.enqueue(delivery, sessionActivated: isActivated)
            executeDeliveryPlanOnSyncQueue(plan)
        }
    }

    private func flushPendingSnapshotAsync() {
        syncQueue.async { [self] in
            guard WCSession.isSupported(), WCSession.default.activationState == .activated else { return }
            let plan = stateMachine.flushPendingOnActivation()
            executeDeliveryPlanOnSyncQueue(plan)
        }
    }

    private func executeDeliveryPlanOnSyncQueue(
        _ plan: HpmWatchDeliveryPlan<WatchSnapshotV1, WatchSnapshotV1.ContentDigest>
    ) {
        guard case let .transmit(delivery, useComplicationTransfer) = plan else { return }
        guard WCSession.isSupported(), WCSession.default.activationState == .activated else {
            stateMachine.recordDeliveryFailure(delivery)
            return
        }
        guard let data = delivery.snapshot.encodedBoundedData() else {
            return
        }
        let payload: [String: Any] = ["watch_snapshot_v1": data]
        if useComplicationTransfer
            && WCSession.default.isComplicationEnabled
            && WCSession.default.remainingComplicationUserInfoTransfers > 2 {
            WCSession.default.transferCurrentComplicationUserInfo(payload)
            stateMachine.recordDeliverySuccess(delivery)
        } else {
            do {
                try WCSession.default.updateApplicationContext(payload)
                stateMachine.recordDeliverySuccess(delivery)
            } catch {
                stateMachine.recordDeliveryFailure(delivery)
            }
        }
    }

    func session(_ session: WCSession, activationDidCompleteWith activationState: WCSessionActivationState, error: (any Error)?) {
        if activationState == .activated && error == nil {
            flushPendingSnapshotAsync()
        }
    }

    func sessionReachabilityDidChange(_ session: WCSession) {
        if session.activationState == .activated {
            flushPendingSnapshotAsync()
        }
    }

    func sessionWatchStateDidChange(_ session: WCSession) {
        if session.activationState == .activated {
            flushPendingSnapshotAsync()
        }
    }

    func sessionDidBecomeInactive(_ session: WCSession) {}
    func sessionDidDeactivate(_ session: WCSession) { session.activate() }

    func session(_ session: WCSession, didReceiveUserInfo userInfo: [String: Any]) {
        guard let raw = userInfo["watch_action_intent_v1"] as? Data,
              let intent = try? JSONDecoder().decode(WatchActionIntent.self, from: raw) else {
            return
        }
        onReceiveActionIntent?(intent) { ack in
            guard let ack, let ackData = try? JSONEncoder().encode(ack) else { return }
            WCSession.default.transferUserInfo(["watch_action_ack_v1": ackData])
        }
    }

    func session(_ session: WCSession, didReceiveMessage message: [String: Any], replyHandler: @escaping ([String: Any]) -> Void) {
        guard let raw = message["watch_action_intent_v1"] as? Data,
              let intent = try? JSONDecoder().decode(WatchActionIntent.self, from: raw) else {
            replyHandler([:])
            return
        }
        let replyBox = WatchReplyBox(replyHandler)
        onReceiveActionIntent?(intent) { ack in
            if let ack, let ackData = try? JSONEncoder().encode(ack) {
                replyBox.send(["watch_action_ack_v1": ackData])
            } else {
                replyBox.send([:])
            }
        }
    }
}
#endif
