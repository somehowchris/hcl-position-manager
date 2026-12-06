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
            IOSShellView(
                store: store,
                journalCoordinator: journalCoordinator,
                liveActivities: liveActivities
            )
            .glacierThemed(
                schemeOverride: store.shell.themeMode.preferredColorScheme,
                contrastOverride: store.shell.contrastMode,
                cvdOverride: store.shell.cvdMode,
                disableMotion: store.testConfig.disableMotion,
                motionPhase: store.testConfig.motionPhase
            )
            .modifier(DynamicTypeOverrideModifier(override: store.shell.dynamicTypeOverride))
            .task {
                registerBackgroundTasks()
                configureAmbientAndWatchSync()
                liveActivities.observePushToStartTokens()
                await journalCoordinator.hydrateAndReconcileOnLaunch(store: store)
                store.startLiveClockIfUnfrozen()
            }
            .onChange(of: scenePhase) { _, newPhase in
                switch newPhase {
                case .background:
                    if let active = store.handoff.activeIntent {
                        journalCoordinator.persistIntent(active)
                        journalCoordinator.scheduleSigningReconcileTask()
                    }
                case .active:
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
                activity.title = payload.title
                activity.isEligibleForHandoff = true
                let info = payload.toSanitizedUserInfo()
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
        if WCSession.isSupported() {
            WCSession.default.delegate = IOSWatchSessionRelay.shared
            WCSession.default.activate()
        }
        #endif

        store.onAmbientSync = { snapshot in
            let sev = snapshot.sentinel.highestSeverity
            let tone: HpmAmbientTone = sev >= 3 ? .critical : (sev >= 1 ? .caution : .sealed)
            let statusLabel = sev >= 3 ? "Threat" : (sev >= 1 ? "1 Caution" : "Shield OK")
            let glyph = sev >= 3 ? "hpm.status.critical" : (sev >= 1 ? "hpm.status.caution" : "hpm.status.succeeded")
            let usdc = GlacierNumberFormatter.formatSignedScaled(
                snapshot.fleet.totalRealizableUnits, scale: 2, symbol: "USDC", locale: snapshot.shell.locale
            )
            let delta = GlacierNumberFormatter.formatSignedScaled(
                snapshot.fleet.totalDelta24hUnits, scale: 2, symbol: "USDC", showPlus: true, locale: snapshot.shell.locale
            )

            let widgetSnapshot = WidgetSnapshotV1(
                schemaVersion: 1,
                generatedAtUnixMs: snapshot.shell.nowUnixMs,
                staleAfterUnixMs: snapshot.shell.nowUnixMs + 900_000,
                privacyRedacted: snapshot.shell.privacyMode.isRedacted,
                baseCurrency: snapshot.shell.baseCurrency,
                netRealizableByCurrency: ["USDC": usdc, "ETH": "134.1280 ETH", "cbBTC": "4.6142 cbBTC"],
                delta24hByCurrency: ["USDC": delta, "ETH": "+0.3880 ETH", "cbBTC": "+0.0134 cbBTC"],
                firnRatioBps: 10_000,
                iceRatioBps: UInt32(max(0, 10_000 - snapshot.fleet.fleetGapBps)),
                exitGapBps: UInt32(max(0, snapshot.fleet.fleetGapBps)),
                minHealthFactorBps: UInt32(max(0, snapshot.fleet.minHealthFactorBps)),
                policyFloorHfBps: 15_000,
                shieldStatusLabel: statusLabel,
                shieldGlyphId: glyph,
                shieldTone: tone,
                pinnedBlockLabel: GlacierNumberFormatter.formatBlockPin(snapshot.shell.pinnedBlock, locale: snapshot.shell.locale),
                blockAgeLabel: "\(snapshot.shell.pinnedChainLabel) · \(snapshot.shell.pinnedBlockAgeSecs)s",
                activeSagaCount: snapshot.sagas.activeSagas.count,
                nextSagaEtaLabel: snapshot.sagas.activeSagas.first.map { GlacierNumberFormatter.formatCountdown(seconds: $0.etaP50Secs) },
                digestItems: WidgetSnapshotV1.placeholder.digestItems,
                chainFeeds: WidgetSnapshotV1.placeholder.chainFeeds,
                parkedSagaRoute: snapshot.sagas.activeSagas.first(where: { $0.horizon.isParked })?.compactRoute,
                parkedSagaDayLabel: snapshot.sagas.activeSagas.first(where: { $0.horizon.isParked }).flatMap { s in
                    s.dayRingCurrentDay.flatMap { cur in s.dayRingTotalDays.map { "Day \(cur)/\($0)" } }
                },
                parkedSagaDayCurrent: snapshot.sagas.activeSagas.first(where: { $0.horizon.isParked })?.dayRingCurrentDay,
                parkedSagaDayTotal: snapshot.sagas.activeSagas.first(where: { $0.horizon.isParked })?.dayRingTotalDays
            )
            HpmAppGroupStore.writeWidgetSnapshot(widgetSnapshot)

            let watchSnapshot = WatchSnapshotV1(
                generatedAtUnixMs: snapshot.shell.nowUnixMs,
                staleAfterUnixMs: snapshot.shell.nowUnixMs + 900_000,
                privacyRedacted: snapshot.shell.privacyMode.isRedacted,
                baseCurrency: snapshot.shell.baseCurrency,
                netRealizableDisplay: snapshot.shell.privacyMode.isRedacted ? "••••" : usdc,
                delta24hDisplay: snapshot.shell.privacyMode.isRedacted ? "••••" : delta,
                exitGapBps: UInt32(max(0, snapshot.fleet.fleetGapBps)),
                minHealthFactorBps: UInt32(max(0, snapshot.fleet.minHealthFactorBps)),
                sentinelSeverity: sev,
                sentinelSummary: sev >= 3 ? "Base reserve drain · GuardV2 OK" : "4 chains pinned · ExEx live",
                activeAlerts: snapshot.sentinel.threats.prefix(4).map { t in
                    WatchAlertSummary(
                        id: t.id,
                        title: t.triggerKind,
                        chainLabel: t.chainName,
                        severity: t.severity,
                        glyphId: t.severity >= 3 ? "hpm.status.critical" : "hpm.status.caution",
                        avoidedLossBpsText: "ΔL \(GlacierNumberFormatter.formatBps(t.deltaLossBps, locale: snapshot.shell.locale))",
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
                activeSigningWalletHash: snapshot.handoff.liveActivityActive ? snapshot.review.walletVerification.watchGroupedHash : nil,
                activeSigningToShort: snapshot.handoff.liveActivityActive ? snapshot.review.recipientDisplay : nil,
                activeSigningNonce: snapshot.handoff.liveActivityActive ? snapshot.review.nonce : nil,
                activeSigningWalletName: snapshot.handoff.liveActivityActive ? snapshot.handoff.selectedWallet.rawValue : nil,
                pauseCapabilityNonce: 17
            )
            HpmAppGroupStore.writeWatchSnapshot(watchSnapshot)
            #if canImport(WatchConnectivity)
            IOSWatchSessionRelay.shared.pushSnapshot(watchSnapshot, urgent: sev >= 3)
            #endif
        }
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
/// Thin WatchConnectivity relay sending bounded `WatchSnapshotV1 <= 16 KiB` from iPhone to Apple Watch.
final class IOSWatchSessionRelay: NSObject, WCSessionDelegate, @unchecked Sendable {
    static let shared = IOSWatchSessionRelay()

    func pushSnapshot(_ snapshot: WatchSnapshotV1, urgent: Bool) {
        guard WCSession.isSupported(), WCSession.default.activationState == .activated else { return }
        guard let data = snapshot.encodedBoundedData() else { return }
        let payload: [String: Any] = ["watch_snapshot_v1": data]
        if urgent && WCSession.default.isComplicationEnabled && WCSession.default.remainingComplicationUserInfoTransfers > 2 {
            WCSession.default.transferCurrentComplicationUserInfo(payload)
        } else {
            try? WCSession.default.updateApplicationContext(payload)
        }
    }

    func session(_ session: WCSession, activationDidCompleteWith activationState: WCSessionActivationState, error: (any Error)?) {}
    func sessionDidBecomeInactive(_ session: WCSession) {}
    func sessionDidDeactivate(_ session: WCSession) { session.activate() }
}
#endif
