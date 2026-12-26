import Foundation
import Observation
import SwiftUI

/// Root `@MainActor @Observable` store exposing 10 independently updated coarse slices over
/// the actor-isolated `HpmCoreBridge`, `HpmApiEffectExecutor`, and durable `HpmSigningJournalStore`
/// (ADR-031 §3.3 & §4 — `120 Hz` zero-jank isolation).
/// Only properties whose `SliceRevisions` counter incremented are mutated on each dispatch!
@MainActor
@Observable
public final class HpmCoreStore {
    public let testConfig: TestHarnessConfig
    public let bridge: HpmCoreBridge
    public let apiExecutor: HpmApiEffectExecutor
    public let journalStore: HpmSigningJournalStore

    public private(set) var revision: UInt64
    public private(set) var sliceRevs: SliceRevisions
    public private(set) var usingNativeFfi: Bool = false

    // 10 coarse observable slices (ADR-031 §2.2 / SPEC-17 §1.2)
    public private(set) var review: ReviewSlice
    public private(set) var railMap: RailMapSlice
    public private(set) var strata: StrataSlice
    public private(set) var fleet: FleetSlice
    public private(set) var history: HistorySlice
    public private(set) var score: ScoreSlice
    public private(set) var sentinel: SentinelSlice
    public private(set) var sagas: SagaSlice
    public private(set) var handoff: SigningHandoffSlice
    public private(set) var shell: ShellSlice

    /// Isolated 1 Hz clock slice observed strictly by countdown and freshness-age leaf views.
    /// Keeps `store.shell` (`locale`, `privacyMode`, `operatingMode`, etc.) immutable on idle ticks!
    public private(set) var clock: ClockSlice

    /// Convenience accessor for the isolated 1 Hz monotonic Unix millisecond clock.
    public var clockUnixMs: UInt64 { clock.nowUnixMs }

    /// Optional session token held in memory (zero private keys; authenticates local `hpm serve`).
    @ObservationIgnored
    private var apiSessionToken: String?

    /// Monotonic clock anchor preventing stalled clocks or backward clock jumps (`P0-02`).
    @ObservationIgnored
    private var clockAnchorEpochMs: UInt64
    @ObservationIgnored
    private var clockAnchorUptimeSecs: TimeInterval

    /// Content + observation-freshness gate governing `onAmbientSync` (ignores volatile wall-clock ticks
    /// and UI chrome while propagating genuine backend observation freshness advances >= 60s).
    @ObservationIgnored
    private var ambientFreshnessGate = HpmAmbientFreshnessGate<AmbientSyncDigest>()

    /// Optional callback triggered whenever ambient state changes (writes App Group JSON / WCSession).
    @ObservationIgnored
    public var onAmbientSync: ((HpmViewModelSnapshot) -> Void)?

    /// Optional callback invoked strictly AFTER durable journal commit succeeds (`P0-06`).
    @ObservationIgnored
    public var onSigningIntentCommitted: ((SigningIntentRecord) -> Void)?

    @ObservationIgnored
    private var tickTask: Task<Void, Never>?

    public init(
        config: TestHarnessConfig = .fromEnvironment(),
        journalStore: HpmSigningJournalStore? = nil,
        apiExecutor: HpmApiEffectExecutor = HpmApiEffectExecutor()
    ) {
        self.testConfig = config
        self.apiExecutor = apiExecutor
        self.journalStore = journalStore ?? HpmSigningJournalStore(inMemoryOnly: config.fixtureMode)

        let initialReducer = HpmStateReducer(config: config)
        let seeded = initialReducer.snapshot
        self.bridge = HpmCoreBridge(config: config, reducer: initialReducer)
        self.revision = seeded.revision
        self.sliceRevs = seeded.sliceRevs
        self.review = seeded.review
        self.railMap = seeded.railMap
        self.strata = seeded.strata
        self.fleet = seeded.fleet
        self.history = seeded.history
        self.score = seeded.score
        self.sentinel = seeded.sentinel
        self.sagas = seeded.sagas
        self.handoff = seeded.handoff
        self.shell = seeded.shell
        self.clock = ClockSlice(
            nowUnixMs: seeded.shell.nowUnixMs,
            pinnedBlockAgeSecs: seeded.shell.pinnedBlockAgeSecs
        )
        let seededStaleAfter = Self.ambientStaleAfterUnixMs(for: seeded)
        self.ambientFreshnessGate.recordCommitted(
            digest: AmbientSyncDigest(snapshot: seeded),
            staleAfterUnixMs: seededStaleAfter
        )

        self.clockAnchorEpochMs = config.frozenClockMs ?? UInt64(Date().timeIntervalSince1970 * 1_000)
        self.clockAnchorUptimeSecs = ProcessInfo.processInfo.systemUptime

        Task { [weak self] in
            guard let self else { return }
            self.usingNativeFfi = await self.bridge.isUsingNativeFfi()
            await self.bootstrapDurableJournal()
            if let envUrl = config.apiBaseUrl, !envUrl.isEmpty, !config.fixtureMode {
                await self.send(.connectLiveBackend(apiBaseUrl: envUrl, sessionToken: nil))
            }
        }
    }

    /// Loads unresolved durable signing intents on startup for crash recovery (`P0-06`).
    public func bootstrapDurableJournal() async {
        do {
            let persisted = try await journalStore.loadAll()
            if !persisted.isEmpty {
                await send(.restorePendingIntents(persisted))
            }
        } catch {
            // Surface journal read errors visibly; fail closed rather than discarding silently.
            await send(.signingIntentPersistFailed(intentId: "startup", reason: error.localizedDescription))
        }
    }

    /// Computes monotonic current Unix epoch milliseconds anchored to wall/server time (`P0-02`).
    public func currentMonotonicUnixMs() -> UInt64 {
        if let frozen = testConfig.frozenClockMs {
            return frozen
        }
        let elapsed = max(0, ProcessInfo.processInfo.systemUptime - clockAnchorUptimeSecs)
        return clockAnchorEpochMs &+ UInt64(elapsed * 1_000)
    }

    public func startLiveClockIfUnfrozen() {
        guard testConfig.frozenClockMs == nil, tickTask == nil else { return }
        clockAnchorEpochMs = shell.clockAnchorServerMs ?? UInt64(Date().timeIntervalSince1970 * 1_000)
        clockAnchorUptimeSecs = ProcessInfo.processInfo.systemUptime
        tickTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                guard !Task.isCancelled, let self else { break }
                let nowMs = self.currentMonotonicUnixMs()
                await self.send(.tick(nowUnixMs: nowMs))
            }
        }
    }

    /// Immediately reconciles monotonic clock after app returns from background suspension (`P0-02`).
    public func reconcileClockOnForegroundReturn() {
        guard testConfig.frozenClockMs == nil else { return }
        let nowMs = currentMonotonicUnixMs()
        dispatch(.tick(nowUnixMs: nowMs))
    }

    public func stopLiveClock() {
        tickTask?.cancel()
        tickTask = nil
    }

    /// Fire-and-forget dispatch helper for SwiftUI actions.
    public func dispatch(_ command: HpmBridgeCommand) {
        Task { [weak self] in
            await self?.send(command)
        }
    }

    /// Awaits off-main-actor reduction, commits strictly dirty slices onto `@MainActor`,
    /// and executes every emitted `HpmBridgeEffect` cleanly (`P0-04` / `P0-06`).
    @discardableResult
    public func send(_ command: HpmBridgeCommand) async -> HpmDispatchAck {
        if case let .connectLiveBackend(_, token) = command {
            self.apiSessionToken = token
        } else if case .disconnectBackend = command {
            self.apiSessionToken = nil
            await apiExecutor.cancelAll()
        }

        let (ack, snapshot) = await bridge.dispatch(command)
        applyDirtySlices(from: snapshot)

        if case let .signingIntentPersisted(committed) = command {
            onSigningIntentCommitted?(committed)
        }

        if !ack.effects.isEmpty {
            executeEffects(ack.effects)
        }
        return ack
    }

    private func executeEffects(_ effects: [HpmBridgeEffect]) {
        for effect in effects {
            switch effect {
            case let .cancelRequest(seq):
                Task { [apiExecutor] in
                    await apiExecutor.cancelRequest(requestSeq: seq)
                }

            case let .probeAndConnectNode(seq, apiBaseUrl, sessionToken):
                let task = Task { [weak self, apiExecutor] in
                    let res = await apiExecutor.probeHealth(apiBaseUrl: apiBaseUrl, sessionToken: sessionToken)
                    guard !Task.isCancelled, let self else { return }
                    switch res {
                    case let .success(serverNowMs):
                        self.reanchorClock(serverNowMs: serverNowMs)
                        await self.send(.backendConnectionSucceeded(apiBaseUrl: apiBaseUrl, serverNowUnixMs: serverNowMs))
                        await apiExecutor.startSseStream(
                            apiBaseUrl: apiBaseUrl,
                            sessionToken: sessionToken,
                            lastEventId: nil
                        ) { [weak self] eventName, _ in
                            guard let self else { return }
                            if eventName == "portfolio_updated"
                                || eventName == "saga_updated"
                                || eventName == "stream.resync_required" {
                                Task { @MainActor in
                                    self.dispatch(.refreshSnapshot)
                                }
                            }
                        }
                    case let .failure(err):
                        await self.send(.backendConnectionFailed(reason: err.localizedDescription))
                    }
                }
                Task { [apiExecutor] in
                    await apiExecutor.registerTask(task, requestSeq: seq)
                }

            case let .simulateStrategy(seq, hclSource, filePath, cautionSuffix):
                let baseUrl = shell.apiBaseUrl ?? ""
                let token = apiSessionToken
                let task = Task { [weak self, apiExecutor] in
                    let res = await apiExecutor.simulateStrategy(
                        apiBaseUrl: baseUrl,
                        sessionToken: token,
                        hclSource: hclSource,
                        path: filePath,
                        cautionDigestSuffix: cautionSuffix
                    )
                    guard !Task.isCancelled, let self else { return }
                    switch res {
                    case let .success(sim):
                        await self.send(.applySimulationResult(HpmRemoteSimulationResultCodable(from: sim)))
                    case let .failure(err):
                        await self.send(.applySimulationFailure(err.localizedDescription))
                    }
                }
                Task { [apiExecutor] in
                    await apiExecutor.registerTask(task, requestSeq: seq)
                }

            case let .refreshPortfolioSnapshot(seq, ownerAddress):
                let baseUrl = shell.apiBaseUrl ?? ""
                let token = apiSessionToken
                let task = Task { [weak self, apiExecutor] in
                    let res = await apiExecutor.refreshPortfolioSnapshot(
                        apiBaseUrl: baseUrl,
                        sessionToken: token,
                        ownerAddress: ownerAddress
                    )
                    guard !Task.isCancelled, let self else { return }
                    switch res {
                    case let .success(portfolio):
                        await self.send(.applyPortfolioResult(HpmRemotePortfolioResultCodable(from: portfolio)))
                    case let .failure(err):
                        await self.send(.applyPortfolioFailure(err.localizedDescription))
                    }
                }
                Task { [apiExecutor] in
                    await apiExecutor.registerTask(task, requestSeq: seq)
                }

            case let .fetchHistoryAnalytics(seq, address, windowLabel):
                let baseUrl = shell.apiBaseUrl ?? ""
                let token = apiSessionToken
                let task = Task { [weak self, apiExecutor] in
                    let res = await apiExecutor.fetchHistoryAnalytics(
                        apiBaseUrl: baseUrl,
                        sessionToken: token,
                        address: address,
                        windowLabel: windowLabel
                    )
                    guard !Task.isCancelled, let self else { return }
                    switch res {
                    case let .success(hist):
                        await self.send(.applyHistoryResult(HpmRemoteHistoryResultCodable(from: hist)))
                    case let .failure(err):
                        await self.send(.applyHistoryFailure(err.localizedDescription))
                    }
                }
                Task { [apiExecutor] in
                    await apiExecutor.registerTask(task, requestSeq: seq)
                }

            case let .persistSigningIntent(record):
                // Strict two-phase commit: durable write MUST succeed BEFORE external launch / QR reveal (`P0-06`).
                Task { [weak self, journalStore] in
                    do {
                        let committed = try await journalStore.commitPreparedIntent(record)
                        await self?.send(.signingIntentPersisted(committed))
                    } catch {
                        await self?.send(.signingIntentPersistFailed(intentId: record.id, reason: error.localizedDescription))
                    }
                }

            case let .updatePersistedSigningIntent(record):
                Task { [weak self, journalStore] in
                    do {
                        _ = try await journalStore.updateIntent(record)
                    } catch {
                        await self?.send(.setHandoffMismatchBanner("Journal update warning: \(error.localizedDescription)"))
                    }
                }

            case let .reconcileNonceOnChain(seq, intent):
                let baseUrl = shell.apiBaseUrl
                let token = apiSessionToken
                let task = Task { [weak self, apiExecutor] in
                    let res = await apiExecutor.reconcileNonceOnChain(
                        apiBaseUrl: baseUrl,
                        sessionToken: token,
                        intent: intent
                    )
                    guard !Task.isCancelled, let self else { return }
                    await self.send(.applyReconciliationOutcome(
                        intentId: intent.id,
                        outcome: HpmReconciliationOutcomeCodable(from: res)
                    ))
                }
                Task { [apiExecutor] in
                    await apiExecutor.registerTask(task, requestSeq: seq)
                }

            case let .pausePolicyRemote(seq, policyId, positionId, durationSecs):
                let baseUrl = shell.apiBaseUrl
                let token = apiSessionToken
                let task = Task { [weak self, apiExecutor] in
                    let res = await apiExecutor.pausePolicyRemote(
                        apiBaseUrl: baseUrl,
                        sessionToken: token,
                        policyId: policyId,
                        positionId: positionId,
                        durationSecs: durationSecs
                    )
                    guard !Task.isCancelled, let self else { return }
                    await self.send(.applyPausePolicyResult(
                        policyId: res.policyId,
                        confirmed: res.confirmed,
                        pausedUntilUnixMs: res.pausedUntilUnixMs,
                        errorReason: res.errorReason
                    ))
                }
                Task { [apiExecutor] in
                    await apiExecutor.registerTask(task, requestSeq: seq)
                }
            }
        }
    }

    private func reanchorClock(serverNowMs: UInt64) {
        if testConfig.frozenClockMs == nil {
            clockAnchorEpochMs = serverNowMs
            clockAnchorUptimeSecs = ProcessInfo.processInfo.systemUptime
        }
    }

    /// Handles an incoming Apple `NSUserActivity` Handoff (strictly read/verify — zero auto-execution!).
    /// Verifies plan/execution/digest/entity identity before opening any review or signing surface (`P1-13`).
    public func handleUserActivity(_ activity: NSUserActivity) {
        guard let payload = HpmHandoffPayload.decode(from: activity) else {
            dispatch(.setHandoffMismatchBanner("Ignored invalid or unsafe Handoff payload."))
            return
        }
        switch payload {
        case let .reviewPlan(planId, executionId, tail, _, mode):
            dispatch(.selectRoute(.review))
            if review.planId == planId && review.executionId == executionId
                && review.approvalDigestHex6.lowercased() == tail.lowercased() {
                dispatch(.setHandoffMismatchBanner(nil))
                dispatch(.toggleJointValuation(mode == "joint"))
            } else {
                dispatch(.setHandoffMismatchBanner(
                    "Handoff plan \(planId) (digest \(tail)) does not match this device's active review. Refresh from your local node."
                ))
            }
        case let .signHandoff(intentId, _, executionId, tail, walletName):
            dispatch(.selectRoute(.review))
            let matchesReview = (review.executionId == executionId && review.approvalDigestHex6.lowercased() == tail.lowercased())
            let matchesIntent = (handoff.activeIntent?.id == intentId)
            if matchesReview || matchesIntent {
                dispatch(.setHandoffMismatchBanner(nil))
                if let matched = ExternalWalletTarget.allCases.first(where: { $0.rawValue.localizedCaseInsensitiveContains(walletName) }) {
                    dispatch(.selectExternalWallet(matched))
                }
                dispatch(.presentSigningSheet(true))
            } else {
                // Fail closed: NEVER open signing sheet for an unrelated transaction (`P1-13`)!
                dispatch(.setHandoffMismatchBanner(
                    "Signing handoff \(intentId) (digest \(tail)) is not loaded on this device. Connect to the same node and re-verify before signing."
                ))
            }
        case let .triageSentinel(eventId, _, _, _):
            dispatch(.selectRoute(.sentinel))
            if sentinel.threats.contains(where: { $0.id == eventId }) {
                dispatch(.setHandoffMismatchBanner(nil))
                dispatch(.selectSentinelThreat(eventId))
            } else {
                dispatch(.setHandoffMismatchBanner("Sentinel incident \(eventId) is not present in this device's feed."))
            }
        case let .trackSaga(sagaId, _, _):
            dispatch(.selectRoute(.sagas))
            if sagas.activeSagas.contains(where: { $0.id == sagaId }) {
                dispatch(.setHandoffMismatchBanner(nil))
                dispatch(.selectSaga(sagaId))
            } else {
                dispatch(.setHandoffMismatchBanner("Bridge saga #\(sagaId) is not present on this device."))
            }
        case let .inspectStrata(posId, _, _):
            dispatch(.selectRoute(.strata))
            if strata.nodes.contains(where: { $0.id == posId }) {
                dispatch(.setHandoffMismatchBanner(nil))
                dispatch(.selectStrataNode(posId))
            } else {
                dispatch(.setHandoffMismatchBanner("Position \(posId) is not present in this device's Strata view."))
            }
        case let .editScore(_, _, line, _, _):
            dispatch(.selectRoute(.score))
            dispatch(.focusHclLine(line))
        }
    }

    /// Handles an incoming allowlisted `hpm://` or self-hosted Universal Link (`INV-NAT-05` / `P1-14`).
    public func handleDeepLink(_ url: URL) {
        let configuredHost = shell.apiBaseUrl.flatMap(URL.init(string:))?.host
        guard let link = HpmDeepLink.parse(url, allowedUniversalLinkHost: configuredHost) else {
            dispatch(.setHandoffMismatchBanner("Ignored unrecognized or malformed deep link."))
            return
        }
        switch link {
        case let .review(planId):
            dispatch(.selectRoute(.review))
            if let planId, !planId.isEmpty, review.planId != planId {
                dispatch(.setHandoffMismatchBanner("Requested plan \(planId) does not match the active review."))
            }
        case let .sagas(sagaId):
            dispatch(.selectRoute(.sagas))
            if let sagaId { dispatch(.selectSaga(sagaId)) }
        case let .sentinel(eventId):
            dispatch(.selectRoute(.sentinel))
            if let eventId { dispatch(.selectSentinelThreat(eventId)) }
        case let .strata(posId):
            dispatch(.selectRoute(.strata))
            if let posId { dispatch(.selectStrataNode(posId)) }
        case .fleet:
            dispatch(.selectRoute(.fleet))
        case let .score(line):
            dispatch(.selectRoute(.score))
            if let line { dispatch(.focusHclLine(line)) }
        case let .signReturn(intentId, txHash, rejectedCode):
            dispatch(.selectRoute(.review))
            dispatch(.presentSigningSheet(true))
            dispatch(.handleWalletReturn(intentId: intentId, txHash: txHash, rejectedCode: rejectedCode))
        case let .hpmLinkPair(payload):
            dispatch(.registerHpmLinkPeer(qrPayloadJson: payload))
        }
    }

    /// Builds a current-route zero-PII `NSUserActivity` for macOS/iPadOS/iOS Handoff advertisement.
    public func currentHandoffPayload() -> HpmHandoffPayload {
        switch shell.selectedRoute {
        case .review:
            if let intent = handoff.activeIntent {
                return .signHandoff(
                    intentId: intent.id,
                    runId: intent.runId,
                    executionId: intent.executionId,
                    approvalDigestTail: intent.approvalDigestHex6,
                    preferredWallet: intent.targetWallet.rawValue
                )
            }
            return .reviewPlan(
                planId: review.planId,
                executionId: review.executionId,
                approvalDigestTail: review.approvalDigestHex6,
                blockPinHash: review.pinnedBlockHashShort,
                soloOrJoint: review.showJointView ? "joint" : "solo"
            )
        case .sentinel:
            let evt = sentinel.selectedThreat
            return .triageSentinel(
                sentinelEventId: evt?.id ?? "none",
                chainId: 8453,
                blockHash: review.pinnedBlockHashShort,
                policyId: evt?.policyId ?? "none"
            )
        case .sagas:
            let saga = sagas.selectedSaga
            return .trackSaga(
                sagaId: saga?.id ?? "none",
                runId: "run_\(review.planId)",
                focusedWave: (saga?.phase.index ?? 0) >= 3 ? 1 : 0
            )
        case .strata:
            return .inspectStrata(
                positionId: strata.selectedNodeId ?? "none",
                chainId: 1,
                blockPinHash: review.pinnedBlockHashShort
            )
        case .score:
            return .editScore(
                workspaceId: "workspace",
                fileRelPath: score.filePath,
                line: score.focusLine ?? 1,
                col: 1,
                draftBlake3: "0000000000000000"
            )
        case .railMap, .fleet, .history:
            return .reviewPlan(
                planId: review.planId,
                executionId: review.executionId,
                approvalDigestTail: review.approvalDigestHex6,
                blockPinHash: review.pinnedBlockHashShort,
                soloOrJoint: "solo"
            )
        }
    }

    private func applyDirtySlices(from next: HpmViewModelSnapshot) {
        let old = self.sliceRevs
        var ambientChanged = false

        if next.sliceRevs.reviewRev != old.reviewRev {
            self.review = next.review
        }
        if next.sliceRevs.railMapRev != old.railMapRev {
            self.railMap = next.railMap
        }
        if next.sliceRevs.strataRev != old.strataRev {
            self.strata = next.strata
        }
        if next.sliceRevs.fleetRev != old.fleetRev {
            self.fleet = next.fleet
            ambientChanged = true
        }
        if next.sliceRevs.historyRev != old.historyRev {
            self.history = next.history
        }
        if next.sliceRevs.scoreRev != old.scoreRev {
            self.score = next.score
        }
        if next.sliceRevs.sentinelRev != old.sentinelRev {
            self.sentinel = next.sentinel
            ambientChanged = true
        }
        if next.sliceRevs.sagaRev != old.sagaRev {
            self.sagas = next.sagas
            ambientChanged = true
        }
        if next.sliceRevs.handoffRev != old.handoffRev {
            self.handoff = next.handoff
            ambientChanged = true
        }
        if next.sliceRevs.shellRev != old.shellRev {
            self.shell = next.shell
            ambientChanged = true
        }
        if next.sliceRevs.clockRev != old.clockRev || next.sliceRevs.shellRev != old.shellRev {
            let nextClock = ClockSlice(
                nowUnixMs: next.shell.nowUnixMs,
                pinnedBlockAgeSecs: next.shell.pinnedBlockAgeSecs
            )
            if self.clock != nextClock {
                self.clock = nextClock
            }
        }

        self.sliceRevs = next.sliceRevs
        self.revision = next.revision

        if ambientChanged {
            let nextDigest = AmbientSyncDigest(snapshot: next)
            let isAvailable = next.shell.operatingMode != .offlineUnconfigured
            let nextStaleAfter = Self.ambientStaleAfterUnixMs(for: next)
            if ambientFreshnessGate.shouldDeliver(
                digest: nextDigest,
                isAvailable: isAvailable,
                staleAfterUnixMs: nextStaleAfter
            ) {
                ambientFreshnessGate.recordCommitted(
                    digest: nextDigest,
                    staleAfterUnixMs: nextStaleAfter
                )
                onAmbientSync?(next)
            }
        }
    }

    /// Derives widget/watch `staleAfterUnixMs` strictly from genuine backend observation timestamps
    /// (`fleet.lastObservedAtUnixMs`), never volatile 1 Hz wall-clock ticks.
    private static func ambientStaleAfterUnixMs(for snapshot: HpmViewModelSnapshot) -> UInt64 {
        let isAvailable = snapshot.shell.operatingMode != .offlineUnconfigured
        guard isAvailable, let observedMs = snapshot.fleet.lastObservedAtUnixMs, observedMs > 0 else {
            return 0
        }
        return observedMs &+ 900_000
    }
}
