import Foundation
import Observation
import SwiftUI

/// Root `@MainActor @Observable` store exposing 10 independently updated coarse slices over
/// the actor-isolated `HpmCoreBridge` (ADR-031 §3.3 & §4 — `120 Hz` zero-jank isolation).
/// Only properties whose `SliceRevisions` counter incremented are mutated on each dispatch!
@MainActor
@Observable
public final class HpmCoreStore {
    public let testConfig: TestHarnessConfig
    public let bridge: HpmCoreBridge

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

    /// Optional callback triggered whenever ambient state changes (writes App Group JSON / WCSession).
    @ObservationIgnored
    public var onAmbientSync: ((HpmViewModelSnapshot) -> Void)?

    @ObservationIgnored
    private var tickTask: Task<Void, Never>?

    public init(config: TestHarnessConfig = .fromEnvironment()) {
        self.testConfig = config
        let seeded = FixtureHpmCoreClient(config: config).snapshot
        self.bridge = HpmCoreBridge(config: config)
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

        Task { [weak self] in
            guard let self else { return }
            self.usingNativeFfi = await self.bridge.isUsingNativeFfi()
        }
    }

    public func startLiveClockIfUnfrozen() {
        guard testConfig.frozenClockMs == nil, tickTask == nil else { return }
        tickTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                guard !Task.isCancelled, let self else { break }
                let nextMs = self.shell.nowUnixMs &+ 1_000
                await self.send(.tick(nowUnixMs: nextMs))
            }
        }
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

    /// Awaits off-main-actor reduction and commits strictly dirty slices onto `@MainActor`.
    @discardableResult
    public func send(_ command: HpmBridgeCommand) async -> HpmDispatchAck {
        let (ack, snapshot) = await bridge.dispatch(command)
        applyDirtySlices(from: snapshot)
        return ack
    }

    /// Handles an incoming Apple `NSUserActivity` Handoff (strictly read/verify — zero auto-execution!).
    public func handleUserActivity(_ activity: NSUserActivity) {
        guard let payload = HpmHandoffPayload.decode(from: activity) else { return }
        switch payload {
        case let .reviewPlan(_, _, _, _, mode):
            dispatch(.selectRoute(.review))
            dispatch(.toggleJointValuation(mode == "joint"))
        case let .signHandoff(_, _, _, _, walletName):
            dispatch(.selectRoute(.review))
            if let matched = ExternalWalletTarget.allCases.first(where: { $0.rawValue.localizedCaseInsensitiveContains(walletName) }) {
                dispatch(.selectExternalWallet(matched))
            }
            dispatch(.presentSigningSheet(true))
        case let .triageSentinel(eventId, _, _, _):
            dispatch(.selectRoute(.sentinel))
            dispatch(.selectSentinelThreat(eventId))
        case let .trackSaga(sagaId, _, _):
            dispatch(.selectRoute(.sagas))
            dispatch(.selectSaga(sagaId))
        case let .inspectStrata(posId, _, _):
            dispatch(.selectRoute(.strata))
            dispatch(.selectStrataNode(posId))
        case let .editScore(_, _, line, _, _):
            dispatch(.selectRoute(.score))
            dispatch(.focusHclLine(line))
        }
    }

    /// Handles an incoming allowlisted `hpm://` or self-hosted Universal Link (`INV-NAT-05`).
    public func handleDeepLink(_ url: URL) {
        guard let link = HpmDeepLink.parse(url) else { return }
        switch link {
        case .review:
            dispatch(.selectRoute(.review))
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
            dispatch(.simulateWalletReturn(intentId: intentId, txHash: txHash, rejectedCode: rejectedCode))
        case .hpmLinkPair:
            dispatch(.selectRoute(.review))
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
                sentinelEventId: evt?.id ?? "evt-base-drain-01",
                chainId: 8453,
                blockHash: review.pinnedBlockHashShort,
                policyId: evt?.policyId ?? "base_clmm_shield"
            )
        case .sagas:
            let saga = sagas.selectedSaga
            return .trackSaga(
                sagaId: saga?.id ?? "9f3a8c",
                runId: "run_\(review.planId)",
                focusedWave: (saga?.phase.index ?? 0) >= 3 ? 1 : 0
            )
        case .strata:
            return .inspectStrata(
                positionId: strata.selectedNodeId ?? "pos-pendle-01",
                chainId: 1,
                blockPinHash: review.pinnedBlockHashShort
            )
        case .score:
            return .editScore(
                workspaceId: "treasury_rebalance",
                fileRelPath: score.filePath,
                line: score.focusLine ?? 1,
                col: 1,
                draftBlake3: "4a9c7e2f81b3d05e"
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

        self.sliceRevs = next.sliceRevs
        self.revision = next.revision

        if ambientChanged {
            onAmbientSync?(next)
        }
    }
}
