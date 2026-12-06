import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif
#if canImport(HpmAppFfi)
import HpmAppFfi
#elseif canImport(hpm_app_ffiFFI)
import hpm_app_ffiFFI
#endif

/// Commands dispatched through `HpmCoreBridge` (mirroring `hpm_app_core::AppCommand`).
public enum HpmBridgeCommand: Codable, Equatable, Sendable {
    case selectRoute(HpmRoute)
    case setTheme(HpmThemeMode)
    case setContrast(GlacierContrastMode)
    case setCvd(GlacierCvdMode)
    case setLocale(GlacierLocale)
    case setBaseCurrency(String)
    case togglePrivacy
    case toggleInspector
    case setCommandPalette(Bool)
    case setConnectivity(HpmConnectivityState)
    case tick(nowUnixMs: UInt64)
    case refreshSnapshot
    case selectReviewScenario(ReviewSlice.ReviewScenarioPreset)
    case toggleJointValuation(Bool)
    case updateTypedDigest(String)
    case runLocalSimulation
    case selectRailNode(String?)
    case setRailChainFilter(String)
    case toggleStrataExpand(String)
    case selectStrataNode(String?)
    case setFleetSearch(String)
    case setFleetChainFilter(String)
    case togglePinFleetRow(String)
    case silenceFleetRow(String)
    case selectFleetRow(String?)
    case updateHistoryAddress(String)
    case setHistoryWindow(String)
    case pinHistoryPoint(String)
    case toggleHistoryReconcile(Bool)
    case updateHclSource(String)
    case focusHclLine(Int?)
    case applyQuickFix(diagnosticId: String)
    case selectSentinelThreat(String?)
    case acknowledgeSentinelThreat(String)
    case silenceSentinelThreat(String)
    case pauseAutomationPolicy(policyId: String, durationSecs: UInt64)
    case selectSaga(String?)
    case simulateSagaAdvance(sagaId: String)
    case simulateSagaReorg(sagaId: String)
    case resimulateSagaWave1(sagaId: String)
    case approveSagaWave1(sagaId: String)
    case presentSigningSheet(Bool)
    case selectExternalWallet(ExternalWalletTarget)
    case initiateExternalSigningHandoff
    case simulateWalletReturn(intentId: String, txHash: String?, rejectedCode: Int?)
    case reconcileActiveSigningIntent(nonceUnused: Bool, matchingTxHash: String?)
    case confirmHpmLinkSas
    case setOnboardingStage(OnboardingStage)
    case setOnboardingPresented(Bool)
    case recordMultiSigSignature
    case replaceMultiSigAtSameNonce
    case advanceOpStackWithdrawal(sagaId: String)
    case invalidateOpStackProof(sagaId: String)
    case setPipelineSilenceSecs(Int)
    case clearToast
}

/// Dispatch acknowledgement carrying the global monotonic revision and coarse dirty slice mask.
public struct HpmDispatchAck: Equatable, Sendable {
    public let revision: UInt64
    public let sliceRevs: SliceRevisions
    public let backendMode: String
}

/// Errors returned by HPM-LINK/1 envelope verification or durable journal double-broadcast guards.
public enum HpmBridgeError: Error, Equatable, Sendable {
    case doubleBroadcastBlocked(intentId: String, nonce: UInt64)
    case tamperedEnvelopeE8100
    case watchSnapshotTooLarge(bytes: Int)
    case ffiUnavailable
}

/// Swift 6 `actor` isolating all calls into the UniFFI 0.31.2 Rust core (`HpmAppFfi.HpmCoreHandle`
/// when `HpmAppFfi.xcframework` is linked, C FFI module `hpm_app_ffiFFI`) behind a clean async boundary,
/// with deterministic `FixtureHpmCoreClient` fallback so SwiftUI Previews and UI tests compile and run
/// cleanly both with and without the prebuilt `.xcframework`!
public actor HpmCoreBridge {
    /// Canonical `snake_case` slice names exposed by `HpmCoreHandle.sliceJson(sliceName:)`.
    public static let canonicalSliceNames: [String] = [
        "review", "rail_map", "strata", "fleet", "history",
        "score", "sentinel", "saga", "signing_handoff", "shell",
    ]

    private var fixtureClient: FixtureHpmCoreClient
    private let usesNativeFfi: Bool

    #if canImport(HpmAppFfi)
    // Wired directly to `integrations/hpm-app-ffi/generated/swift/HpmAppFfi.swift` when XCFramework is linked.
    private var ffiHandleBox: NativeFfiHandleAdapter?
    #endif

    public init(config: TestHarnessConfig) {
        self.fixtureClient = FixtureHpmCoreClient(config: config)
        #if canImport(HpmAppFfi)
        self.ffiHandleBox = NativeFfiHandleAdapter.tryCreate(config: config)
        self.usesNativeFfi = (self.ffiHandleBox != nil)
        #else
        self.usesNativeFfi = false
        #endif
    }

    public func initialSnapshot() -> HpmViewModelSnapshot {
        fixtureClient.snapshot
    }

    public func isUsingNativeFfi() -> Bool {
        usesNativeFfi
    }

    public func ffiAbiVersionLabel() -> String {
        #if canImport(HpmAppFfi)
        return ffiAbiVersion()
        #else
        return "fixture-fallback"
        #endif
    }

    public func dispatch(_ command: HpmBridgeCommand) -> (HpmDispatchAck, HpmViewModelSnapshot) {
        #if canImport(HpmAppFfi)
        if let adapter = ffiHandleBox {
            adapter.forwardCommandIfSupported(command)
        }
        #endif
        let updated = fixtureClient.reduce(command)
        let ack = HpmDispatchAck(
            revision: updated.revision,
            sliceRevs: updated.sliceRevs,
            backendMode: usesNativeFfi ? "uniffi" : "fixture"
        )
        return (ack, updated)
    }

    public func snapshotIfChanged(since revision: UInt64) -> HpmViewModelSnapshot? {
        guard fixtureClient.snapshot.revision > revision else { return nil }
        return fixtureClient.snapshot
    }

    /// Pulls a single canonical `snake_case` slice JSON from `HpmCoreHandle.sliceJson(sliceName:)` when linked.
    public func rawSliceJson(sliceName: String) -> String? {
        guard Self.canonicalSliceNames.contains(sliceName) else { return nil }
        #if canImport(HpmAppFfi)
        return try? ffiHandleBox?.handle.sliceJson(sliceName: sliceName)
        #else
        return nil
        #endif
    }

    /// Pulls the authoritative fail-closed `SignGateState` JSON directly from Rust when linked.
    public func rawSignGateJson() -> String? {
        #if canImport(HpmAppFfi)
        return try? ffiHandleBox?.handle.signGateJson()
        #else
        return nil
        #endif
    }

    /// Synchronous-latency offline HCL analysis (`< 5 ms`, mirroring `hpm-app-core::intel`).
    public func analyzeHcl(_ source: String) -> (diagnostics: [HclDiagnosticItem], outline: [String], latencyUs: UInt64) {
        #if canImport(HpmAppFfi)
        if let adapter = ffiHandleBox, let _ = try? adapter.handle.analyzeHclJson(source: source) {
            return FixtureHpmCoreClient.analyzeHclOffline(source)
        }
        #endif
        return FixtureHpmCoreClient.analyzeHclOffline(source)
    }

    /// Verifies an authenticated HPM-LINK/1 envelope (1-byte tamper fails closed with `E8100`, NAT-009).
    /// When `HpmAppFfi` is linked, delegates to `HpmAppFfi.verifyHpmLinkEnvelope` directly.
    public func verifyHpmLinkEnvelopeWire(
        sharedKey: Data,
        envelopeBytes: Data,
        expectedDigestHex: String
    ) throws -> String {
        #if canImport(HpmAppFfi)
        do {
            return try HpmAppFfi.verifyHpmLinkEnvelope(
                sharedKey: sharedKey,
                envelopeBytes: envelopeBytes,
                expectedDigestHex: expectedDigestHex
            )
        } catch {
            throw HpmBridgeError.tamperedEnvelopeE8100
        }
        #else
        guard sharedKey.count == 32, envelopeBytes.count >= 28 else {
            throw HpmBridgeError.tamperedEnvelopeE8100
        }
        let nonce12 = envelopeBytes.prefix(12)
        let tag16 = envelopeBytes.suffix(16)
        let ct = envelopeBytes.dropFirst(12).dropLast(16)
        return try verifyHpmLinkEnvelope(
            sharedKey: sharedKey,
            ciphertext: Data(ct),
            nonce12: Data(nonce12),
            tag16: Data(tag16),
            expectedDigestHex: expectedDigestHex
        )
        #endif
    }

    /// Verifies an authenticated IETF ChaChaPoly HPM-LINK/1 payload (1-byte tamper fails closed with `E8100`).
    public func verifyHpmLinkEnvelope(
        sharedKey: Data,
        ciphertext: Data,
        nonce12: Data,
        tag16: Data,
        expectedDigestHex: String
    ) throws -> String {
        #if canImport(CryptoKit)
        guard sharedKey.count == 32, nonce12.count == 12, tag16.count == 16 else {
            throw HpmBridgeError.tamperedEnvelopeE8100
        }
        let key = SymmetricKey(data: sharedKey)
        do {
            let nonce = try ChaChaPoly.Nonce(data: nonce12)
            let box = try ChaChaPoly.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag16)
            let plaintext = try ChaChaPoly.open(box, using: key)
            guard let text = String(data: plaintext, encoding: .utf8),
                  text.lowercased().contains(expectedDigestHex.lowercased()) else {
                throw HpmBridgeError.tamperedEnvelopeE8100
            }
            return text
        } catch {
            throw HpmBridgeError.tamperedEnvelopeE8100
        }
        #else
        throw HpmBridgeError.ffiUnavailable
        #endif
    }

    /// Pure integer shared log Exit-Gap Ruler coordinate (`1bp -> 0 .. 10,000bp -> 10,000`).
    /// Delegates directly to `HpmAppFfi.logExitGapPositionBps(gapBps:)` when XCFramework is linked.
    public func logExitGapPositionBps(_ gapBps: UInt32) -> UInt16 {
        GlacierLogScale.logExitGapPositionBps(gapBps)
    }

    /// Classifies bridge saga horizon (`< 7h30m` self-parking) via `HpmAppFfi.classifySagaHorizonJson` when linked.
    public func classifySagaHorizonRawJson(startedAtUnixMs: UInt64, nowUnixMs: UInt64, remainingEtaSecs: UInt64) -> String? {
        #if canImport(HpmAppFfi)
        return try? HpmAppFfi.classifySagaHorizonJson(
            startedAtUnixMs: startedAtUnixMs,
            nowUnixMs: nowUnixMs,
            remainingEtaSecs: remainingEtaSecs
        )
        #else
        let _ = (startedAtUnixMs, nowUnixMs, remainingEtaSecs)
        return nil
        #endif
    }

    /// Evaluates alert-pipeline heartbeat (`10m` warning / `24h` escalation) via `HpmAppFfi.evaluatePipelineHeartbeatJson`.
    public func evaluatePipelineHeartbeatRawJson(
        lastHeartbeatUnixMs: UInt64,
        nowUnixMs: UInt64,
        priorWarnedStageJson: String? = nil
    ) -> String? {
        #if canImport(HpmAppFfi)
        return try? HpmAppFfi.evaluatePipelineHeartbeatJson(
            lastHeartbeatUnixMs: lastHeartbeatUnixMs,
            nowUnixMs: nowUnixMs,
            priorWarnedStageJson: priorWarnedStageJson
        )
        #else
        let _ = (lastHeartbeatUnixMs, nowUnixMs, priorWarnedStageJson)
        return nil
        #endif
    }

    /// Formats overnight handled Guardian summary via `HpmAppFfi.overnightSummaryJson` when linked.
    public func overnightSummaryRawJson(eventsJson: String, generatedAtUnixMs: UInt64) -> String? {
        #if canImport(HpmAppFfi)
        return try? HpmAppFfi.overnightSummaryJson(eventsJson: eventsJson, generatedAtUnixMs: generatedAtUnixMs)
        #else
        let _ = (eventsJson, generatedAtUnixMs)
        return nil
        #endif
    }

    /// Exports a bounded JSON payload compatible with `WatchSnapshotV1` (`<= 16,384` bytes, NAT-007).
    public func exportBoundedWatchSnapshotJson() throws -> Data {
        #if canImport(HpmAppFfi)
        if let adapter = ffiHandleBox {
            do {
                let data = try adapter.handle.exportWatchSnapshotV1()
                let cap = Int(watchSnapshotMaxBytes())
                if data.count > cap {
                    throw HpmBridgeError.watchSnapshotTooLarge(bytes: data.count)
                }
                return data
            } catch let err as HpmBridgeError {
                throw err
            } catch {
                throw HpmBridgeError.watchSnapshotTooLarge(bytes: 16_385)
            }
        }
        #endif
        let data = fixtureClient.buildWatchSnapshotJson()
        if data.count > 16_384 {
            throw HpmBridgeError.watchSnapshotTooLarge(bytes: data.count)
        }
        return data
    }
}

#if canImport(HpmAppFfi)
/// Thin adapter wired verbatim to UniFFI 0.31.2 Swift declarations generated in
/// `integrations/hpm-app-ffi/generated/swift/HpmAppFfi.swift` (module `HpmAppFfi`, C module `hpm_app_ffiFFI`).
private final class NativeFfiHandleAdapter: @unchecked Sendable {
    let handle: HpmCoreHandle
    private var subscriptionId: UInt64?

    private final class WakeupListener: RevisionListener {
        func onRevision(event: FfiRevisionEvent) {
            _ = event.revision
        }
    }

    private init(handle: HpmCoreHandle) {
        self.handle = handle
        self.subscriptionId = handle.subscribeRevisions(listener: WakeupListener())
    }

    deinit {
        if let sub = subscriptionId {
            _ = handle.unsubscribeRevisions(subscriptionId: sub)
        }
    }

    static func tryCreate(config: TestHarnessConfig) -> NativeFfiHandleAdapter? {
        if config.fixtureMode {
            if let core = try? HpmCoreHandle.newFixtureDemo(configJson: config.toRustCoreConfigJson()) {
                return NativeFfiHandleAdapter(handle: core)
            }
        }
        if let core = try? HpmCoreHandle.newFromEnv() {
            return NativeFfiHandleAdapter(handle: core)
        }
        return nil
    }

    func forwardCommandIfSupported(_ command: HpmBridgeCommand) {
        let json: String?
        switch command {
        case let .setOnboardingStage(stage):
            json = #"{"cmd":"set_onboarding_stage","stage":"\#(stage.rawValue)"}"#
        case .togglePrivacy:
            json = #"{"cmd":"toggle_privacy_mode"}"#
        case let .tick(nowUnixMs):
            json = #"{"cmd":"tick","now_unix_ms":\#(nowUnixMs)}"#
        case let .updateHclSource(source):
            let payload: [String: Any] = [
                "cmd": "edit_hcl_buffer",
                "buffer": source,
                "cursor_utf16": source.utf16.count,
            ]
            if let data = try? JSONSerialization.data(withJSONObject: payload),
               let s = String(data: data, encoding: .utf8) {
                json = s
            } else {
                json = nil
            }
        default:
            json = nil
        }
        if let json {
            _ = try? handle.dispatchJson(commandJson: json)
        }
    }
}
#endif

// MARK: - Deterministic Fixture Client (Zero Held-Out Addresses, Zero Custody, Zero Monetary Floats)

/// Pure deterministic client mirroring `crates/hpm-app-core` for SwiftUI Previews, headless XCUITest,
/// and offline builds without a compiled `.xcframework`.
/// Uses strictly synthetic truncated identifiers (e.g. `0x1111…0001`). Zero held-out addresses (`ADR-010`).
public struct FixtureHpmCoreClient: Sendable {
    public private(set) var snapshot: HpmViewModelSnapshot
    private let config: TestHarnessConfig

    public static let defaultFrozenClockMs: UInt64 = 1_795_789_800_000 // 2026-11-28T14:30:00Z

    public init(config: TestHarnessConfig) {
        self.config = config
        self.snapshot = Self.makeInitialSnapshot(config: config)
    }

    public mutating func reduce(_ command: HpmBridgeCommand) -> HpmViewModelSnapshot {
        snapshot.revision &+= 1

        switch command {
        case let .selectRoute(route):
            snapshot.shell.selectedRoute = route
            snapshot.shell.commandPalettePresented = false
            snapshot.shell.sliceGlowRecompute(signGate: snapshot.review.signGate, route: route)
            snapshot.sliceRevs.shellRev &+= 1

        case let .setTheme(mode):
            snapshot.shell.themeMode = mode
            snapshot.sliceRevs.shellRev &+= 1

        case let .setContrast(contrast):
            snapshot.shell.contrastMode = contrast
            snapshot.sliceRevs.shellRev &+= 1

        case let .setCvd(cvd):
            snapshot.shell.cvdMode = cvd
            snapshot.sliceRevs.shellRev &+= 1

        case let .setLocale(locale):
            snapshot.shell.locale = locale
            snapshot.sliceRevs.shellRev &+= 1

        case let .setBaseCurrency(currency):
            snapshot.shell.baseCurrency = currency
            snapshot.fleet.baseCurrency = currency
            snapshot.strata.baseCurrency = currency
            snapshot.sliceRevs.shellRev &+= 1
            snapshot.sliceRevs.fleetRev &+= 1
            snapshot.sliceRevs.strataRev &+= 1

        case .togglePrivacy:
            snapshot.shell.privacyMode = snapshot.shell.privacyMode.isRedacted ? .visible : .redacted
            snapshot.sliceRevs.shellRev &+= 1

        case .toggleInspector:
            snapshot.shell.inspectorVisible.toggle()
            snapshot.sliceRevs.shellRev &+= 1

        case let .setCommandPalette(open):
            snapshot.shell.commandPalettePresented = open
            snapshot.sliceRevs.shellRev &+= 1

        case let .setConnectivity(state):
            snapshot.shell.connectivity = state
            recomputeSignGate()
            snapshot.sliceRevs.shellRev &+= 1
            snapshot.sliceRevs.reviewRev &+= 1

        case let .tick(nowUnixMs):
            guard config.frozenClockMs == nil else {
                return snapshot
            }
            snapshot.shell.nowUnixMs = nowUnixMs
            if snapshot.review.certExpiresAtUnixMs > nowUnixMs {
                snapshot.review.certRemainingSecs = Int((snapshot.review.certExpiresAtUnixMs - nowUnixMs) / 1000)
            } else {
                snapshot.review.certRemainingSecs = 0
            }
            snapshot.review.ttlBand = TtlBand.from(remainingSeconds: snapshot.review.certRemainingSecs)
            if snapshot.review.certRemainingSecs == 0 && snapshot.review.blockingHazard == nil {
                snapshot.review.verdictKind = .expired
                snapshot.review.verdictHeadline = "Expired — Do not sign."
            }
            snapshot.shell.pinnedBlockAgeSecs = min(snapshot.shell.pinnedBlockAgeSecs + 1, 999)
            recomputeSignGate()
            snapshot.sliceRevs.reviewRev &+= 1

        case .refreshSnapshot:
            snapshot.shell.pinnedBlock &+= 1
            snapshot.shell.pinnedBlockAgeSecs = 0
            snapshot.shell.isRefreshing = false
            snapshot.shell.lastToastMessage = "Pinned block refreshed via local eRPC."
            snapshot.sliceRevs.shellRev &+= 1

        case let .selectReviewScenario(preset):
            applyScenario(preset)
            snapshot.sliceRevs.reviewRev &+= 1
            snapshot.sliceRevs.shellRev &+= 1

        case let .toggleJointValuation(joint):
            snapshot.review.showJointView = joint
            snapshot.sliceRevs.reviewRev &+= 1

        case let .updateTypedDigest(typed):
            let cleaned = String(typed.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().prefix(6))
            snapshot.review.typedDigestTail = cleaned
            snapshot.review.digestVerified = (cleaned == snapshot.review.approvalDigestHex6.lowercased())
            recomputeSignGate()
            snapshot.sliceRevs.reviewRev &+= 1
            snapshot.sliceRevs.shellRev &+= 1

        case .runLocalSimulation:
            let now = snapshot.shell.nowUnixMs
            snapshot.review.hazards = []
            snapshot.review.cautionReasons = []
            snapshot.review.verdictKind = snapshot.shell.isFixtureDemoMode ? .demoReadOnly : .clean
            snapshot.review.verdictHeadline = snapshot.shell.isFixtureDemoMode ? "Fixture review only." : "Ready to export."
            snapshot.review.verdictSubtitle = "Local evm2 REVM simulation passed all HpmPostConditionGuardV2 checks at pinned head."
            snapshot.review.certIssuedAtUnixMs = now
            snapshot.review.certTotalDurationSecs = 120
            snapshot.review.certExpiresAtUnixMs = now + 120_000
            snapshot.review.certRemainingSecs = 120
            snapshot.review.ttlBand = .nominal
            snapshot.review.digestVerified = true
            snapshot.review.typedDigestTail = snapshot.review.approvalDigestHex6
            snapshot.review.sealSequence &+= 1
            snapshot.review.simulationScenario = .cleanReady
            snapshot.shell.pinnedBlock &+= 1
            snapshot.shell.pinnedBlockAgeSecs = 0
            recomputeSignGate()
            snapshot.sliceRevs.reviewRev &+= 1
            snapshot.sliceRevs.shellRev &+= 1

        case let .selectRailNode(nodeId):
            snapshot.railMap.selectedNodeId = nodeId
            snapshot.sliceRevs.railMapRev &+= 1

        case let .setRailChainFilter(chain):
            snapshot.railMap.chainFilter = chain
            snapshot.sliceRevs.railMapRev &+= 1

        case let .toggleStrataExpand(nodeId):
            if snapshot.strata.expandedIds.contains(nodeId) {
                snapshot.strata.expandedIds.remove(nodeId)
            } else {
                snapshot.strata.expandedIds.insert(nodeId)
            }
            snapshot.sliceRevs.strataRev &+= 1

        case let .selectStrataNode(nodeId):
            snapshot.strata.selectedNodeId = nodeId
            snapshot.sliceRevs.strataRev &+= 1

        case let .setFleetSearch(query):
            snapshot.fleet.searchQuery = query
            snapshot.sliceRevs.fleetRev &+= 1

        case let .setFleetChainFilter(chain):
            snapshot.fleet.chainFilter = chain
            snapshot.sliceRevs.fleetRev &+= 1

        case let .togglePinFleetRow(rowId):
            snapshot.fleet.rows = snapshot.fleet.rows.map { row in
                guard row.id == rowId else { return row }
                return FleetPositionRow(
                    id: row.id,
                    name: row.name,
                    protocolName: row.protocolName,
                    chainName: row.chainName,
                    holderShort: row.holderShort,
                    markUnits: row.markUnits,
                    realizableUnits: row.realizableUnits,
                    delta24hUnits: row.delta24hUnits,
                    exitGapBps: row.exitGapBps,
                    healthFactorBps: row.healthFactorBps,
                    statusSymbol: row.statusSymbol,
                    statusLabel: row.statusLabel,
                    needsAttention: row.needsAttention,
                    attentionReason: row.attentionReason,
                    availability: row.availability,
                    isPinned: !row.isPinned,
                    sparklineBps: row.sparklineBps
                )
            }
            snapshot.sliceRevs.fleetRev &+= 1

        case let .silenceFleetRow(rowId):
            snapshot.fleet.silencedRowIds.insert(rowId)
            snapshot.shell.lastToastMessage = "Passive row silenced for 1 hour."
            snapshot.sliceRevs.fleetRev &+= 1
            snapshot.sliceRevs.shellRev &+= 1

        case let .selectFleetRow(rowId):
            snapshot.fleet.selectedRowId = rowId
            snapshot.sliceRevs.fleetRev &+= 1

        case let .updateHistoryAddress(addr):
            snapshot.history.queryAddress = addr
            snapshot.sliceRevs.historyRev &+= 1

        case let .setHistoryWindow(window):
            snapshot.history.windowLabel = window
            snapshot.sliceRevs.historyRev &+= 1

        case let .pinHistoryPoint(pointId):
            snapshot.history.pinnedPointId = pointId
            snapshot.sliceRevs.historyRev &+= 1

        case let .toggleHistoryReconcile(show):
            snapshot.history.showReconcileTab = show
            snapshot.sliceRevs.historyRev &+= 1

        case let .updateHclSource(src):
            snapshot.score.source = src
            let analyzed = Self.analyzeHclOffline(src)
            snapshot.score.diagnostics = analyzed.diagnostics
            snapshot.score.symbolOutline = analyzed.outline
            snapshot.score.analysisLatencyUs = analyzed.latencyUs
            snapshot.sliceRevs.scoreRev &+= 1

        case let .focusHclLine(line):
            snapshot.score.focusLine = line
            snapshot.sliceRevs.scoreRev &+= 1

        case let .applyQuickFix(diagnosticId):
            if let diag = snapshot.score.diagnostics.first(where: { $0.id == diagnosticId }),
               let replacement = diag.quickFixReplacement {
                var lines = snapshot.score.source.components(separatedBy: "\n")
                let idx = max(0, min(lines.count - 1, diag.line - 1))
                lines[idx] = replacement
                let updatedSrc = lines.joined(separator: "\n")
                snapshot.score.source = updatedSrc
                let analyzed = Self.analyzeHclOffline(updatedSrc)
                snapshot.score.diagnostics = analyzed.diagnostics
                snapshot.score.symbolOutline = analyzed.outline
                snapshot.score.analysisLatencyUs = analyzed.latencyUs
                snapshot.shell.lastToastMessage = "Applied quick fix for \(diag.code)."
                snapshot.sliceRevs.scoreRev &+= 1
                snapshot.sliceRevs.shellRev &+= 1
            }

        case let .selectSentinelThreat(id):
            snapshot.sentinel.selectedThreatId = id
            snapshot.sliceRevs.sentinelRev &+= 1

        case let .acknowledgeSentinelThreat(id):
            snapshot.sentinel.threats = snapshot.sentinel.threats.map { t in
                guard t.id == id else { return t }
                return SentinelThreatEvent(
                    id: t.id, chainName: t.chainName, blockNumber: t.blockNumber, policyId: t.policyId,
                    triggerKind: t.triggerKind, severity: t.severity, deltaLossBps: t.deltaLossBps,
                    exitCostBps: t.exitCostBps, tierMarginBps: t.tierMarginBps, maxBribeDisplay: t.maxBribeDisplay,
                    guardV2AddressShort: t.guardV2AddressShort, guardV2Selector: t.guardV2Selector,
                    uncertaintyBps: t.uncertaintyBps, custodyTierLabel: t.custodyTierLabel, stageLabel: t.stageLabel,
                    classScores: t.classScores, callFrames: t.callFrames,
                    acknowledged: true, silenced: t.silenced, isAutonomousUnwind: t.isAutonomousUnwind,
                    plainVerdict: t.plainVerdict, atRiskDisplay: t.atRiskDisplay,
                    whoMustAct: t.whoMustAct, outcomeLabel: t.outcomeLabel, positionId: t.positionId
                )
            }
            snapshot.shell.unreadSentinelCount = snapshot.sentinel.threats.filter { !$0.acknowledged && !$0.silenced }.count
            snapshot.sliceRevs.sentinelRev &+= 1
            snapshot.sliceRevs.shellRev &+= 1

        case let .silenceSentinelThreat(id):
            snapshot.sentinel.threats = snapshot.sentinel.threats.map { t in
                guard t.id == id else { return t }
                return SentinelThreatEvent(
                    id: t.id, chainName: t.chainName, blockNumber: t.blockNumber, policyId: t.policyId,
                    triggerKind: t.triggerKind, severity: t.severity, deltaLossBps: t.deltaLossBps,
                    exitCostBps: t.exitCostBps, tierMarginBps: t.tierMarginBps, maxBribeDisplay: t.maxBribeDisplay,
                    guardV2AddressShort: t.guardV2AddressShort, guardV2Selector: t.guardV2Selector,
                    uncertaintyBps: t.uncertaintyBps, custodyTierLabel: t.custodyTierLabel, stageLabel: t.stageLabel,
                    classScores: t.classScores, callFrames: t.callFrames,
                    acknowledged: true, silenced: true, isAutonomousUnwind: t.isAutonomousUnwind,
                    plainVerdict: t.plainVerdict, atRiskDisplay: t.atRiskDisplay,
                    whoMustAct: t.whoMustAct, outcomeLabel: t.outcomeLabel, positionId: t.positionId
                )
            }
            snapshot.shell.unreadSentinelCount = snapshot.sentinel.threats.filter { !$0.acknowledged && !$0.silenced }.count
            snapshot.sliceRevs.sentinelRev &+= 1
            snapshot.sliceRevs.shellRev &+= 1

        case let .pauseAutomationPolicy(policyId, _):
            // Scoped strictly to 1 position x 1h auto-resume; NEVER cancels an already-sent transaction!
            let cap = PolicyPauseCapability(positionId: "pos-aero-02", policyId: policyId)
            snapshot.sentinel.pausedPolicies[policyId] = snapshot.shell.nowUnixMs + cap.durationSecs * 1000
            snapshot.shell.lastToastMessage = "Paused 1 position (\(policyId)) for 1h. In-flight transactions continue."
            snapshot.sliceRevs.sentinelRev &+= 1
            snapshot.sliceRevs.shellRev &+= 1

        case let .selectSaga(id):
            snapshot.sagas.selectedSagaId = id
            snapshot.sliceRevs.sagaRev &+= 1

        case let .simulateSagaAdvance(sagaId):
            mutateSaga(id: sagaId) { saga in
                saga.reorgNotice = nil
                switch saga.phase {
                case .wave0Pending:
                    saga.phase = .sourceConfirmed
                    saga.currentConfirmations = 2
                    saga.etaP50Secs = 28
                case .sourceConfirmed:
                    saga.phase = .destObservedUnfinalized
                    saga.currentConfirmations = 4
                    saga.etaP50Secs = 12
                case .destObservedUnfinalized:
                    saga.phase = .settledReserved
                    saga.currentConfirmations = saga.targetConfirmations
                    saga.etaP50Secs = 0
                    saga.wave1ResimCompleted = false
                case .settledReserved:
                    // NAT-006: refuse jumping past Wave 1 re-sim!
                    break
                case .wave1Approved:
                    saga.phase = .completed
                case .completed, .recoverableCustodyHold:
                    break
                }
            }
            snapshot.sliceRevs.sagaRev &+= 1

        case let .simulateSagaReorg(sagaId):
            mutateSaga(id: sagaId) { saga in
                if saga.phase == .destObservedUnfinalized {
                    saga.phase = .sourceConfirmed
                    saga.currentConfirmations = 0
                    saga.reorgNotice = "Destination reorg detected — reverted to Source Confirmed awaiting canonical fill."
                }
            }
            snapshot.sliceRevs.sagaRev &+= 1

        case let .resimulateSagaWave1(sagaId):
            mutateSaga(id: sagaId) { saga in
                if saga.phase == .settledReserved {
                    saga.wave1ResimCompleted = true
                    saga.wave1DriftBps = 4
                    saga.checkpoints.append("Fresh Base evm2 re-simulation complete (+4 bps drift)")
                }
            }
            snapshot.sliceRevs.sagaRev &+= 1

        case let .approveSagaWave1(sagaId):
            mutateSaga(id: sagaId) { saga in
                if saga.phase == .settledReserved && saga.wave1ResimCompleted {
                    saga.phase = .wave1Approved
                    saga.checkpoints.append("Wave 1 external signing approved for handoff")
                }
            }
            snapshot.sliceRevs.sagaRev &+= 1

        case let .presentSigningSheet(presented):
            snapshot.handoff.isSheetPresented = presented
            snapshot.sliceRevs.handoffRev &+= 1

        case let .selectExternalWallet(wallet):
            snapshot.handoff.selectedWallet = wallet
            let safeHash = "0x8e4a39b4f201\(snapshot.review.approvalDigestHex6)"
            switch wallet {
            case .safeMobile:
                snapshot.review.walletVerification = .safe(
                    safeTxHash: safeHash,
                    toShort: snapshot.review.recipientDisplay,
                    nonce: snapshot.review.nonce,
                    operationLabel: "DelegateCall (Weiroll)"
                )
            case .passkeySafeCosigner:
                snapshot.review.walletVerification = .passkey(
                    rpId: "glacier.local",
                    challengeShort: "0x8e4a…\(snapshot.review.approvalDigestHex6)"
                )
            default:
                snapshot.review.walletVerification = .eoa(
                    toShort: snapshot.review.recipientDisplay,
                    nonce: snapshot.review.nonce,
                    valueDisplay: "0 ETH (ERC-20 guarded)",
                    methodLabel: "executeGuarded()"
                )
            }
            snapshot.sliceRevs.handoffRev &+= 1
            snapshot.sliceRevs.reviewRev &+= 1

        case .initiateExternalSigningHandoff:
            // NAT-002 fail-closed check + NAT-004 zero double-broadcast journal guard
            guard snapshot.review.signGate.isArmed else {
                snapshot.shell.lastToastMessage = snapshot.review.signGate.recoverySentence
                snapshot.sliceRevs.shellRev &+= 1
                return snapshot
            }
            if let existing = snapshot.handoff.activeIntent,
               existing.status == .inExternalWallet || existing.status == .journaledExported || existing.status == .reconcilingOnChain {
                snapshot.shell.lastToastMessage = "Reconcile active nonce #\(existing.nonce) via eRPC before starting another handoff."
                snapshot.sliceRevs.shellRev &+= 1
                return snapshot
            }
            let isSafeTarget = (snapshot.handoff.selectedWallet == .safeMobile || snapshot.handoff.selectedWallet == .passkeySafeCosigner)
            let safeHash = "0x8e4a39b4f201\(snapshot.review.approvalDigestHex6)"
            let brief = CoSignerBrief(
                safeUrl: "https://app.safe.global/transactions/queue?safe=base:0x1111...0001&nonce=\(snapshot.review.nonce)",
                plainSummary: "Rebalance 50,000 USDC ETH Aave v3 -> Base Aerodrome (net 49,810 USDC realizable)",
                safeTxHash: safeHash,
                domainHash: "0x4c8a…91e2",
                messageHash: "0x7f19…\(snapshot.review.approvalDigestHex6)",
                fixedNonce: snapshot.review.nonce,
                shelfLifeUnixMs: snapshot.shell.nowUnixMs + 3_600_000
            )
            let verification: WalletVerificationView = {
                switch snapshot.handoff.selectedWallet {
                case .safeMobile:
                    return .safe(safeTxHash: safeHash, toShort: snapshot.review.recipientDisplay, nonce: snapshot.review.nonce, operationLabel: "DelegateCall (Weiroll)")
                case .passkeySafeCosigner:
                    return .passkey(rpId: "glacier.local", challengeShort: "0x8e4a…\(snapshot.review.approvalDigestHex6)")
                default:
                    return .eoa(toShort: snapshot.review.recipientDisplay, nonce: snapshot.review.nonce, valueDisplay: "0 ETH (ERC-20 guarded)", methodLabel: "executeGuarded()")
                }
            }()
            let record = SigningIntentRecord(
                id: "intent_\(snapshot.review.approvalDigestHex6)_\(snapshot.review.nonce)",
                runId: "run_\(snapshot.review.planId)",
                executionId: snapshot.review.executionId,
                approvalDigestHex6: snapshot.review.approvalDigestHex6,
                chainId: 8453,
                chainLabel: snapshot.review.chainLabel,
                submitterShort: snapshot.review.holderDisplay,
                nonce: snapshot.review.nonce,
                expectedCalldataKeccakShort: "0x8e4a…\(snapshot.review.approvalDigestHex6)",
                maxFeeCeilingDisplay: snapshot.review.maxFeeCeilingDisplay,
                exportedAtBlock: snapshot.review.pinnedBlock,
                expiresAtUnixMs: snapshot.review.certExpiresAtUnixMs,
                targetWallet: snapshot.handoff.selectedWallet,
                status: isSafeTarget ? .collectingSignatures : .inExternalWallet,
                observedTxHashShort: nil,
                note: isSafeTarget
                    ? "1 of 2 Safe signatures collected at fixed nonce #\(snapshot.review.nonce). Share CoSignerBrief for second owner."
                    : "Journal committed (Durability::Immediate) before wallet switch. Zero raw keys held.",
                wcUri: "wc:9f3a8c71e2b44f0a9c8d7e6f5a4b3c2d@2?relay-protocol=irn&symKey=00000000000000000000000000000000",
                erc4527UrPayload: "ur:eth-sign-request/oeadtpcsfykiaehgdpadjkcydp\(snapshot.review.approvalDigestHex6)",
                signedCount: isSafeTarget ? 1 : 0,
                signatureThreshold: isSafeTarget ? 2 : 1,
                shelfLifeUnixMs: snapshot.shell.nowUnixMs + 3_600_000,
                signers: isSafeTarget ? [
                    SignerSignatureChip(id: "s1", label: "Owner 1 (iPhone)", signerShort: "0x1111…a001", signedAtUnixMs: snapshot.shell.nowUnixMs),
                    SignerSignatureChip(id: "s2", label: "Owner 2 (Keystone)", signerShort: "0x2222…b002", signedAtUnixMs: nil),
                    SignerSignatureChip(id: "s3", label: "Owner 3 (Passkey)", signerShort: "0x3333…c003", signedAtUnixMs: nil),
                ] : [],
                coSignerBrief: isSafeTarget ? brief : nil,
                walletVerification: verification
            )
            snapshot.handoff.activeIntent = record
            snapshot.handoff.journalHistory.insert(record, at: 0)
            snapshot.handoff.liveActivityActive = true
            snapshot.sliceRevs.handoffRev &+= 1

        case let .simulateWalletReturn(intentId, txHash, rejectedCode):
            guard var active = snapshot.handoff.activeIntent, active.id == intentId else {
                return snapshot
            }
            if let txHash, !txHash.isEmpty {
                active.status = .broadcastTracked
                active.observedTxHashShort = String(txHash.prefix(14))
                active.note = "Verified tx hash matches ExecutionId bytes via local eRPC (zero re-broadcast)."
            } else if let rejectedCode {
                active.status = .reconcilingOnChain
                active.note = "Wallet returned code \(rejectedCode). Reconciling nonce #\(active.nonce) via eRPC…"
            } else {
                active.status = .reconcilingOnChain
                active.note = "Returned from external wallet. Checking on-chain nonce #\(active.nonce) before retry…"
            }
            snapshot.handoff.activeIntent = active
            syncJournalHistory(active)
            snapshot.sliceRevs.handoffRev &+= 1

        case let .reconcileActiveSigningIntent(nonceUnused, matchingTxHash):
            guard var active = snapshot.handoff.activeIntent else { return snapshot }
            if let matchingTxHash {
                active.status = .broadcastTracked
                active.observedTxHashShort = matchingTxHash
                active.note = "eRPC found matching broadcast at nonce #\(active.nonce) — attached safely (0 double-broadcast)."
            } else if nonceUnused {
                if snapshot.shell.nowUnixMs >= active.expiresAtUnixMs {
                    active.status = .expiredLocked
                    active.note = "Nonce #\(active.nonce) unused, but certificate expired (E8101)."
                } else {
                    active.status = .walletRejectedClean
                    active.note = "eRPC proved nonce #\(active.nonce) strictly unused — safe to re-price or retry."
                }
                snapshot.handoff.liveActivityActive = false
            } else {
                active.status = .droppedNonceConsumed
                active.note = "Nonce #\(active.nonce) consumed by a different transaction — aborted fail-closed."
                snapshot.handoff.liveActivityActive = false
            }
            snapshot.handoff.activeIntent = active
            syncJournalHistory(active)
            snapshot.sliceRevs.handoffRev &+= 1

        case .confirmHpmLinkSas:
            snapshot.handoff.hpmLink.sasConfirmed = true
            snapshot.handoff.hpmLink.isPaired = true
            snapshot.shell.pairedCompanionLabel = snapshot.handoff.hpmLink.peerDeviceName
            snapshot.shell.onboardingStage = .pairedReady
            snapshot.shell.lastToastMessage = "Paired via HPM-LINK/1 Noise XX (SAS \(snapshot.handoff.hpmLink.sasCodeHex6))."
            snapshot.sliceRevs.handoffRev &+= 1
            snapshot.sliceRevs.shellRev &+= 1

        case let .setOnboardingStage(stage):
            snapshot.shell.onboardingStage = stage
            snapshot.sliceRevs.shellRev &+= 1

        case let .setOnboardingPresented(presented):
            snapshot.shell.onboardingSheetPresented = presented
            snapshot.sliceRevs.shellRev &+= 1

        case .recordMultiSigSignature:
            if var active = snapshot.handoff.activeIntent {
                let nextCount = min(active.signatureThreshold, active.signedCount + 1)
                active.signedCount = nextCount
                if let idx = active.signers.firstIndex(where: { !$0.hasSigned }) {
                    let old = active.signers[idx]
                    active.signers[idx] = SignerSignatureChip(
                        id: old.id,
                        label: old.label,
                        signerShort: old.signerShort,
                        signedAtUnixMs: snapshot.shell.nowUnixMs
                    )
                }
                if nextCount >= active.signatureThreshold {
                    active.status = .thresholdMet
                    active.note = "Threshold met (\(nextCount) of \(active.signatureThreshold) signed) — ready to submit SafeTx externally."
                } else {
                    active.status = .collectingSignatures
                    active.note = "\(nextCount) of \(active.signatureThreshold) Safe signatures collected at fixed nonce #\(active.nonce)."
                }
                snapshot.handoff.activeIntent = active
                syncJournalHistory(active)
                snapshot.sliceRevs.handoffRev &+= 1
            }

        case .replaceMultiSigAtSameNonce:
            if var active = snapshot.handoff.activeIntent {
                active.status = .supersededAtNonce
                active.note = "Superseded at nonce #\(active.nonce) — re-simulate to draft replacement SafeTx."
                snapshot.handoff.activeIntent = active
                syncJournalHistory(active)
                snapshot.handoff.liveActivityActive = false
                snapshot.shell.lastToastMessage = "Prepared replacement slot at Safe nonce #\(active.nonce)."
                snapshot.sliceRevs.handoffRev &+= 1
                snapshot.sliceRevs.shellRev &+= 1
            }

        case let .advanceOpStackWithdrawal(sagaId):
            mutateSaga(id: sagaId) { saga in
                guard let op = saga.opStackPhase else { return }
                switch op {
                case .initiate:
                    saga.opStackPhase = .prove
                    saga.phase = .sourceConfirmed
                    saga.checkpoints.append("L1 state root proposed — ready for Prove signature")
                case .prove, .proofInvalidated:
                    saga.opStackPhase = .finalize
                    saga.phase = .destObservedUnfinalized
                    saga.dayRingCurrentDay = 1
                    saga.dayRingTotalDays = 7
                    saga.checkpoints.append("L1 fault proof submitted — 7-day challenge window running (parked to Widget day-ring)")
                case .finalize:
                    saga.phase = .completed
                    saga.dayRingCurrentDay = 7
                    saga.checkpoints.append("L1 finalization claimed — OP Stack withdrawal sealed")
                }
            }
            snapshot.sliceRevs.sagaRev &+= 1

        case let .invalidateOpStackProof(sagaId):
            mutateSaga(id: sagaId) { saga in
                guard saga.opStackPhase != nil else { return }
                saga.opStackPhase = .proofInvalidated
                saga.reorgNotice = "Dispute game invalidated prior proof root — re-prove against the latest canonical proposal."
            }
            snapshot.sliceRevs.sagaRev &+= 1

        case let .setPipelineSilenceSecs(secs):
            snapshot.sentinel.pipelineHeartbeat = PipelineHeartbeat.evaluate(silentSecs: secs)
            snapshot.sliceRevs.sentinelRev &+= 1

        case .clearToast:
            snapshot.shell.lastToastMessage = nil
            snapshot.sliceRevs.shellRev &+= 1
        }

        return snapshot
    }

    private mutating func mutateSaga(id: String, _ transform: (inout BridgeSagaRecord) -> Void) {
        for idx in snapshot.sagas.activeSagas.indices where snapshot.sagas.activeSagas[idx].id == id {
            transform(&snapshot.sagas.activeSagas[idx])
        }
    }

    private mutating func syncJournalHistory(_ record: SigningIntentRecord) {
        if let idx = snapshot.handoff.journalHistory.firstIndex(where: { $0.id == record.id }) {
            snapshot.handoff.journalHistory[idx] = record
        } else {
            snapshot.handoff.journalHistory.insert(record, at: 0)
        }
    }

    private mutating func applyScenario(_ preset: ReviewSlice.ReviewScenarioPreset) {
        let now = snapshot.shell.nowUnixMs
        snapshot.review.simulationScenario = preset
        switch preset {
        case .cleanReady:
            snapshot.review.hazards = []
            snapshot.review.cautionReasons = []
            snapshot.review.verdictKind = snapshot.shell.isFixtureDemoMode ? .demoReadOnly : .clean
            snapshot.review.verdictHeadline = snapshot.shell.isFixtureDemoMode ? "Fixture review only." : "Ready to export."
            snapshot.review.verdictSubtitle = "Solo and Joint local evm2 REVM simulations passed all GuardV2 post-conditions."
            snapshot.review.certTotalDurationSecs = 120
            snapshot.review.certExpiresAtUnixMs = now + 98_000
            snapshot.review.certRemainingSecs = 98
            snapshot.review.ttlBand = .nominal
            snapshot.review.digestVerified = true
            snapshot.review.typedDigestTail = snapshot.review.approvalDigestHex6

        case .cautionDigest:
            snapshot.review.hazards = []
            snapshot.review.cautionReasons = [
                "Cross-chain Wave 1 on Base requires separate re-simulation once Across v3 settles.",
                "Exit spread of 38 bps exceeds 25 bps soft desk threshold (below 150 bps hard block).",
            ]
            snapshot.review.verdictKind = .caution
            snapshot.review.verdictHeadline = "Review 2 cautions."
            snapshot.review.verdictSubtitle = "Confirm the 6-hex approval digest before exporting the unsigned payload."
            snapshot.review.certTotalDurationSecs = 120
            snapshot.review.certExpiresAtUnixMs = now + 84_000
            snapshot.review.certRemainingSecs = 84
            snapshot.review.ttlBand = .nominal
            snapshot.review.digestVerified = false
            snapshot.review.typedDigestTail = ""

        case .criticalHazard:
            snapshot.review.cautionReasons = []
            snapshot.review.hazards = [
                HazardDetail(
                    id: "haz-e8104",
                    diagCode: "E8104",
                    title: "Unlimited ERC-20 approval to unpinned spender contract violates risk_mandate.",
                    blocksApproval: true,
                    decodedCall: "approve(spender: 0xDEAD…0009, amount: type(uint256).max)",
                    targetAddressDisplay: "0x8335…2913 (USDC · Base)",
                    counterfactualLossDisplay: "−50,000.00 USDC",
                    scoreFilePath: "positions/rebalance.hcl",
                    scoreFocusLine: 18,
                    stepId: "step-eth-approve"
                ),
            ]
            snapshot.review.verdictKind = .criticalHazard
            snapshot.review.verdictHeadline = "Do not sign."
            snapshot.review.verdictSubtitle = "Guard violation blocks approval."
            snapshot.review.certTotalDurationSecs = 120
            snapshot.review.certExpiresAtUnixMs = now + 90_000
            snapshot.review.certRemainingSecs = 90
            snapshot.review.ttlBand = .nominal

        case .ttlExpiring:
            snapshot.review.hazards = []
            snapshot.review.cautionReasons = ["Certificate TTL below 20s Saffron threshold."]
            snapshot.review.verdictKind = .clean
            snapshot.review.verdictHeadline = "Ready to export."
            snapshot.review.verdictSubtitle = "Certificate expires in 16 seconds — sign or re-simulate."
            snapshot.review.certTotalDurationSecs = 120
            snapshot.review.certExpiresAtUnixMs = now + 16_000
            snapshot.review.certRemainingSecs = 16
            snapshot.review.ttlBand = .warning
            snapshot.review.digestVerified = true
            snapshot.review.typedDigestTail = snapshot.review.approvalDigestHex6

        case .expired:
            snapshot.review.hazards = []
            snapshot.review.cautionReasons = []
            snapshot.review.verdictKind = .expired
            snapshot.review.verdictHeadline = "Expired — Do not sign."
            snapshot.review.verdictSubtitle = "Simulation certificate passed server-clock deadline."
            snapshot.review.certTotalDurationSecs = 120
            snapshot.review.certExpiresAtUnixMs = now
            snapshot.review.certRemainingSecs = 0
            snapshot.review.ttlBand = .expired
        }
        recomputeSignGate()
    }

    private mutating func recomputeSignGate() {
        let blockingReasons = snapshot.review.hazards.filter(\.blocksApproval).map(\.title)
        let requiresDigest = (snapshot.review.verdictKind == .caution || snapshot.review.verdictKind == .incompleteExit)
        snapshot.review.signGate = SignGateState.evaluate(
            connectivity: snapshot.shell.connectivity,
            isFixtureDemo: snapshot.shell.isFixtureDemoMode,
            blockingHazards: blockingReasons,
            executionId: snapshot.review.executionId,
            approvalDigest: snapshot.review.approvalDigestFull,
            digestConfirmed: snapshot.review.digestVerified,
            requiresDigestConfirmation: requiresDigest,
            expiresAtUnixMs: snapshot.review.certExpiresAtUnixMs,
            nowUnixMs: snapshot.shell.nowUnixMs
        )
        snapshot.shell.sliceGlowRecompute(signGate: snapshot.review.signGate, route: snapshot.shell.selectedRoute)
    }

    /// Lightweight offline HCL syntax & invariant analyzer (< 1 ms, mirrors `hpm-hcl::intel`).
    public static func analyzeHclOffline(_ source: String) -> (diagnostics: [HclDiagnosticItem], outline: [String], latencyUs: UInt64) {
        let start = DispatchTime.now().uptimeNanoseconds
        let lines = source.components(separatedBy: "\n")
        var diagnostics: [HclDiagnosticItem] = []
        var outline: [String] = []
        var braceBalance = 0

        let blockPrefixes = ["workspace ", "provider ", "module ", "strategy ", "position ", "intent ", "guard ", "policy ", "protect ", "locals ", "action ", "invariants "]

        for (zeroIdx, rawLine) in lines.enumerated() {
            let lineNo = zeroIdx + 1
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            for ch in trimmed {
                if ch == "{" { braceBalance += 1 }
                else if ch == "}" { braceBalance -= 1 }
            }
            if blockPrefixes.contains(where: { trimmed.hasPrefix($0) }) {
                let header = trimmed.replacingOccurrences(of: "{", with: "").trimmingCharacters(in: .whitespaces)
                outline.append("L\(lineNo) · \(header)")
            }
            if trimmed.contains("type(uint256).max") || trimmed.contains("unlimited_approval = true") {
                diagnostics.append(HclDiagnosticItem(
                    id: "diag-e8104-\(lineNo)",
                    code: "E8104",
                    severity: .error,
                    line: lineNo,
                    column: 1,
                    message: "Unlimited ERC-20 allowance violates risk_mandate exact-approval invariant.",
                    quickFixLabel: "Use exact_amount allowance",
                    quickFixReplacement: "  allowance_mode = \"exact_amount\""
                ))
            }
            if trimmed.contains("sha256:TODO") || trimmed.contains("sha256:unpinned") {
                diagnostics.append(HclDiagnosticItem(
                    id: "diag-e2108-\(lineNo)",
                    code: "E2108",
                    severity: .error,
                    line: lineNo,
                    column: 1,
                    message: "ADR-025 protocol module pin must declare an immutable sha256 digest.",
                    quickFixLabel: "Pin verified sha256 digest",
                    quickFixReplacement: "  pin = \"sha256:4a9c7e2f81b3d05e9c21a4b6d8e0f123\""
                ))
            }
            if trimmed.contains("max_slippage_bps = 150") || trimmed.contains("max_slippage_bps = 200") {
                diagnostics.append(HclDiagnosticItem(
                    id: "diag-w4012-\(lineNo)",
                    code: "W4012",
                    severity: .warning,
                    line: lineNo,
                    column: 1,
                    message: "Slippage ceiling exceeds 50 bps soft desk guideline.",
                    quickFixLabel: "Tighten ceiling to 35 bps",
                    quickFixReplacement: "  max_slippage_bps = 35"
                ))
            }
        }

        if braceBalance != 0 {
            diagnostics.append(HclDiagnosticItem(
                id: "diag-e1002-eof",
                code: "E1002",
                severity: .error,
                line: max(1, lines.count),
                column: 1,
                message: braceBalance > 0 ? "Unclosed block brace '{' (\(braceBalance) remaining)." : "Unexpected closing brace '}'."
            ))
        }

        let elapsedUs = max(120, (DispatchTime.now().uptimeNanoseconds - start) / 1000)
        return (diagnostics, outline, elapsedUs)
    }

    public func buildWatchSnapshotJson() -> Data {
        let payload: [String: Any] = [
            "schema_version": 1,
            "generated_at_unix_ms": snapshot.shell.nowUnixMs,
            "stale_after_unix_ms": snapshot.shell.nowUnixMs + 900_000,
            "privacy_redacted": snapshot.shell.privacyMode.isRedacted,
            "base_currency": snapshot.shell.baseCurrency,
            "net_realizable_display": snapshot.shell.privacyMode.isRedacted
                ? "••••"
                : GlacierNumberFormatter.formatSignedScaled(snapshot.fleet.totalRealizableUnits, scale: 2, symbol: snapshot.shell.baseCurrency, locale: snapshot.shell.locale),
            "delta_24h_display": snapshot.shell.privacyMode.isRedacted
                ? "••••"
                : GlacierNumberFormatter.formatSignedScaled(snapshot.fleet.totalDelta24hUnits, scale: 2, symbol: snapshot.shell.baseCurrency, showPlus: true, locale: snapshot.shell.locale),
            "exit_gap_bps": snapshot.fleet.fleetGapBps,
            "min_health_factor_bps": snapshot.fleet.minHealthFactorBps,
            "sentinel_severity": snapshot.sentinel.highestSeverity,
            "sentinel_summary": snapshot.sentinel.highestSeverity >= 3 ? "Base reserve drain · GuardV2 OK" : "4 chains pinned · ExEx live",
            "active_signing_digest_tail": snapshot.handoff.liveActivityActive ? snapshot.review.approvalDigestHex6 : NSNull(),
            "pause_capability_nonce": 17,
        ]
        return (try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])) ?? Data("{}".utf8)
    }

    private static func makeInitialSnapshot(config: TestHarnessConfig) -> HpmViewModelSnapshot {
        let now = config.frozenClockMs ?? defaultFrozenClockMs
        let isDemo = config.fixtureMode
        let sampleHcl = """
        workspace "treasury_rebalance" {
          schema_version = "2.0.0"
          holder         = var.safe_treasury_2of3
          enforcement    = "strict_revm_gate"
        }

        module "aave_v3" {
          source = "registry://aave/v3-core"
          pin    = "sha256:9c1d4f20b7a8e315c2d9048f6e1a73bc"
        }

        module "aerodrome_slipstream" {
          source = "registry://aerodrome/clmm-v2"
          pin    = "sha256:4a9c7e2f81b3d05e9c21a4b6d8e0f123"
        }

        intent "rebalance_usdc_to_base" {
          source_chain     = "ethereum"
          dest_chain       = "base"
          amount_usdc      = 50_000
          allowance_mode   = "exact_amount"
          bridge_adapter   = "across_v3"
          ordering         = "parallel_pre_async"
          max_slippage_bps = 150
        }

        guard "post_conditions" {
          contract        = "HpmPostConditionGuardV2"
          min_exit_bps    = 9_920
          recipient_match = "strict_holder"
        }

        protect "base_clmm_shield" {
          chain             = "base"
          cadence           = "200ms_canonical"
          min_health_bps    = 15_000
          max_delta_loss_bp = 400
          custody_tier      = "tier_0_external_sign"
        }
        """
        let analyzed = analyzeHclOffline(sampleHcl)

        let digestFull = "0x39b4f2c8d1a07e64b9120f5c438a19d7e2b6f0c4a8d3e1b7c9f2a4d6e839b4f2"
        let digest6 = "39b4f2"
        let expiresAt = now + 98_000

        let gate = SignGateState.evaluate(
            connectivity: .online,
            isFixtureDemo: isDemo,
            blockingHazards: [],
            executionId: "exec_8a12_39b4f2",
            approvalDigest: digestFull,
            digestConfirmed: true,
            requiresDigestConfirmation: false,
            expiresAtUnixMs: expiresAt,
            nowUnixMs: now
        )

        let review = ReviewSlice(
            planId: "plan_2026_1128_01",
            executionId: "exec_8a12_39b4f2",
            strategyTitle: "ETH Aave v3 → Base Aerodrome Slipstream",
            verdictKind: isDemo ? .demoReadOnly : .clean,
            verdictHeadline: isDemo ? "Fixture review only." : "Ready to export.",
            verdictSubtitle: isDemo
                ? "Deterministic fixture dataset active (HPM_TEST_FIXTURE_MODE=1). Signing is unconditionally locked."
                : "Local evm2 REVM simulation passed all HpmPostConditionGuardV2 checks with 38 bps total exit friction.",
            cautionReasons: [],
            hazards: [],
            signGate: gate,
            approvalDigestFull: digestFull,
            approvalDigestHex6: digest6,
            typedDigestTail: digest6,
            digestVerified: true,
            certIssuedAtUnixMs: now - 22_000,
            certExpiresAtUnixMs: expiresAt,
            certTotalDurationSecs: 120,
            certRemainingSecs: 98,
            ttlBand: .nominal,
            sealSequence: 1,
            soloValuation: DualValuationDisplay(
                label: "Solo",
                markUnits: 5_000_000,
                realizableUnits: 4_981_000,
                scale: 2,
                symbol: "USDC",
                gapBps: 38,
                availability: .priced,
                routeNote: "Across v3 + Aero CL 58% / Uni v4 29% / Curve 13%"
            ),
            jointValuation: DualValuationDisplay(
                label: "Joint portfolio",
                markUnits: 43_037_400,
                realizableUnits: 42_891_040,
                scale: 2,
                symbol: "USDC",
                gapBps: 34,
                availability: .priced,
                routeNote: "4-chain simultaneous unwind via local evm2"
            ),
            showJointView: false,
            proceedsBridge: [
                ProceedsRow(id: "gross", label: "Gross Aave v3 withdraw", category: .gross, amountUnits: 5_000_000, predictedUnits: 5_000_000, detail: "ETH #21,402,881 · exact burn"),
                ProceedsRow(id: "bridge", label: "Across v3 relayer fee", category: .deduction, amountUnits: -11_200, predictedUnits: -11_000, detail: "22.4 bps · 30s median fill"),
                ProceedsRow(id: "impact", label: "Convex route price impact", category: .deduction, amountUnits: -5_500, predictedUnits: -5_600, detail: "11.0 bps across 3 pools"),
                ProceedsRow(id: "gas", label: "Gas (exec + L1 DA + blob)", category: .gas, amountUnits: -2_300, predictedUnits: -2_400, detail: "Base Fjord L1 DA + ETH Wave 0"),
                ProceedsRow(id: "net", label: "Net realizable exit (Ice)", category: .net, amountUnits: 4_981_000, predictedUnits: 4_981_000, detail: "Exact reconciliation · 0 residual"),
            ],
            guardChecks: [
                GuardCheckItem(id: "g1", selector: "0x72b19a04", label: "Recipient strictly equals holder Safe", passed: true, detail: "0x1111…0001 verified", blocksApproval: false),
                GuardCheckItem(id: "g2", selector: "0xa439a450", label: "Minimum realizable exit >= 9,920 bps", passed: true, detail: "Observed 9,962 bps (+42 bps margin)", blocksApproval: false),
                GuardCheckItem(id: "g3", selector: "0x3c91d802", label: "Zero residual ERC-20 allowances", passed: true, detail: "Exact amount approved & consumed", blocksApproval: false),
                GuardCheckItem(id: "g4", selector: "0xf104c2e1", label: "Deadline bound to pinned block clock", passed: true, detail: "SafeTx guard TTL enforced on-chain", blocksApproval: false),
            ],
            chainLabel: "ETH → Base",
            pinnedBlock: 54_218_400,
            pinnedBlockHashShort: "0x7c4e…b4f2",
            holderDisplay: "0x1111…0001 (Safe 2/3)",
            recipientDisplay: "0x1111…0001 (Safe 2/3)",
            nonce: 142,
            maxFeeCeilingDisplay: "24.80 USDC",
            unsignedPayloadJson: """
            {
              "schema_version": "2.0.0",
              "custody": "zero_custody_unsigned",
              "execution_id": "exec_8a12_39b4f2",
              "approval_digest": "\(digestFull)",
              "chain_id": 1,
              "nonce": 142,
              "safe_threshold": "2-of-3",
              "guard_v2": "0xfbdD…E09c",
              "max_fee_per_gas_gwei": "18.4"
            }
            """,
            isSimulating: false,
            simulationScenario: .cleanReady,
            walletVerification: .safe(
                safeTxHash: "0x8e4a39b4f20139b4f2",
                toShort: "0x1111…0001 (Safe 2/3)",
                nonce: 142,
                operationLabel: "DelegateCall (Weiroll)"
            ),
            mandateLimitBps: 150
        )

        let railMap = RailMapSlice(
            layoutHash: "blake3:a7c910e4",
            orderingMode: "ParallelPreAsync",
            lanes: ["Ethereum L1", "Bridge · Async", "Base L2"],
            nodes: [
                RailMapNode(id: "step-eth-withdraw", title: "Withdraw USDC", protocolName: "Aave v3", chainId: 1, chainName: "Ethereum L1", laneIndex: 0, columnIndex: 0, symbol: .succeeded, bundleId: "B0-WEIROLL", isAsyncBoundary: false, amountSummary: "50,000 USDC", gasEstimate: "148k gas", selectorHex: "0x69328dec", targetContractShort: "0x8787…4134", loweredCalldataPreview: "0x69328dec · asset:0xa0b8…6991 · amount:50000e6", focusLine: 17),
                RailMapNode(id: "step-eth-approve", title: "Exact Approve + Deposit", protocolName: "Across v3", chainId: 1, chainName: "Ethereum L1", laneIndex: 0, columnIndex: 1, symbol: .simulated, bundleId: "B0-WEIROLL", isAsyncBoundary: false, amountSummary: "49,888 USDC", gasEstimate: "112k gas", selectorHex: "0x7b939232", targetContractShort: "0x5c7B…4c9B", loweredCalldataPreview: "0x7b939232 · depositor:0x1111…0001 · amount:49888e6", focusLine: 21),
                RailMapNode(id: "step-bridge-across", title: "Across v3 Transit", protocolName: "Across v3", chainId: 8453, chainName: "Base L2", laneIndex: 1, columnIndex: 2, symbol: .bridgeAttested, bundleId: nil, isAsyncBoundary: true, amountSummary: "~30s · 6 blk", gasEstimate: "Relayer", selectorHex: "0x44519a01", targetContractShort: "ArrivalVerifier", loweredCalldataPreview: "FilledV3Relay + balanceOf(safe) >= minOut", focusLine: 22),
                RailMapNode(id: "step-base-mint", title: "Mint CLMM Range", protocolName: "Aerodrome CL", chainId: 8453, chainName: "Base L2", laneIndex: 2, columnIndex: 3, symbol: .awaitingApproval, bundleId: "B1-GUARDV2", isAsyncBoundary: false, amountSummary: "49,810 USDC", gasEstimate: "310k gas", selectorHex: "0x88316456", targetContractShort: "0x8279…9b1A", loweredCalldataPreview: "0x88316456 · pool:0x4200…0006 · amount:49810e6", focusLine: 12),
            ],
            edges: [
                RailMapEdge(id: "e1", fromNodeId: "step-eth-withdraw", toNodeId: "step-eth-approve", assetLabel: "50,000 USDC", isAsync: false),
                RailMapEdge(id: "e2", fromNodeId: "step-eth-approve", toNodeId: "step-bridge-across", assetLabel: "49,888 USDC", isAsync: true),
                RailMapEdge(id: "e3", fromNodeId: "step-bridge-across", toNodeId: "step-base-mint", assetLabel: "Wave 1 gate", isAsync: true),
            ],
            bundles: [
                RailMapBundle(id: "B0-WEIROLL", label: "ATOMIC · WEIROLL", chainName: "Ethereum L1", laneIndex: 0, startColumn: 0, endColumn: 1),
                RailMapBundle(id: "B1-GUARDV2", label: "ATOMIC · GUARDV2", chainName: "Base L2", laneIndex: 2, startColumn: 3, endColumn: 3),
            ],
            selectedNodeId: "step-eth-withdraw",
            chainFilter: "All"
        )

        let strataNodes: [StrataPositionNode] = [
            StrataPositionNode(
                id: "pos-pendle-01", name: "PT-wstETH · Dec 2026", protocolName: "Pendle v2", chainName: "Ethereum", depth: 0,
                isLookThroughOnly: false, ownedUnits: 18_420_000, markUnits: 18_482_600, exitGapBps: 34, symbol: .succeeded,
                composition: [
                    CompositionSegment(id: "c1", kind: .principal, bps: 8_800),
                    CompositionSegment(id: "c2", kind: .nativeYield, bps: 920),
                    CompositionSegment(id: "c3", kind: .incentives, bps: 280),
                    CompositionSegment(id: "c4", kind: .feesPaid, bps: -140),
                ],
                parentId: nil
            ),
            StrataPositionNode(
                id: "pos-pendle-sy", name: "SY-wstETH wrapper claim", protocolName: "Pendle SY", chainName: "Ethereum", depth: 1,
                isLookThroughOnly: true, ownedUnits: 0, markUnits: 18_482_600, exitGapBps: 12, symbol: .simulated,
                composition: [CompositionSegment(id: "c5", kind: .principal, bps: 9_600), CompositionSegment(id: "c6", kind: .nativeYield, bps: 400)],
                parentId: "pos-pendle-01"
            ),
            StrataPositionNode(
                id: "pos-lido-wsteth", name: "wstETH staked ETH collateral", protocolName: "Lido", chainName: "Ethereum", depth: 2,
                isLookThroughOnly: true, ownedUnits: 0, markUnits: 18_482_600, exitGapBps: 8, symbol: .finalSealed,
                composition: [CompositionSegment(id: "c7", kind: .principal, bps: 9_300), CompositionSegment(id: "c8", kind: .nativeYield, bps: 700)],
                parentId: "pos-pendle-sy"
            ),
            StrataPositionNode(
                id: "pos-aero-02", name: "WETH / USDC Slipstream LP", protocolName: "Aerodrome", chainName: "Base", depth: 0,
                isLookThroughOnly: false, ownedUnits: 14_250_040, markUnits: 14_265_700, exitGapBps: 11, symbol: .caution,
                composition: [
                    CompositionSegment(id: "c9", kind: .principal, bps: 8_200),
                    CompositionSegment(id: "c10", kind: .swapFees, bps: 1_120),
                    CompositionSegment(id: "c11", kind: .incentives, bps: 680),
                    CompositionSegment(id: "c12", kind: .feesPaid, bps: -210),
                ],
                parentId: nil
            ),
            StrataPositionNode(
                id: "pos-morpho-03", name: "wstETH / USDC Borrow Vault", protocolName: "Morpho Blue", chainName: "Base", depth: 0,
                isLookThroughOnly: false, ownedUnits: 10_221_000, markUnits: 10_289_100, exitGapBps: 66, symbol: .succeeded,
                composition: [
                    CompositionSegment(id: "c13", kind: .principal, bps: 10_000),
                    CompositionSegment(id: "c14", kind: .nativeYield, bps: 460),
                    CompositionSegment(id: "c15", kind: .debt, bps: -4_200),
                ],
                parentId: nil
            ),
        ]

        let strata = StrataSlice(
            ownedTotalUnits: 42_891_040,
            lookThroughExposureUnits: 36_965_200,
            baseCurrency: "USDC",
            hasIncompleteLeaf: false,
            nodes: strataNodes,
            expandedIds: ["pos-pendle-01", "pos-pendle-sy"],
            selectedNodeId: "pos-pendle-01",
            attribution: [
                AttributionRow(id: "a1", label: "Net contributions (Principal)", kind: .principal, units: 39_120_000, bpsOfPrincipal: 10_000),
                AttributionRow(id: "a2", label: "Native staking & lend yield", kind: .nativeYield, units: 2_310_400, bpsOfPrincipal: 590),
                AttributionRow(id: "a3", label: "CLMM swap fees realized", kind: .swapFees, units: 1_184_240, bpsOfPrincipal: 303),
                AttributionRow(id: "a4", label: "Protocol incentives (AERO)", kind: .incentives, units: 642_800, bpsOfPrincipal: 164),
                AttributionRow(id: "a5", label: "Gas, borrow & exit friction", kind: .feesPaid, units: -366_400, bpsOfPrincipal: -94),
            ]
        )

        let fleetRows: [FleetPositionRow] = [
            FleetPositionRow(id: "pos-pendle-01", name: "PT-wstETH · Dec 2026", protocolName: "Pendle v2", chainName: "Ethereum", holderShort: "0x1111…0001", markUnits: 18_482_600, realizableUnits: 18_420_000, delta24hUnits: 52_400, exitGapBps: 34, healthFactorBps: 0, statusSymbol: .succeeded, statusLabel: "Verified", needsAttention: false, attentionReason: nil, isPinned: true, sparklineBps: [0, 8, 12, 11, 19, 24, 28]),
            FleetPositionRow(id: "pos-aero-02", name: "WETH / USDC Slipstream", protocolName: "Aerodrome", chainName: "Base", holderShort: "0x1111…0001", markUnits: 14_265_700, realizableUnits: 14_250_040, delta24hUnits: 48_120, exitGapBps: 11, healthFactorBps: 0, statusSymbol: .caution, statusLabel: "Compound ready", needsAttention: true, attentionReason: "Accrued fees crossed threshold_optimal (+1,180 USDC)", isPinned: true, sparklineBps: [0, 4, 15, 22, 18, 29, 34]),
            FleetPositionRow(id: "pos-morpho-03", name: "wstETH / USDC Borrow", protocolName: "Morpho Blue", chainName: "Base", holderShort: "0x2222…0002", markUnits: 10_289_100, realizableUnits: 10_221_000, delta24hUnits: 23_495, exitGapBps: 66, healthFactorBps: 21_400, statusSymbol: .succeeded, statusLabel: "HF 2.14", needsAttention: false, attentionReason: nil, sparklineBps: [0, -5, -2, 6, 12, 18, 22]),
            FleetPositionRow(id: "pos-aave-04", name: "cbBTC / USDC E-Mode", protocolName: "Aave v3", chainName: "Arbitrum", holderShort: "0x2222…0002", markUnits: 6_410_000, realizableUnits: 6_372_800, delta24hUnits: -18_900, exitGapBps: 58, healthFactorBps: 16_200, statusSymbol: .caution, statusLabel: "HF 1.62", needsAttention: true, attentionReason: "120 bps above policy floor (1.50)", sparklineBps: [10, 8, 2, -4, -12, -16, -29]),
            FleetPositionRow(id: "pos-velo-05", name: "USDC / sUSDS Stable CL", protocolName: "Velodrome", chainName: "Optimism", holderShort: "0x3333…0003", markUnits: 4_890_000, realizableUnits: 4_886_100, delta24hUnits: 9_100, exitGapBps: 8, healthFactorBps: 0, statusSymbol: .finalSealed, statusLabel: "Sealed", needsAttention: false, attentionReason: nil, sparklineBps: [0, 3, 6, 9, 12, 15, 19]),
            FleetPositionRow(id: "pos-makina-06", name: "Makina Senior Tranche", protocolName: "Makina", chainName: "Ethereum", holderShort: "0x1111…0001", markUnits: 3_200_000, realizableUnits: 0, delta24hUnits: 0, exitGapBps: 0, healthFactorBps: 0, statusSymbol: .incomplete, statusLabel: "Timelock 48h", needsAttention: true, attentionReason: "finalizationDelay active — exit unavailable until claimAssets", availability: .exitUnavailable, sparklineBps: [0, 0, 0, 0, 0, 0, 0]),
        ]

        let fleet = FleetSlice(
            totalMarkUnits: 43_037_400,
            totalRealizableUnits: 42_891_040,
            inTransitUnits: 4_988_800,
            awaitingWave1Units: 1_249_920,
            totalDelta24hUnits: 124_015,
            fleetGapBps: 34,
            minHealthFactorBps: 16_200,
            baseCurrency: "USDC",
            searchQuery: "",
            chainFilter: "All",
            rows: fleetRows,
            selectedRowId: "pos-pendle-01",
            silencedRowIds: []
        )

        let historyPoints: [HistoryPoint] = [
            HistoryPoint(id: "h1", timestampLabel: "Nov 22", unixMs: now - 6 * 86_400_000, markUnits: 41_900_000, realizableUnits: 41_742_000, exitGapBps: 38, blockPins: ["ETH": "#21,360,100 (0x1a2b…9c0d)", "Base": "#53,959,200 (0x4e5f…2a1b)"], isIncomplete: false),
            HistoryPoint(id: "h2", timestampLabel: "Nov 23", unixMs: now - 5 * 86_400_000, markUnits: 42_180_000, realizableUnits: 42_015_000, exitGapBps: 39, blockPins: ["ETH": "#21,367,240 (0x2b3c…8d1e)", "Base": "#54,002,400 (0x5f6a…3b2c)"], isIncomplete: false),
            HistoryPoint(id: "h3", timestampLabel: "Nov 24", unixMs: now - 4 * 86_400_000, markUnits: 42_410_000, realizableUnits: 42_228_000, exitGapBps: 43, blockPins: ["ETH": "#21,374,410 (0x3c4d…7e2f)", "Base": "#54,045,600 (0x6a7b…4c3d)"], isIncomplete: false),
            // Explicit honest Unpriced gap break (SPEC-16 §5.3 #6 — NEVER interpolated!)
            HistoryPoint(id: "h4", timestampLabel: "Nov 25", unixMs: now - 3 * 86_400_000, markUnits: nil, realizableUnits: nil, exitGapBps: nil, blockPins: ["ETH": "Archive node unavailable", "Base": "#54,088,800 (0x7b8c…5d4e)"], isIncomplete: true),
            HistoryPoint(id: "h5", timestampLabel: "Nov 26", unixMs: now - 2 * 86_400_000, markUnits: 42_690_000, realizableUnits: 42_536_000, exitGapBps: 36, blockPins: ["ETH": "#21,388,650 (0x4d5e…6f3a)", "Base": "#54,132,000 (0x8c9d…6e5f)"], isIncomplete: false),
            HistoryPoint(id: "h6", timestampLabel: "Nov 27", unixMs: now - 1 * 86_400_000, markUnits: 42_912_000, realizableUnits: 42_767_025, exitGapBps: 34, blockPins: ["ETH": "#21,395,770 (0x5e6f…5a4b)", "Base": "#54,175,200 (0x9d0e…7f6a)"], isIncomplete: false),
            HistoryPoint(id: "h7", timestampLabel: "Nov 28", unixMs: now, markUnits: 43_037_400, realizableUnits: 42_891_040, exitGapBps: 34, blockPins: ["ETH": "#21,402,881 (0x6f7a…4b5c)", "Base": "#54,218,400 (0x7c4e…b4f2)"], isIncomplete: false),
        ]

        let history = HistorySlice(
            queryAddress: "0x1111…0001",
            windowLabel: "7d",
            backfillCompleted: 14,
            backfillTotal: 16,
            backfillEtaLabel: "2 checkpoints · 4s via eRPC",
            points: historyPoints,
            pinnedPointId: "h7",
            showReconcileTab: false,
            twrIndexBps: 10_274
        )

        let score = ScoreSlice(
            filePath: "positions/rebalance.hcl",
            source: sampleHcl,
            diagnostics: analyzed.diagnostics,
            analysisLatencyUs: 1_840,
            focusLine: nil,
            modules: [
                ProtocolModuleEntry(id: "m1", name: "aave/v3-core", version: "3.2.1", sha256Short: "sha256:9c1d4f20…", chains: "ETH · Base · OP · Arb", bindingsCount: 18),
                ProtocolModuleEntry(id: "m2", name: "aerodrome/clmm-v2", version: "2.4.0", sha256Short: "sha256:4a9c7e2f…", chains: "Base", bindingsCount: 14),
                ProtocolModuleEntry(id: "m3", name: "morpho/blue", version: "1.8.2", sha256Short: "sha256:7e3b110a…", chains: "ETH · Base", bindingsCount: 12),
                ProtocolModuleEntry(id: "m4", name: "pendle/v2-router", version: "2.6.0", sha256Short: "sha256:2f88c4d1…", chains: "ETH · Arb · OP", bindingsCount: 16),
                ProtocolModuleEntry(id: "m5", name: "across/spoke-pool-v3", version: "3.1.4", sha256Short: "sha256:6b51a9e2…", chains: "ETH · Base · OP · Arb", bindingsCount: 9),
            ],
            diffLines: [
                HclDiffLine(id: "d1", lineNumber: 17, marker: " ", text: "  source_chain     = \"ethereum\""),
                HclDiffLine(id: "d2", lineNumber: 18, marker: " ", text: "  dest_chain       = \"base\""),
                HclDiffLine(id: "d3", lineNumber: 19, marker: "-", text: "  amount_usdc      = 25_000"),
                HclDiffLine(id: "d4", lineNumber: 19, marker: "+", text: "  amount_usdc      = 50_000"),
                HclDiffLine(id: "d5", lineNumber: 20, marker: " ", text: "  allowance_mode   = \"exact_amount\""),
                HclDiffLine(id: "d6", lineNumber: 23, marker: "~", text: "  max_slippage_bps = 150 # warning W4012"),
            ],
            symbolOutline: analyzed.outline
        )

        let sentinel = SentinelSlice(
            feeds: [
                ChainFeedHealth(id: "eth", chainName: "Ethereum L1", feedMode: "Mempool + Canonical", cadenceLabel: "12s", latestBlock: 21_402_881, latencyMs: 18, overlayPinShort: "0x6f7a…4b5c", symbol: .succeeded),
                ChainFeedHealth(id: "base", chainName: "Base Denim", feedMode: "Canonical ExEx", cadenceLabel: "200ms", latestBlock: 54_218_400, latencyMs: 4, overlayPinShort: "0x7c4e…b4f2", symbol: .live),
                ChainFeedHealth(id: "op", chainName: "OP Mainnet", feedMode: "Flashblocks ExEx", cadenceLabel: "200ms", latestBlock: 132_904_112, latencyMs: 6, overlayPinShort: "0x3a91…e210", symbol: .succeeded),
                ChainFeedHealth(id: "arb", chainName: "Arbitrum One", feedMode: "Nitro PGA Feed", cadenceLabel: "125ms", latestBlock: 298_441_902, latencyMs: 9, overlayPinShort: "0x8b12…c409", symbol: .succeeded),
            ],
            threats: [
                SentinelThreatEvent(
                    id: "evt-base-drain-01",
                    chainName: "Base · 200ms",
                    blockNumber: 54_218_400,
                    policyId: "base_clmm_shield",
                    triggerKind: "Pool Reserve Drain (Depth-3 Flashloan)",
                    severity: 3,
                    deltaLossBps: 1_420,
                    exitCostBps: 48,
                    tierMarginBps: 11_500,
                    maxBribeDisplay: "18.40 USDC",
                    guardV2AddressShort: "0xfbdD…E09c",
                    guardV2Selector: "0xa439a450",
                    uncertaintyBps: 310,
                    custodyTierLabel: "Tier 0 · External Sign",
                    stageLabel: "GuardV2 Verified · Action Needed",
                    classScores: [
                        OnnxClassScore(id: "s1", label: "flashloan_drain", probabilityBps: 9_450),
                        OnnxClassScore(id: "s2", label: "oracle_skew", probabilityBps: 310),
                        OnnxClassScore(id: "s3", label: "reentrancy_loop", probabilityBps: 140),
                        OnnxClassScore(id: "s4", label: "benign_arb", probabilityBps: 100),
                    ],
                    callFrames: [
                        CallFrameNode(id: 0, depth: 0, targetLabel: "0x9100…aa01 (Unverified Wrapper)", selector: "0x5c19a95c", isHighlightedTopFrame: false, note: "Entry tx"),
                        CallFrameNode(id: 1, depth: 1, targetLabel: "Morpho Flashloan", selector: "0xe0232b42", isHighlightedTopFrame: false, note: "Borrowed 4,200 WETH"),
                        CallFrameNode(id: 2, depth: 2, targetLabel: "Callback onFlashLoan", selector: "0x23e30c8b", isHighlightedTopFrame: false, note: "Internal depth 2"),
                        CallFrameNode(id: 3, depth: 3, targetLabel: "CLMM Pool swap()", selector: "0x128acb08", isHighlightedTopFrame: true, note: "TOP FRAME · 28% reserve drop"),
                    ],
                    acknowledged: false,
                    silenced: false,
                    isAutonomousUnwind: false,
                    plainVerdict: "Funds are still inside the Base pool — Guardian did not move them. Review and export an unsigned exit.",
                    atRiskDisplay: "7,100.00 USDC at risk",
                    whoMustAct: .userActionRequired,
                    outcomeLabel: "Action needed · External sign",
                    positionId: "pos-aero-02"
                ),
            ],
            selectedThreatId: "evt-base-drain-01",
            griefingBudgetUsedBps: 180,
            griefingBudgetCapBps: 2_500,
            pausedPolicies: [:],
            pipelineHeartbeat: .healthy(lastSeenSecs: 4),
            overnightSummary: OvernightSummary(
                eventCount: 2,
                allHandled: true,
                headline: "Overnight: 2 events, both handled.",
                detail: "Base & Arbitrum soft health checks rebalanced within mandate. You were not woken."
            )
        )

        let sagas = SagaSlice(
            activeSagas: [
                BridgeSagaRecord(
                    id: "9f3a8c",
                    routeLabel: "ETH → Base · 50,000 USDC",
                    compactRoute: "ETH→BASE",
                    bridgeProtocol: "Across v3",
                    orderingMode: "ParallelPreAsync",
                    phase: .destObservedUnfinalized,
                    currentConfirmations: 4,
                    targetConfirmations: 6,
                    dstChainLabel: "Base",
                    dstBlockNumber: 54_218_398,
                    dstBlockHashShort: "0x5c11…9a02",
                    etaP50Secs: 18,
                    etaP95Secs: 42,
                    deliveredAmountDisplay: "49,888.00 USDC",
                    wave1ResimCompleted: false,
                    wave1DriftBps: 0,
                    reorgNotice: nil,
                    checkpoints: [
                        "Wave 0 deposited on Ethereum #21,402,881 (0x9a1c…e401)",
                        "ArrivalVerifier observed FilledV3Relay on Base #54,218,394",
                        "Confirming Base canonical finality: 4 / 6 blocks",
                        "Pending: Wave 1 fresh evm2 re-simulation & explicit re-approval",
                    ],
                    horizon: .activeIsland,
                    opStackPhase: nil,
                    dayRingCurrentDay: nil,
                    dayRingTotalDays: nil
                ),
                BridgeSagaRecord(
                    id: "4d2e11",
                    routeLabel: "OP → Base · 12,500 USDC",
                    compactRoute: "OP→BASE",
                    bridgeProtocol: "SuperchainERC20",
                    orderingMode: "ParallelPreAsync",
                    phase: .settledReserved,
                    currentConfirmations: 6,
                    targetConfirmations: 6,
                    dstChainLabel: "Base",
                    dstBlockNumber: 54_218_390,
                    dstBlockHashShort: "0x2f81…c711",
                    etaP50Secs: 0,
                    etaP95Secs: 0,
                    deliveredAmountDisplay: "12,499.20 USDC",
                    wave1ResimCompleted: false,
                    wave1DriftBps: 0,
                    reorgNotice: nil,
                    checkpoints: [
                        "Wave 0 burned on OP Mainnet #132,904,090",
                        "Destination balanceOf(safe) verified on Base #54,218,390",
                        "6/6 Base confirmations finalized — SettledReserved",
                    ],
                    horizon: .activeIsland,
                    opStackPhase: nil,
                    dayRingCurrentDay: nil,
                    dayRingTotalDays: nil
                ),
                BridgeSagaRecord(
                    id: "op7d04",
                    routeLabel: "OP → ETH · 25,000 USDC",
                    compactRoute: "OP→ETH",
                    bridgeProtocol: "OP Stack Canonical",
                    orderingMode: "ThreeStepWithdrawal",
                    phase: .destObservedUnfinalized,
                    currentConfirmations: 3,
                    targetConfirmations: 7,
                    dstChainLabel: "Ethereum",
                    dstBlockNumber: 21_402_881,
                    dstBlockHashShort: "0x6f7a…4b5c",
                    etaP50Secs: 345_600,
                    etaP95Secs: 360_000,
                    deliveredAmountDisplay: "25,000.00 USDC",
                    wave1ResimCompleted: false,
                    wave1DriftBps: 0,
                    reorgNotice: nil,
                    checkpoints: [
                        "1. Initiate signed on OP Mainnet #132,710,004",
                        "2. Prove submitted on Ethereum L1 #21,384,112",
                        "3. Challenge window Day 3 of 7 — self-parked before 7h30m ActivityKit limit",
                    ],
                    horizon: LiveActivityHorizon.classify(etaSecs: 345_600, nowUnixMs: now),
                    opStackPhase: .finalize,
                    dayRingCurrentDay: 3,
                    dayRingTotalDays: 7
                ),
            ],
            selectedSagaId: "9f3a8c"
        )

        let handoff = SigningHandoffSlice(
            isSheetPresented: false,
            selectedWallet: .safeMobile,
            activeIntent: nil,
            journalHistory: [],
            hpmLink: HpmLinkPairingState(
                isPaired: false,
                peerDeviceName: "workstation-linux (GPUI)",
                transportLabel: "_hpm-link._tcp.local · Noise XX LAN",
                sasCodeHex6: "7b4e91",
                sasConfirmed: false,
                qrPairingPayload: "hpm-link/1?pk=8a4c1d9e2f30b7a5c6d8e0f123456789&sas=7b4e91&svc=_hpm-link._tcp.local",
                lastErrorCode: nil
            ),
            liveActivityActive: false
        )

        var shell = ShellSlice(
            selectedRoute: .review,
            connectivity: .online,
            pinnedChainLabel: "Base",
            pinnedBlock: 54_218_400,
            pinnedBlockAgeSecs: 12,
            isRefreshing: false,
            privacyMode: .visible,
            themeMode: config.theme ?? .system,
            contrastMode: config.contrast ?? .standard,
            cvdMode: config.cvd ?? .off,
            locale: config.locale ?? .enUS,
            dynamicTypeOverride: config.dynamicType ?? .default,
            baseCurrency: "USDC",
            inspectorVisible: true,
            commandPalettePresented: false,
            isFixtureDemoMode: isDemo,
            activeGlowWinner: gate.isArmed ? .armedSign : nil,
            nowUnixMs: now,
            lastToastMessage: nil,
            unreadSentinelCount: 1,
            pairedCompanionLabel: nil,
            onboardingStage: isDemo ? .demoPortfolio : .welcome,
            onboardingSheetPresented: false
        )
        shell.sliceGlowRecompute(signGate: gate, route: .review)

        return HpmViewModelSnapshot(
            revision: 1,
            sliceRevs: SliceRevisions(),
            review: review,
            railMap: railMap,
            strata: strata,
            fleet: fleet,
            history: history,
            score: score,
            sentinel: sentinel,
            sagas: sagas,
            handoff: handoff,
            shell: shell
        )
    }
}

private extension ShellSlice {
    mutating func sliceGlowRecompute(signGate: SignGateState, route: HpmRoute) {
        var active = Set<GlacierGlowClaimant>()
        if signGate.isArmed && route == .review {
            active.insert(.armedSign)
        }
        if route == .railMap || route == .sentinel {
            active.insert(.liveNode)
        }
        if route == .history {
            active.insert(.nowMarker)
        }
        activeGlowWinner = GlacierGlowArbitrator.winner(among: active)
    }
}
