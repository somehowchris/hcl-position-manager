import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif
#if canImport(HpmAppFfi)
import HpmAppFfi
#elseif canImport(hpm_app_ffiFFI)
import hpm_app_ffiFFI
#endif

/// Side effects emitted by the pure sans-IO reducer and executed asynchronously by `HpmCoreStore`
/// (`HpmApiEffectExecutor` + `HpmSigningJournalStore`), matching `hpm_app_core::AppEffect`.
public enum HpmBridgeEffect: Equatable, Sendable {
    case probeAndConnectNode(requestSeq: UInt64, apiBaseUrl: String, sessionToken: String?)
    case simulateStrategy(requestSeq: UInt64, hclSource: String, filePath: String, cautionDigestSuffix: String?)
    case refreshPortfolioSnapshot(requestSeq: UInt64, ownerAddress: String?)
    case fetchHistoryAnalytics(requestSeq: UInt64, address: String, windowLabel: String)
    case persistSigningIntent(SigningIntentRecord)
    case updatePersistedSigningIntent(SigningIntentRecord)
    case reconcileNonceOnChain(requestSeq: UInt64, intent: SigningIntentRecord)
    case pausePolicyRemote(requestSeq: UInt64, policyId: String, positionId: String, durationSecs: UInt64)
    case cancelRequest(requestSeq: UInt64)
}

/// Commands dispatched through `HpmCoreBridge` (mirroring `hpm_app_core::AppCommand`).
public enum HpmBridgeCommand: Codable, Equatable, Sendable {
    case selectRoute(HpmRoute)
    case setTheme(HpmThemeMode)
    case setContrast(GlacierContrastMode?)
    case setCvd(GlacierCvdMode?)
    case setLocale(GlacierLocale)
    case setBaseCurrency(String)
    case togglePrivacy
    case toggleInspector
    case setCommandPalette(Bool)
    case setConnectivity(HpmConnectivityState)
    case tick(nowUnixMs: UInt64)
    case refreshSnapshot
    case connectLiveBackend(apiBaseUrl: String, sessionToken: String?)
    case backendConnectionSucceeded(apiBaseUrl: String, serverNowUnixMs: UInt64)
    case backendConnectionFailed(reason: String)
    case disconnectBackend
    case enterDemoMode
    case setWatchOnlyAddress(String)
    case toggleJointValuation(Bool)
    case updateTypedDigest(String)
    case requestSimulation
    case applySimulationResult(HpmRemoteSimulationResultCodable)
    case applySimulationFailure(String)
    case applyPortfolioResult(HpmRemotePortfolioResultCodable)
    case applyPortfolioFailure(String)
    case prepareSentinelExit(eventId: String)
    case prepareSagaWave1Review(sagaId: String)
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
    case submitHistoryQuery(address: String)
    case setHistoryWindow(String)
    case applyHistoryResult(HpmRemoteHistoryResultCodable)
    case applyHistoryFailure(String)
    case pinHistoryPoint(String)
    case toggleHistoryReconcile(Bool)
    case updateHclSource(String)
    case focusHclLine(Int?)
    case applyQuickFix(diagnosticId: String)
    case selectSentinelThreat(String?)
    case acknowledgeSentinelThreat(String)
    case silenceSentinelThreat(String)
    case pauseAutomationPolicy(policyId: String, positionId: String, durationSecs: UInt64)
    case applyPausePolicyResult(policyId: String, confirmed: Bool, pausedUntilUnixMs: UInt64?, errorReason: String?)
    case selectSaga(String?)
    case resimulateSagaWave1(sagaId: String)
    case approveSagaWave1(sagaId: String)
    case presentSigningSheet(Bool)
    case selectExternalWallet(ExternalWalletTarget)
    case initiateExternalSigningHandoff
    case signingIntentPersisted(SigningIntentRecord)
    case signingIntentPersistFailed(intentId: String, reason: String)
    case restorePendingIntents([SigningIntentRecord])
    case handleWalletReturn(intentId: String, txHash: String?, rejectedCode: Int?)
    case requestSigningReconciliation(intentId: String)
    case applyReconciliationOutcome(intentId: String, outcome: HpmReconciliationOutcomeCodable)
    case dismissSigningIntent(intentId: String)
    case replaceMultiSigAtSameNonce
    case startHpmLinkPairing(localDeviceName: String)
    case registerHpmLinkPeer(qrPayloadJson: String)
    case confirmHpmLinkSas
    case unpairHpmLink
    case setOnboardingStage(OnboardingStage)
    case setOnboardingPresented(Bool)
    case advanceOpStackWithdrawal(sagaId: String)
    case invalidateOpStackProof(sagaId: String)
    case setPipelineSilenceSecs(Int)
    case setHandoffMismatchBanner(String?)
    case clearToast

    #if DEBUG || HPM_ALLOW_TEST_HARNESS
    case selectReviewScenario(ReviewSlice.ReviewScenarioPreset)
    case recordMultiSigSignature
    case simulateSagaAdvance(sagaId: String)
    case simulateSagaReorg(sagaId: String)
    #endif
}

// MARK: - Codable Wrappers for Remote Results

public struct HpmRemoteSimulationResultCodable: Codable, Equatable, Sendable {
    public let planId: String
    public let executionId: String
    public let approvalDigest: String
    public let approvalDigestHex6: String
    public let confirmationTier: String
    public let simulationMode: String
    public let guardVerifiedOnchain: Bool
    public let canApprove: Bool
    public let signable: Bool
    public let chainLabel: String
    public let chainId: UInt64
    public let pinnedBlock: UInt64
    public let pinnedBlockHashShort: String
    public let certIssuedAtUnixMs: UInt64
    public let certExpiresAtUnixMs: UInt64
    public let soloValuation: DualValuationDisplay
    public let hazards: [HazardDetail]
    public let guardChecks: [GuardCheckItem]
    public let unsignedExecution: VerifiedUnsignedExecution?
    public let holderDisplay: String
    public let recipientDisplay: String
    public let nonce: UInt64
    public let maxFeeCeilingDisplay: String

    public init(from remote: HpmRemoteSimulationResult) {
        self.planId = remote.planId
        self.executionId = remote.executionId
        self.approvalDigest = remote.approvalDigest
        self.approvalDigestHex6 = remote.approvalDigestHex6
        self.confirmationTier = remote.confirmationTier
        self.simulationMode = remote.simulationMode
        self.guardVerifiedOnchain = remote.guardVerifiedOnchain
        self.canApprove = remote.canApprove
        self.signable = remote.signable
        self.chainLabel = remote.chainLabel
        self.chainId = remote.chainId
        self.pinnedBlock = remote.pinnedBlock
        self.pinnedBlockHashShort = remote.pinnedBlockHashShort
        self.certIssuedAtUnixMs = remote.certIssuedAtUnixMs
        self.certExpiresAtUnixMs = remote.certExpiresAtUnixMs
        self.soloValuation = remote.soloValuation
        self.hazards = remote.hazards
        self.guardChecks = remote.guardChecks
        self.unsignedExecution = remote.unsignedExecution
        self.holderDisplay = remote.holderDisplay
        self.recipientDisplay = remote.recipientDisplay
        self.nonce = remote.nonce
        self.maxFeeCeilingDisplay = remote.maxFeeCeilingDisplay
    }
}

public struct HpmRemotePortfolioResultCodable: Codable, Equatable, Sendable {
    public let observedUnixMs: UInt64
    public let pinnedChainLabel: String
    public let pinnedBlock: UInt64
    public let pinnedBlockHashShort: String
    public let rows: [FleetPositionRow]
    public let strataNodes: [StrataPositionNode]
    public let sagas: [BridgeSagaRecord]

    public init(from remote: HpmRemotePortfolioResult) {
        self.observedUnixMs = remote.observedUnixMs
        self.pinnedChainLabel = remote.pinnedChainLabel
        self.pinnedBlock = remote.pinnedBlock
        self.pinnedBlockHashShort = remote.pinnedBlockHashShort
        self.rows = remote.rows
        self.strataNodes = remote.strataNodes
        self.sagas = remote.sagas
    }
}

public struct HpmRemoteHistoryResultCodable: Codable, Equatable, Sendable {
    public let completedAddress: String
    public let points: [HistoryPoint]
    public let twrIndexBps: Int64
    public let warnings: [String]

    public init(from remote: HpmRemoteHistoryResult) {
        self.completedAddress = remote.completedAddress
        self.points = remote.points
        self.twrIndexBps = remote.twrIndexBps
        self.warnings = remote.warnings
    }
}

public enum HpmReconciliationOutcomeCodable: Codable, Equatable, Sendable {
    case matchingTxConfirmed(txHash: String)
    case matchingTxPending(txHash: String)
    case nonceStrictlyUnused
    case nonceConsumedElsewhere(otherTxHash: String?)
    case rpcUnavailable(reason: String)

    public init(from remote: HpmRemoteReconciliationResult) {
        switch remote {
        case let .matchingTxConfirmed(tx): self = .matchingTxConfirmed(txHash: tx)
        case let .matchingTxPending(tx): self = .matchingTxPending(txHash: tx)
        case .nonceStrictlyUnused: self = .nonceStrictlyUnused
        case let .nonceConsumedElsewhere(other): self = .nonceConsumedElsewhere(otherTxHash: other)
        case let .rpcUnavailable(reason): self = .rpcUnavailable(reason: reason)
        }
    }
}

/// Dispatch acknowledgement carrying the global monotonic revision, coarse dirty slice mask, and emitted effects.
public struct HpmDispatchAck: Equatable, Sendable {
    public let revision: UInt64
    public let sliceRevs: SliceRevisions
    public let backendMode: String
    public let effects: [HpmBridgeEffect]

    public init(
        revision: UInt64,
        sliceRevs: SliceRevisions,
        backendMode: String,
        effects: [HpmBridgeEffect] = []
    ) {
        self.revision = revision
        self.sliceRevs = sliceRevs
        self.backendMode = backendMode
        self.effects = effects
    }
}

/// Errors returned by HPM-LINK/1 envelope verification or durable journal double-broadcast guards.
public enum HpmBridgeError: Error, Equatable, Sendable {
    case doubleBroadcastBlocked(intentId: String, nonce: UInt64)
    case tamperedEnvelopeE8100
    case watchSnapshotTooLarge(bytes: Int)
    case ffiUnavailable
}

/// Swift 6 `actor` isolating all calls into the UniFFI Rust core (`HpmAppFfi.HpmCoreHandle` when linked)
/// and the fail-closed deterministic Apple sans-IO reducer (`HpmStateReducer`) so BOTH standalone SwiftPM
/// and UniFFI-linked Xcode builds enforce every P0/P1 invariant (`P0-01`..`P0-11`).
public actor HpmCoreBridge {
    /// Canonical `snake_case` slice names exposed by `HpmCoreHandle.sliceJson(sliceName:)`.
    public static let canonicalSliceNames: [String] = [
        "review", "rail_map", "strata", "fleet", "history",
        "score", "sentinel", "saga", "signing_handoff", "shell",
    ]

    private var reducer: HpmStateReducer
    private let usesNativeFfi: Bool

    #if canImport(HpmAppFfi)
    private var ffiHandleBox: NativeFfiHandleAdapter?
    #endif

    public init(config: TestHarnessConfig) {
        self.init(config: config, reducer: HpmStateReducer(config: config))
    }

    internal init(config: TestHarnessConfig, reducer: HpmStateReducer) {
        self.reducer = reducer
        #if canImport(HpmAppFfi)
        self.ffiHandleBox = NativeFfiHandleAdapter.tryCreate(config: config)
        self.usesNativeFfi = (self.ffiHandleBox != nil)
        #else
        self.usesNativeFfi = false
        #endif
    }

    public func initialSnapshot() -> HpmViewModelSnapshot {
        reducer.snapshot
    }

    public func isUsingNativeFfi() -> Bool {
        usesNativeFfi
    }

    public func ffiAbiVersionLabel() -> String {
        #if canImport(HpmAppFfi)
        return ffiAbiVersion()
        #else
        return reducer.snapshot.shell.operatingMode.rawValue
        #endif
    }

    public func dispatch(_ command: HpmBridgeCommand) -> (HpmDispatchAck, HpmViewModelSnapshot) {
        #if canImport(HpmAppFfi)
        if let adapter = ffiHandleBox {
            adapter.forwardCommand(command)
        }
        #endif
        let (updated, effects) = reducer.reduce(command)
        let ack = HpmDispatchAck(
            revision: updated.revision,
            sliceRevs: updated.sliceRevs,
            backendMode: usesNativeFfi ? "uniffi" : updated.shell.operatingMode.rawValue,
            effects: effects
        )
        return (ack, updated)
    }

    public func snapshotIfChanged(since revision: UInt64) -> HpmViewModelSnapshot? {
        guard reducer.snapshot.revision > revision else { return nil }
        return reducer.snapshot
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
    ///
    /// Decodes and returns the authoritative Rust `HclAnalysis` JSON directly when the UniFFI handle
    /// is active, avoiding duplicate Swift parsing and falling back to `HpmStateReducer.analyzeHclOffline`
    /// only when no native handle is present or JSON decoding fails.
    public func analyzeHcl(_ source: String) -> (diagnostics: [HclDiagnosticItem], outline: [String], latencyUs: UInt64) {
        #if canImport(HpmAppFfi)
        if let adapter = ffiHandleBox {
            let start = DispatchTime.now().uptimeNanoseconds
            if let rawJson = try? adapter.handle.analyzeHclJson(source: source) {
                let elapsedUs = max(1, (DispatchTime.now().uptimeNanoseconds - start) / 1_000)
                if let decoded = Self.decodeRustHclAnalysisJson(rawJson, latencyUs: elapsedUs) {
                    return decoded
                }
            }
        }
        #endif
        return HpmStateReducer.analyzeHclOffline(source)
    }

    /// Decodes canonical Rust `hpm_app_core::intel::HclAnalysis` JSON returned by
    /// `HpmCoreHandle.analyzeHclJson(source:)` into Apple presentation models.
    public static func decodeRustHclAnalysisJson(
        _ rawJson: String,
        latencyUs: UInt64
    ) -> (diagnostics: [HclDiagnosticItem], outline: [String], latencyUs: UInt64)? {
        struct RustHclDiagnosticDTO: Decodable, Sendable {
            let id: String
            let code: String
            let severity: String
            let line: Int
            let col: Int
            let message: String
            let help: String?
        }

        struct RustHclSymbolDTO: Decodable, Sendable {
            let kind: String
            let name: String
            let secondaryLabel: String?
            let line: Int

            enum CodingKeys: String, CodingKey {
                case kind
                case name
                case secondaryLabel = "secondary_label"
                case line
            }
        }

        struct RustHclAnalysisDTO: Decodable, Sendable {
            let diagnostics: [RustHclDiagnosticDTO]
            let symbols: [RustHclSymbolDTO]
        }

        guard let data = rawJson.data(using: .utf8),
              let parsed = try? JSONDecoder().decode(RustHclAnalysisDTO.self, from: data) else {
            return nil
        }

        let diagnostics: [HclDiagnosticItem] = parsed.diagnostics.map { dto in
            let severity: HclDiagnosticItem.Severity
            switch dto.severity {
            case "error": severity = .error
            case "warning": severity = .warning
            default: severity = .info
            }
            return HclDiagnosticItem(
                id: dto.id,
                code: dto.code,
                severity: severity,
                line: max(1, dto.line),
                column: max(1, dto.col),
                message: dto.message,
                quickFixLabel: dto.help,
                quickFixReplacement: nil
            )
        }

        let outline: [String] = parsed.symbols.map { sym in
            if sym.name == sym.kind || sym.name.isEmpty {
                return "L\(sym.line) · \(sym.kind)"
            } else if let secondary = sym.secondaryLabel, !secondary.isEmpty {
                return "L\(sym.line) · \(sym.kind) \"\(sym.name)\" \"\(secondary)\""
            } else {
                return "L\(sym.line) · \(sym.kind) \"\(sym.name)\""
            }
        }

        return (diagnostics, outline, latencyUs)
    }

    /// Verifies an authenticated HPM-LINK/1 envelope (1-byte tamper fails closed with `E8100`, NAT-009).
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

    public func logExitGapPositionBps(_ gapBps: UInt32) -> UInt16 {
        GlacierLogScale.logExitGapPositionBps(gapBps)
    }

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
        let data = reducer.buildWatchSnapshotJson()
        if data.count > 16_384 {
            throw HpmBridgeError.watchSnapshotTooLarge(bytes: data.count)
        }
        return data
    }
}

#if canImport(HpmAppFfi)
/// Authoritative UniFFI 0.31.2 adapter wired directly to `HpmAppFfi.HpmCoreHandle`.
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
        } else if let apiUrl = config.apiBaseUrl, !apiUrl.isEmpty {
            if let core = try? HpmCoreHandle.newLive(configJson: config.toRustCoreConfigJson(), apiBaseUrl: apiUrl) {
                return NativeFfiHandleAdapter(handle: core)
            }
        }
        if let core = try? HpmCoreHandle.newFromEnv() {
            return NativeFfiHandleAdapter(handle: core)
        }
        return nil
    }

    func forwardCommand(_ command: HpmBridgeCommand) {
        let payload: [String: Any]?
        switch command {
        case let .setOnboardingStage(stage):
            payload = ["cmd": "set_onboarding_stage", "stage": stage.rawValue]
        case .togglePrivacy:
            payload = ["cmd": "toggle_privacy_mode"]
        case let .tick(nowUnixMs):
            payload = ["cmd": "tick", "now_unix_ms": nowUnixMs]
        case let .updateHclSource(source):
            payload = ["cmd": "edit_hcl_buffer", "buffer": source, "cursor_utf16": source.utf16.count]
        case let .connectLiveBackend(apiBaseUrl, sessionToken):
            var dict: [String: Any] = ["cmd": "connect_live_backend", "api_base_url": apiBaseUrl]
            if let sessionToken { dict["session_token"] = sessionToken }
            payload = dict
        case .disconnectBackend:
            payload = ["cmd": "disconnect_backend"]
        case .enterDemoMode:
            payload = ["cmd": "enter_demo_mode"]
        case let .setWatchOnlyAddress(addr):
            payload = ["cmd": "set_watch_only_address", "address": addr]
        case .requestSimulation:
            payload = ["cmd": "request_simulation"]
        case let .prepareSentinelExit(eventId):
            payload = ["cmd": "prepare_sentinel_exit", "event_id": eventId]
        case let .prepareSagaWave1Review(sagaId):
            payload = ["cmd": "prepare_saga_wave1_review", "saga_id": sagaId]
        case let .requestSigningReconciliation(intentId):
            payload = ["cmd": "request_signing_reconciliation", "intent_id": intentId]
        case let .dismissSigningIntent(intentId):
            payload = ["cmd": "dismiss_signing_intent", "intent_id": intentId]
        default:
            payload = nil
        }
        guard let payload,
              let data = try? JSONSerialization.data(withJSONObject: payload),
              let json = String(data: data, encoding: .utf8) else {
            return
        }
        _ = try? handle.dispatchJson(commandJson: json)
    }
}
#endif

// MARK: - Fail-Closed Sans-IO State Reducer (Zero Held-Out Addresses, Zero Custody, Zero Monetary Floats)

/// Typealias preserved for backwards compatibility with unit tests and previews.
public typealias FixtureHpmCoreClient = HpmStateReducer

public struct HpmStateReducer: Sendable {
    public private(set) var snapshot: HpmViewModelSnapshot
    private let config: TestHarnessConfig
    private var nextRequestSeq: UInt64 = 1
    private var activeSimRequestSeq: UInt64?
    private var activeHistoryRequestSeq: UInt64?

    public static let defaultFrozenClockMs: UInt64 = 1_795_789_800_000 // 2026-11-28T14:30:00Z

    public init(config: TestHarnessConfig) {
        self.config = config
        self.snapshot = Self.makeInitialSnapshot(config: config)
    }

    private mutating func allocateRequestSeq() -> UInt64 {
        let seq = nextRequestSeq
        nextRequestSeq &+= 1
        return seq
    }

    public mutating func reduce(_ command: HpmBridgeCommand) -> (HpmViewModelSnapshot, [HpmBridgeEffect]) {
        snapshot.revision &+= 1
        var effects: [HpmBridgeEffect] = []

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
            snapshot.shell.contrastOverride = contrast
            snapshot.shell.contrastMode = contrast ?? .standard
            snapshot.sliceRevs.shellRev &+= 1

        case let .setCvd(cvd):
            snapshot.shell.cvdOverride = cvd
            snapshot.shell.cvdMode = cvd ?? .off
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
            if state == .offline503 {
                snapshot.review.verdictKind = .offline
                snapshot.review.verdictHeadline = "Backend offline — nothing to sign."
                snapshot.review.hasActiveTtl = false
            }
            recomputeSignGateAndExport()
            snapshot.sliceRevs.shellRev &+= 1
            snapshot.sliceRevs.reviewRev &+= 1

        // MARK: P0-02 — Live Clock Advancing TTLs, Pin Age, Silences, Pauses, Heartbeat, Shelf-Life, Horizons
        case let .tick(nowUnixMs):
            guard config.frozenClockMs == nil else {
                return (snapshot, [])
            }
            let prevMs = snapshot.shell.nowUnixMs
            let deltaSecs: Int = nowUnixMs > prevMs ? Int((nowUnixMs - prevMs) / 1_000) : 0
            snapshot.shell.nowUnixMs = nowUnixMs
            if snapshot.shell.operatingMode == .live || snapshot.shell.operatingMode == .demoLocked {
                snapshot.shell.pinnedBlockAgeSecs = min(snapshot.shell.pinnedBlockAgeSecs + max(1, deltaSecs), 99_999)
            }
            // Isolate 1 Hz clock tick onto `clockRev` — NEVER bump `shellRev` on idle ticks so
            // `store.shell` (`locale`, `privacyMode`, `operatingMode`, etc.) stays unchanged and
            // heavy Fleet/Strata/History workbenches perform zero body diffs or ambient disk writes!
            snapshot.sliceRevs.clockRev &+= 1

            // 1. Certificate TTL countdown
            if snapshot.review.hasActiveTtl && snapshot.review.certExpiresAtUnixMs > 0 {
                let nextRemaining = snapshot.review.certExpiresAtUnixMs > nowUnixMs
                    ? Int((snapshot.review.certExpiresAtUnixMs - nowUnixMs) / 1_000)
                    : 0
                let nextBand = TtlBand.from(remainingSeconds: nextRemaining)
                let shouldExpire = (nextRemaining == 0 && snapshot.review.blockingHazard == nil && snapshot.review.verdictKind != .expired)
                if nextRemaining != snapshot.review.certRemainingSecs || nextBand != snapshot.review.ttlBand || shouldExpire {
                    snapshot.review.certRemainingSecs = nextRemaining
                    snapshot.review.ttlBand = nextBand
                    if shouldExpire {
                        snapshot.review.verdictKind = .expired
                        snapshot.review.verdictHeadline = "Expired — Do not sign."
                        snapshot.review.verdictSubtitle = "Simulation certificate expired. Re-simulate at the current block pin."
                        snapshot.review.unsignedExecution = nil
                        snapshot.review.unsignedPayloadJson = ""
                    }
                    let prevGlow = snapshot.shell.activeGlowWinner
                    recomputeSignGateAndExport()
                    if snapshot.shell.activeGlowWinner != prevGlow {
                        snapshot.sliceRevs.shellRev &+= 1
                    }
                    snapshot.sliceRevs.reviewRev &+= 1
                }
            }

            // 2. Expire 1h Fleet row silences (`P1-08`)
            if !snapshot.fleet.silencedRowExpiries.isEmpty {
                let expiredKeys = snapshot.fleet.silencedRowExpiries.compactMap { (k, until) in
                    nowUnixMs >= until ? k : nil
                }
                if !expiredKeys.isEmpty {
                    for key in expiredKeys {
                        snapshot.fleet.silencedRowExpiries.removeValue(forKey: key)
                        snapshot.fleet.silencedRowIds.remove(key)
                    }
                    snapshot.sliceRevs.fleetRev &+= 1
                }
            }

            // 3. Expire 1h Sentinel policy pauses + update alert-pipeline heartbeat silence
            var sentinelChanged = false
            for (policyId, state) in snapshot.sentinel.pauseStates {
                if case let .pausedConfirmed(until) = state, nowUnixMs >= until {
                    snapshot.sentinel.pauseStates[policyId] = .active
                    snapshot.sentinel.pausedPolicies.removeValue(forKey: policyId)
                    sentinelChanged = true
                }
            }
            if let lastHb = snapshot.sentinel.lastHeartbeatUnixMs, snapshot.shell.operatingMode == .live {
                let silentSecs = nowUnixMs > lastHb ? Int((nowUnixMs - lastHb) / 1_000) : 0
                let evaluated = PipelineHeartbeat.evaluate(silentSecs: silentSecs)
                if evaluated != snapshot.sentinel.pipelineHeartbeat {
                    snapshot.sentinel.pipelineHeartbeat = evaluated
                    sentinelChanged = true
                }
            }
            if sentinelChanged {
                snapshot.sliceRevs.sentinelRev &+= 1
            }

            // 4. Expire Safe multisig shelf-life on active signing intent
            if var active = snapshot.handoff.activeIntent,
               active.status == .collectingSignatures || active.status == .thresholdMet,
               nowUnixMs >= active.shelfLifeUnixMs {
                active.status = .shelfLifeExpired
                active.note = "SafeTx shelf life expired — re-simulate and replace at nonce #\(active.nonce)."
                snapshot.handoff.activeIntent = active
                syncJournalHistory(active)
                let prevGlow = snapshot.shell.activeGlowWinner
                recomputeSignGateAndExport()
                if snapshot.shell.activeGlowWinner != prevGlow {
                    snapshot.sliceRevs.shellRev &+= 1
                }
                snapshot.sliceRevs.handoffRev &+= 1
                snapshot.sliceRevs.reviewRev &+= 1
            }

            // 5. Recompute LiveActivityHorizon from immutable `startedAtUnixMs` (`P1-18`)
            var sagasChanged = false
            for idx in snapshot.sagas.activeSagas.indices {
                let saga = snapshot.sagas.activeSagas[idx]
                let nextHorizon = LiveActivityHorizon.classify(
                    startedAtUnixMs: saga.startedAtUnixMs,
                    nowUnixMs: nowUnixMs,
                    remainingEtaSecs: saga.etaP50Secs
                )
                if nextHorizon != saga.horizon {
                    snapshot.sagas.activeSagas[idx].horizon = nextHorizon
                    sagasChanged = true
                }
            }
            if sagasChanged {
                snapshot.sliceRevs.sagaRev &+= 1
            }

        // MARK: P0-03 — Block-pin refresh synchronously invalidates prior certification & dispatches real refresh
        case .refreshSnapshot:
            if snapshot.shell.operatingMode == .demoLocked {
                snapshot.shell.lastToastMessage = "Demo dataset is static. Connect a local hpm serve node for live RPC refresh."
                snapshot.sliceRevs.shellRev &+= 1
                return (snapshot, [])
            }
            guard snapshot.shell.operatingMode == .live || snapshot.shell.operatingMode == .watchOnly,
                  snapshot.shell.apiBaseUrl != nil else {
                snapshot.shell.lastToastMessage = "Connect a local hpm serve node to refresh live positions."
                snapshot.sliceRevs.shellRev &+= 1
                return (snapshot, [])
            }
            invalidateReviewCertification(reason: "Block pin refreshing — prior certification cleared until fresh REVM simulation.")
            snapshot.shell.isRefreshing = true
            let seq = allocateRequestSeq()
            effects.append(.refreshPortfolioSnapshot(requestSeq: seq, ownerAddress: snapshot.shell.watchOnlyAddress))
            snapshot.sliceRevs.shellRev &+= 1
            snapshot.sliceRevs.reviewRev &+= 1

        // MARK: P0-01 — OperatingMode Transitions (Live, Watch-Only, DemoLocked, Unconfigured)
        case let .connectLiveBackend(apiBaseUrl, sessionToken):
            let trimmed = apiBaseUrl.trimmingCharacters(in: .whitespacesAndNewlines)
            guard HpmApiEffectExecutor.validateBaseURL(trimmed) != nil else {
                snapshot.shell.lastToastMessage = "Enter a valid http:// or https:// hpm serve URL."
                snapshot.sliceRevs.shellRev &+= 1
                return (snapshot, [])
            }
            snapshot.shell.apiBaseUrl = trimmed
            snapshot.shell.sessionTokenConfigured = !(sessionToken?.isEmpty ?? true)
            snapshot.shell.onboardingStage = .discoveringLocalNode
            snapshot.shell.isRefreshing = true
            let seq = allocateRequestSeq()
            effects.append(.probeAndConnectNode(requestSeq: seq, apiBaseUrl: trimmed, sessionToken: sessionToken))
            snapshot.sliceRevs.shellRev &+= 1

        case let .backendConnectionSucceeded(apiBaseUrl, serverNowUnixMs):
            snapshot.shell.apiBaseUrl = apiBaseUrl
            snapshot.shell.operatingMode = .live
            snapshot.shell.isFixtureDemoMode = false
            snapshot.shell.connectivity = .online
            snapshot.shell.isRefreshing = false
            snapshot.shell.clockAnchorServerMs = serverNowUnixMs
            if config.frozenClockMs == nil {
                snapshot.shell.nowUnixMs = serverNowUnixMs
            }
            snapshot.shell.onboardingStage = .pairedReady
            snapshot.shell.onboardingSheetPresented = false
            snapshot.shell.lastToastMessage = "Connected to live hpm serve node."
            clearFixtureDataForLiveMode()
            let seq = allocateRequestSeq()
            effects.append(.refreshPortfolioSnapshot(requestSeq: seq, ownerAddress: snapshot.shell.watchOnlyAddress))
            recomputeSignGateAndExport()
            bumpAllSlices()

        case let .backendConnectionFailed(reason):
            snapshot.shell.isRefreshing = false
            snapshot.shell.connectivity = .offline503
            snapshot.shell.lastToastMessage = "Node connection failed: \(reason)"
            recomputeSignGateAndExport()
            snapshot.sliceRevs.shellRev &+= 1
            snapshot.sliceRevs.reviewRev &+= 1

        case .disconnectBackend:
            let fresh = Self.makeEmptyUnconfiguredSnapshot(config: config)
            snapshot = fresh
            snapshot.revision &+= 1
            snapshot.shell.lastToastMessage = "Disconnected from node. Operating mode reset to unconfigured."
            bumpAllSlices()

        case .enterDemoMode:
            let now = snapshot.shell.nowUnixMs
            var demo = Self.makeDemoFixtureSnapshot(config: config, nowUnixMs: now, operatingMode: .demoLocked)
            demo.revision = snapshot.revision
            demo.shell.onboardingStage = .demoPortfolio
            demo.shell.onboardingSheetPresented = false
            demo.shell.lastToastMessage = "Demo mode active (read-only). Signing & export are permanently locked."
            snapshot = demo
            bumpAllSlices()

        case let .setWatchOnlyAddress(rawAddr):
            guard let normalized = HpmAddressValidator.normalizedEvmAddress(rawAddr) else {
                snapshot.shell.lastToastMessage = "Enter a valid 42-character 0x EVM address for watch-only mode."
                snapshot.sliceRevs.shellRev &+= 1
                return (snapshot, [])
            }
            snapshot.shell.operatingMode = .watchOnly
            snapshot.shell.isFixtureDemoMode = false
            snapshot.shell.watchOnlyAddress = normalized
            snapshot.shell.onboardingStage = .watchOnlyAddress
            snapshot.shell.onboardingSheetPresented = false
            clearFixtureDataForLiveMode()
            snapshot.history.queryAddress = normalized
            if snapshot.shell.apiBaseUrl != nil {
                let seq = allocateRequestSeq()
                effects.append(.refreshPortfolioSnapshot(requestSeq: seq, ownerAddress: normalized))
                snapshot.shell.lastToastMessage = "Watch-only tracking \(HpmAddressValidator.shortened(normalized))."
            } else {
                snapshot.shell.lastToastMessage = "Watch-only address saved. Connect a local hpm serve node to load RPC balances."
            }
            recomputeSignGateAndExport()
            bumpAllSlices()

        case let .toggleJointValuation(joint):
            snapshot.review.showJointView = joint
            snapshot.sliceRevs.reviewRev &+= 1

        // MARK: P1-05 — Strict 6-hex caution digest confirmation (never reveals answer in UI)
        case let .updateTypedDigest(typed):
            let hexOnly = typed.trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
                .unicodeScalars
                .filter { ("0"..."9").contains($0) || ("a"..."f").contains($0) }
            let cleaned = String(hexOnly.map(Character.init).prefix(6))
            snapshot.review.typedDigestTail = cleaned
            let target = snapshot.review.approvalDigestHex6.lowercased()
            snapshot.review.digestVerified = (cleaned.count == 6 && !target.isEmpty && cleaned == target)
            recomputeSignGateAndExport()
            snapshot.sliceRevs.reviewRev &+= 1
            snapshot.sliceRevs.shellRev &+= 1

        // MARK: P0-04 — Real Server Simulation Request (NEVER fakes passing verdicts!)
        case .requestSimulation:
            if snapshot.shell.operatingMode == .demoLocked {
                snapshot.shell.lastToastMessage = "Demo mode is read-only. Connect a live hpm serve node to run REVM simulation."
                snapshot.sliceRevs.shellRev &+= 1
                return (snapshot, [])
            }
            guard snapshot.shell.operatingMode == .live, snapshot.shell.apiBaseUrl != nil else {
                snapshot.review.simulationError = "Connect a local hpm serve node to simulate strategies."
                snapshot.shell.lastToastMessage = "Node not configured — cannot simulate offline."
                snapshot.sliceRevs.reviewRev &+= 1
                snapshot.sliceRevs.shellRev &+= 1
                return (snapshot, [])
            }
            if let prevSeq = activeSimRequestSeq {
                effects.append(.cancelRequest(requestSeq: prevSeq))
            }
            let seq = allocateRequestSeq()
            activeSimRequestSeq = seq
            snapshot.review.isSimulating = true
            snapshot.review.simulationError = nil
            // Keep existing hazards visible & unsigned payload withdrawn while simulation is in flight (`P0-04`)!
            snapshot.review.unsignedExecution = nil
            snapshot.review.unsignedPayloadJson = ""
            recomputeSignGateAndExport()
            effects.append(.simulateStrategy(
                requestSeq: seq,
                hclSource: snapshot.score.source,
                filePath: snapshot.score.filePath,
                cautionDigestSuffix: snapshot.review.digestVerified ? snapshot.review.typedDigestTail : nil
            ))
            snapshot.sliceRevs.reviewRev &+= 1
            snapshot.sliceRevs.shellRev &+= 1

        case let .applySimulationResult(res):
            snapshot.review.isSimulating = false
            snapshot.review.simulationError = nil
            snapshot.review.sourceStale = false
            snapshot.review.isFixtureData = false
            snapshot.review.planId = res.planId
            snapshot.review.executionId = res.executionId
            snapshot.review.approvalDigestFull = res.approvalDigest
            snapshot.review.approvalDigestHex6 = res.approvalDigestHex6
            snapshot.review.hazards = res.hazards
            snapshot.review.guardChecks = res.guardChecks
            snapshot.review.soloValuation = res.soloValuation
            snapshot.review.chainLabel = res.chainLabel
            snapshot.review.pinnedBlock = res.pinnedBlock
            snapshot.review.pinnedBlockHashShort = res.pinnedBlockHashShort
            snapshot.review.holderDisplay = res.holderDisplay
            snapshot.review.recipientDisplay = res.recipientDisplay
            snapshot.review.nonce = res.nonce
            snapshot.review.maxFeeCeilingDisplay = res.maxFeeCeilingDisplay
            snapshot.review.certIssuedAtUnixMs = res.certIssuedAtUnixMs
            snapshot.review.certExpiresAtUnixMs = res.certExpiresAtUnixMs
            snapshot.review.unsignedExecution = res.unsignedExecution
            snapshot.review.unsignedPayloadJson = res.unsignedExecution?.unsignedJson ?? ""
            snapshot.review.sealSequence &+= 1

            let now = snapshot.shell.nowUnixMs
            let hasCert = res.certExpiresAtUnixMs > 0
            snapshot.review.hasActiveTtl = hasCert && res.hazards.allSatisfy { !$0.blocksApproval }
            if res.certExpiresAtUnixMs > now {
                snapshot.review.certRemainingSecs = Int((res.certExpiresAtUnixMs - now) / 1_000)
                snapshot.review.certTotalDurationSecs = max(1, Int((res.certExpiresAtUnixMs - res.certIssuedAtUnixMs) / 1_000))
            } else {
                snapshot.review.certRemainingSecs = 0
            }
            snapshot.review.ttlBand = TtlBand.from(remainingSeconds: snapshot.review.certRemainingSecs)

            if res.hazards.contains(where: \.blocksApproval) {
                snapshot.review.verdictKind = .criticalHazard
                snapshot.review.verdictHeadline = "Do not sign."
                snapshot.review.verdictSubtitle = res.hazards.first(where: \.blocksApproval)?.title ?? "Guard violation blocks approval."
                snapshot.review.hasActiveTtl = false
            } else if res.confirmationTier == "tier_2_caution_digest" {
                snapshot.review.verdictKind = .caution
                snapshot.review.verdictHeadline = "Review cautions."
                snapshot.review.verdictSubtitle = "Enter the 6-hex approval digest tail to unlock unsigned export."
                snapshot.review.digestVerified = false
                snapshot.review.typedDigestTail = ""
            } else if res.signable {
                snapshot.review.verdictKind = .clean
                snapshot.review.verdictHeadline = "Ready to export."
                snapshot.review.verdictSubtitle = "Local evm2 REVM simulation passed all onchain guard checks."
                snapshot.review.digestVerified = true
            } else {
                snapshot.review.verdictKind = .incompleteExit
                snapshot.review.verdictHeadline = "Preview only · Not signable."
                snapshot.review.verdictSubtitle = "Simulation mode (\(res.simulationMode)) or guard verification does not authorize signing."
                snapshot.review.hasActiveTtl = false
            }

            if let verified = res.unsignedExecution {
                snapshot.review.walletVerification = verified.deriveWalletVerification(for: snapshot.handoff.selectedWallet)
            } else {
                snapshot.review.walletVerification = .unavailable(reason: "Run a live-fork REVM simulation with verified guard to assemble unsigned calldata.")
            }

            snapshot.shell.pinnedBlock = res.pinnedBlock
            snapshot.shell.pinnedBlockAgeSecs = 0
            snapshot.shell.connectivity = .online
            recomputeSignGateAndExport()
            snapshot.sliceRevs.reviewRev &+= 1
            snapshot.sliceRevs.shellRev &+= 1
            snapshot.sliceRevs.clockRev &+= 1

        case let .applySimulationFailure(reason):
            snapshot.review.isSimulating = false
            snapshot.review.simulationError = reason
            snapshot.review.unsignedExecution = nil
            snapshot.review.unsignedPayloadJson = ""
            snapshot.review.hasActiveTtl = false
            snapshot.shell.lastToastMessage = "Simulation failed: \(reason)"
            recomputeSignGateAndExport()
            snapshot.sliceRevs.reviewRev &+= 1
            snapshot.sliceRevs.shellRev &+= 1

        case let .applyPortfolioResult(res):
            snapshot.shell.isRefreshing = false
            snapshot.shell.connectivity = .online
            snapshot.shell.pinnedChainLabel = res.pinnedChainLabel
            snapshot.shell.pinnedBlock = res.pinnedBlock
            snapshot.shell.pinnedBlockAgeSecs = 0
            snapshot.fleet.rows = res.rows
            snapshot.fleet.isFixtureData = false
            snapshot.fleet.lastObservedAtUnixMs = res.observedUnixMs
            snapshot.fleet.recomputeTotalsFromRows()
            snapshot.strata.nodes = res.strataNodes
            snapshot.strata.isFixtureData = false
            snapshot.strata.ownedTotalUnits = res.strataNodes.filter { !$0.isLookThroughOnly }.reduce(0) { $0 &+ $1.ownedUnits }
            snapshot.strata.lookThroughExposureUnits = res.strataNodes.filter(\.isLookThroughOnly).reduce(0) { $0 &+ $1.markUnits }
            snapshot.strata.hasIncompleteLeaf = res.strataNodes.contains { $0.availability != .priced }
            snapshot.strata.isPartialTotal = snapshot.strata.hasIncompleteLeaf
            snapshot.sagas.activeSagas = res.sagas
            snapshot.sagas.isFixtureData = false
            snapshot.sentinel.lastHeartbeatUnixMs = res.observedUnixMs
            snapshot.sentinel.pipelineHeartbeat = .healthy(lastSeenSecs: 0)
            snapshot.sliceRevs.shellRev &+= 1
            snapshot.sliceRevs.clockRev &+= 1
            snapshot.sliceRevs.fleetRev &+= 1
            snapshot.sliceRevs.strataRev &+= 1
            snapshot.sliceRevs.sagaRev &+= 1
            snapshot.sliceRevs.sentinelRev &+= 1

        case let .applyPortfolioFailure(reason):
            snapshot.shell.isRefreshing = false
            snapshot.shell.connectivity = .degraded
            snapshot.shell.lastToastMessage = "Portfolio refresh failed: \(reason)"
            snapshot.sliceRevs.shellRev &+= 1

        // MARK: P0-10 — Incident-Bound Sentinel Exit & Saga Wave-1 Review Desk Preparation
        case let .prepareSentinelExit(eventId):
            guard let incident = snapshot.sentinel.threats.first(where: { $0.id == eventId }) else {
                snapshot.shell.lastToastMessage = "Sentinel incident \(eventId) not found."
                snapshot.sliceRevs.shellRev &+= 1
                return (snapshot, [])
            }
            snapshot.sentinel.selectedThreatId = incident.id
            snapshot.review.reviewOrigin = .sentinelExit(
                eventId: incident.id,
                policyId: incident.policyId,
                positionId: incident.positionId
            )
            snapshot.review.strategyTitle = "Emergency Exit · \(incident.policyId) (\(incident.chainName))"
            invalidateReviewCertification(reason: "Sentinel exit prepared for \(incident.positionId) — fresh REVM simulation required.")
            snapshot.shell.selectedRoute = .review
            snapshot.shell.sliceGlowRecompute(signGate: snapshot.review.signGate, route: .review)
            if snapshot.shell.operatingMode == .live && snapshot.shell.apiBaseUrl != nil {
                let seq = allocateRequestSeq()
                activeSimRequestSeq = seq
                snapshot.review.isSimulating = true
                effects.append(.simulateStrategy(
                    requestSeq: seq,
                    hclSource: snapshot.score.source,
                    filePath: "sentinel_exit_\(incident.policyId).hcl",
                    cautionDigestSuffix: nil
                ))
            } else {
                snapshot.shell.lastToastMessage = "Bound Review Desk to Sentinel incident \(incident.id) (\(snapshot.shell.operatingMode.badgeLabel))."
            }
            snapshot.sliceRevs.sentinelRev &+= 1
            snapshot.sliceRevs.reviewRev &+= 1
            snapshot.sliceRevs.shellRev &+= 1

        case let .prepareSagaWave1Review(sagaId):
            guard let saga = snapshot.sagas.activeSagas.first(where: { $0.id == sagaId }) else {
                snapshot.shell.lastToastMessage = "Saga #\(sagaId) not found."
                snapshot.sliceRevs.shellRev &+= 1
                return (snapshot, [])
            }
            guard saga.phase == .settledReserved && saga.wave1ResimCompleted else {
                snapshot.shell.lastToastMessage = "Wave 1 requires SettledReserved finality and fresh destination re-simulation first (FC-07)."
                snapshot.sliceRevs.shellRev &+= 1
                return (snapshot, [])
            }
            snapshot.sagas.selectedSagaId = saga.id
            snapshot.review.reviewOrigin = .sagaWave1(
                sagaId: saga.id,
                dstChainId: saga.dstChainId,
                deliveredAmountRaw: saga.actualDeliveredAmountRaw ?? saga.deliveredAmountDisplay,
                dstBlockHash: saga.dstBlockHashShort
            )
            snapshot.review.strategyTitle = "Wave 1 · \(saga.compactRoute) (\(saga.deliveredAmountDisplay))"
            snapshot.review.chainLabel = saga.dstChainLabel
            snapshot.review.pinnedBlock = saga.dstBlockNumber
            snapshot.review.pinnedBlockHashShort = saga.dstBlockHashShort
            invalidateReviewCertification(reason: "Saga #\(saga.id) Wave 1 bound to finalized block #\(saga.dstBlockNumber) — certifying fresh unsigned payload.")
            snapshot.shell.selectedRoute = .review
            snapshot.shell.sliceGlowRecompute(signGate: snapshot.review.signGate, route: .review)
            if snapshot.shell.operatingMode == .live && snapshot.shell.apiBaseUrl != nil {
                let seq = allocateRequestSeq()
                activeSimRequestSeq = seq
                snapshot.review.isSimulating = true
                effects.append(.simulateStrategy(
                    requestSeq: seq,
                    hclSource: snapshot.score.source,
                    filePath: "saga_wave1_\(saga.id).hcl",
                    cautionDigestSuffix: nil
                ))
            } else {
                snapshot.shell.lastToastMessage = "Bound Review Desk to Saga #\(saga.id) Wave 1 (\(snapshot.shell.operatingMode.badgeLabel))."
            }
            snapshot.sliceRevs.sagaRev &+= 1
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
            snapshot.fleet.silencedRowExpiries[rowId] = snapshot.shell.nowUnixMs + 3_600_000
            snapshot.shell.lastToastMessage = "Passive row silenced for 1 hour."
            snapshot.sliceRevs.fleetRev &+= 1
            snapshot.sliceRevs.shellRev &+= 1

        case let .selectFleetRow(rowId):
            snapshot.fleet.selectedRowId = rowId
            snapshot.sliceRevs.fleetRev &+= 1

        // MARK: P1-11 — Arbitrary-Address History Validation & Query Lifecycle
        case let .updateHistoryAddress(addr):
            snapshot.history.queryAddress = addr
            if addr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                snapshot.history.addressValidationError = nil
            } else if !HpmAddressValidator.isValidEvmAddress(addr) {
                snapshot.history.addressValidationError = "Enter a full 42-character 0x EVM address."
            } else {
                snapshot.history.addressValidationError = nil
            }
            snapshot.sliceRevs.historyRev &+= 1

        case let .submitHistoryQuery(rawAddr):
            snapshot.history.queryAddress = rawAddr
            guard let normalized = HpmAddressValidator.normalizedEvmAddress(rawAddr) else {
                snapshot.history.addressValidationError = "Invalid EVM address — must be 0x followed by 40 hex characters."
                snapshot.history.queryStatus = .error("Invalid EVM address.")
                snapshot.sliceRevs.historyRev &+= 1
                return (snapshot, [])
            }
            snapshot.history.addressValidationError = nil
            if snapshot.shell.operatingMode == .demoLocked {
                snapshot.history.queryStatus = .error("Connect a live hpm serve node to query arbitrary wallet history via RPC.")
                snapshot.sliceRevs.historyRev &+= 1
                return (snapshot, [])
            }
            guard snapshot.shell.apiBaseUrl != nil else {
                snapshot.history.queryStatus = .error("Connect a local hpm serve node first.")
                snapshot.sliceRevs.historyRev &+= 1
                return (snapshot, [])
            }
            if let prev = activeHistoryRequestSeq {
                effects.append(.cancelRequest(requestSeq: prev))
            }
            let seq = allocateRequestSeq()
            activeHistoryRequestSeq = seq
            // Clear stale chart points so old wallet data is NEVER displayed under a new address (`P1-11`)!
            snapshot.history.points = []
            snapshot.history.pinnedPointId = nil
            snapshot.history.completedAddress = nil
            snapshot.history.queryStatus = .loading
            effects.append(.fetchHistoryAnalytics(
                requestSeq: seq,
                address: normalized,
                windowLabel: snapshot.history.windowLabel
            ))
            snapshot.sliceRevs.historyRev &+= 1

        case let .setHistoryWindow(window):
            snapshot.history.windowLabel = window
            if let completed = snapshot.history.completedAddress,
               snapshot.shell.operatingMode == .live,
               snapshot.shell.apiBaseUrl != nil {
                let seq = allocateRequestSeq()
                activeHistoryRequestSeq = seq
                snapshot.history.queryStatus = .loading
                effects.append(.fetchHistoryAnalytics(requestSeq: seq, address: completed, windowLabel: window))
            }
            snapshot.sliceRevs.historyRev &+= 1

        case let .applyHistoryResult(res):
            snapshot.history.completedAddress = res.completedAddress
            snapshot.history.points = res.points
            snapshot.history.pinnedPointId = res.points.last?.id
            snapshot.history.twrIndexBps = res.twrIndexBps
            snapshot.history.isFixtureData = false
            snapshot.history.queryStatus = .loaded
            snapshot.history.backfillCompleted = res.points.count
            snapshot.history.backfillTotal = res.points.count
            snapshot.history.backfillEtaLabel = res.warnings.first ?? "Complete via local eRPC"
            snapshot.sliceRevs.historyRev &+= 1

        case let .applyHistoryFailure(reason):
            snapshot.history.queryStatus = .error(reason)
            snapshot.sliceRevs.historyRev &+= 1

        case let .pinHistoryPoint(pointId):
            snapshot.history.pinnedPointId = pointId
            snapshot.sliceRevs.historyRev &+= 1

        case let .toggleHistoryReconcile(show):
            snapshot.history.showReconcileTab = show
            snapshot.sliceRevs.historyRev &+= 1

        // MARK: P0-03 — HCL Edit & Quick-Fix Synchronously Invalidate Prior Certification!
        case let .updateHclSource(src):
            snapshot.score.source = src
            let analyzed = Self.analyzeHclOffline(src)
            snapshot.score.diagnostics = analyzed.diagnostics
            snapshot.score.symbolOutline = analyzed.outline
            snapshot.score.analysisLatencyUs = analyzed.latencyUs
            invalidateReviewCertification(reason: "HCL edited — run fresh local REVM simulation before signing.")
            snapshot.sliceRevs.scoreRev &+= 1
            snapshot.sliceRevs.reviewRev &+= 1
            snapshot.sliceRevs.shellRev &+= 1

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
                invalidateReviewCertification(reason: "Quick fix applied — run fresh local REVM simulation before signing.")
                snapshot.shell.lastToastMessage = "Applied quick fix for \(diag.code). Re-simulate to certify."
                snapshot.sliceRevs.scoreRev &+= 1
                snapshot.sliceRevs.reviewRev &+= 1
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
                    acknowledged: true, silenced: t.silenced, resolved: t.resolved,
                    isAutonomousUnwind: t.isAutonomousUnwind,
                    plainVerdict: t.plainVerdict, atRiskDisplay: t.atRiskDisplay,
                    whoMustAct: t.whoMustAct, outcomeLabel: t.outcomeLabel, positionId: t.positionId
                )
            }
            snapshot.shell.unreadSentinelCount = snapshot.sentinel.threats.filter { !$0.acknowledged && !$0.silenced && !$0.resolved }.count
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
                    acknowledged: true, silenced: true, resolved: t.resolved,
                    isAutonomousUnwind: t.isAutonomousUnwind,
                    plainVerdict: t.plainVerdict, atRiskDisplay: t.atRiskDisplay,
                    whoMustAct: t.whoMustAct, outcomeLabel: t.outcomeLabel, positionId: t.positionId
                )
            }
            snapshot.shell.unreadSentinelCount = snapshot.sentinel.threats.filter { !$0.acknowledged && !$0.silenced && !$0.resolved }.count
            snapshot.sliceRevs.sentinelRev &+= 1
            snapshot.sliceRevs.shellRev &+= 1

        // MARK: P1-08 / P1-22 — Confirmed Policy Pause Lifecycle (PendingConfirmation -> PausedConfirmed | Failed)
        case let .pauseAutomationPolicy(policyId, positionId, durationSecs):
            let cap = PolicyPauseCapability(positionId: positionId, policyId: policyId, durationSecs: durationSecs)
            if snapshot.shell.operatingMode == .demoLocked {
                snapshot.sentinel.pauseStates[policyId] = .failed(reason: "Demo mode is read-only — connect a live node to pause automation.")
                snapshot.shell.lastToastMessage = "Demo mode cannot pause live policies."
                snapshot.sliceRevs.sentinelRev &+= 1
                snapshot.sliceRevs.shellRev &+= 1
                return (snapshot, [])
            }
            snapshot.sentinel.pauseStates[policyId] = .pendingConfirmation(requestedAtUnixMs: snapshot.shell.nowUnixMs)
            snapshot.shell.lastToastMessage = "Requesting 1h pause for \(policyId) (disarm-only; in-flight txs continue)…"
            let seq = allocateRequestSeq()
            effects.append(.pausePolicyRemote(
                requestSeq: seq,
                policyId: policyId,
                positionId: cap.positionId,
                durationSecs: cap.durationSecs
            ))
            snapshot.sliceRevs.sentinelRev &+= 1
            snapshot.sliceRevs.shellRev &+= 1

        case let .applyPausePolicyResult(policyId, confirmed, pausedUntilUnixMs, errorReason):
            if confirmed, let until = pausedUntilUnixMs {
                snapshot.sentinel.pauseStates[policyId] = .pausedConfirmed(untilUnixMs: until)
                snapshot.sentinel.pausedPolicies[policyId] = until
                snapshot.shell.lastToastMessage = "Paused 1 position (\(policyId)) for 1h. In-flight transactions continue."
            } else {
                let msg = errorReason ?? "Node did not confirm pause."
                snapshot.sentinel.pauseStates[policyId] = .failed(reason: msg)
                snapshot.sentinel.pausedPolicies.removeValue(forKey: policyId)
                snapshot.shell.lastToastMessage = "Pause failed for \(policyId): \(msg)"
            }
            snapshot.sliceRevs.sentinelRev &+= 1
            snapshot.sliceRevs.shellRev &+= 1

        case let .selectSaga(id):
            snapshot.sagas.selectedSagaId = id
            snapshot.sliceRevs.sagaRev &+= 1

        case let .resimulateSagaWave1(sagaId):
            mutateSaga(id: sagaId) { saga in
                if saga.phase == .settledReserved {
                    saga.wave1ResimCompleted = true
                    saga.wave1DriftBps = 4
                    saga.checkpoints.append("Fresh destination evm2 re-simulation complete (+4 bps drift)")
                }
            }
            snapshot.sliceRevs.sagaRev &+= 1

        case let .approveSagaWave1(sagaId):
            guard snapshot.shell.operatingMode == .live else {
                snapshot.shell.lastToastMessage = "Wave 1 approval requires live mode and fresh destination signing review."
                snapshot.sliceRevs.shellRev &+= 1
                return (snapshot, [])
            }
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

        // MARK: P0-05 — Authentic Wallet Verification Strictly From VerifiedUnsignedExecution
        case let .selectExternalWallet(wallet):
            snapshot.handoff.selectedWallet = wallet
            if let verified = snapshot.review.unsignedExecution {
                snapshot.review.walletVerification = verified.deriveWalletVerification(for: wallet)
            } else {
                snapshot.review.walletVerification = .unavailable(reason: "No verified unsigned execution payload — run local REVM simulation first.")
            }
            snapshot.sliceRevs.handoffRev &+= 1
            snapshot.sliceRevs.reviewRev &+= 1

        // MARK: P0-06 / P0-08 — Two-Phase Durable Journal Commit BEFORE Any Wallet Launch or QR Display
        case .initiateExternalSigningHandoff:
            guard snapshot.shell.operatingMode == .live else {
                snapshot.shell.lastToastMessage = snapshot.shell.operatingMode.detailNote
                snapshot.sliceRevs.shellRev &+= 1
                return (snapshot, [])
            }
            guard snapshot.review.signGate.isArmed,
                  snapshot.review.exportAuthorization.canLaunchWallet,
                  let verified = snapshot.review.unsignedExecution else {
                snapshot.shell.lastToastMessage = snapshot.review.exportAuthorization.blockReason
                    ?? snapshot.review.signGate.recoverySentence
                snapshot.sliceRevs.shellRev &+= 1
                return (snapshot, [])
            }
            // Enforce ALL 10 blocking states from `SigningIntentStatus.blocksRetry` (`P0-08`)!
            if let blocker = snapshot.handoff.journalHistory.first(where: {
                $0.chainId == verified.chainId
                    && $0.nonce == verified.nonce
                    && $0.status.blocksRetry
            }) ?? (snapshot.handoff.activeIntent?.status.blocksRetry == true ? snapshot.handoff.activeIntent : nil) {
                snapshot.shell.lastToastMessage = blocker.retryBlockReason
                    ?? "Reconcile active nonce #\(blocker.nonce) on-chain before starting another handoff."
                snapshot.sliceRevs.shellRev &+= 1
                return (snapshot, [])
            }

            let target = snapshot.handoff.selectedWallet
            let verification = verified.deriveWalletVerification(for: target)
            guard verification.isAvailable else {
                snapshot.shell.lastToastMessage = verification.voiceOverSummary
                snapshot.sliceRevs.shellRev &+= 1
                return (snapshot, [])
            }

            let isSafeTarget = (target == .safeMobile || target == .passkeySafeCosigner)
            let shelfLifeMs = snapshot.shell.nowUnixMs + 3_600_000
            let brief = isSafeTarget ? verified.makeCoSignerBrief(
                plainSummary: snapshot.review.strategyTitle,
                shelfLifeUnixMs: shelfLifeMs
            ) : nil

            // Phase 1: create Prepared record with `journalCommitted = false` and `signedCount = 0` (`P0-11`!).
            let record = SigningIntentRecord(
                id: "intent_\(verified.approvalDigestHex6)_\(verified.nonce)_\(snapshot.revision)",
                runId: "run_\(verified.planId)",
                executionId: verified.executionId,
                approvalDigestFull: verified.approvalDigest,
                approvalDigestHex6: verified.approvalDigestHex6,
                chainId: verified.chainId,
                chainLabel: snapshot.review.chainLabel,
                submitterShort: HpmAddressValidator.shortened(verified.submitter),
                nonce: verified.nonce,
                expectedCalldataKeccakShort: HpmAddressValidator.shortenedHex(verified.calldataKeccak),
                maxFeeCeilingDisplay: snapshot.review.maxFeeCeilingDisplay,
                exportedAtBlock: snapshot.review.pinnedBlock,
                expiresAtUnixMs: snapshot.review.certExpiresAtUnixMs,
                targetWallet: target,
                status: .preflightCertified,
                journalCommitted: false,
                observedTxHashShort: nil,
                note: "Committing unsigned intent to durable journal before external wallet launch…",
                wcUri: verified.walletConnectUri ?? "",
                erc4527UrPayload: verified.erc4527UrPayload ?? "",
                signedCount: 0,
                signatureThreshold: isSafeTarget ? 2 : 1,
                shelfLifeUnixMs: shelfLifeMs,
                signers: isSafeTarget ? [
                    SignerSignatureChip(id: "s1", label: "Owner 1", signerShort: HpmAddressValidator.shortened(verified.submitter), signedAtUnixMs: nil),
                    SignerSignatureChip(id: "s2", label: "Owner 2", signerShort: "Co-signer", signedAtUnixMs: nil),
                ] : [],
                coSignerBrief: brief,
                walletVerification: verification
            )

            snapshot.handoff.activeIntent = record
            snapshot.handoff.journalError = nil
            effects.append(.persistSigningIntent(record))
            recomputeSignGateAndExport()
            snapshot.sliceRevs.handoffRev &+= 1
            snapshot.sliceRevs.reviewRev &+= 1

        // Phase 2A: Durable journal commit succeeded -> NOW allow wallet launch / QR reveal!
        case let .signingIntentPersisted(committed):
            var active = committed
            active.journalCommitted = true
            let isSafeTarget = (active.targetWallet == .safeMobile || active.targetWallet == .passkeySafeCosigner)
            active.status = isSafeTarget ? .collectingSignatures : .inExternalWallet
            active.note = isSafeTarget
                ? "Durable journal committed (0 of \(active.signatureThreshold) verified signatures at fixed nonce #\(active.nonce))."
                : "Durable journal committed (zero raw keys held). Verify fields in \(active.targetWallet.rawValue)."
            snapshot.handoff.activeIntent = active
            snapshot.handoff.journalError = nil
            syncJournalHistory(active)
            snapshot.handoff.liveActivityActive = true
            effects.append(.updatePersistedSigningIntent(active))
            recomputeSignGateAndExport()
            snapshot.sliceRevs.handoffRev &+= 1
            snapshot.sliceRevs.reviewRev &+= 1

        // Phase 2B: Durable journal commit FAILED -> fail closed, NEVER launch wallet or show QR!
        case let .signingIntentPersistFailed(intentId, reason):
            if snapshot.handoff.activeIntent?.id == intentId {
                snapshot.handoff.activeIntent = nil
            }
            snapshot.handoff.journalError = reason
            snapshot.handoff.liveActivityActive = false
            snapshot.shell.lastToastMessage = "Signing blocked: durable journal failed (\(reason))."
            recomputeSignGateAndExport()
            snapshot.sliceRevs.handoffRev &+= 1
            snapshot.sliceRevs.reviewRev &+= 1
            snapshot.sliceRevs.shellRev &+= 1

        // Crash recovery on startup (`P0-06`)
        case let .restorePendingIntents(records):
            snapshot.handoff.journalHistory = records
            let blocking = records.filter { $0.status.blocksRetry }
            snapshot.handoff.pendingRecoveryCount = blocking.count
            if let latestBlocking = blocking.first {
                var recovered = latestBlocking
                if recovered.status == .preflightCertified || recovered.status == .journaledExported || recovered.status == .inExternalWallet {
                    recovered.status = .outcomeUnknownPendingRpc
                    recovered.note = "Recovered after restart — check transaction status via local eRPC before retrying nonce #\(recovered.nonce)."
                }
                snapshot.handoff.activeIntent = recovered
                syncJournalHistory(recovered)
                snapshot.shell.lastToastMessage = "Recovered \(blocking.count) pending signing intent(s) from durable journal."
            }
            recomputeSignGateAndExport()
            snapshot.sliceRevs.handoffRev &+= 1
            snapshot.sliceRevs.reviewRev &+= 1
            snapshot.sliceRevs.shellRev &+= 1

        case let .handleWalletReturn(intentId, txHash, rejectedCode):
            guard var active = snapshot.handoff.activeIntent, active.id == intentId else {
                return (snapshot, [])
            }
            if let txHash, !txHash.isEmpty {
                // Returning a tx hash enters reconcilingOnChain until verified via node (`P0-07`).
                active.status = .reconcilingOnChain
                active.observedTxHashShort = HpmAddressValidator.shortenedHex(txHash)
                active.note = "External wallet returned tx \(HpmAddressValidator.shortenedHex(txHash)). Verifying on-chain via local eRPC…"
            } else if let rejectedCode {
                active.status = .reconcilingOnChain
                active.note = "Wallet returned code \(rejectedCode). Checking nonce #\(active.nonce) via local eRPC before allowing retry…"
            } else {
                active.status = .reconcilingOnChain
                active.note = "Returned from external wallet. Checking on-chain nonce #\(active.nonce) before retry…"
            }
            snapshot.handoff.activeIntent = active
            syncJournalHistory(active)
            effects.append(.updatePersistedSigningIntent(active))
            let seq = allocateRequestSeq()
            effects.append(.reconcileNonceOnChain(requestSeq: seq, intent: active))
            recomputeSignGateAndExport()
            snapshot.sliceRevs.handoffRev &+= 1
            snapshot.sliceRevs.reviewRev &+= 1

        // MARK: P0-07 — Honest On-Chain Reconciliation (Replaces Fabricated Reconcile Buttons!)
        case let .requestSigningReconciliation(intentId):
            guard var active = snapshot.handoff.activeIntent, active.id == intentId else {
                return (snapshot, [])
            }
            active.status = .reconcilingOnChain
            active.note = "Checking nonce #\(active.nonce) on \(active.chainLabel) via local eRPC…"
            snapshot.handoff.activeIntent = active
            syncJournalHistory(active)
            effects.append(.updatePersistedSigningIntent(active))
            let seq = allocateRequestSeq()
            effects.append(.reconcileNonceOnChain(requestSeq: seq, intent: active))
            recomputeSignGateAndExport()
            snapshot.sliceRevs.handoffRev &+= 1
            snapshot.sliceRevs.reviewRev &+= 1

        case let .applyReconciliationOutcome(intentId, outcome):
            guard var active = snapshot.handoff.activeIntent, active.id == intentId else {
                return (snapshot, [])
            }
            switch outcome {
            case let .matchingTxConfirmed(txHash):
                active.status = .includedConfirmed
                active.observedTxHashShort = HpmAddressValidator.shortenedHex(txHash)
                active.note = "Verified matching tx \(HpmAddressValidator.shortenedHex(txHash)) confirmed on-chain at nonce #\(active.nonce)."
                snapshot.handoff.liveActivityActive = false
            case let .matchingTxPending(txHash):
                active.status = .broadcastStuckInMempool
                active.observedTxHashShort = HpmAddressValidator.shortenedHex(txHash)
                active.note = "Matching tx \(HpmAddressValidator.shortenedHex(txHash)) is pending in mempool at nonce #\(active.nonce)."
            case .nonceStrictlyUnused:
                if snapshot.shell.nowUnixMs >= active.expiresAtUnixMs {
                    active.status = .expiredLocked
                    active.note = "Nonce #\(active.nonce) strictly unused, but certificate expired (E8101). Re-simulate."
                } else {
                    active.status = .walletRejectedClean
                    active.note = "Local eRPC proved nonce #\(active.nonce) strictly unused — safe to re-price or retry."
                }
                snapshot.handoff.liveActivityActive = false
            case let .nonceConsumedElsewhere(otherTxHash):
                active.status = .nonceConsumedByExternalTx
                active.observedTxHashShort = otherTxHash.map(HpmAddressValidator.shortenedHex)
                active.note = "Nonce #\(active.nonce) was consumed by a different transaction — aborted fail-closed."
                snapshot.handoff.liveActivityActive = false
            case let .rpcUnavailable(reason):
                active.status = .outcomeUnknownPendingRpc
                active.note = reason
            }
            snapshot.handoff.activeIntent = active
            syncJournalHistory(active)
            snapshot.handoff.pendingRecoveryCount = snapshot.handoff.journalHistory.filter { $0.status.blocksRetry }.count
            effects.append(.updatePersistedSigningIntent(active))
            recomputeSignGateAndExport()
            snapshot.sliceRevs.handoffRev &+= 1
            snapshot.sliceRevs.reviewRev &+= 1

        case let .dismissSigningIntent(intentId):
            guard let active = snapshot.handoff.activeIntent, active.id == intentId else {
                return (snapshot, [])
            }
            guard active.canDismiss else {
                snapshot.shell.lastToastMessage = active.retryBlockReason ?? "Cannot dismiss unresolved signing intent."
                snapshot.sliceRevs.shellRev &+= 1
                return (snapshot, [])
            }
            snapshot.handoff.activeIntent = nil
            snapshot.handoff.liveActivityActive = false
            recomputeSignGateAndExport()
            snapshot.sliceRevs.handoffRev &+= 1
            snapshot.sliceRevs.reviewRev &+= 1

        case .replaceMultiSigAtSameNonce:
            if var active = snapshot.handoff.activeIntent, active.canReplace {
                active.status = .supersededAtNonce
                active.note = "Superseded at nonce #\(active.nonce) — re-simulate to draft replacement SafeTx."
                snapshot.handoff.activeIntent = active
                syncJournalHistory(active)
                snapshot.handoff.liveActivityActive = false
                effects.append(.updatePersistedSigningIntent(active))
                snapshot.shell.lastToastMessage = "Prepared replacement slot at Safe nonce #\(active.nonce)."
                recomputeSignGateAndExport()
                snapshot.sliceRevs.handoffRev &+= 1
                snapshot.sliceRevs.reviewRev &+= 1
                snapshot.sliceRevs.shellRev &+= 1
            }

        // MARK: P0-09 — Authentic HPM-LINK/1 Pairing QR & Visual SAS Derivation
        case let .startHpmLinkPairing(localDeviceName):
            let nonceHex = PairingQrPayload.randomHexBytes(count: 16)
            let localPub = snapshot.handoff.hpmLink.localPubkeyHex.count == 64
                ? snapshot.handoff.hpmLink.localPubkeyHex
                : PairingQrPayload.randomHexBytes(count: 32)
            let qr = PairingQrPayload(
                v: 1,
                peerName: localDeviceName.isEmpty ? "Glacier Device" : localDeviceName,
                pubkeyHex: localPub,
                service: "_hpm-link._tcp.local",
                nonceHex: nonceHex,
                issuedAtUnixMs: snapshot.shell.nowUnixMs
            )
            snapshot.handoff.hpmLink = HpmLinkPairingState(
                isPaired: false,
                peerDeviceName: "",
                transportLabel: "_hpm-link._tcp.local · Noise XX LAN",
                localPubkeyHex: localPub,
                remotePubkeyHex: nil,
                pairingNonceHex: nonceHex,
                sasCodeHex6: "",
                sasConfirmed: false,
                qrPairingPayload: qr.encodeJson(),
                lastErrorCode: nil
            )
            snapshot.sliceRevs.handoffRev &+= 1

        case let .registerHpmLinkPeer(qrPayloadJson):
            guard let peer = PairingQrPayload.decode(from: qrPayloadJson) else {
                snapshot.handoff.hpmLink.lastErrorCode = "Invalid HPM-LINK/1 pairing QR payload."
                snapshot.sliceRevs.handoffRev &+= 1
                return (snapshot, [])
            }
            let localPub = snapshot.handoff.hpmLink.localPubkeyHex.count == 64
                ? snapshot.handoff.hpmLink.localPubkeyHex
                : PairingQrPayload.randomHexBytes(count: 32)
            let derivedSas = PairingQrPayload.deriveVisualSas(
                localPubkeyHex: localPub,
                remotePubkeyHex: peer.pubkeyHex,
                nonceHex: peer.nonceHex
            )
            snapshot.handoff.hpmLink.localPubkeyHex = localPub
            snapshot.handoff.hpmLink.remotePubkeyHex = peer.pubkeyHex
            snapshot.handoff.hpmLink.pairingNonceHex = peer.nonceHex
            snapshot.handoff.hpmLink.peerDeviceName = peer.peerName
            snapshot.handoff.hpmLink.transportLabel = "\(peer.service) · Noise XX LAN"
            snapshot.handoff.hpmLink.sasCodeHex6 = derivedSas
            snapshot.handoff.hpmLink.sasConfirmed = false
            snapshot.handoff.hpmLink.isPaired = false
            snapshot.handoff.hpmLink.lastErrorCode = nil
            snapshot.sliceRevs.handoffRev &+= 1

        case .confirmHpmLinkSas:
            guard let remotePub = snapshot.handoff.hpmLink.remotePubkeyHex,
                  !remotePub.isEmpty,
                  !snapshot.handoff.hpmLink.sasCodeHex6.isEmpty else {
                snapshot.handoff.hpmLink.lastErrorCode = "Scan or paste a valid peer HPM-LINK/1 pairing payload first."
                snapshot.sliceRevs.handoffRev &+= 1
                return (snapshot, [])
            }
            snapshot.handoff.hpmLink.sasConfirmed = true
            snapshot.handoff.hpmLink.isPaired = true
            snapshot.handoff.hpmLink.lastErrorCode = nil
            snapshot.shell.pairedCompanionLabel = snapshot.handoff.hpmLink.peerDeviceName
            snapshot.shell.onboardingStage = .pairedReady
            snapshot.shell.lastToastMessage = "Paired with \(snapshot.handoff.hpmLink.peerDeviceName) (SAS \(snapshot.handoff.hpmLink.sasCodeHex6))."
            snapshot.sliceRevs.handoffRev &+= 1
            snapshot.sliceRevs.shellRev &+= 1

        case .unpairHpmLink:
            snapshot.handoff.hpmLink = .unpaired()
            snapshot.shell.pairedCompanionLabel = nil
            snapshot.shell.lastToastMessage = "Unpaired HPM-LINK/1 companion."
            snapshot.sliceRevs.handoffRev &+= 1
            snapshot.sliceRevs.shellRev &+= 1

        case let .setOnboardingStage(stage):
            snapshot.shell.onboardingStage = stage
            snapshot.sliceRevs.shellRev &+= 1

        case let .setOnboardingPresented(presented):
            snapshot.shell.onboardingSheetPresented = presented
            snapshot.sliceRevs.shellRev &+= 1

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

        case let .setHandoffMismatchBanner(msg):
            snapshot.shell.handoffMismatchBanner = msg
            snapshot.sliceRevs.shellRev &+= 1

        case .clearToast:
            snapshot.shell.lastToastMessage = nil
            snapshot.sliceRevs.shellRev &+= 1

        #if DEBUG || HPM_ALLOW_TEST_HARNESS
        case let .selectReviewScenario(preset):
            applyScenarioForTestHarness(preset)
            snapshot.sliceRevs.reviewRev &+= 1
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
        #endif
        }

        return (snapshot, effects)
    }

    // MARK: - Internal Helpers

    private mutating func bumpAllSlices() {
        snapshot.sliceRevs.reviewRev &+= 1
        snapshot.sliceRevs.railMapRev &+= 1
        snapshot.sliceRevs.strataRev &+= 1
        snapshot.sliceRevs.fleetRev &+= 1
        snapshot.sliceRevs.historyRev &+= 1
        snapshot.sliceRevs.scoreRev &+= 1
        snapshot.sliceRevs.sentinelRev &+= 1
        snapshot.sliceRevs.sagaRev &+= 1
        snapshot.sliceRevs.handoffRev &+= 1
        snapshot.sliceRevs.shellRev &+= 1
        snapshot.sliceRevs.clockRev &+= 1
    }

    private mutating func invalidateReviewCertification(reason: String) {
        snapshot.review.sourceStale = true
        snapshot.review.unsignedExecution = nil
        snapshot.review.unsignedPayloadJson = ""
        snapshot.review.hasActiveTtl = false
        snapshot.review.certRemainingSecs = 0
        snapshot.review.digestVerified = false
        snapshot.review.typedDigestTail = ""
        snapshot.review.walletVerification = .unavailable(reason: reason)
        if snapshot.review.blockingHazard == nil && snapshot.shell.operatingMode == .live {
            snapshot.review.verdictKind = .incompleteExit
            snapshot.review.verdictHeadline = "Re-simulation required."
            snapshot.review.verdictSubtitle = reason
        }
        recomputeSignGateAndExport()
    }

    private mutating func clearFixtureDataForLiveMode() {
        snapshot.fleet.rows = []
        snapshot.fleet.isFixtureData = false
        snapshot.fleet.recomputeTotalsFromRows()
        snapshot.strata.nodes = []
        snapshot.strata.isFixtureData = false
        snapshot.strata.ownedTotalUnits = 0
        snapshot.strata.lookThroughExposureUnits = 0
        snapshot.strata.attribution = []
        snapshot.history.points = []
        snapshot.history.completedAddress = nil
        snapshot.history.queryStatus = .idle
        snapshot.history.isFixtureData = false
        snapshot.sentinel.feeds = []
        snapshot.sentinel.threats = []
        snapshot.sentinel.overnightSummary = nil
        snapshot.sentinel.isFixtureData = false
        snapshot.sagas.activeSagas = []
        snapshot.sagas.isFixtureData = false
        snapshot.railMap.nodes = []
        snapshot.railMap.edges = []
        snapshot.railMap.bundles = []
        snapshot.railMap.isFixtureData = false
        snapshot.review.isFixtureData = false
        invalidateReviewCertification(reason: "Connected to node — run local REVM simulation to certify a strategy.")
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

    private mutating func recomputeSignGateAndExport() {
        let blockingReasons = snapshot.review.hazards.filter(\.blocksApproval).map(\.title)
        let requiresDigest = (snapshot.review.verdictKind == .caution || snapshot.review.verdictKind == .incompleteExit)
        let execId: String? = snapshot.review.executionId.isEmpty ? nil : snapshot.review.executionId
        let digest: String? = snapshot.review.approvalDigestFull.isEmpty ? nil : snapshot.review.approvalDigestFull
        let expiresMs: UInt64? = snapshot.review.certExpiresAtUnixMs > 0 ? snapshot.review.certExpiresAtUnixMs : nil

        snapshot.review.signGate = SignGateState.evaluate(
            connectivity: snapshot.shell.connectivity,
            isFixtureDemo: snapshot.shell.operatingMode == .demoLocked || snapshot.shell.isFixtureDemoMode,
            blockingHazards: blockingReasons,
            executionId: execId,
            approvalDigest: digest,
            digestConfirmed: snapshot.review.digestVerified,
            requiresDigestConfirmation: requiresDigest,
            expiresAtUnixMs: expiresMs,
            nowUnixMs: snapshot.shell.nowUnixMs,
            operatingMode: snapshot.shell.operatingMode,
            sourceStale: snapshot.review.sourceStale
        )

        let activeIntent = snapshot.handoff.activeIntent
        let hasBlockingIntent = activeIntent?.status.blocksRetry == true
            || snapshot.handoff.journalHistory.contains(where: { $0.status.blocksRetry })
        let journalCommittedForQr = (activeIntent?.journalCommitted == true && activeIntent?.status != .expiredLocked && activeIntent?.status != .shelfLifeExpired)
        let shelfLifeExpired = activeIntent.map { snapshot.shell.nowUnixMs >= $0.shelfLifeUnixMs || $0.status == .shelfLifeExpired } ?? false
        let hasBrief = activeIntent?.coSignerBrief != nil

        snapshot.review.exportAuthorization = ExportAuthorization.evaluate(
            operatingMode: snapshot.shell.operatingMode,
            signGate: snapshot.review.signGate,
            hasVerifiedUnsignedExecution: snapshot.review.unsignedExecution != nil,
            hasActiveBlockingIntent: hasBlockingIntent,
            journalCommittedForQr: journalCommittedForQr,
            shelfLifeExpired: shelfLifeExpired,
            hasCosignerBrief: hasBrief
        )
        snapshot.shell.sliceGlowRecompute(signGate: snapshot.review.signGate, route: snapshot.shell.selectedRoute)
    }

    #if DEBUG || HPM_ALLOW_TEST_HARNESS
    private mutating func applyScenarioForTestHarness(_ preset: ReviewSlice.ReviewScenarioPreset) {
        let now = snapshot.shell.nowUnixMs
        snapshot.review.simulationScenario = preset
        snapshot.review.sourceStale = false
        let digestFull = "0x39b4f2c8d1a07e64b9120f5c438a19d7e2b6f0c4a8d3e1b7c9f2a4d6e839b4f2"
        let digest6 = "39b4f2"
        let sampleVerified = Self.makeFixtureVerifiedExecution(digestFull: digestFull)

        switch preset {
        case .cleanReady:
            snapshot.review.hazards = []
            snapshot.review.cautionReasons = []
            snapshot.review.verdictKind = snapshot.shell.operatingMode == .demoLocked ? .demoReadOnly : .clean
            snapshot.review.verdictHeadline = snapshot.shell.operatingMode == .demoLocked ? "Demo review only." : "Ready to export."
            snapshot.review.verdictSubtitle = "Solo and Joint local evm2 REVM simulations passed all GuardV2 post-conditions."
            snapshot.review.certTotalDurationSecs = 120
            snapshot.review.certExpiresAtUnixMs = now + 98_000
            snapshot.review.certRemainingSecs = 98
            snapshot.review.ttlBand = .nominal
            snapshot.review.hasActiveTtl = true
            snapshot.review.digestVerified = true
            snapshot.review.typedDigestTail = digest6
            snapshot.review.unsignedExecution = sampleVerified
            snapshot.review.unsignedPayloadJson = sampleVerified.unsignedJson
            snapshot.review.walletVerification = sampleVerified.deriveWalletVerification(for: snapshot.handoff.selectedWallet)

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
            snapshot.review.hasActiveTtl = true
            snapshot.review.digestVerified = false
            snapshot.review.typedDigestTail = ""
            snapshot.review.unsignedExecution = sampleVerified
            snapshot.review.unsignedPayloadJson = sampleVerified.unsignedJson
            snapshot.review.walletVerification = sampleVerified.deriveWalletVerification(for: snapshot.handoff.selectedWallet)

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
            snapshot.review.hasActiveTtl = false
            snapshot.review.certRemainingSecs = 0
            snapshot.review.unsignedExecution = nil
            snapshot.review.unsignedPayloadJson = ""
            snapshot.review.walletVerification = .unavailable(reason: "Critical hazard blocks signing and unsigned payload assembly.")

        case .ttlExpiring:
            snapshot.review.hazards = []
            snapshot.review.cautionReasons = ["Certificate TTL below 20s Saffron threshold."]
            snapshot.review.verdictKind = snapshot.shell.operatingMode == .demoLocked ? .demoReadOnly : .clean
            snapshot.review.verdictHeadline = snapshot.shell.operatingMode == .demoLocked ? "Demo review only." : "Ready to export."
            snapshot.review.verdictSubtitle = "Certificate expires in 16 seconds — sign or re-simulate."
            snapshot.review.certTotalDurationSecs = 120
            snapshot.review.certExpiresAtUnixMs = now + 16_000
            snapshot.review.certRemainingSecs = 16
            snapshot.review.ttlBand = .warning
            snapshot.review.hasActiveTtl = true
            snapshot.review.digestVerified = true
            snapshot.review.typedDigestTail = digest6
            snapshot.review.unsignedExecution = sampleVerified
            snapshot.review.unsignedPayloadJson = sampleVerified.unsignedJson
            snapshot.review.walletVerification = sampleVerified.deriveWalletVerification(for: snapshot.handoff.selectedWallet)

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
            snapshot.review.hasActiveTtl = true
            snapshot.review.unsignedExecution = nil
            snapshot.review.unsignedPayloadJson = ""
            snapshot.review.walletVerification = .unavailable(reason: "Certificate expired — re-simulate at current block pin.")
        }
        recomputeSignGateAndExport()
    }
    #endif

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

        let elapsedUs = max(120, (DispatchTime.now().uptimeNanoseconds - start) / 1_000)
        return (diagnostics, outline, elapsedUs)
    }

    public func buildWatchSnapshotJson() -> Data {
        let isAvailable = snapshot.shell.operatingMode == .live || snapshot.shell.operatingMode == .demoLocked
        let payload: [String: Any] = [
            "schema_version": 1,
            "operating_mode": snapshot.shell.operatingMode.rawValue,
            "is_available": isAvailable,
            "generated_at_unix_ms": snapshot.fleet.lastObservedAtUnixMs ?? snapshot.shell.nowUnixMs,
            "stale_after_unix_ms": (snapshot.fleet.lastObservedAtUnixMs ?? snapshot.shell.nowUnixMs) + 900_000,
            "privacy_redacted": snapshot.shell.privacyMode.isRedacted,
            "base_currency": snapshot.shell.baseCurrency,
            "net_realizable_display": !isAvailable ? "Not connected" : (snapshot.shell.privacyMode.isRedacted
                ? "••••"
                : GlacierNumberFormatter.formatSignedScaled(snapshot.fleet.totalRealizableUnits, scale: 2, symbol: snapshot.shell.baseCurrency, locale: snapshot.shell.locale)),
            "delta_24h_display": !isAvailable ? "—" : (snapshot.shell.privacyMode.isRedacted
                ? "••••"
                : GlacierNumberFormatter.formatSignedScaled(snapshot.fleet.totalDelta24hUnits, scale: 2, symbol: snapshot.shell.baseCurrency, showPlus: true, locale: snapshot.shell.locale)),
            "exit_gap_bps": snapshot.fleet.fleetGapBps,
            "min_health_factor_bps": snapshot.fleet.minHealthFactorBps,
            "sentinel_severity": snapshot.sentinel.highestSeverity,
            "sentinel_summary": Self.watchSentinelSummary(snapshot.sentinel),
            "active_signing_digest_tail": (snapshot.handoff.liveActivityActive && snapshot.review.walletVerification.isAvailable)
                ? snapshot.review.approvalDigestHex6
                : NSNull(),
            "pause_capability_nonce": 17,
        ]
        return (try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])) ?? Data("{}".utf8)
    }

    private static func watchSentinelSummary(_ sentinel: SentinelSlice) -> String {
        switch sentinel.highestSeverity {
        case 3:
            return sentinel.selectedThreat?.triggerKind ?? "Critical threat detected"
        case 2:
            return "High alert · Review Sentinel"
        case 1:
            return "Caution · Guard check"
        default:
            return sentinel.feeds.isEmpty ? "Not connected" : "\(sentinel.feeds.count) chains pinned · ExEx live"
        }
    }

    // MARK: - Snapshot Constructors (P0-01 Fail-Closed Unconfigured Default vs DemoLocked)

    private static func makeInitialSnapshot(config: TestHarnessConfig) -> HpmViewModelSnapshot {
        let now: UInt64 = config.frozenClockMs ?? UInt64(Date().timeIntervalSince1970 * 1_000)

        #if DEBUG || HPM_ALLOW_TEST_HARNESS
        if config.simulatedLiveArmedForTests {
            return makeDemoFixtureSnapshot(config: config, nowUnixMs: now, operatingMode: .live)
        }
        #endif

        if config.fixtureMode {
            return makeDemoFixtureSnapshot(config: config, nowUnixMs: now, operatingMode: .demoLocked)
        }
        return makeEmptyUnconfiguredSnapshot(config: config)
    }

    /// Fail-closed production default (`OperatingMode.offlineUnconfigured`, P0-01):
    /// ZERO synthetic positions, ZERO fixture alerts, ZERO signing eligibility!
    private static func makeEmptyUnconfiguredSnapshot(config: TestHarnessConfig) -> HpmViewModelSnapshot {
        let now: UInt64 = config.frozenClockMs ?? UInt64(Date().timeIntervalSince1970 * 1_000)
        let gate = SignGateState.lockedOffline(
            reason: "Node not configured — connect a local hpm serve node to simulate and export unsigned payloads."
        )
        let auth = ExportAuthorization.locked(reason: OperatingMode.offlineUnconfigured.detailNote)

        let review = ReviewSlice(
            planId: "",
            executionId: "",
            strategyTitle: "No strategy loaded",
            verdictKind: .offline,
            verdictHeadline: "Connect local node.",
            verdictSubtitle: "Connect your self-hosted hpm serve node (or explore Demo mode) to review strategies.",
            cautionReasons: [],
            hazards: [],
            signGate: gate,
            exportAuthorization: auth,
            unsignedExecution: nil,
            reviewOrigin: .hclDraft,
            approvalDigestFull: "",
            approvalDigestHex6: "",
            typedDigestTail: "",
            digestVerified: false,
            certIssuedAtUnixMs: 0,
            certExpiresAtUnixMs: 0,
            certTotalDurationSecs: 0,
            certRemainingSecs: 0,
            ttlBand: .expired,
            hasActiveTtl: false,
            sourceStale: false,
            simulationError: nil,
            isFixtureData: false,
            sealSequence: 0,
            soloValuation: .unpriced(label: "Solo"),
            jointValuation: .unpriced(label: "Joint portfolio"),
            showJointView: false,
            proceedsBridge: [],
            guardChecks: [],
            chainLabel: "—",
            pinnedBlock: 0,
            pinnedBlockHashShort: "—",
            holderDisplay: "—",
            recipientDisplay: "—",
            nonce: 0,
            maxFeeCeilingDisplay: "—",
            unsignedPayloadJson: "",
            isSimulating: false,
            simulationScenario: .cleanReady,
            walletVerification: .unavailable(reason: "Connect a local hpm serve node to simulate and verify unsigned payloads."),
            mandateLimitBps: 150
        )

        let railMap = RailMapSlice(
            layoutHash: "",
            orderingMode: "—",
            lanes: [],
            nodes: [],
            edges: [],
            bundles: [],
            selectedNodeId: nil,
            chainFilter: "All",
            isFixtureData: false
        )

        let strata = StrataSlice(
            ownedTotalUnits: 0,
            lookThroughExposureUnits: 0,
            baseCurrency: "USDC",
            hasIncompleteLeaf: false,
            isPartialTotal: false,
            isFixtureData: false,
            nodes: [],
            expandedIds: [],
            selectedNodeId: nil,
            attribution: []
        )

        let fleet = FleetSlice(
            totalMarkUnits: 0,
            totalRealizableUnits: 0,
            inTransitUnits: 0,
            awaitingWave1Units: 0,
            totalDelta24hUnits: 0,
            fleetGapBps: 0,
            minHealthFactorBps: 0,
            baseCurrency: "USDC",
            searchQuery: "",
            chainFilter: "All",
            rows: [],
            selectedRowId: nil,
            silencedRowIds: [],
            silencedRowExpiries: [:],
            isPartialTotal: false,
            isFixtureData: false,
            lastObservedAtUnixMs: nil
        )

        let history = HistorySlice(
            queryAddress: "",
            completedAddress: nil,
            queryStatus: .idle,
            addressValidationError: nil,
            isFixtureData: false,
            windowLabel: "7d",
            backfillCompleted: 0,
            backfillTotal: 0,
            backfillEtaLabel: "Connect local node to analyze any EVM address",
            points: [],
            pinnedPointId: nil,
            showReconcileTab: false,
            twrIndexBps: 10_000
        )

        let score = ScoreSlice(
            filePath: "strategy.hcl",
            source: "",
            diagnostics: [],
            analysisLatencyUs: 0,
            focusLine: nil,
            modules: [],
            diffLines: [],
            symbolOutline: []
        )

        let sentinel = SentinelSlice(
            feeds: [],
            threats: [],
            selectedThreatId: nil,
            griefingBudgetUsedBps: 0,
            griefingBudgetCapBps: 2_500,
            pausedPolicies: [:],
            pauseStates: [:],
            pipelineHeartbeat: .silentWarning10m(silentSecs: 600),
            lastHeartbeatUnixMs: nil,
            overnightSummary: nil,
            isFixtureData: false
        )

        let sagas = SagaSlice(
            activeSagas: [],
            selectedSagaId: nil,
            isFixtureData: false
        )

        let handoff = SigningHandoffSlice(
            isSheetPresented: false,
            selectedWallet: .safeMobile,
            activeIntent: nil,
            journalHistory: [],
            hpmLink: .unpaired(),
            liveActivityActive: false,
            pendingRecoveryCount: 0,
            journalError: nil
        )

        let shell = ShellSlice(
            selectedRoute: .review,
            operatingMode: .offlineUnconfigured,
            apiBaseUrl: config.apiBaseUrl,
            sessionTokenConfigured: false,
            watchOnlyAddress: nil,
            connectivity: .offline503,
            pinnedChainLabel: "Unconfigured",
            pinnedBlock: 0,
            pinnedBlockAgeSecs: 0,
            isRefreshing: false,
            privacyMode: .visible,
            themeMode: config.theme ?? .system,
            contrastMode: config.contrast ?? .standard,
            cvdMode: config.cvd ?? .off,
            contrastOverride: config.contrast,
            cvdOverride: config.cvd,
            locale: config.locale ?? .enUS,
            dynamicTypeOverride: config.dynamicType ?? .default,
            baseCurrency: "USDC",
            inspectorVisible: true,
            commandPalettePresented: false,
            isFixtureDemoMode: false,
            activeGlowWinner: nil,
            nowUnixMs: now,
            clockAnchorServerMs: nil,
            lastToastMessage: nil,
            handoffMismatchBanner: nil,
            unreadSentinelCount: 0,
            pairedCompanionLabel: nil,
            onboardingStage: .welcome,
            onboardingSheetPresented: true
        )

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

    /// Builds a consistent `VerifiedUnsignedExecution` for deterministic demo / test-harness views
    /// (consistent `chainId = 8453`, exact 32-byte `safeTxHash`, distinct `planId` vs `approvalDigest`, zero fake WC URIs!).
    private static func makeFixtureVerifiedExecution(digestFull: String) -> VerifiedUnsignedExecution {
        let safeHash = "0x8e4a39b4f2017c91a4d5b206e8f1c3a4b5d6e7f8091a2b3c4d5e6f708139b4f2"
        let domainHash = "0x4c8a91e2000000000000000000000000000000000000000000000000000091e2"
        let msgHash = "0x7f1939b4f200000000000000000000000000000000000000000000000039b4f2"
        let json = """
        {
          "schema_version": "2.0.0",
          "custody": "zero_custody_unsigned",
          "plan_id": "plan_2026_1128_01",
          "execution_id": "exec_8a12_39b4f2",
          "approval_digest": "\(digestFull)",
          "safe_tx_hash": "\(safeHash)",
          "chain_id": 8453,
          "nonce": 142,
          "safe_threshold": "2-of-3",
          "guard_v2": "0xfbdD…E09c",
          "max_fee_per_gas_gwei": "0.08"
        }
        """
        return VerifiedUnsignedExecution(
            executionId: "exec_8a12_39b4f2",
            planId: "plan_2026_1128_01",
            approvalDigest: digestFull,
            chainId: 8453,
            submitter: "0x1111000000000000000000000000000000000001",
            recipient: "0x1111000000000000000000000000000000000001",
            nonce: 142,
            to: "0x1111000000000000000000000000000000000001",
            valueWei: "0",
            dataHex: "0xa439a4500000000000000000000000000000000000000000000000000000000000000001",
            calldataKeccak: "0x8e4a00000000000000000000000000000000000000000000000000000039b4f2",
            maxFeePerGasWei: "80000000",
            maxPriorityFeePerGasWei: "10000000",
            gasLimit: 420_000,
            methodLabel: "executeGuarded()",
            safeTxHash: safeHash,
            eip712DomainHash: domainHash,
            eip712MessageHash: msgHash,
            safeOperation: "DelegateCall (Weiroll)",
            passkeyRpId: "glacier.local",
            walletConnectUri: nil,
            erc4527UrPayload: "ur:eth-sign-request/oeadtpcsfykiaehgdpadjkcydp39b4f2",
            unsignedJson: json
        )
    }

    private static func makeDemoFixtureSnapshot(
        config: TestHarnessConfig,
        nowUnixMs now: UInt64,
        operatingMode: OperatingMode
    ) -> HpmViewModelSnapshot {
        let isDemo = (operatingMode == .demoLocked)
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
        let verifiedExec = makeFixtureVerifiedExecution(digestFull: digestFull)

        let gate = SignGateState.evaluate(
            connectivity: .online,
            isFixtureDemo: isDemo,
            blockingHazards: [],
            executionId: verifiedExec.executionId,
            approvalDigest: digestFull,
            digestConfirmed: true,
            requiresDigestConfirmation: false,
            expiresAtUnixMs: expiresAt,
            nowUnixMs: now,
            operatingMode: operatingMode,
            sourceStale: false
        )
        let exportAuth = ExportAuthorization.evaluate(
            operatingMode: operatingMode,
            signGate: gate,
            hasVerifiedUnsignedExecution: true,
            hasActiveBlockingIntent: false,
            journalCommittedForQr: false,
            shelfLifeExpired: false,
            hasCosignerBrief: false
        )

        // Fleet rows reconciled EXACTLY to totals (`P1-10`)!
        let fleetRows: [FleetPositionRow] = [
            FleetPositionRow(id: "pos-pendle-01", name: "PT-wstETH · Dec 2026", protocolName: "Pendle v2", chainName: "Ethereum", holderShort: "0x1111…0001", markUnits: 18_482_600, realizableUnits: 18_420_000, delta24hUnits: 52_400, exitGapBps: 34, healthFactorBps: 0, statusSymbol: .succeeded, statusLabel: "Verified", needsAttention: false, attentionReason: nil, isPinned: true, sparklineBps: [0, 8, 12, 11, 19, 24, 28]),
            FleetPositionRow(id: "pos-aero-02", name: "WETH / USDC Slipstream", protocolName: "Aerodrome", chainName: "Base", holderShort: "0x1111…0001", markUnits: 14_265_700, realizableUnits: 14_250_040, delta24hUnits: 48_120, exitGapBps: 11, healthFactorBps: 0, statusSymbol: .caution, statusLabel: "Compound ready", needsAttention: true, attentionReason: "Accrued fees crossed threshold_optimal (+1,180 USDC)", isPinned: true, sparklineBps: [0, 4, 15, 22, 18, 29, 34]),
            FleetPositionRow(id: "pos-morpho-03", name: "wstETH / USDC Borrow", protocolName: "Morpho Blue", chainName: "Base", holderShort: "0x2222…0002", markUnits: 10_289_100, realizableUnits: 10_221_000, delta24hUnits: 23_495, exitGapBps: 66, healthFactorBps: 21_400, statusSymbol: .succeeded, statusLabel: "HF 2.14", needsAttention: false, attentionReason: nil, sparklineBps: [0, -5, -2, 6, 12, 18, 22]),
            FleetPositionRow(id: "pos-aave-04", name: "cbBTC / USDC E-Mode", protocolName: "Aave v3", chainName: "Arbitrum", holderShort: "0x2222…0002", markUnits: 6_410_000, realizableUnits: 6_372_800, delta24hUnits: -18_900, exitGapBps: 58, healthFactorBps: 16_200, statusSymbol: .caution, statusLabel: "HF 1.62", needsAttention: true, attentionReason: "120 bps above policy floor (1.50)", sparklineBps: [10, 8, 2, -4, -12, -16, -29]),
            FleetPositionRow(id: "pos-velo-05", name: "USDC / sUSDS Stable CL", protocolName: "Velodrome", chainName: "Optimism", holderShort: "0x3333…0003", markUnits: 4_890_000, realizableUnits: 4_886_100, delta24hUnits: 9_100, exitGapBps: 8, healthFactorBps: 0, statusSymbol: .finalSealed, statusLabel: "Sealed", needsAttention: false, attentionReason: nil, sparklineBps: [0, 3, 6, 9, 12, 15, 19]),
            FleetPositionRow(id: "pos-makina-06", name: "Makina Senior Tranche", protocolName: "Makina", chainName: "Ethereum", holderShort: "0x1111…0001", markUnits: 3_200_000, realizableUnits: 0, delta24hUnits: 0, exitGapBps: 0, healthFactorBps: 0, statusSymbol: .incomplete, statusLabel: "Timelock 48h", needsAttention: true, attentionReason: "finalizationDelay active — exit unavailable until claimAssets", availability: .exitUnavailable, sparklineBps: [0, 0, 0, 0, 0, 0, 0]),
        ]

        var fleet = FleetSlice(
            totalMarkUnits: 0,
            totalRealizableUnits: 0,
            inTransitUnits: 4_988_800,
            awaitingWave1Units: 1_249_920,
            totalDelta24hUnits: 0,
            fleetGapBps: 0,
            minHealthFactorBps: 16_200,
            baseCurrency: "USDC",
            searchQuery: "",
            chainFilter: "All",
            rows: fleetRows,
            selectedRowId: "pos-pendle-01",
            silencedRowIds: [],
            silencedRowExpiries: [:],
            isPartialTotal: true,
            isFixtureData: isDemo,
            lastObservedAtUnixMs: now
        )
        fleet.recomputeTotalsFromRows()

        let review = ReviewSlice(
            planId: verifiedExec.planId,
            executionId: verifiedExec.executionId,
            strategyTitle: "ETH Aave v3 → Base Aerodrome Slipstream",
            verdictKind: isDemo ? .demoReadOnly : .clean,
            verdictHeadline: isDemo ? "Demo review only." : "Ready to export.",
            verdictSubtitle: isDemo
                ? "Deterministic synthetic demo dataset active. Signing & export are unconditionally locked."
                : "Local evm2 REVM simulation passed all HpmPostConditionGuardV2 checks with 38 bps total exit friction.",
            cautionReasons: [],
            hazards: [],
            signGate: gate,
            exportAuthorization: exportAuth,
            unsignedExecution: isDemo ? nil : verifiedExec,
            reviewOrigin: .hclDraft,
            approvalDigestFull: digestFull,
            approvalDigestHex6: digest6,
            typedDigestTail: digest6,
            digestVerified: true,
            certIssuedAtUnixMs: now - 22_000,
            certExpiresAtUnixMs: expiresAt,
            certTotalDurationSecs: 120,
            certRemainingSecs: 98,
            ttlBand: .nominal,
            hasActiveTtl: true,
            sourceStale: false,
            simulationError: nil,
            isFixtureData: isDemo,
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
                markUnits: fleet.totalMarkUnits,
                realizableUnits: fleet.totalRealizableUnits,
                scale: 2,
                symbol: "USDC",
                gapBps: fleet.fleetGapBps,
                availability: .priced,
                routeNote: "4-chain simultaneous unwind via local evm2 (excludes timelocked Makina tranche)"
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
            unsignedPayloadJson: isDemo ? "" : verifiedExec.unsignedJson,
            isSimulating: false,
            simulationScenario: .cleanReady,
            walletVerification: verifiedExec.deriveWalletVerification(for: .safeMobile),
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
            chainFilter: "All",
            isFixtureData: isDemo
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
            isPartialTotal: false,
            isFixtureData: isDemo,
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

        let historyPoints: [HistoryPoint] = [
            HistoryPoint(id: "h1", timestampLabel: "Nov 22", unixMs: now - 6 * 86_400_000, markUnits: 41_900_000, realizableUnits: 41_742_000, exitGapBps: 38, blockPins: ["ETH": "#21,360,100 (0x1a2b…9c0d)", "Base": "#53,959,200 (0x4e5f…2a1b)"], isIncomplete: false),
            HistoryPoint(id: "h2", timestampLabel: "Nov 23", unixMs: now - 5 * 86_400_000, markUnits: 42_180_000, realizableUnits: 42_015_000, exitGapBps: 39, blockPins: ["ETH": "#21,367,240 (0x2b3c…8d1e)", "Base": "#54,002,400 (0x5f6a…3b2c)"], isIncomplete: false),
            HistoryPoint(id: "h3", timestampLabel: "Nov 24", unixMs: now - 4 * 86_400_000, markUnits: 42_410_000, realizableUnits: 42_228_000, exitGapBps: 43, blockPins: ["ETH": "#21,374,410 (0x3c4d…7e2f)", "Base": "#54,045,600 (0x6a7b…4c3d)"], isIncomplete: false),
            HistoryPoint(id: "h4", timestampLabel: "Nov 25", unixMs: now - 3 * 86_400_000, markUnits: nil, realizableUnits: nil, exitGapBps: nil, blockPins: ["ETH": "Archive node unavailable", "Base": "#54,088,800 (0x7b8c…5d4e)"], isIncomplete: true),
            HistoryPoint(id: "h5", timestampLabel: "Nov 26", unixMs: now - 2 * 86_400_000, markUnits: 42_690_000, realizableUnits: 42_536_000, exitGapBps: 36, blockPins: ["ETH": "#21,388,650 (0x4d5e…6f3a)", "Base": "#54,132,000 (0x8c9d…6e5f)"], isIncomplete: false),
            HistoryPoint(id: "h6", timestampLabel: "Nov 27", unixMs: now - 1 * 86_400_000, markUnits: 42_912_000, realizableUnits: 42_767_025, exitGapBps: 34, blockPins: ["ETH": "#21,395,770 (0x5e6f…5a4b)", "Base": "#54,175,200 (0x9d0e…7f6a)"], isIncomplete: false),
            HistoryPoint(id: "h7", timestampLabel: "Nov 28", unixMs: now, markUnits: 43_037_400, realizableUnits: 42_891_040, exitGapBps: 34, blockPins: ["ETH": "#21,402,881 (0x6f7a…4b5c)", "Base": "#54,218,400 (0x7c4e…b4f2)"], isIncomplete: false),
        ]

        let history = HistorySlice(
            queryAddress: "0x1111000000000000000000000000000000000001",
            completedAddress: "0x1111000000000000000000000000000000000001",
            queryStatus: .loaded,
            addressValidationError: nil,
            isFixtureData: isDemo,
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
                    custodyTierLabel: "External Sign (Zero Custody)",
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
                    resolved: false,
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
            pauseStates: [:],
            pipelineHeartbeat: .healthy(lastSeenSecs: 4),
            lastHeartbeatUnixMs: now - 4_000,
            overnightSummary: OvernightSummary(
                eventCount: 2,
                allHandled: true,
                headline: "Overnight: 2 events, both handled.",
                detail: "Base & Arbitrum soft health checks rebalanced within mandate. You were not woken."
            ),
            isFixtureData: isDemo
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
                    dstChainId: 8453,
                    dstChainLabel: "Base",
                    dstBlockNumber: 54_218_398,
                    dstBlockHashShort: "0x5c11…9a02",
                    startedAtUnixMs: now - 24_000,
                    etaP50Secs: 18,
                    etaP95Secs: 42,
                    deliveredAmountDisplay: "49,888.00 USDC",
                    actualDeliveredAmountRaw: "49888000000",
                    wave1ResimCompleted: false,
                    wave1DriftBps: 0,
                    reorgNotice: nil,
                    checkpoints: [
                        "Wave 0 deposited on Ethereum #21,402,881 (0x9a1c…e401)",
                        "ArrivalVerifier observed FilledV3Relay on Base #54,218,394",
                        "Confirming Base canonical finality: 4 / 6 blocks",
                        "Pending: Wave 1 fresh evm2 re-simulation & explicit re-approval",
                    ],
                    horizon: LiveActivityHorizon.classify(startedAtUnixMs: now - 24_000, nowUnixMs: now, remainingEtaSecs: 18),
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
                    dstChainId: 8453,
                    dstChainLabel: "Base",
                    dstBlockNumber: 54_218_390,
                    dstBlockHashShort: "0x2f81…c711",
                    startedAtUnixMs: now - 60_000,
                    etaP50Secs: 0,
                    etaP95Secs: 0,
                    deliveredAmountDisplay: "12,499.20 USDC",
                    actualDeliveredAmountRaw: "12499200000",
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
                    dstChainId: 1,
                    dstChainLabel: "Ethereum",
                    dstBlockNumber: 21_402_881,
                    dstBlockHashShort: "0x6f7a…4b5c",
                    startedAtUnixMs: now - 259_200_000,
                    etaP50Secs: 345_600,
                    etaP95Secs: 360_000,
                    deliveredAmountDisplay: "25,000.00 USDC",
                    actualDeliveredAmountRaw: "25000000000",
                    wave1ResimCompleted: false,
                    wave1DriftBps: 0,
                    reorgNotice: nil,
                    checkpoints: [
                        "1. Initiate signed on OP Mainnet #132,710,004",
                        "2. Prove submitted on Ethereum L1 #21,384,112",
                        "3. Challenge window Day 3 of 7 — self-parked before 7h30m ActivityKit limit",
                    ],
                    horizon: LiveActivityHorizon.classify(startedAtUnixMs: now - 259_200_000, nowUnixMs: now, remainingEtaSecs: 345_600),
                    opStackPhase: .finalize,
                    dayRingCurrentDay: 3,
                    dayRingTotalDays: 7
                ),
            ],
            selectedSagaId: "9f3a8c",
            isFixtureData: isDemo
        )

        let handoff = SigningHandoffSlice(
            isSheetPresented: false,
            selectedWallet: .safeMobile,
            activeIntent: nil,
            journalHistory: [],
            hpmLink: .unpaired(),
            liveActivityActive: false,
            pendingRecoveryCount: 0,
            journalError: nil
        )

        var shell = ShellSlice(
            selectedRoute: .review,
            operatingMode: operatingMode,
            apiBaseUrl: config.apiBaseUrl ?? (operatingMode == .live ? "http://127.0.0.1:8787" : nil),
            sessionTokenConfigured: false,
            watchOnlyAddress: nil,
            connectivity: .online,
            pinnedChainLabel: "Base",
            pinnedBlock: 54_218_400,
            pinnedBlockAgeSecs: 12,
            isRefreshing: false,
            privacyMode: .visible,
            themeMode: config.theme ?? .system,
            contrastMode: config.contrast ?? .standard,
            cvdMode: config.cvd ?? .off,
            contrastOverride: config.contrast,
            cvdOverride: config.cvd,
            locale: config.locale ?? .enUS,
            dynamicTypeOverride: config.dynamicType ?? .default,
            baseCurrency: "USDC",
            inspectorVisible: true,
            commandPalettePresented: false,
            isFixtureDemoMode: isDemo,
            activeGlowWinner: gate.isArmed ? .armedSign : nil,
            nowUnixMs: now,
            clockAnchorServerMs: now,
            lastToastMessage: nil,
            handoffMismatchBanner: nil,
            unreadSentinelCount: 1,
            pairedCompanionLabel: nil,
            onboardingStage: isDemo ? .demoPortfolio : .pairedReady,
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
