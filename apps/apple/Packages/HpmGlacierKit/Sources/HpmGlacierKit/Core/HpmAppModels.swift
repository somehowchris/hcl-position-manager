import Foundation
import SwiftUI

// MARK: - Canonical Routes & Appearance Modes

/// Top-level native routes matching `crates/hpm-app-core` and SPEC-17 §1.2.
public enum HpmRoute: String, CaseIterable, Codable, Hashable, Identifiable, Sendable {
    case review
    case railMap = "railmap"
    case score
    case fleet
    case strata
    case history
    case sentinel
    case sagas

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .review: return "Review Desk"
        case .railMap: return "Rail Map"
        case .score: return "Score"
        case .fleet: return "Ledger Wall"
        case .strata: return "Strata"
        case .history: return "History"
        case .sentinel: return "Sentinel Shield"
        case .sagas: return "Active Sagas"
        }
    }

    public var compactTitle: String {
        switch self {
        case .review: return "Review"
        case .railMap: return "Rails"
        case .score: return "Score"
        case .fleet: return "Fleet"
        case .strata: return "Strata"
        case .history: return "History"
        case .sentinel: return "Sentinel"
        case .sagas: return "Sagas"
        }
    }

    public var symbol: GlacierSymbol {
        switch self {
        case .review: return .finalSealed
        case .railMap: return .atomicBundle
        case .score: return .simulated
        case .fleet: return .succeeded
        case .strata: return .incomplete
        case .history: return .queued
        case .sentinel: return .live
        case .sagas: return .bridgeAttested
        }
    }

    public var keyboardIndex: Int {
        switch self {
        case .review: return 1
        case .railMap: return 2
        case .score: return 3
        case .fleet: return 4
        case .strata: return 5
        case .history: return 6
        case .sentinel: return 7
        case .sagas: return 8
        }
    }

    public enum SidebarSection: String, CaseIterable, Sendable {
        case execution = "Execution"
        case portfolio = "Portfolio"
        case protection = "Protection"

        public var routes: [HpmRoute] {
            switch self {
            case .execution: return [.review, .railMap, .score]
            case .portfolio: return [.fleet, .strata, .history]
            case .protection: return [.sentinel, .sagas]
            }
        }
    }
}

public enum HpmThemeMode: String, Codable, Hashable, CaseIterable, Sendable {
    case system
    case light
    case dark

    public var preferredColorScheme: ColorScheme? {
        switch self {
        case .system: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }
}

public enum HpmPrivacyMode: String, Codable, Hashable, CaseIterable, Sendable {
    case visible
    case redacted

    public var isRedacted: Bool { self == .redacted }
}

/// Connectivity status decoding both `offline503` and Rust's canonical `offline_503` wire tag.
public enum HpmConnectivityState: String, Codable, Hashable, Sendable {
    case online
    case degraded
    case offline503 = "offline_503"

    public init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
        switch raw {
        case "online":
            self = .online
        case "degraded":
            self = .degraded
        case "offline_503", "offline503":
            self = .offline503
        default:
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Unknown HpmConnectivityState raw value: \(raw)"
            )
        }
    }
}

public enum HpmDynamicTypeOverride: String, Codable, Hashable, CaseIterable, Sendable {
    case `default`
    case xSmall
    case ax3 = "AX3"
    case ax5 = "AX5"

    public var rustCoreTag: String {
        switch self {
        case .default: return "default"
        case .xSmall: return "x_small"
        case .ax3: return "ax3"
        case .ax5: return "ax5"
        }
    }

    public var swiftUISize: DynamicTypeSize? {
        switch self {
        case .default: return nil
        case .xSmall: return .xSmall
        case .ax3: return .accessibility3
        case .ax5: return .accessibility5
        }
    }
}

// MARK: - TestHarnessConfig (All 9 HPM_TEST_* Launch Env Vars, Gated Strictly Behind DEBUG || HPM_ALLOW_TEST_HARNESS)

/// Deterministic testing configuration parsing the 9 canonical `HPM_TEST_*` environment variables.
/// In Release builds (`!DEBUG && !HPM_ALLOW_TEST_HARNESS`), `fromEnvironment()` ALWAYS returns an
/// empty configuration with zero test overrides (`P0-01` / `P1-02`).
public struct TestHarnessConfig: Codable, Equatable, Sendable {
    public var frozenClockMs: UInt64?
    public var disableMotion: Bool
    public var motionPhase: Double?
    public var theme: HpmThemeMode?
    public var contrast: GlacierContrastMode?
    public var cvd: GlacierCvdMode?
    public var locale: GlacierLocale?
    public var dynamicType: HpmDynamicTypeOverride?
    public var fixtureMode: Bool
    public var apiBaseUrl: String?
    public var simulatedLiveArmedForTests: Bool

    public init(
        frozenClockMs: UInt64? = nil,
        disableMotion: Bool = false,
        motionPhase: Double? = nil,
        theme: HpmThemeMode? = nil,
        contrast: GlacierContrastMode? = nil,
        cvd: GlacierCvdMode? = nil,
        locale: GlacierLocale? = nil,
        dynamicType: HpmDynamicTypeOverride? = nil,
        fixtureMode: Bool = false,
        apiBaseUrl: String? = nil,
        simulatedLiveArmedForTests: Bool = false
    ) {
        self.frozenClockMs = frozenClockMs
        self.disableMotion = disableMotion
        self.motionPhase = motionPhase
        self.theme = theme
        self.contrast = contrast
        self.cvd = cvd
        self.locale = locale
        self.dynamicType = dynamicType
        self.fixtureMode = fixtureMode
        self.apiBaseUrl = apiBaseUrl
        #if DEBUG || HPM_ALLOW_TEST_HARNESS
        self.simulatedLiveArmedForTests = simulatedLiveArmedForTests
        #else
        self.simulatedLiveArmedForTests = false
        #endif
    }

    /// True ONLY in Debug / Test Harness builds where scenario switches and test hooks are compiled in.
    public static var isTestHarnessEnabled: Bool {
        #if DEBUG || HPM_ALLOW_TEST_HARNESS
        return true
        #else
        return false
        #endif
    }

    public static func fromEnvironment(_ env: [String: String] = ProcessInfo.processInfo.environment) -> TestHarnessConfig {
        var config = TestHarnessConfig()
        // Allow user-supplied local node URL in all builds (strictly self-hosted, ADR-001).
        if let rawUrl = env["HPM_API_URL"]?.trimmingCharacters(in: .whitespacesAndNewlines), !rawUrl.isEmpty {
            config.apiBaseUrl = rawUrl
        }
        #if DEBUG || HPM_ALLOW_TEST_HARNESS
        if let rawClock = env["HPM_TEST_FROZEN_CLOCK_MS"], let parsed = UInt64(rawClock) {
            config.frozenClockMs = parsed
        }
        if let rawMotion = env["HPM_TEST_DISABLE_MOTION"] {
            config.disableMotion = (rawMotion == "1" || rawMotion.lowercased() == "true")
        }
        if let rawPhase = env["HPM_TEST_MOTION_PHASE"], let parsed = Double(rawPhase) {
            config.motionPhase = min(max(parsed, 0.0), 1.0)
        }
        if let rawTheme = env["HPM_TEST_THEME"]?.lowercased() {
            switch rawTheme {
            case "light": config.theme = .light
            case "dark": config.theme = .dark
            default: break
            }
        }
        if let rawContrast = env["HPM_TEST_CONTRAST"]?.lowercased() {
            switch rawContrast {
            case "more": config.contrast = .more
            case "standard": config.contrast = .standard
            default: break
            }
        }
        if let rawCvd = env["HPM_TEST_CVD"]?.lowercased() {
            switch rawCvd {
            case "plus": config.cvd = .plus
            case "off": config.cvd = .off
            default: break
            }
        }
        if let rawLocale = env["HPM_TEST_LOCALE"] {
            switch rawLocale {
            case "en-US": config.locale = .enUS
            case "de-CH": config.locale = .deCH
            case "pseudo": config.locale = .pseudo
            default: break
            }
        }
        if let rawType = env["HPM_TEST_DYNAMIC_TYPE"] {
            switch rawType {
            case "default": config.dynamicType = .default
            case "xSmall": config.dynamicType = .xSmall
            case "AX3": config.dynamicType = .ax3
            case "AX5": config.dynamicType = .ax5
            default: break
            }
        }
        if let rawFixture = env["HPM_TEST_FIXTURE_MODE"] {
            config.fixtureMode = (rawFixture == "1" || rawFixture.lowercased() == "true")
        }
        if let rawLiveArm = env["HPM_TEST_SIMULATED_LIVE_ARMED"] {
            config.simulatedLiveArmedForTests = (rawLiveArm == "1" || rawLiveArm.lowercased() == "true")
        }
        #endif
        return config
    }

    /// Serializes exact `snake_case` JSON accepted by Rust `FixtureConfigOverlay`
    /// (`#[serde(default, deny_unknown_fields)]` in `integrations/hpm-app-ffi/src/core_handle.rs`).
    public func toRustCoreConfigJson() -> String {
        struct RustOverlay: Encodable {
            let frozen_clock_ms: UInt64?
            let motion: String
            let motion_phase_bps: UInt16?
            let theme: String?
            let cvd: String?
            let contrast: String?
            let dynamic_type: String?
            let locale: String?
            let fixture_mode: Bool
        }
        let phaseBps: UInt16? = motionPhase.map { phase in
            let clamped = min(max(phase, 0.0), 1.0)
            return UInt16((clamped * 10_000.0).rounded())
        }
        let overlay = RustOverlay(
            frozen_clock_ms: frozenClockMs,
            motion: disableMotion ? "disabled" : "enabled",
            motion_phase_bps: phaseBps,
            theme: theme?.rawValue,
            cvd: cvd?.rawValue,
            contrast: contrast?.rawValue,
            dynamic_type: dynamicType?.rustCoreTag,
            locale: locale?.rawValue,
            fixture_mode: fixtureMode
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let data = try? encoder.encode(overlay), let json = String(data: data, encoding: .utf8) else {
            return "{}"
        }
        return json
    }

    public func toJsonString() -> String {
        toRustCoreConfigJson()
    }
}

// MARK: - Single Authoritative 6-State Fail-Closed SignGateState (ADR-031 §2.2 / NAT-002)

/// TTL countdown band governing the Saffron Clock Rule (SPEC-16 §5.4 / NAT-005).
public enum TtlBand: String, Codable, Hashable, Sendable {
    case nominal    // > 20s remaining -> glacier fill (ink under CVD+)
    case warning    // 1..=20s remaining -> saffronMark strictly (ink under CVD+)
    case expired    // 0s remaining -> garnetMark ("Expired — Do not sign")

    public static func from(remainingSeconds: Int) -> TtlBand {
        if remainingSeconds <= 0 { return .expired }
        if remainingSeconds <= 20 { return .warning }
        return .nominal
    }
}

/// Exact 6-state fail-closed signing predicate (ADR-031 §2.2 / SPEC-17 §2.2).
/// Every shell binds Export, Copy, Download, and External Wallet Handoff strictly to this enum!
public enum SignGateState: Codable, Equatable, Hashable, Sendable {
    case lockedOffline(reason: String)
    case lockedHazard(reasons: [String])
    case lockedExpired(expiredAtUnixMs: UInt64)
    case lockedMissingDigest(reason: String)
    case lockedDemoMode
    case armed(executionId: String, approvalDigest: String, expiresAtUnixMs: UInt64, ttlBand: TtlBand)

    public var isArmed: Bool {
        if case .armed = self { return true }
        return false
    }

    public var isGarnetLocked: Bool {
        switch self {
        case .lockedHazard, .lockedExpired:
            return true
        default:
            return false
        }
    }

    public var digestHex6: String? {
        if case let .armed(_, digest, _, _) = self {
            return String(digest.replacingOccurrences(of: "0x", with: "").suffix(6)).lowercased()
        }
        return nil
    }

    public var lockTitle: String {
        switch self {
        case .lockedOffline: return "Export locked · Offline"
        case .lockedHazard: return "Do not sign · Hazard"
        case .lockedExpired: return "Expired — Do not sign"
        case .lockedMissingDigest: return "Verify digest to arm"
        case .lockedDemoMode: return "Demo mode · Locked"
        case .armed: return "Hand off unsigned payload"
        }
    }

    public var recoverySentence: String {
        switch self {
        case let .lockedOffline(reason):
            return reason.isEmpty ? "Backend offline — nothing to sign. Connect hpm serve or check eRPC." : reason
        case let .lockedHazard(reasons):
            return reasons.first ?? "Critical guard violation blocks approval. Inspect step in Score."
        case .lockedExpired:
            return "Simulation certificate expired. Re-simulate at the current block pin before signing."
        case let .lockedMissingDigest(reason):
            return reason.isEmpty ? "Enter the 6-hex approval digest tail and run fresh REVM simulation." : reason
        case .lockedDemoMode:
            return "Demo mode is permanently read-only. Connect your local hpm serve node to prepare live transactions."
        case let .armed(_, digest, _, band):
            let tail = String(digest.replacingOccurrences(of: "0x", with: "").suffix(6)).lowercased()
            if band == .warning {
                return "Certificate expiring soon. Verify wallet fields externally (plan digest \(tail))."
            }
            return "Exports unsigned payload only (zero key custody). Verify wallet fields externally."
        }
    }

    /// Evaluates the single pure fail-closed predicate shared across Apple fallback/preview paths.
    /// Live runs receive the authoritative state directly from `crates/hpm-app-core`.
    public static func evaluate(
        connectivity: HpmConnectivityState,
        isFixtureDemo: Bool,
        blockingHazards: [String],
        executionId: String?,
        approvalDigest: String?,
        digestConfirmed: Bool,
        requiresDigestConfirmation: Bool,
        expiresAtUnixMs: UInt64?,
        nowUnixMs: UInt64,
        operatingMode: OperatingMode? = nil,
        sourceStale: Bool = false
    ) -> SignGateState {
        let effectiveMode: OperatingMode = operatingMode ?? (isFixtureDemo ? .demoLocked : .live)
        switch effectiveMode {
        case .demoLocked:
            return .lockedDemoMode
        case .offlineUnconfigured:
            return .lockedOffline(reason: "Node not configured — connect a local hpm serve node to simulate and export unsigned payloads.")
        case .watchOnly:
            return .lockedOffline(reason: "Watch-only mode is read-only. Connect a local hpm serve node to prepare unsigned transactions.")
        case .live:
            break
        }
        if isFixtureDemo {
            return .lockedDemoMode
        }
        if connectivity == .offline503 {
            return .lockedOffline(reason: "Backend offline — nothing to sign. Start hpm serve or check eRPC.")
        }
        if !blockingHazards.isEmpty {
            return .lockedHazard(reasons: blockingHazards)
        }
        if sourceStale {
            return .lockedMissingDigest(reason: "Strategy edited or block pin moved — run fresh local REVM simulation before signing.")
        }
        guard let executionId, !executionId.isEmpty,
              let approvalDigest, !approvalDigest.isEmpty,
              let expiresAtUnixMs else {
            return .lockedMissingDigest(reason: "Fresh local evm2 REVM simulation required to issue certificate.")
        }
        if nowUnixMs >= expiresAtUnixMs {
            return .lockedExpired(expiredAtUnixMs: expiresAtUnixMs)
        }
        if requiresDigestConfirmation && !digestConfirmed {
            return .lockedMissingDigest(reason: "Confirm the 6-hex approval digest to unlock external signing handoff.")
        }
        let remainingSecs = Int((expiresAtUnixMs - nowUnixMs) / 1000)
        return .armed(
            executionId: executionId,
            approvalDigest: approvalDigest,
            expiresAtUnixMs: expiresAtUnixMs,
            ttlBand: TtlBand.from(remainingSeconds: remainingSecs)
        )
    }
}

// MARK: - Slice Revisions (10 Coarse Immutable Slices + Isolated Clock, ADR-031 §4)

public struct SliceRevisions: Codable, Equatable, Sendable {
    public var reviewRev: UInt64 = 1
    public var railMapRev: UInt64 = 1
    public var strataRev: UInt64 = 1
    public var fleetRev: UInt64 = 1
    public var historyRev: UInt64 = 1
    public var scoreRev: UInt64 = 1
    public var sentinelRev: UInt64 = 1
    public var sagaRev: UInt64 = 1
    public var handoffRev: UInt64 = 1
    public var shellRev: UInt64 = 1
    public var clockRev: UInt64 = 1

    public init() {}

    private enum CodingKeys: String, CodingKey {
        case reviewRev
        case railMapRev
        case strataRev
        case fleetRev
        case historyRev
        case scoreRev
        case sentinelRev
        case sagaRev
        case handoffRev
        case shellRev
        case clockRev
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.reviewRev = try c.decodeIfPresent(UInt64.self, forKey: .reviewRev) ?? 1
        self.railMapRev = try c.decodeIfPresent(UInt64.self, forKey: .railMapRev) ?? 1
        self.strataRev = try c.decodeIfPresent(UInt64.self, forKey: .strataRev) ?? 1
        self.fleetRev = try c.decodeIfPresent(UInt64.self, forKey: .fleetRev) ?? 1
        self.historyRev = try c.decodeIfPresent(UInt64.self, forKey: .historyRev) ?? 1
        self.scoreRev = try c.decodeIfPresent(UInt64.self, forKey: .scoreRev) ?? 1
        self.sentinelRev = try c.decodeIfPresent(UInt64.self, forKey: .sentinelRev) ?? 1
        self.sagaRev = try c.decodeIfPresent(UInt64.self, forKey: .sagaRev) ?? 1
        self.handoffRev = try c.decodeIfPresent(UInt64.self, forKey: .handoffRev) ?? 1
        self.shellRev = try c.decodeIfPresent(UInt64.self, forKey: .shellRev) ?? 1
        self.clockRev = try c.decodeIfPresent(UInt64.self, forKey: .clockRev) ?? 1
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(reviewRev, forKey: .reviewRev)
        try c.encode(railMapRev, forKey: .railMapRev)
        try c.encode(strataRev, forKey: .strataRev)
        try c.encode(fleetRev, forKey: .fleetRev)
        try c.encode(historyRev, forKey: .historyRev)
        try c.encode(scoreRev, forKey: .scoreRev)
        try c.encode(sentinelRev, forKey: .sentinelRev)
        try c.encode(sagaRev, forKey: .sagaRev)
        try c.encode(handoffRev, forKey: .handoffRev)
        try c.encode(shellRev, forKey: .shellRev)
        try c.encode(clockRev, forKey: .clockRev)
    }
}

/// Dedicated 1 Hz clock slice observed strictly by countdown and freshness-age leaf views.
/// Keeps `store.shell` (`locale`, `privacyMode`, `operatingMode`, etc.) immutable on idle 1 Hz ticks
/// so 5,000-row Fleet/Strata/History workbenches perform zero body diffs while idle.
public struct ClockSlice: Codable, Equatable, Sendable {
    public var nowUnixMs: UInt64
    public var pinnedBlockAgeSecs: Int

    public init(nowUnixMs: UInt64, pinnedBlockAgeSecs: Int) {
        self.nowUnixMs = nowUnixMs
        self.pinnedBlockAgeSecs = pinnedBlockAgeSecs
    }
}

// MARK: - 1. ReviewSlice

public enum VerdictKind: String, Codable, Hashable, Sendable {
    case clean
    case caution
    case incompleteExit
    case criticalHazard
    case expired
    case offline
    case demoReadOnly
}

public struct HazardDetail: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: String
    public let diagCode: String
    public let title: String
    public let blocksApproval: Bool
    public let decodedCall: String
    public let targetAddressDisplay: String
    public let counterfactualLossDisplay: String
    public let scoreFilePath: String
    public let scoreFocusLine: Int
    public let stepId: String

    public init(
        id: String,
        diagCode: String,
        title: String,
        blocksApproval: Bool,
        decodedCall: String,
        targetAddressDisplay: String,
        counterfactualLossDisplay: String,
        scoreFilePath: String,
        scoreFocusLine: Int,
        stepId: String
    ) {
        self.id = id
        self.diagCode = diagCode
        self.title = title
        self.blocksApproval = blocksApproval
        self.decodedCall = decodedCall
        self.targetAddressDisplay = targetAddressDisplay
        self.counterfactualLossDisplay = counterfactualLossDisplay
        self.scoreFilePath = scoreFilePath
        self.scoreFocusLine = scoreFocusLine
        self.stepId = stepId
    }
}

public enum ValuationAvailability: String, Codable, Hashable, Sendable {
    case priced
    case incomplete
    case unpriced
    case exitUnavailable
}

public struct DualValuationDisplay: Codable, Equatable, Hashable, Sendable {
    public let label: String
    public let markUnits: Int64           // scaled 10^-2 integer (ZERO floats!)
    public let realizableUnits: Int64     // scaled 10^-2 integer (ZERO floats!)
    public let scale: Int
    public let symbol: String
    public let gapBps: Int64
    public let availability: ValuationAvailability
    public let routeNote: String

    public init(
        label: String,
        markUnits: Int64,
        realizableUnits: Int64,
        scale: Int = 2,
        symbol: String = "USDC",
        gapBps: Int64,
        availability: ValuationAvailability = .priced,
        routeNote: String = "Local evm2 convex route"
    ) {
        self.label = label
        self.markUnits = markUnits
        self.realizableUnits = realizableUnits
        self.scale = scale
        self.symbol = symbol
        self.gapBps = gapBps
        self.availability = availability
        self.routeNote = routeNote
    }

    public static func unpriced(label: String, symbol: String = "USDC", note: String = "Connect a local hpm serve node to simulate.") -> DualValuationDisplay {
        DualValuationDisplay(
            label: label,
            markUnits: 0,
            realizableUnits: 0,
            scale: 2,
            symbol: symbol,
            gapBps: 0,
            availability: .unpriced,
            routeNote: note
        )
    }

    /// True when exit spread is < 15% (1,500 bps), activating the broken-axis Gap Lens (SPEC-16 §5.3).
    public var needsGapLens: Bool {
        availability == .priced && gapBps > 0 && gapBps < 1_500
    }
}

public struct ProceedsRow: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: String
    public let label: String
    public let category: Category
    public let amountUnits: Int64
    public let predictedUnits: Int64
    public let scale: Int
    public let symbol: String
    public let detail: String

    public enum Category: String, Codable, Hashable, Sendable {
        case gross
        case deduction
        case gas
        case residual
        case net
    }

    public init(
        id: String,
        label: String,
        category: Category,
        amountUnits: Int64,
        predictedUnits: Int64,
        scale: Int = 2,
        symbol: String = "USDC",
        detail: String
    ) {
        self.id = id
        self.label = label
        self.category = category
        self.amountUnits = amountUnits
        self.predictedUnits = predictedUnits
        self.scale = scale
        self.symbol = symbol
        self.detail = detail
    }
}

public struct GuardCheckItem: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: String
    public let selector: String
    public let label: String
    public let passed: Bool
    public let detail: String
    public let blocksApproval: Bool

    public init(id: String, selector: String, label: String, passed: Bool, detail: String, blocksApproval: Bool) {
        self.id = id
        self.selector = selector
        self.label = label
        self.passed = passed
        self.detail = detail
        self.blocksApproval = blocksApproval
    }
}

public struct ReviewSlice: Codable, Equatable, Sendable {
    public var planId: String
    public var executionId: String
    public var strategyTitle: String
    public var verdictKind: VerdictKind
    public var verdictHeadline: String
    public var verdictSubtitle: String
    public var cautionReasons: [String]
    public var hazards: [HazardDetail]
    public var signGate: SignGateState
    public var exportAuthorization: ExportAuthorization
    public var unsignedExecution: VerifiedUnsignedExecution?
    public var reviewOrigin: ReviewOrigin
    public var approvalDigestFull: String
    public var approvalDigestHex6: String
    public var typedDigestTail: String
    public var digestVerified: Bool
    public var certIssuedAtUnixMs: UInt64
    public var certExpiresAtUnixMs: UInt64
    public var certTotalDurationSecs: Int
    public var certRemainingSecs: Int
    public var ttlBand: TtlBand
    public var hasActiveTtl: Bool
    public var sourceStale: Bool
    public var simulationError: String?
    public var isFixtureData: Bool
    public var sealSequence: Int
    public var soloValuation: DualValuationDisplay
    public var jointValuation: DualValuationDisplay
    public var showJointView: Bool
    public var proceedsBridge: [ProceedsRow]
    public var guardChecks: [GuardCheckItem]
    public var chainLabel: String
    public var pinnedBlock: UInt64
    public var pinnedBlockHashShort: String
    public var holderDisplay: String
    public var recipientDisplay: String
    public var nonce: UInt64
    public var maxFeeCeilingDisplay: String
    public var unsignedPayloadJson: String
    public var isSimulating: Bool
    public var simulationScenario: ReviewScenarioPreset
    public var walletVerification: WalletVerificationView
    public var mandateLimitBps: Int64

    public enum ReviewScenarioPreset: String, CaseIterable, Codable, Hashable, Sendable {
        case cleanReady = "Clean"
        case cautionDigest = "Caution"
        case criticalHazard = "Hazard"
        case ttlExpiring = "TTL 16s"
        case expired = "Expired"
    }

    public var blockingHazard: HazardDetail? {
        hazards.first(where: { $0.blocksApproval })
    }

    /// Always returns the active valuation selected for the valuation card.
    /// Note: The Export Dock MUST always bind to `soloValuation` (certified execution proceeds), never `jointValuation` (`P1-09`).
    public var activeValuation: DualValuationDisplay {
        showJointView ? jointValuation : soloValuation
    }

    public var cautionDigestInput: String {
        get { typedDigestTail }
        set { typedDigestTail = newValue }
    }
}

// MARK: - 2. RailMapSlice

public struct RailMapNode: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: String
    public let title: String
    public let protocolName: String
    public let chainId: UInt64
    public let chainName: String
    public let laneIndex: Int
    public let columnIndex: Int
    public let symbol: GlacierSymbol
    public let bundleId: String?
    public let isAsyncBoundary: Bool
    public let amountSummary: String
    public let gasEstimate: String
    public let selectorHex: String
    public let targetContractShort: String
    public let loweredCalldataPreview: String
    public let focusLine: Int

    public init(
        id: String,
        title: String,
        protocolName: String,
        chainId: UInt64,
        chainName: String,
        laneIndex: Int,
        columnIndex: Int,
        symbol: GlacierSymbol,
        bundleId: String?,
        isAsyncBoundary: Bool,
        amountSummary: String,
        gasEstimate: String,
        selectorHex: String,
        targetContractShort: String,
        loweredCalldataPreview: String,
        focusLine: Int
    ) {
        self.id = id
        self.title = title
        self.protocolName = protocolName
        self.chainId = chainId
        self.chainName = chainName
        self.laneIndex = laneIndex
        self.columnIndex = columnIndex
        self.symbol = symbol
        self.bundleId = bundleId
        self.isAsyncBoundary = isAsyncBoundary
        self.amountSummary = amountSummary
        self.gasEstimate = gasEstimate
        self.selectorHex = selectorHex
        self.targetContractShort = targetContractShort
        self.loweredCalldataPreview = loweredCalldataPreview
        self.focusLine = focusLine
    }
}

public struct RailMapEdge: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: String
    public let fromNodeId: String
    public let toNodeId: String
    public let assetLabel: String
    public let isAsync: Bool

    public init(id: String, fromNodeId: String, toNodeId: String, assetLabel: String, isAsync: Bool) {
        self.id = id
        self.fromNodeId = fromNodeId
        self.toNodeId = toNodeId
        self.assetLabel = assetLabel
        self.isAsync = isAsync
    }
}

public struct RailMapBundle: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: String
    public let label: String
    public let chainName: String
    public let laneIndex: Int
    public let startColumn: Int
    public let endColumn: Int

    public init(id: String, label: String, chainName: String, laneIndex: Int, startColumn: Int, endColumn: Int) {
        self.id = id
        self.label = label
        self.chainName = chainName
        self.laneIndex = laneIndex
        self.startColumn = startColumn
        self.endColumn = endColumn
    }
}

public struct RailMapSlice: Codable, Equatable, Sendable {
    public var layoutHash: String
    public var orderingMode: String
    public var lanes: [String]
    public var nodes: [RailMapNode]
    public var edges: [RailMapEdge]
    public var bundles: [RailMapBundle]
    public var selectedNodeId: String?
    public var chainFilter: String
    public var isFixtureData: Bool

    public var selectedNode: RailMapNode? {
        nodes.first(where: { $0.id == selectedNodeId })
    }
}

// MARK: - 3. StrataSlice

public struct CompositionSegment: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: String
    public let kind: Kind
    public let bps: Int64 // positive = right of zero, negative = left of zero

    public enum Kind: String, Codable, Hashable, Sendable {
        case principal
        case nativeYield
        case swapFees
        case incentives
        case feesPaid
        case debt
    }

    public init(id: String, kind: Kind, bps: Int64) {
        self.id = id
        self.kind = kind
        self.bps = bps
    }
}

public struct StrataPositionNode: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: String
    public let name: String
    public let protocolName: String
    public let chainName: String
    public let depth: Int
    public let isLookThroughOnly: Bool
    public let ownedUnits: Int64
    public let markUnits: Int64
    public let exitGapBps: Int64
    public let symbol: GlacierSymbol
    public let composition: [CompositionSegment]
    public let parentId: String?
    public let availability: ValuationAvailability

    public init(
        id: String,
        name: String,
        protocolName: String,
        chainName: String,
        depth: Int,
        isLookThroughOnly: Bool,
        ownedUnits: Int64,
        markUnits: Int64,
        exitGapBps: Int64,
        symbol: GlacierSymbol,
        composition: [CompositionSegment],
        parentId: String?,
        availability: ValuationAvailability = .priced
    ) {
        self.id = id
        self.name = name
        self.protocolName = protocolName
        self.chainName = chainName
        self.depth = depth
        self.isLookThroughOnly = isLookThroughOnly
        self.ownedUnits = ownedUnits
        self.markUnits = markUnits
        self.exitGapBps = exitGapBps
        self.symbol = symbol
        self.composition = composition
        self.parentId = parentId
        self.availability = availability
    }
}

public struct AttributionRow: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: String
    public let label: String
    public let kind: CompositionSegment.Kind
    public let units: Int64
    public let bpsOfPrincipal: Int64

    public init(id: String, label: String, kind: CompositionSegment.Kind, units: Int64, bpsOfPrincipal: Int64) {
        self.id = id
        self.label = label
        self.kind = kind
        self.units = units
        self.bpsOfPrincipal = bpsOfPrincipal
    }
}

public struct StrataSlice: Codable, Equatable, Sendable {
    public var ownedTotalUnits: Int64
    public var lookThroughExposureUnits: Int64
    public var baseCurrency: String
    public var hasIncompleteLeaf: Bool
    public var isPartialTotal: Bool
    public var isFixtureData: Bool
    public var nodes: [StrataPositionNode] {
        didSet { rebuildIndexes() }
    }
    public var expandedIds: Set<String> {
        didSet { rebuildVisibleNodes() }
    }
    public var selectedNodeId: String?
    public var attribution: [AttributionRow]

    /// Precomputed O(1) parent membership set (`id -> has any child node`).
    public private(set) var parentIds: Set<String>
    /// Precomputed O(N) memoized visible tree rows in canonical order.
    public private(set) var visibleNodes: [StrataPositionNode]
    private var nodesById: [String: StrataPositionNode]

    private enum CodingKeys: String, CodingKey {
        case ownedTotalUnits
        case lookThroughExposureUnits
        case baseCurrency
        case hasIncompleteLeaf
        case isPartialTotal
        case isFixtureData
        case nodes
        case expandedIds
        case selectedNodeId
        case attribution
    }

    public init(
        ownedTotalUnits: Int64,
        lookThroughExposureUnits: Int64,
        baseCurrency: String,
        hasIncompleteLeaf: Bool,
        isPartialTotal: Bool,
        isFixtureData: Bool,
        nodes: [StrataPositionNode],
        expandedIds: Set<String>,
        selectedNodeId: String?,
        attribution: [AttributionRow]
    ) {
        self.ownedTotalUnits = ownedTotalUnits
        self.lookThroughExposureUnits = lookThroughExposureUnits
        self.baseCurrency = baseCurrency
        self.hasIncompleteLeaf = hasIncompleteLeaf
        self.isPartialTotal = isPartialTotal
        self.isFixtureData = isFixtureData
        self.nodes = nodes
        self.expandedIds = expandedIds
        self.selectedNodeId = selectedNodeId
        self.attribution = attribution
        let (byId, parents) = Self.buildNodeIndexes(nodes: nodes)
        self.nodesById = byId
        self.parentIds = parents
        self.visibleNodes = Self.computeVisibleNodes(nodes: nodes, nodesById: byId, expandedIds: expandedIds)
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let ownedTotalUnits = try c.decode(Int64.self, forKey: .ownedTotalUnits)
        let lookThroughExposureUnits = try c.decode(Int64.self, forKey: .lookThroughExposureUnits)
        let baseCurrency = try c.decode(String.self, forKey: .baseCurrency)
        let hasIncompleteLeaf = try c.decode(Bool.self, forKey: .hasIncompleteLeaf)
        let isPartialTotal = try c.decode(Bool.self, forKey: .isPartialTotal)
        let isFixtureData = try c.decode(Bool.self, forKey: .isFixtureData)
        let nodes = try c.decode([StrataPositionNode].self, forKey: .nodes)
        let expandedIds = try c.decode(Set<String>.self, forKey: .expandedIds)
        let selectedNodeId = try c.decodeIfPresent(String.self, forKey: .selectedNodeId)
        let attribution = try c.decode([AttributionRow].self, forKey: .attribution)
        self.init(
            ownedTotalUnits: ownedTotalUnits,
            lookThroughExposureUnits: lookThroughExposureUnits,
            baseCurrency: baseCurrency,
            hasIncompleteLeaf: hasIncompleteLeaf,
            isPartialTotal: isPartialTotal,
            isFixtureData: isFixtureData,
            nodes: nodes,
            expandedIds: expandedIds,
            selectedNodeId: selectedNodeId,
            attribution: attribution
        )
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(ownedTotalUnits, forKey: .ownedTotalUnits)
        try c.encode(lookThroughExposureUnits, forKey: .lookThroughExposureUnits)
        try c.encode(baseCurrency, forKey: .baseCurrency)
        try c.encode(hasIncompleteLeaf, forKey: .hasIncompleteLeaf)
        try c.encode(isPartialTotal, forKey: .isPartialTotal)
        try c.encode(isFixtureData, forKey: .isFixtureData)
        try c.encode(nodes, forKey: .nodes)
        try c.encode(expandedIds, forKey: .expandedIds)
        try c.encodeIfPresent(selectedNodeId, forKey: .selectedNodeId)
        try c.encode(attribution, forKey: .attribution)
    }

    public static func == (lhs: StrataSlice, rhs: StrataSlice) -> Bool {
        lhs.ownedTotalUnits == rhs.ownedTotalUnits
            && lhs.lookThroughExposureUnits == rhs.lookThroughExposureUnits
            && lhs.baseCurrency == rhs.baseCurrency
            && lhs.hasIncompleteLeaf == rhs.hasIncompleteLeaf
            && lhs.isPartialTotal == rhs.isPartialTotal
            && lhs.isFixtureData == rhs.isFixtureData
            && lhs.nodes == rhs.nodes
            && lhs.expandedIds == rhs.expandedIds
            && lhs.selectedNodeId == rhs.selectedNodeId
            && lhs.attribution == rhs.attribution
    }

    /// Alias matching Rust `look_through_total_mark` while preserving `lookThroughExposureUnits`.
    public var lookThroughTotalMark: Int64 { lookThroughExposureUnits }

    /// O(1) child existence lookup backed by precomputed `parentIds`.
    public func hasChildren(_ id: String) -> Bool {
        parentIds.contains(id)
    }

    /// O(1) selected node lookup backed by `nodesById`.
    public var selectedNode: StrataPositionNode? {
        selectedNodeId.flatMap { nodesById[$0] }
    }

    private mutating func rebuildIndexes() {
        let (byId, parents) = Self.buildNodeIndexes(nodes: nodes)
        self.nodesById = byId
        self.parentIds = parents
        self.visibleNodes = Self.computeVisibleNodes(nodes: nodes, nodesById: byId, expandedIds: expandedIds)
    }

    private mutating func rebuildVisibleNodes() {
        self.visibleNodes = Self.computeVisibleNodes(nodes: nodes, nodesById: nodesById, expandedIds: expandedIds)
    }

    private static func buildNodeIndexes(
        nodes: [StrataPositionNode]
    ) -> (nodesById: [String: StrataPositionNode], parentIds: Set<String>) {
        var byId: [String: StrataPositionNode] = [:]
        byId.reserveCapacity(nodes.count)
        var parents: Set<String> = []
        for node in nodes {
            if byId[node.id] == nil {
                byId[node.id] = node
            }
            if let pid = node.parentId {
                parents.insert(pid)
            }
        }
        return (byId, parents)
    }

    /// O(N) memoized tree visibility pass with defensive cycle guard (replaces O(N^2 * depth) linear parent walk).
    public static func computeVisibleNodes(
        nodes: [StrataPositionNode],
        nodesById: [String: StrataPositionNode],
        expandedIds: Set<String>
    ) -> [StrataPositionNode] {
        guard !nodes.isEmpty else { return [] }
        // Maps ancestor node ID `pid` -> whether `pid` AND all of `pid`'s ancestors are expanded.
        var ancestorsExpandedMemo: [String: Bool] = [:]
        ancestorsExpandedMemo.reserveCapacity(nodes.count)
        var path: [String] = []
        var visiting: Set<String> = []

        var result: [StrataPositionNode] = []
        result.reserveCapacity(nodes.count)

        for node in nodes {
            guard let parentId = node.parentId else {
                result.append(node)
                continue
            }
            if let cached = ancestorsExpandedMemo[parentId] {
                if cached {
                    result.append(node)
                }
                continue
            }
            path.removeAll(keepingCapacity: true)
            visiting.removeAll(keepingCapacity: true)
            var cursor: String? = parentId
            var visible = true
            while let pid = cursor {
                if let cached = ancestorsExpandedMemo[pid] {
                    visible = cached
                    break
                }
                if !expandedIds.contains(pid) {
                    visible = false
                    path.append(pid)
                    break
                }
                if !visiting.insert(pid).inserted {
                    // Defensive cycle guard: never hang on malformed cyclic parent links.
                    visible = false
                    break
                }
                path.append(pid)
                cursor = nodesById[pid]?.parentId
            }
            for visitedId in path {
                ancestorsExpandedMemo[visitedId] = visible
            }
            if visible {
                result.append(node)
            }
        }
        return result
    }
}

// MARK: - 4. FleetSlice

public struct FleetPositionRow: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: String
    public let name: String
    public let protocolName: String
    public let chainName: String
    public let holderShort: String
    public let markUnits: Int64
    public let realizableUnits: Int64
    public let delta24hUnits: Int64
    public let exitGapBps: Int64
    public let healthFactorBps: Int64 // 0 when non-debt position
    public let statusSymbol: GlacierSymbol
    public let statusLabel: String
    public let needsAttention: Bool
    public let attentionReason: String?
    public let availability: ValuationAvailability
    public let isPinned: Bool
    public let sparklineBps: [Int] // data-anchored 24h bps baseline deltas

    public init(
        id: String,
        name: String,
        protocolName: String,
        chainName: String,
        holderShort: String,
        markUnits: Int64,
        realizableUnits: Int64,
        delta24hUnits: Int64,
        exitGapBps: Int64,
        healthFactorBps: Int64,
        statusSymbol: GlacierSymbol,
        statusLabel: String,
        needsAttention: Bool,
        attentionReason: String?,
        availability: ValuationAvailability = .priced,
        isPinned: Bool = false,
        sparklineBps: [Int] = []
    ) {
        self.id = id
        self.name = name
        self.protocolName = protocolName
        self.chainName = chainName
        self.holderShort = holderShort
        self.markUnits = markUnits
        self.realizableUnits = realizableUnits
        self.delta24hUnits = delta24hUnits
        self.exitGapBps = exitGapBps
        self.healthFactorBps = healthFactorBps
        self.statusSymbol = statusSymbol
        self.statusLabel = statusLabel
        self.needsAttention = needsAttention
        self.attentionReason = attentionReason
        self.availability = availability
        self.isPinned = isPinned
        self.sparklineBps = sparklineBps
    }

    public var healthFactorDisplay: String {
        guard healthFactorBps > 0 else { return "—" }
        let whole = healthFactorBps / 10_000
        let hundredths = (healthFactorBps % 10_000) / 100
        return String(format: "%lld.%02lld", whole, hundredths)
    }
}

public struct FleetSlice: Codable, Equatable, Sendable {
    public var totalMarkUnits: Int64
    public var totalRealizableUnits: Int64
    public var inTransitUnits: Int64
    public var awaitingWave1Units: Int64
    public var totalDelta24hUnits: Int64
    public var fleetGapBps: Int64
    public var minHealthFactorBps: Int64
    public var baseCurrency: String
    public var searchQuery: String {
        didSet {
            if searchQuery != oldValue {
                rebuildFilteredRows()
            }
        }
    }
    public var chainFilter: String {
        didSet {
            if chainFilter != oldValue {
                rebuildFilteredRows()
            }
        }
    }
    public var rows: [FleetPositionRow] {
        didSet {
            rebuildRowCaches()
        }
    }
    public var selectedRowId: String?
    public var silencedRowIds: Set<String> {
        didSet {
            if silencedRowIds != oldValue {
                rebuildNeedsYouRows()
            }
        }
    }
    public var silencedRowExpiries: [String: UInt64]
    public var isPartialTotal: Bool
    public var isFixtureData: Bool
    public var lastObservedAtUnixMs: UInt64?

    /// Memoized filtered positions recomputed strictly when `rows`, `searchQuery`, or `chainFilter` change.
    public private(set) var filteredRows: [FleetPositionRow]
    /// Memoized un-silenced attention queue recomputed strictly when `rows` or `silencedRowIds` change.
    public private(set) var needsYouRows: [FleetPositionRow]
    /// Precomputed distinct chain count across `rows` (avoids per-render `Set` allocations in Fleet header).
    public private(set) var distinctChainCount: Int

    private enum CodingKeys: String, CodingKey {
        case totalMarkUnits
        case totalRealizableUnits
        case inTransitUnits
        case awaitingWave1Units
        case totalDelta24hUnits
        case fleetGapBps
        case minHealthFactorBps
        case baseCurrency
        case searchQuery
        case chainFilter
        case rows
        case selectedRowId
        case silencedRowIds
        case silencedRowExpiries
        case isPartialTotal
        case isFixtureData
        case lastObservedAtUnixMs
    }

    public init(
        totalMarkUnits: Int64,
        totalRealizableUnits: Int64,
        inTransitUnits: Int64,
        awaitingWave1Units: Int64,
        totalDelta24hUnits: Int64,
        fleetGapBps: Int64,
        minHealthFactorBps: Int64,
        baseCurrency: String,
        searchQuery: String,
        chainFilter: String,
        rows: [FleetPositionRow],
        selectedRowId: String?,
        silencedRowIds: Set<String>,
        silencedRowExpiries: [String: UInt64],
        isPartialTotal: Bool,
        isFixtureData: Bool,
        lastObservedAtUnixMs: UInt64?
    ) {
        self.totalMarkUnits = totalMarkUnits
        self.totalRealizableUnits = totalRealizableUnits
        self.inTransitUnits = inTransitUnits
        self.awaitingWave1Units = awaitingWave1Units
        self.totalDelta24hUnits = totalDelta24hUnits
        self.fleetGapBps = fleetGapBps
        self.minHealthFactorBps = minHealthFactorBps
        self.baseCurrency = baseCurrency
        self.searchQuery = searchQuery
        self.chainFilter = chainFilter
        self.rows = rows
        self.selectedRowId = selectedRowId
        self.silencedRowIds = silencedRowIds
        self.silencedRowExpiries = silencedRowExpiries
        self.isPartialTotal = isPartialTotal
        self.isFixtureData = isFixtureData
        self.lastObservedAtUnixMs = lastObservedAtUnixMs
        self.filteredRows = Self.computeFilteredRows(rows: rows, searchQuery: searchQuery, chainFilter: chainFilter)
        self.needsYouRows = Self.computeNeedsYouRows(rows: rows, silencedRowIds: silencedRowIds)
        self.distinctChainCount = Self.computeDistinctChainCount(rows: rows)
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            totalMarkUnits: try c.decode(Int64.self, forKey: .totalMarkUnits),
            totalRealizableUnits: try c.decode(Int64.self, forKey: .totalRealizableUnits),
            inTransitUnits: try c.decode(Int64.self, forKey: .inTransitUnits),
            awaitingWave1Units: try c.decode(Int64.self, forKey: .awaitingWave1Units),
            totalDelta24hUnits: try c.decode(Int64.self, forKey: .totalDelta24hUnits),
            fleetGapBps: try c.decode(Int64.self, forKey: .fleetGapBps),
            minHealthFactorBps: try c.decode(Int64.self, forKey: .minHealthFactorBps),
            baseCurrency: try c.decode(String.self, forKey: .baseCurrency),
            searchQuery: try c.decode(String.self, forKey: .searchQuery),
            chainFilter: try c.decode(String.self, forKey: .chainFilter),
            rows: try c.decode([FleetPositionRow].self, forKey: .rows),
            selectedRowId: try c.decodeIfPresent(String.self, forKey: .selectedRowId),
            silencedRowIds: try c.decode(Set<String>.self, forKey: .silencedRowIds),
            silencedRowExpiries: try c.decode([String: UInt64].self, forKey: .silencedRowExpiries),
            isPartialTotal: try c.decode(Bool.self, forKey: .isPartialTotal),
            isFixtureData: try c.decode(Bool.self, forKey: .isFixtureData),
            lastObservedAtUnixMs: try c.decodeIfPresent(UInt64.self, forKey: .lastObservedAtUnixMs)
        )
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(totalMarkUnits, forKey: .totalMarkUnits)
        try c.encode(totalRealizableUnits, forKey: .totalRealizableUnits)
        try c.encode(inTransitUnits, forKey: .inTransitUnits)
        try c.encode(awaitingWave1Units, forKey: .awaitingWave1Units)
        try c.encode(totalDelta24hUnits, forKey: .totalDelta24hUnits)
        try c.encode(fleetGapBps, forKey: .fleetGapBps)
        try c.encode(minHealthFactorBps, forKey: .minHealthFactorBps)
        try c.encode(baseCurrency, forKey: .baseCurrency)
        try c.encode(searchQuery, forKey: .searchQuery)
        try c.encode(chainFilter, forKey: .chainFilter)
        try c.encode(rows, forKey: .rows)
        try c.encodeIfPresent(selectedRowId, forKey: .selectedRowId)
        try c.encode(silencedRowIds, forKey: .silencedRowIds)
        try c.encode(silencedRowExpiries, forKey: .silencedRowExpiries)
        try c.encode(isPartialTotal, forKey: .isPartialTotal)
        try c.encode(isFixtureData, forKey: .isFixtureData)
        try c.encodeIfPresent(lastObservedAtUnixMs, forKey: .lastObservedAtUnixMs)
    }

    public static func == (lhs: FleetSlice, rhs: FleetSlice) -> Bool {
        lhs.totalMarkUnits == rhs.totalMarkUnits
            && lhs.totalRealizableUnits == rhs.totalRealizableUnits
            && lhs.inTransitUnits == rhs.inTransitUnits
            && lhs.awaitingWave1Units == rhs.awaitingWave1Units
            && lhs.totalDelta24hUnits == rhs.totalDelta24hUnits
            && lhs.fleetGapBps == rhs.fleetGapBps
            && lhs.minHealthFactorBps == rhs.minHealthFactorBps
            && lhs.baseCurrency == rhs.baseCurrency
            && lhs.searchQuery == rhs.searchQuery
            && lhs.chainFilter == rhs.chainFilter
            && lhs.rows == rhs.rows
            && lhs.selectedRowId == rhs.selectedRowId
            && lhs.silencedRowIds == rhs.silencedRowIds
            && lhs.silencedRowExpiries == rhs.silencedRowExpiries
            && lhs.isPartialTotal == rhs.isPartialTotal
            && lhs.isFixtureData == rhs.isFixtureData
            && lhs.lastObservedAtUnixMs == rhs.lastObservedAtUnixMs
    }

    public var inTransitUsdcDisplay: String {
        GlacierNumberFormatter.formatSignedScaled(inTransitUnits, scale: 2, symbol: baseCurrency)
    }

    public var awaitingWave1UsdcDisplay: String {
        GlacierNumberFormatter.formatSignedScaled(awaitingWave1Units, scale: 2, symbol: baseCurrency)
    }

    public var combinedWithInTransitUnits: Int64 {
        totalRealizableUnits + inTransitUnits + awaitingWave1Units
    }

    /// The macOS table usually sorts by a single integer column. Match the full comparator
    /// so custom orderings, localized text and multi-column sorts keep Foundation semantics.
    public func sortedFilteredRows(
        using sortOrder: [KeyPathComparator<FleetPositionRow>]
    ) -> [FleetPositionRow] {
        guard sortOrder.count == 1, let sort = sortOrder.first else {
            return filteredRows.sorted(using: sortOrder)
        }

        func sorted(by value: (FleetPositionRow) -> Int64) -> [FleetPositionRow] {
            if sort.order == .reverse {
                return filteredRows.sorted { value($0) > value($1) }
            }
            return filteredRows.sorted { value($0) < value($1) }
        }

        switch sort {
        case KeyPathComparator(\.realizableUnits, order: sort.order):
            return sorted { $0.realizableUnits }
        case KeyPathComparator(\.delta24hUnits, order: sort.order):
            return sorted { $0.delta24hUnits }
        case KeyPathComparator(\.exitGapBps, order: sort.order):
            return sorted { $0.exitGapBps }
        case KeyPathComparator(\.healthFactorBps, order: sort.order):
            return sorted { $0.healthFactorBps }
        default:
            return filteredRows.sorted(using: sortOrder)
        }
    }

    private mutating func rebuildFilteredRows() {
        self.filteredRows = Self.computeFilteredRows(rows: rows, searchQuery: searchQuery, chainFilter: chainFilter)
    }

    private mutating func rebuildNeedsYouRows() {
        self.needsYouRows = Self.computeNeedsYouRows(rows: rows, silencedRowIds: silencedRowIds)
    }

    private mutating func rebuildRowCaches() {
        self.filteredRows = Self.computeFilteredRows(rows: rows, searchQuery: searchQuery, chainFilter: chainFilter)
        self.needsYouRows = Self.computeNeedsYouRows(rows: rows, silencedRowIds: silencedRowIds)
        self.distinctChainCount = Self.computeDistinctChainCount(rows: rows)
    }

    /// Hoists query trimming/lowercasing outside `.filter` and uses zero-allocation case-insensitive
    /// substring matching (eliminates ~30k–90k temporary `String` allocations per 5,000-row pass).
    public static func computeFilteredRows(
        rows: [FleetPositionRow],
        searchQuery: String,
        chainFilter: String
    ) -> [FleetPositionRow] {
        let filterAllChains = (chainFilter == "All")
        let normalizedQuery = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if filterAllChains && normalizedQuery.isEmpty {
            return rows
        }
        return rows.filter { row in
            if !filterAllChains && row.chainName.caseInsensitiveCompare(chainFilter) != .orderedSame {
                return false
            }
            if normalizedQuery.isEmpty { return true }
            return row.name.range(of: normalizedQuery, options: .caseInsensitive) != nil
                || row.protocolName.range(of: normalizedQuery, options: .caseInsensitive) != nil
                || row.chainName.range(of: normalizedQuery, options: .caseInsensitive) != nil
                || row.statusLabel.range(of: normalizedQuery, options: .caseInsensitive) != nil
        }
    }

    private static func computeNeedsYouRows(
        rows: [FleetPositionRow],
        silencedRowIds: Set<String>
    ) -> [FleetPositionRow] {
        rows.filter { $0.needsAttention && !silencedRowIds.contains($0.id) }
    }

    private static func computeDistinctChainCount(rows: [FleetPositionRow]) -> Int {
        var seen: Set<String> = []
        for row in rows {
            seen.insert(row.chainName)
        }
        return seen.count
    }

    /// Recomputes reconciled integer totals strictly from `rows` (`P1-10`).
    /// Priced rows sum into `totalRealizableUnits`; all rows with mark valuation sum into `totalMarkUnits`;
    /// any `.exitUnavailable` / `.unpriced` / `.incomplete` row sets `isPartialTotal = true`.
    public mutating func recomputeTotalsFromRows() {
        var sumMark: Int64 = 0
        var sumRealizable: Int64 = 0
        var sumDelta: Int64 = 0
        var partial = false
        var minHf: Int64 = 0

        for row in rows {
            sumMark &+= row.markUnits
            sumDelta &+= row.delta24hUnits
            if row.availability == .priced {
                sumRealizable &+= row.realizableUnits
            } else {
                partial = true
            }
            if row.healthFactorBps > 0 {
                if minHf == 0 || row.healthFactorBps < minHf {
                    minHf = row.healthFactorBps
                }
            }
        }
        self.totalMarkUnits = sumMark
        self.totalRealizableUnits = sumRealizable
        self.totalDelta24hUnits = sumDelta
        self.minHealthFactorBps = minHf
        self.isPartialTotal = partial

        let pricedMark = rows.filter { $0.availability == .priced }.reduce(Int64(0)) { $0 &+ $1.markUnits }
        if pricedMark > 0 && pricedMark >= sumRealizable {
            self.fleetGapBps = ((pricedMark - sumRealizable) * 10_000) / pricedMark
        } else {
            self.fleetGapBps = 0
        }
    }
}

// MARK: - 5. HistorySlice

public struct HistoryPoint: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: String
    public let timestampLabel: String
    public let unixMs: UInt64
    public let markUnits: Int64?          // nil -> explicit Unpriced gap break (NO interpolation!)
    public let realizableUnits: Int64?    // nil -> explicit Unpriced gap break
    public let exitGapBps: Int64?
    public let blockPins: [String: String] // chain -> "#block (0xhash)"
    public let isIncomplete: Bool

    public init(
        id: String,
        timestampLabel: String,
        unixMs: UInt64,
        markUnits: Int64?,
        realizableUnits: Int64?,
        exitGapBps: Int64?,
        blockPins: [String: String],
        isIncomplete: Bool
    ) {
        self.id = id
        self.timestampLabel = timestampLabel
        self.unixMs = unixMs
        self.markUnits = markUnits
        self.realizableUnits = realizableUnits
        self.exitGapBps = exitGapBps
        self.blockPins = blockPins
        self.isIncomplete = isIncomplete
    }
}

public struct HistorySlice: Codable, Equatable, Sendable {
    public var queryAddress: String
    public var completedAddress: String?
    public var queryStatus: HistoryQueryStatus
    public var addressValidationError: String?
    public var isFixtureData: Bool
    public var windowLabel: String
    public var backfillCompleted: Int
    public var backfillTotal: Int
    public var backfillEtaLabel: String
    public var points: [HistoryPoint] {
        didSet {
            self.pointIndexById = Self.buildPointIndex(points)
        }
    }
    public var pinnedPointId: String?
    public var showReconcileTab: Bool
    public var twrIndexBps: Int64

    private var pointIndexById: [String: Int]

    private enum CodingKeys: String, CodingKey {
        case queryAddress
        case completedAddress
        case queryStatus
        case addressValidationError
        case isFixtureData
        case windowLabel
        case backfillCompleted
        case backfillTotal
        case backfillEtaLabel
        case points
        case pinnedPointId
        case showReconcileTab
        case twrIndexBps
    }

    public init(
        queryAddress: String,
        completedAddress: String?,
        queryStatus: HistoryQueryStatus,
        addressValidationError: String?,
        isFixtureData: Bool,
        windowLabel: String,
        backfillCompleted: Int,
        backfillTotal: Int,
        backfillEtaLabel: String,
        points: [HistoryPoint],
        pinnedPointId: String?,
        showReconcileTab: Bool,
        twrIndexBps: Int64
    ) {
        self.queryAddress = queryAddress
        self.completedAddress = completedAddress
        self.queryStatus = queryStatus
        self.addressValidationError = addressValidationError
        self.isFixtureData = isFixtureData
        self.windowLabel = windowLabel
        self.backfillCompleted = backfillCompleted
        self.backfillTotal = backfillTotal
        self.backfillEtaLabel = backfillEtaLabel
        self.points = points
        self.pinnedPointId = pinnedPointId
        self.showReconcileTab = showReconcileTab
        self.twrIndexBps = twrIndexBps
        self.pointIndexById = Self.buildPointIndex(points)
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            queryAddress: try c.decode(String.self, forKey: .queryAddress),
            completedAddress: try c.decodeIfPresent(String.self, forKey: .completedAddress),
            queryStatus: try c.decode(HistoryQueryStatus.self, forKey: .queryStatus),
            addressValidationError: try c.decodeIfPresent(String.self, forKey: .addressValidationError),
            isFixtureData: try c.decode(Bool.self, forKey: .isFixtureData),
            windowLabel: try c.decode(String.self, forKey: .windowLabel),
            backfillCompleted: try c.decode(Int.self, forKey: .backfillCompleted),
            backfillTotal: try c.decode(Int.self, forKey: .backfillTotal),
            backfillEtaLabel: try c.decode(String.self, forKey: .backfillEtaLabel),
            points: try c.decode([HistoryPoint].self, forKey: .points),
            pinnedPointId: try c.decodeIfPresent(String.self, forKey: .pinnedPointId),
            showReconcileTab: try c.decode(Bool.self, forKey: .showReconcileTab),
            twrIndexBps: try c.decode(Int64.self, forKey: .twrIndexBps)
        )
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(queryAddress, forKey: .queryAddress)
        try c.encodeIfPresent(completedAddress, forKey: .completedAddress)
        try c.encode(queryStatus, forKey: .queryStatus)
        try c.encodeIfPresent(addressValidationError, forKey: .addressValidationError)
        try c.encode(isFixtureData, forKey: .isFixtureData)
        try c.encode(windowLabel, forKey: .windowLabel)
        try c.encode(backfillCompleted, forKey: .backfillCompleted)
        try c.encode(backfillTotal, forKey: .backfillTotal)
        try c.encode(backfillEtaLabel, forKey: .backfillEtaLabel)
        try c.encode(points, forKey: .points)
        try c.encodeIfPresent(pinnedPointId, forKey: .pinnedPointId)
        try c.encode(showReconcileTab, forKey: .showReconcileTab)
        try c.encode(twrIndexBps, forKey: .twrIndexBps)
    }

    public static func == (lhs: HistorySlice, rhs: HistorySlice) -> Bool {
        lhs.queryAddress == rhs.queryAddress
            && lhs.completedAddress == rhs.completedAddress
            && lhs.queryStatus == rhs.queryStatus
            && lhs.addressValidationError == rhs.addressValidationError
            && lhs.isFixtureData == rhs.isFixtureData
            && lhs.windowLabel == rhs.windowLabel
            && lhs.backfillCompleted == rhs.backfillCompleted
            && lhs.backfillTotal == rhs.backfillTotal
            && lhs.backfillEtaLabel == rhs.backfillEtaLabel
            && lhs.points == rhs.points
            && lhs.pinnedPointId == rhs.pinnedPointId
            && lhs.showReconcileTab == rhs.showReconcileTab
            && lhs.twrIndexBps == rhs.twrIndexBps
    }

    /// O(1) pinned checkpoint lookup backed by `pointIndexById`.
    public var pinnedPoint: HistoryPoint? {
        if let id = pinnedPointId, let idx = pointIndexById[id], idx < points.count {
            return points[idx]
        }
        return points.last
    }

    /// O(1) resolved pinned checkpoint identifier (explicit pin if present, else last point).
    public var resolvedPinnedPointId: String? {
        if let id = pinnedPointId, pointIndexById[id] != nil {
            return id
        }
        return points.last?.id
    }

    private static func buildPointIndex(_ points: [HistoryPoint]) -> [String: Int] {
        var index: [String: Int] = [:]
        index.reserveCapacity(points.count)
        for (idx, point) in points.enumerated() where index[point.id] == nil {
            index[point.id] = idx
        }
        return index
    }
}

// MARK: - 6. ScoreSlice (HCL Strategy IDE)

public struct HclDiagnosticItem: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: String
    public let code: String
    public let severity: Severity
    public let line: Int
    public let column: Int
    public let message: String
    public let quickFixLabel: String?
    public let quickFixReplacement: String?

    public enum Severity: String, Codable, Hashable, Sendable {
        case error
        case warning
        case info
    }

    public init(
        id: String,
        code: String,
        severity: Severity,
        line: Int,
        column: Int,
        message: String,
        quickFixLabel: String? = nil,
        quickFixReplacement: String? = nil
    ) {
        self.id = id
        self.code = code
        self.severity = severity
        self.line = line
        self.column = column
        self.message = message
        self.quickFixLabel = quickFixLabel
        self.quickFixReplacement = quickFixReplacement
    }
}

public struct ProtocolModuleEntry: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: String
    public let name: String
    public let version: String
    public let sha256Short: String
    public let chains: String
    public let bindingsCount: Int

    public init(id: String, name: String, version: String, sha256Short: String, chains: String, bindingsCount: Int) {
        self.id = id
        self.name = name
        self.version = version
        self.sha256Short = sha256Short
        self.chains = chains
        self.bindingsCount = bindingsCount
    }
}

public struct HclDiffLine: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: String
    public let lineNumber: Int
    public let marker: String // " ", "+", "-", "~"
    public let text: String

    public init(id: String, lineNumber: Int, marker: String, text: String) {
        self.id = id
        self.lineNumber = lineNumber
        self.marker = marker
        self.text = text
    }
}

public struct ScoreSlice: Codable, Equatable, Sendable {
    public var filePath: String
    public var source: String
    public var diagnostics: [HclDiagnosticItem]
    public var analysisLatencyUs: UInt64
    public var focusLine: Int?
    public var modules: [ProtocolModuleEntry]
    public var diffLines: [HclDiffLine]
    public var symbolOutline: [String]
}

// MARK: - 7. SentinelSlice

public struct ChainFeedHealth: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: String
    public let chainName: String
    public let feedMode: String
    public let cadenceLabel: String
    public let latestBlock: UInt64
    public let latencyMs: Int
    public let overlayPinShort: String
    public let symbol: GlacierSymbol

    public init(
        id: String,
        chainName: String,
        feedMode: String,
        cadenceLabel: String,
        latestBlock: UInt64,
        latencyMs: Int,
        overlayPinShort: String,
        symbol: GlacierSymbol
    ) {
        self.id = id
        self.chainName = chainName
        self.feedMode = feedMode
        self.cadenceLabel = cadenceLabel
        self.latestBlock = latestBlock
        self.latencyMs = latencyMs
        self.overlayPinShort = overlayPinShort
        self.symbol = symbol
    }
}

public struct OnnxClassScore: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: String
    public let label: String
    public let probabilityBps: Int // 0..10000

    public init(id: String, label: String, probabilityBps: Int) {
        self.id = id
        self.label = label
        self.probabilityBps = probabilityBps
    }
}

public struct CallFrameNode: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: Int
    public let depth: Int
    public let targetLabel: String
    public let selector: String
    public let isHighlightedTopFrame: Bool
    public let note: String

    public init(id: Int, depth: Int, targetLabel: String, selector: String, isHighlightedTopFrame: Bool, note: String) {
        self.id = id
        self.depth = depth
        self.targetLabel = targetLabel
        self.selector = selector
        self.isHighlightedTopFrame = isHighlightedTopFrame
        self.note = note
    }
}

public struct SentinelThreatEvent: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: String
    public let chainName: String
    public let blockNumber: UInt64
    public let policyId: String
    public let triggerKind: String
    public let severity: UInt8 // 0=Nominal, 1=Caution, 2=High, 3=Critical
    public let deltaLossBps: Int64
    public let exitCostBps: Int64
    public let tierMarginBps: Int64
    public let maxBribeDisplay: String
    public let guardV2AddressShort: String
    public let guardV2Selector: String
    public let uncertaintyBps: Int
    public let custodyTierLabel: String
    public let stageLabel: String
    public let classScores: [OnnxClassScore]
    public let callFrames: [CallFrameNode]
    public let acknowledged: Bool
    public let silenced: Bool
    public let resolved: Bool
    public let isAutonomousUnwind: Bool
    public let plainVerdict: String
    public let atRiskDisplay: String
    public let whoMustAct: SentinelWhoMustAct
    public let outcomeLabel: String
    public let positionId: String

    public init(
        id: String,
        chainName: String,
        blockNumber: UInt64,
        policyId: String,
        triggerKind: String,
        severity: UInt8,
        deltaLossBps: Int64,
        exitCostBps: Int64,
        tierMarginBps: Int64,
        maxBribeDisplay: String,
        guardV2AddressShort: String,
        guardV2Selector: String,
        uncertaintyBps: Int,
        custodyTierLabel: String,
        stageLabel: String,
        classScores: [OnnxClassScore],
        callFrames: [CallFrameNode],
        acknowledged: Bool,
        silenced: Bool,
        resolved: Bool = false,
        isAutonomousUnwind: Bool,
        plainVerdict: String = "",
        atRiskDisplay: String = "",
        whoMustAct: SentinelWhoMustAct? = nil,
        outcomeLabel: String = "Open",
        positionId: String = "pos-aero-02"
    ) {
        self.id = id
        self.chainName = chainName
        self.blockNumber = blockNumber
        self.policyId = policyId
        self.triggerKind = triggerKind
        self.severity = severity
        self.deltaLossBps = deltaLossBps
        self.exitCostBps = exitCostBps
        self.tierMarginBps = tierMarginBps
        self.maxBribeDisplay = maxBribeDisplay
        self.guardV2AddressShort = guardV2AddressShort
        self.guardV2Selector = guardV2Selector
        self.uncertaintyBps = uncertaintyBps
        self.custodyTierLabel = custodyTierLabel
        self.stageLabel = stageLabel
        self.classScores = classScores
        self.callFrames = callFrames
        self.acknowledged = acknowledged
        self.silenced = silenced
        self.resolved = resolved
        self.isAutonomousUnwind = isAutonomousUnwind
        self.plainVerdict = plainVerdict.isEmpty
            ? (isAutonomousUnwind ? "Guardian handled this exit automatically." : "Funds remain in the pool — review and export an unsigned exit.")
            : plainVerdict
        self.atRiskDisplay = atRiskDisplay.isEmpty ? "Exposure unpriced" : atRiskDisplay
        self.whoMustAct = whoMustAct ?? (isAutonomousUnwind ? .guardianInFlight : .userActionRequired)
        self.outcomeLabel = outcomeLabel
        self.positionId = positionId
    }
}

public struct SentinelSlice: Codable, Equatable, Sendable {
    public var feeds: [ChainFeedHealth]
    public var threats: [SentinelThreatEvent]
    public var selectedThreatId: String?
    public var griefingBudgetUsedBps: Int
    public var griefingBudgetCapBps: Int
    public var pausedPolicies: [String: UInt64] // confirmed pause deadlines (policyId -> resumeAfterUnixMs)
    public var pauseStates: [String: PolicyPauseState]
    public var pipelineHeartbeat: PipelineHeartbeat
    public var lastHeartbeatUnixMs: UInt64?
    public var overnightSummary: OvernightSummary?
    public var isFixtureData: Bool

    public var highestSeverity: UInt8 {
        threats.filter { !$0.silenced && !$0.resolved }.map(\.severity).max() ?? 0
    }

    public var unresolvedCount: Int {
        threats.filter { !$0.resolved && !$0.silenced }.count
    }

    public var selectedThreat: SentinelThreatEvent? {
        threats.first(where: { $0.id == selectedThreatId }) ?? threats.first
    }

    public func pauseState(for policyId: String, nowUnixMs: UInt64) -> PolicyPauseState {
        if let state = pauseStates[policyId] {
            if case let .pausedConfirmed(until) = state, nowUnixMs >= until {
                return .active
            }
            return state
        }
        if let until = pausedPolicies[policyId], nowUnixMs < until {
            return .pausedConfirmed(untilUnixMs: until)
        }
        return .active
    }
}

// MARK: - 8. SagaSlice

public enum SagaPhase: String, Codable, Hashable, CaseIterable, Sendable {
    case wave0Pending = "Wave 0 Pending"
    case sourceConfirmed = "Source Confirmed"
    case destObservedUnfinalized = "Dest Observed (Unfinalized)"
    case settledReserved = "Settled · Wave 1 Re-Sim"
    case wave1Approved = "Wave 1 Approved"
    case completed = "Final Sealed"
    case recoverableCustodyHold = "Custody Hold"

    public var index: Int {
        switch self {
        case .wave0Pending: return 0
        case .sourceConfirmed: return 1
        case .destObservedUnfinalized: return 2
        case .settledReserved, .recoverableCustodyHold: return 3
        case .wave1Approved: return 3
        case .completed: return 4
        }
    }
}

public struct BridgeSagaRecord: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: String
    public var routeLabel: String
    public var compactRoute: String
    public var bridgeProtocol: String
    public var orderingMode: String
    public var phase: SagaPhase
    public var currentConfirmations: Int
    public var targetConfirmations: Int
    public var dstChainId: UInt64
    public var dstChainLabel: String
    public var dstBlockNumber: UInt64
    public var dstBlockHashShort: String
    public var startedAtUnixMs: UInt64
    public var etaP50Secs: Int
    public var etaP95Secs: Int
    public var deliveredAmountDisplay: String
    public var actualDeliveredAmountRaw: String?
    public var wave1ResimCompleted: Bool
    public var wave1DriftBps: Int64
    public var reorgNotice: String?
    public var checkpoints: [String]
    public var horizon: LiveActivityHorizon
    public var opStackPhase: OpStackWithdrawalPhase?
    public var dayRingCurrentDay: Int?
    public var dayRingTotalDays: Int?

    /// Privacy-safe route label omitting monetary amounts when privacy redaction is enabled (`P1-12`).
    public func displayRouteLabel(redacted: Bool) -> String {
        if redacted {
            return "\(compactRoute) · ••••"
        }
        return routeLabel
    }
}

public struct SagaSlice: Codable, Equatable, Sendable {
    public var activeSagas: [BridgeSagaRecord]
    public var selectedSagaId: String?
    public var isFixtureData: Bool

    public var selectedSaga: BridgeSagaRecord? {
        activeSagas.first(where: { $0.id == selectedSagaId }) ?? activeSagas.first
    }
}

// MARK: - 9. SigningHandoffSlice (Tier-3 Zero-Custody Orchestration, NAT-004 / NAT-005 / NAT-009)

public enum ExternalWalletTarget: String, CaseIterable, Codable, Hashable, Identifiable, Sendable {
    case safeMobile = "Safe{Mobile}"
    case rabby = "Rabby"
    case metaMask = "MetaMask"
    case rainbow = "Rainbow"
    case coinbaseWallet = "Coinbase Wallet"
    case ledgerLive = "Ledger Live"
    case walletConnectV2 = "WalletConnect v2"
    case keystoneErc4527 = "Keystone (ERC-4527 QR)"
    case passkeySafeCosigner = "Passkey Safe Co-Signer"

    public var id: String { rawValue }

    public var urlScheme: String? {
        switch self {
        case .safeMobile: return "safe"
        case .rabby: return "rabby"
        case .metaMask: return "metamask"
        case .rainbow: return "rainbow"
        case .coinbaseWallet: return "cbwallet"
        case .ledgerLive: return "ledgerlive"
        case .walletConnectV2: return "wc"
        case .keystoneErc4527, .passkeySafeCosigner: return nil
        }
    }

    public var transportNote: String {
        switch self {
        case .safeMobile: return "EIP-712 SafeTx · Universal Link + WC v2 mailbox"
        case .rabby: return "Unsigned EIP-1559 · Clear-signing WC v2"
        case .metaMask: return "Unsigned EIP-1559 · WC v2 mailbox"
        case .rainbow: return "Unsigned EIP-1559 · WC v2 deep link"
        case .coinbaseWallet: return "Unsigned EIP-1559 · EIP-5792 batch"
        case .ledgerLive: return "Hardware signing via Ledger Live companion"
        case .walletConnectV2: return "Encrypted relay URI with mailbox buffering"
        case .keystoneErc4527: return "100% air-gapped ur:eth-sign-request BC-UR QR"
        case .passkeySafeCosigner: return "RIP-7212 P-256 Safe co-signer (1 of M)"
        }
    }

    /// Builds a deep link ONLY when a non-empty, non-placeholder WalletConnect URI is present (`P0-09`).
    public func buildDeepLinkURL(wcUri: String, intentId: String) -> URL? {
        guard let scheme = urlScheme else { return nil }
        let trimmed = wcUri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.hasPrefix("wc:"), !trimmed.contains("00000000000000000000000000000000") else {
            return nil
        }
        let encoded = trimmed.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? trimmed
        switch self {
        case .walletConnectV2:
            return URL(string: trimmed)
        default:
            return URL(string: "\(scheme)://wc?uri=\(encoded)&return=hpm://sign-return?intent=\(intentId)")
        }
    }
}

public enum SigningIntentStatus: String, Codable, Hashable, Sendable {
    case preflightCertified = "Preflight Certified"
    case journaledExported = "Journaled · Exported"
    case inExternalWallet = "Awaiting External Wallet"
    case signatureObserved = "Signature Observed"
    case collectingSignatures = "Collecting Signatures"
    case thresholdMet = "Threshold Met"
    case shelfLifeExpired = "Shelf Life Expired"
    case supersededAtNonce = "Superseded at Same Nonce"
    case rejectedOnChain = "Rejected On-Chain"
    case outcomeUnknownPendingRpc = "Can't tell yet — waiting on node"
    case nonceConsumedByExternalTx = "Different transaction used nonce"
    case broadcastStuckInMempool = "Still waiting in mempool"
    case reconcilingOnChain = "Reconciling Nonce via eRPC"
    case walletRejectedClean = "Rejected (Nonce Unused)"
    case broadcastTracked = "Broadcast Verified"
    case includedConfirmed = "Final Sealed"
    case expiredLocked = "Expired — Do not sign"
    case droppedNonceConsumed = "Nonce Consumed Elsewhere"

    /// Exact fail-closed retry guard matching ALL 10 blocking states in Rust `SigningIntentStatus::blocks_retry()` (`P0-08`).
    public var blocksRetry: Bool {
        switch self {
        case .preflightCertified,
             .journaledExported,
             .inExternalWallet,
             .signatureObserved,
             .collectingSignatures,
             .thresholdMet,
             .reconcilingOnChain,
             .outcomeUnknownPendingRpc,
             .broadcastStuckInMempool,
             .broadcastTracked:
            return true
        case .walletRejectedClean,
             .shelfLifeExpired,
             .supersededAtNonce,
             .rejectedOnChain,
             .nonceConsumedByExternalTx,
             .includedConfirmed,
             .expiredLocked,
             .droppedNonceConsumed:
            return false
        }
    }

    public var isTerminal: Bool {
        switch self {
        case .includedConfirmed,
             .supersededAtNonce,
             .rejectedOnChain,
             .nonceConsumedByExternalTx,
             .droppedNonceConsumed,
             .expiredLocked,
             .shelfLifeExpired:
            return true
        default:
            return false
        }
    }
}

/// Durable unsigned signing intent journal record (NAT-004 — zero private keys, zero double-broadcast!).
public struct SigningIntentRecord: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: String
    public let runId: String
    public let executionId: String
    public let approvalDigestFull: String
    public let approvalDigestHex6: String
    public let chainId: UInt64
    public let chainLabel: String
    public let submitterShort: String
    public let nonce: UInt64
    public let expectedCalldataKeccakShort: String
    public let maxFeeCeilingDisplay: String
    public let exportedAtBlock: UInt64
    public let expiresAtUnixMs: UInt64
    public var targetWallet: ExternalWalletTarget
    public var status: SigningIntentStatus
    public var journalCommitted: Bool
    public var observedTxHashShort: String?
    public var note: String
    public var wcUri: String
    public var erc4527UrPayload: String
    public var signedCount: Int
    public var signatureThreshold: Int
    public var shelfLifeUnixMs: UInt64
    public var signers: [SignerSignatureChip]
    public var coSignerBrief: CoSignerBrief?
    public var walletVerification: WalletVerificationView

    public var canRetry: Bool {
        status == .walletRejectedClean
    }

    public var canReplace: Bool {
        switch status {
        case .collectingSignatures, .thresholdMet, .shelfLifeExpired, .broadcastStuckInMempool:
            return true
        default:
            return false
        }
    }

    public var canDismiss: Bool {
        !status.blocksRetry
    }

    public var retryBlockReason: String? {
        guard !canRetry else { return nil }
        switch status {
        case .preflightCertified, .journaledExported:
            return "Intent is committing to durable journal — wait for confirmation."
        case .inExternalWallet, .reconcilingOnChain, .outcomeUnknownPendingRpc:
            return "Check transaction status via local eRPC to prove nonce #\(nonce) is strictly unused before retrying."
        case .collectingSignatures, .thresholdMet, .signatureObserved:
            return "Safe multi-sig intent at fixed nonce #\(nonce) is active. Replace at same nonce or complete threshold."
        case .broadcastStuckInMempool, .broadcastTracked:
            return "Transaction is already in mempool or broadcast at nonce #\(nonce) — double-broadcast blocked."
        case .includedConfirmed:
            return "Transaction is already confirmed on-chain."
        case .nonceConsumedByExternalTx, .droppedNonceConsumed:
            return "Nonce #\(nonce) was consumed by a different transaction — re-simulate at a fresh nonce."
        case .expiredLocked, .shelfLifeExpired:
            return "Certificate or SafeTx shelf life expired — run a fresh local REVM simulation."
        case .supersededAtNonce:
            return "Superseded at nonce #\(nonce) — draft a replacement via fresh simulation."
        case .rejectedOnChain:
            return "Rejected on-chain — inspect revert reason and re-simulate."
        case .walletRejectedClean:
            return nil
        }
    }
}

/// HPM-LINK/1 pairing session for Linux/Windows GPUI <-> Apple continuity (NAT-009, P0-09).
public struct HpmLinkPairingState: Codable, Equatable, Sendable {
    public var isPaired: Bool
    public var peerDeviceName: String
    public var transportLabel: String // e.g. "_hpm-link._tcp.local (Noise XX LAN)"
    public var localPubkeyHex: String
    public var remotePubkeyHex: String?
    public var pairingNonceHex: String?
    public var sasCodeHex6: String    // 6-char visual SAS derived ONLY after real peer key registration!
    public var sasConfirmed: Bool
    public var qrPairingPayload: String
    public var lastErrorCode: String?

    public static func unpaired() -> HpmLinkPairingState {
        HpmLinkPairingState(
            isPaired: false,
            peerDeviceName: "",
            transportLabel: "_hpm-link._tcp.local · Noise XX LAN",
            localPubkeyHex: PairingQrPayload.randomHexBytes(count: 32),
            remotePubkeyHex: nil,
            pairingNonceHex: nil,
            sasCodeHex6: "",
            sasConfirmed: false,
            qrPairingPayload: "",
            lastErrorCode: nil
        )
    }
}

public struct SigningHandoffSlice: Codable, Equatable, Sendable {
    public var isSheetPresented: Bool
    public var selectedWallet: ExternalWalletTarget
    public var activeIntent: SigningIntentRecord?
    public var journalHistory: [SigningIntentRecord]
    public var hpmLink: HpmLinkPairingState
    public var liveActivityActive: Bool
    public var pendingRecoveryCount: Int
    public var journalError: String?
}

// MARK: - 10. ShellSlice

public struct ShellSlice: Codable, Equatable, Sendable {
    public var selectedRoute: HpmRoute
    public var operatingMode: OperatingMode
    public var apiBaseUrl: String?
    public var sessionTokenConfigured: Bool
    public var watchOnlyAddress: String?
    public var connectivity: HpmConnectivityState
    public var pinnedChainLabel: String
    public var pinnedBlock: UInt64
    public var pinnedBlockAgeSecs: Int
    public var isRefreshing: Bool
    public var privacyMode: HpmPrivacyMode
    public var themeMode: HpmThemeMode
    public var contrastMode: GlacierContrastMode
    public var cvdMode: GlacierCvdMode
    public var contrastOverride: GlacierContrastMode?
    public var cvdOverride: GlacierCvdMode?
    public var locale: GlacierLocale
    public var dynamicTypeOverride: HpmDynamicTypeOverride
    public var baseCurrency: String
    public var inspectorVisible: Bool
    public var commandPalettePresented: Bool
    public var isFixtureDemoMode: Bool
    public var activeGlowWinner: GlacierGlowClaimant?
    public var nowUnixMs: UInt64
    public var clockAnchorServerMs: UInt64?
    public var lastToastMessage: String?
    public var handoffMismatchBanner: String?
    public var unreadSentinelCount: Int
    public var pairedCompanionLabel: String?
    public var onboardingStage: OnboardingStage
    public var onboardingSheetPresented: Bool
}

// MARK: - Complete ViewModelSnapshot

public struct HpmViewModelSnapshot: Codable, Equatable, Sendable {
    public var revision: UInt64
    public var sliceRevs: SliceRevisions
    public var review: ReviewSlice
    public var railMap: RailMapSlice
    public var strata: StrataSlice
    public var fleet: FleetSlice
    public var history: HistorySlice
    public var score: ScoreSlice
    public var sentinel: SentinelSlice
    public var sagas: SagaSlice
    public var handoff: SigningHandoffSlice
    public var shell: ShellSlice
}

// MARK: - Ambient Sync Content Digest (Excludes Volatile Wall-Clock Timestamps & UI Chrome)

/// Equatable content digest capturing every non-volatile field that actually affects WidgetKit
/// and watchOS ambient snapshots. Explicitly excludes `shell.nowUnixMs`, `shell.pinnedBlockAgeSecs`,
/// UI navigation/chrome flags, and table filter/selection state so idle 1 Hz ticks and local UI
/// interactions NEVER trigger App Group disk writes or WatchConnectivity transfers.
public struct AmbientSyncDigest: Equatable, Sendable {
    public struct NeedsYouDigest: Equatable, Sendable {
        public let id: String
        public let name: String
        public let attentionReason: String?
        public let statusLabel: String
        public let statusSymbol: GlacierSymbol
        public let exitGapBps: Int64
        public let availability: ValuationAvailability
    }

    public struct ThreatDigest: Equatable, Sendable {
        public let id: String
        public let triggerKind: String
        public let chainName: String
        public let severity: UInt8
        public let deltaLossBps: Int64
        public let policyId: String
        public let acknowledged: Bool
        public let silenced: Bool
        public let resolved: Bool
    }

    public struct SagaDigest: Equatable, Sendable {
        public let id: String
        public let compactRoute: String
        public let bridgeProtocol: String
        public let phase: SagaPhase
        public let currentConfirmations: Int
        public let targetConfirmations: Int
        public let dstChainLabel: String
        public let etaP50Secs: Int
        public let checkpoints: [String]
        public let isParked: Bool
        public let dayRingCurrentDay: Int?
        public let dayRingTotalDays: Int?
    }

    public let operatingMode: OperatingMode
    public let privacyRedacted: Bool
    public let locale: GlacierLocale
    public let baseCurrency: String
    public let pinnedChainLabel: String
    public let pinnedBlock: UInt64
    public let fleetRowCount: Int
    public let fleetTotalRealizableUnits: Int64
    public let fleetTotalDelta24hUnits: Int64
    public let fleetGapBps: Int64
    public let fleetMinHealthFactorBps: Int64
    public let fleetIsPartialTotal: Bool
    public let needsYouTop: [NeedsYouDigest]
    public let sentinelHighestSeverity: UInt8
    public let sentinelFeedsTop: [ChainFeedHealth]
    public let sentinelThreatsTop: [ThreatDigest]
    public let activeSagaCount: Int
    public let sagasTop: [SagaDigest]
    public let parkedSaga: SagaDigest?
    public let liveActivityActive: Bool
    public let activeSigningDigestTail: String?
    public let activeSigningWalletHash: String?
    public let activeSigningToShort: String?
    public let activeSigningNonce: UInt64?
    public let activeSigningWalletName: String?

    public init(snapshot: HpmViewModelSnapshot) {
        self.operatingMode = snapshot.shell.operatingMode
        self.privacyRedacted = snapshot.shell.privacyMode.isRedacted
        self.locale = snapshot.shell.locale
        self.baseCurrency = snapshot.fleet.baseCurrency
        self.pinnedChainLabel = snapshot.shell.pinnedChainLabel
        self.pinnedBlock = snapshot.shell.pinnedBlock
        self.fleetRowCount = snapshot.fleet.rows.count
        self.fleetTotalRealizableUnits = snapshot.fleet.totalRealizableUnits
        self.fleetTotalDelta24hUnits = snapshot.fleet.totalDelta24hUnits
        self.fleetGapBps = snapshot.fleet.fleetGapBps
        self.fleetMinHealthFactorBps = snapshot.fleet.minHealthFactorBps
        self.fleetIsPartialTotal = snapshot.fleet.isPartialTotal
        self.needsYouTop = snapshot.fleet.needsYouRows.prefix(3).map { row in
            NeedsYouDigest(
                id: row.id,
                name: row.name,
                attentionReason: row.attentionReason,
                statusLabel: row.statusLabel,
                statusSymbol: row.statusSymbol,
                exitGapBps: row.exitGapBps,
                availability: row.availability
            )
        }
        self.sentinelHighestSeverity = snapshot.sentinel.highestSeverity
        self.sentinelFeedsTop = Array(snapshot.sentinel.feeds.prefix(4))
        self.sentinelThreatsTop = snapshot.sentinel.threats.prefix(4).map { t in
            ThreatDigest(
                id: t.id,
                triggerKind: t.triggerKind,
                chainName: t.chainName,
                severity: t.severity,
                deltaLossBps: t.deltaLossBps,
                policyId: t.policyId,
                acknowledged: t.acknowledged,
                silenced: t.silenced,
                resolved: t.resolved
            )
        }
        self.activeSagaCount = snapshot.sagas.activeSagas.count
        let mappedSagas: [SagaDigest] = snapshot.sagas.activeSagas.prefix(3).map { s in
            SagaDigest(
                id: s.id,
                compactRoute: s.compactRoute,
                bridgeProtocol: s.bridgeProtocol,
                phase: s.phase,
                currentConfirmations: s.currentConfirmations,
                targetConfirmations: s.targetConfirmations,
                dstChainLabel: s.dstChainLabel,
                etaP50Secs: s.etaP50Secs,
                checkpoints: s.checkpoints,
                isParked: s.horizon.isParked,
                dayRingCurrentDay: s.dayRingCurrentDay,
                dayRingTotalDays: s.dayRingTotalDays
            )
        }
        self.sagasTop = mappedSagas
        self.parkedSaga = snapshot.sagas.activeSagas.first(where: { $0.horizon.isParked }).map { s in
            SagaDigest(
                id: s.id,
                compactRoute: s.compactRoute,
                bridgeProtocol: s.bridgeProtocol,
                phase: s.phase,
                currentConfirmations: s.currentConfirmations,
                targetConfirmations: s.targetConfirmations,
                dstChainLabel: s.dstChainLabel,
                etaP50Secs: s.etaP50Secs,
                checkpoints: s.checkpoints,
                isParked: true,
                dayRingCurrentDay: s.dayRingCurrentDay,
                dayRingTotalDays: s.dayRingTotalDays
            )
        }
        self.liveActivityActive = snapshot.handoff.liveActivityActive
        self.activeSigningDigestTail = snapshot.handoff.liveActivityActive ? snapshot.review.approvalDigestHex6 : nil
        self.activeSigningWalletHash = snapshot.handoff.liveActivityActive ? snapshot.review.walletVerification.watchGroupedHashOptional : nil
        self.activeSigningToShort = snapshot.handoff.liveActivityActive ? snapshot.review.recipientDisplay : nil
        self.activeSigningNonce = snapshot.handoff.liveActivityActive ? snapshot.review.nonce : nil
        self.activeSigningWalletName = snapshot.handoff.liveActivityActive ? snapshot.handoff.selectedWallet.rawValue : nil
    }
}

// MARK: - Ambient Freshness Gate & WatchConnectivity Delivery State Machine

/// Pure content + observation-freshness deduplication gate.
/// - Drops identical-content snapshots within `minFreshnessAdvanceMs` (default 60s), so 1 Hz idle
///   ticks and rapid unchanged refreshes never cause redundant disk writes or Watch transfers.
/// - Propagates genuine backend observation freshness advances (`staleAfterUnixMs` advancing by
///   `>= minFreshnessAdvanceMs`) so WidgetKit and Apple Watch never expire at the 15-minute
///   staleness cutoff when balances are actively refreshed but unchanged.
public struct HpmAmbientFreshnessGate<Digest: Equatable & Sendable>: Sendable {
    public static var defaultMinFreshnessAdvanceMs: UInt64 { 60_000 }

    public private(set) var lastCommittedDigest: Digest?
    public private(set) var lastCommittedStaleAfterUnixMs: UInt64 = 0
    public let minFreshnessAdvanceMs: UInt64

    public init(minFreshnessAdvanceMs: UInt64 = 60_000) {
        self.minFreshnessAdvanceMs = minFreshnessAdvanceMs
    }

    public func shouldDeliver(
        digest: Digest,
        isAvailable: Bool,
        staleAfterUnixMs: UInt64
    ) -> Bool {
        guard let prevDigest = lastCommittedDigest else {
            return true
        }
        if prevDigest != digest {
            return true
        }
        if isAvailable,
           staleAfterUnixMs > lastCommittedStaleAfterUnixMs,
           (staleAfterUnixMs - lastCommittedStaleAfterUnixMs) >= minFreshnessAdvanceMs {
            return true
        }
        return false
    }

    /// Commits deduplication and freshness state strictly AFTER persistence/transmission succeeds.
    public mutating func recordCommitted(digest: Digest, staleAfterUnixMs: UInt64) {
        self.lastCommittedDigest = digest
        self.lastCommittedStaleAfterUnixMs = staleAfterUnixMs
    }
}

/// Pending WatchConnectivity delivery retained when `WCSession` is still activating or a
/// submission throws, preventing deduplication state poisoning.
public struct HpmPendingWatchDelivery<Snapshot: Sendable, Digest: Equatable & Sendable>: Sendable {
    public let snapshot: Snapshot
    public let digest: Digest
    public let isAvailable: Bool
    public let staleAfterUnixMs: UInt64
    public let urgent: Bool
    public let criticalSeverity: UInt8
    public let criticalAlertIds: [String]

    public init(
        snapshot: Snapshot,
        digest: Digest,
        isAvailable: Bool,
        staleAfterUnixMs: UInt64,
        urgent: Bool,
        criticalSeverity: UInt8,
        criticalAlertIds: [String]
    ) {
        self.snapshot = snapshot
        self.digest = digest
        self.isAvailable = isAvailable
        self.staleAfterUnixMs = staleAfterUnixMs
        self.urgent = urgent
        self.criticalSeverity = criticalSeverity
        self.criticalAlertIds = criticalAlertIds
    }
}

public enum HpmWatchDeliveryPlan<Snapshot: Sendable, Digest: Equatable & Sendable>: Sendable {
    case skipDuplicate
    case deferredPendingActivation
    case transmit(
        delivery: HpmPendingWatchDelivery<Snapshot, Digest>,
        useComplicationTransfer: Bool
    )
}

/// Pure WatchConnectivity delivery state machine ensuring:
/// 1. Snapshots arriving prior to `WCSession` activation are queued as `pendingDelivery` and
///    flushed in `activationDidCompleteWith` without prematurely marking them delivered.
/// 2. Deduplication and critical-escalation state are committed strictly AFTER submission succeeds
///    (`recordDeliverySuccess`); failed submissions retain `pendingDelivery` for retry.
/// 3. Freshness-only refreshes advance `staleAfterUnixMs` via `updateApplicationContext` without
///    consuming watchOS's 50/day `transferCurrentComplicationUserInfo` budget.
public struct HpmWatchRelayStateMachine<Snapshot: Sendable, Digest: Equatable & Sendable>: Sendable {
    public private(set) var freshnessGate: HpmAmbientFreshnessGate<Digest>
    public private(set) var pendingDelivery: HpmPendingWatchDelivery<Snapshot, Digest>?
    private var lastCommittedCriticalSeverity: UInt8?
    private var lastCommittedCriticalAlertIds: [String]?

    public init(minFreshnessAdvanceMs: UInt64 = 60_000) {
        self.freshnessGate = HpmAmbientFreshnessGate(minFreshnessAdvanceMs: minFreshnessAdvanceMs)
    }

    public mutating func enqueue(
        _ delivery: HpmPendingWatchDelivery<Snapshot, Digest>,
        sessionActivated: Bool
    ) -> HpmWatchDeliveryPlan<Snapshot, Digest> {
        guard freshnessGate.shouldDeliver(
            digest: delivery.digest,
            isAvailable: delivery.isAvailable,
            staleAfterUnixMs: delivery.staleAfterUnixMs
        ) else {
            // Current state already matches what was committed on Watch; drop any obsolete failed pending delivery.
            pendingDelivery = nil
            return .skipDuplicate
        }
        guard sessionActivated else {
            pendingDelivery = delivery
            return .deferredPendingActivation
        }
        return .transmit(
            delivery: delivery,
            useComplicationTransfer: shouldUseComplicationTransfer(for: delivery)
        )
    }

    /// Returns a transmission plan for any queued snapshot once `WCSession` finishes activating.
    public mutating func flushPendingOnActivation() -> HpmWatchDeliveryPlan<Snapshot, Digest> {
        guard let pending = pendingDelivery else {
            return .skipDuplicate
        }
        guard freshnessGate.shouldDeliver(
            digest: pending.digest,
            isAvailable: pending.isAvailable,
            staleAfterUnixMs: pending.staleAfterUnixMs
        ) else {
            pendingDelivery = nil
            return .skipDuplicate
        }
        return .transmit(
            delivery: pending,
            useComplicationTransfer: shouldUseComplicationTransfer(for: pending)
        )
    }

    /// Commits deduplication and critical-escalation state strictly AFTER submission succeeds.
    public mutating func recordDeliverySuccess(_ delivery: HpmPendingWatchDelivery<Snapshot, Digest>) {
        freshnessGate.recordCommitted(
            digest: delivery.digest,
            staleAfterUnixMs: delivery.staleAfterUnixMs
        )
        if delivery.urgent {
            lastCommittedCriticalSeverity = delivery.criticalSeverity
            lastCommittedCriticalAlertIds = delivery.criticalAlertIds
        } else {
            lastCommittedCriticalSeverity = nil
            lastCommittedCriticalAlertIds = nil
        }
        if let pending = pendingDelivery,
           !freshnessGate.shouldDeliver(
               digest: pending.digest,
               isAvailable: pending.isAvailable,
               staleAfterUnixMs: pending.staleAfterUnixMs
           ) {
            pendingDelivery = nil
        }
    }

    /// Retains `delivery` for retry when `updateApplicationContext` throws; never poisons dedup state.
    public mutating func recordDeliveryFailure(_ delivery: HpmPendingWatchDelivery<Snapshot, Digest>) {
        pendingDelivery = delivery
    }

    private func shouldUseComplicationTransfer(
        for delivery: HpmPendingWatchDelivery<Snapshot, Digest>
    ) -> Bool {
        guard delivery.urgent else { return false }
        if let prevSev = lastCommittedCriticalSeverity,
           let prevIds = lastCommittedCriticalAlertIds {
            return prevSev != delivery.criticalSeverity || prevIds != delivery.criticalAlertIds
        }
        return true
    }
}
