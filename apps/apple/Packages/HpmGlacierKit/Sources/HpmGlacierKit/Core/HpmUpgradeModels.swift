import Foundation
#if canImport(HpmAppFfi)
import HpmAppFfi
#endif

// MARK: - Unified 4 Primary Destinations (Eliminating the `More` Dumping Ground, Fable 5.2)

/// Unified 4 primary destinations across macOS, iPadOS, and iOS (+ dedicated Search):
/// - `review`: Review Desk
/// - `positions`: Fleet / Strata / History
/// - `score`: HCL Strategy Editor / Rail Map
/// - `protection`: Sentinel Shield / Cross-Chain Sagas
public enum GlacierPrimaryDestination: String, CaseIterable, Codable, Hashable, Identifiable, Sendable {
    case review
    case positions
    case score
    case protection

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .review: return "Review"
        case .positions: return "Positions"
        case .score: return "Score"
        case .protection: return "Protection"
        }
    }

    public var symbol: GlacierSymbol {
        switch self {
        case .review: return .finalSealed
        case .positions: return .succeeded
        case .score: return .simulated
        case .protection: return .live
        }
    }

    public var imageName: String {
        symbol.rawValue
    }

    public var routes: [HpmRoute] {
        switch self {
        case .review: return [.review]
        case .positions: return [.fleet, .strata, .history]
        case .score: return [.score, .railMap]
        case .protection: return [.sentinel, .sagas]
        }
    }

    public var defaultRoute: HpmRoute {
        switch self {
        case .review: return .review
        case .positions: return .fleet
        case .score: return .score
        case .protection: return .sentinel
        }
    }
}

public extension HpmRoute {
    var primaryDestination: GlacierPrimaryDestination {
        switch self {
        case .review: return .review
        case .fleet, .strata, .history: return .positions
        case .score, .railMap: return .score
        case .sentinel, .sagas: return .protection
        }
    }
}

// MARK: - Distinct Domain Namespaces (Resolving Colliding "Tier" Schemes, Fable 5.2 C10)

/// Latency class replacing overloaded "Tier 1/2/3 latency".
public enum LatencyClass: String, Codable, Hashable, Sendable {
    case instantLocal = "Instant Local"
    case boundedRpc = "Bounded RPC"
    case asyncExternal = "Async External"
}

/// Notification urgency level replacing overloaded "Tier 0..4 notifications".
public enum AlertLevel: UInt8, Codable, Hashable, Comparable, Sendable {
    case silent = 0
    case passive = 1
    case active = 2
    case timeSensitive = 3
    case critical = 4

    public static func < (lhs: AlertLevel, rhs: AlertLevel) -> Bool {
        lhs.rawValue < rhs.rawValue
    }
}

/// On-chain confirmation strength replacing overloaded "Tier confirmation".
public enum ConfirmationGate: String, Codable, Hashable, Sendable {
    case mempoolObserved = "Mempool"
    case sourceConfirmed = "Source Confirmed"
    case destUnfinalized = "Dest Unfinalized"
    case canonicalFinal = "Canonical Final"
}

/// Custody execution mode replacing overloaded "Tier 0/1/2 custody".
public enum CustodyMode: String, Codable, Hashable, Sendable {
    case externalUnsigned = "External Sign (Zero Custody)"
    case guardedAutomation = "Guarded Automation (Pre-Signed)"
    case multiSigSafe = "Multi-Sig Safe"
}

// MARK: - Shared Pure-Integer Log Exit-Gap Ruler (1bp -> 0 .. 10,000bp -> 10,000)

/// Pure integer (zero-float!) logarithmic axis mapper shared across Desktop, Apple, and Android.
/// Maps `1 bp -> 0`, `10 bp -> 2_500`, `100 bp (1%) -> 5_000`, `1_000 bp (10%) -> 7_500`, `10_000 bp (100%) -> 10_000`.
public enum GlacierLogScale: Sendable {
    /// Exact rounded `2500 * log10(1.0 + i/10.0)` for `i = 0...90` (mantissa `1.0 ... 10.0`).
    private static let decadeLut: [UInt16] = [
        0, 103, 198, 285, 365, 440, 510, 576, 638, 697,
        753, 806, 856, 904, 951, 995, 1037, 1078, 1118, 1156,
        1193, 1228, 1263, 1296, 1329, 1360, 1391, 1421, 1449, 1478,
        1505, 1532, 1558, 1584, 1609, 1633, 1657, 1680, 1703, 1725,
        1747, 1769, 1790, 1811, 1831, 1851, 1870, 1890, 1909, 1927,
        1945, 1963, 1981, 1998, 2015, 2032, 2049, 2065, 2081, 2097,
        2113, 2128, 2143, 2158, 2173, 2188, 2202, 2216, 2230, 2244,
        2258, 2271, 2285, 2298, 2311, 2324, 2336, 2349, 2361, 2373,
        2386, 2398, 2409, 2421, 2433, 2444, 2456, 2467, 2478, 2489,
        2500,
    ]

    public static func logExitGapPositionBps(_ gapBps: UInt32) -> UInt16 {
        #if canImport(HpmAppFfi)
        return HpmAppFfi.logExitGapPositionBps(gapBps: gapBps)
        #else
        if gapBps <= 1 { return 0 }
        if gapBps >= 10_000 { return 10_000 }

        let decadeBase: UInt32
        let decadeOffset: UInt32
        if gapBps < 10 {
            decadeBase = 1
            decadeOffset = 0
        } else if gapBps < 100 {
            decadeBase = 10
            decadeOffset = 2_500
        } else if gapBps < 1_000 {
            decadeBase = 100
            decadeOffset = 5_000
        } else {
            decadeBase = 1_000
            decadeOffset = 7_500
        }

        // Map `gapBps / decadeBase` in `[1, 10)` onto `[0, 90]` scaled by `decadeBase`.
        let scaled = (gapBps - decadeBase) * 10
        let idx = min(89, Int(scaled / decadeBase))
        let rem = scaled % decadeBase
        let low = UInt32(decadeLut[idx])
        let high = UInt32(decadeLut[idx + 1])
        let interp = low + ((high - low) * rem + (decadeBase / 2)) / decadeBase
        return UInt16(min(10_000, decadeOffset + interp))
        #endif
    }
}

// MARK: - 3-Segment Fixed-Zero Strata Return Microbar Model

public struct StrataMicrobarData: Codable, Equatable, Hashable, Sendable {
    public let costBps: Int64       // positive magnitude plotted LEFT of zero
    public let earnedBps: Int64     // nativeYield + swapFees plotted RIGHT of zero
    public let incentiveBps: Int64  // protocol incentives plotted hollow RIGHT of earned

    public init(costBps: Int64, earnedBps: Int64, incentiveBps: Int64) {
        self.costBps = max(0, costBps)
        self.earnedBps = max(0, earnedBps)
        self.incentiveBps = max(0, incentiveBps)
    }

    public static func from(segments: [CompositionSegment]) -> StrataMicrobarData {
        var costs: Int64 = 0
        var earned: Int64 = 0
        var incentives: Int64 = 0
        for seg in segments {
            switch seg.kind {
            case .principal:
                break
            case .nativeYield, .swapFees:
                earned += max(0, seg.bps)
            case .incentives:
                incentives += max(0, seg.bps)
            case .feesPaid, .debt:
                costs += abs(seg.bps)
            }
        }
        return StrataMicrobarData(costBps: costs, earnedBps: earned, incentiveBps: incentives)
    }
}

// MARK: - Wallet-Visible Fingerprint & Multi-Sig Co-Signer Models (Fable 5.2 C2/C4)

/// Exact fields visible inside the user's external wallet during signing (never claiming wallets compute BLAKE3!).
public enum WalletVerificationView: Codable, Equatable, Hashable, Sendable {
    case safe(safeTxHash: String, toShort: String, nonce: UInt64, operationLabel: String)
    case eoa(toShort: String, nonce: UInt64, valueDisplay: String, methodLabel: String)
    case eip712(domainHash: String, messageHash: String)
    case passkey(rpId: String, challengeShort: String)

    public var kindBadge: String {
        switch self {
        case .safe: return "SafeTx"
        case .eoa: return "EIP-1559"
        case .eip712: return "EIP-712"
        case .passkey: return "Passkey P-256"
        }
    }

    /// 6-character tail illuminated by `HoldToArmButton` (derived from wallet-visible hash when available).
    public func shortFingerprintHex6(fallback: String) -> String {
        let candidate: String
        switch self {
        case let .safe(hash, _, _, _): candidate = hash
        case let .eoa(toShort, _, _, _): candidate = toShort
        case let .eip712(_, msgHash): candidate = msgHash
        case let .passkey(_, challenge): candidate = challenge
        }
        let hex = candidate.unicodeScalars.filter {
            ("0"..."9").contains($0) || ("a"..."f").contains($0) || ("A"..."F").contains($0)
        }
        let str = String(hex.map(Character.init)).lowercased()
        if str.count >= 6 {
            return String(str.suffix(6))
        }
        return fallback
    }

    /// Grouped 12-char wallet-visible hex digest suitable for Apple Watch physical second-screen display.
    public var watchGroupedHash: String {
        switch self {
        case let .safe(hash, _, _, _):
            return GlacierNumberFormatter.groupHexFingerprint(hash.replacingOccurrences(of: "…", with: ""), groupSize: 4)
        case let .eoa(toShort, nonce, _, _):
            return "\(toShort) · #\(nonce)"
        case let .eip712(_, msgHash):
            return GlacierNumberFormatter.groupHexFingerprint(msgHash.replacingOccurrences(of: "…", with: ""), groupSize: 4)
        case let .passkey(_, challenge):
            return GlacierNumberFormatter.groupHexFingerprint(challenge.replacingOccurrences(of: "…", with: ""), groupSize: 4)
        }
    }

    public var voiceOverSummary: String {
        switch self {
        case let .safe(hash, toShort, nonce, op):
            return "Safe transaction \(op) to \(toShort), fixed nonce \(nonce), safeTxHash \(hash)."
        case let .eoa(toShort, nonce, value, method):
            return "Call \(method) to \(toShort), nonce \(nonce), value \(value)."
        case let .eip712(domain, msg):
            return "EIP-712 domain \(domain), message \(msg)."
        case let .passkey(rpId, challenge):
            return "Passkey co-signature on \(rpId), challenge \(challenge)."
        }
    }
}

public struct SignerSignatureChip: Codable, Equatable, Hashable, Identifiable, Sendable {
    public let id: String
    public let label: String
    public let signerShort: String
    public let signedAtUnixMs: UInt64?

    public var hasSigned: Bool { signedAtUnixMs != nil }

    public init(id: String, label: String, signerShort: String, signedAtUnixMs: UInt64?) {
        self.id = id
        self.label = label
        self.signerShort = signerShort
        self.signedAtUnixMs = signedAtUnixMs
    }
}

public struct CoSignerBrief: Codable, Equatable, Hashable, Sendable {
    public let safeUrl: String
    public let plainSummary: String
    public let safeTxHash: String
    public let domainHash: String
    public let messageHash: String
    public let fixedNonce: UInt64
    public let shelfLifeUnixMs: UInt64

    public init(
        safeUrl: String,
        plainSummary: String,
        safeTxHash: String,
        domainHash: String,
        messageHash: String,
        fixedNonce: UInt64,
        shelfLifeUnixMs: UInt64
    ) {
        self.safeUrl = safeUrl
        self.plainSummary = plainSummary
        self.safeTxHash = safeTxHash
        self.domainHash = domainHash
        self.messageHash = messageHash
        self.fixedNonce = fixedNonce
        self.shelfLifeUnixMs = shelfLifeUnixMs
    }

    public var formattedShareText: String {
        """
        Glacier Co-Signer Brief (Zero Custody)
        Summary: \(plainSummary)
        Fixed Nonce: #\(fixedNonce)
        safeTxHash: \(safeTxHash)
        domainHash: \(domainHash)
        messageHash: \(messageHash)
        Safe Queue: \(safeUrl)
        """
    }
}

// MARK: - First-Run <60s Onboarding Stage

public enum OnboardingStage: String, Codable, Hashable, CaseIterable, Sendable {
    case welcome
    case demoPortfolio = "demo_portfolio"
    case watchOnlyAddress = "watch_only_address"
    case discoveringLocalNode = "discovering_local_node"
    case pairedReady = "paired_ready"
}

// MARK: - Long-Horizon ActivityKit Parking (<7h30m) & OP Stack 3-Step Withdrawal (Fable 5.2 C9)

/// Maximum active duration before self-parking cleanly ahead of Apple's 8-hour ActivityKit OS kill limit.
public enum GlacierHorizonConstants: Sendable {
    /// `7h30m` (`27,000` seconds) — 30-minute safety buffer below ActivityKit's 8h termination ceiling.
    public static let activityKitSelfParkSecs: Int = 27_000
    /// Bridges over `45m` (`2,700` seconds) proactively show self-parking guidance & day-ring widget handoff.
    public static let longBridgeSoftParkSecs: Int = 2_700
}

public enum LiveActivityHorizon: Codable, Equatable, Hashable, Sendable {
    case activeIsland
    case parkBeforeCutoff(parkAtUnixMs: UInt64, parkReason: String)
    case multiDayWidget(milestoneUnixMs: UInt64)

    public var isParked: Bool {
        if case .activeIsland = self { return false }
        return true
    }

    public var statusBadge: String {
        switch self {
        case .activeIsland: return "Dynamic Island live"
        case .parkBeforeCutoff: return "Auto-park < 7h30m"
        case .multiDayWidget: return "Parked to Widget day-ring"
        }
    }

    public var detailNote: String {
        switch self {
        case .activeIsland:
            return "Tracked live in Dynamic Island."
        case let .parkBeforeCutoff(_, reason):
            return reason
        case .multiDayWidget:
            return "Self-parked before Apple's 8h Live Activity limit. Tracked in Widget day-ring with local offline milestone alert."
        }
    }

    public static func classify(etaSecs: Int, nowUnixMs: UInt64) -> LiveActivityHorizon {
        if etaSecs <= GlacierHorizonConstants.longBridgeSoftParkSecs {
            return .activeIsland
        }
        if etaSecs <= GlacierHorizonConstants.activityKitSelfParkSecs {
            let parkAt = nowUnixMs &+ UInt64(GlacierHorizonConstants.longBridgeSoftParkSecs) * 1_000
            return .parkBeforeCutoff(
                parkAtUnixMs: parkAt,
                parkReason: "Bridge ETA exceeds 45m — will park calmly to Widget day-ring before the 7h30m ActivityKit cutoff."
            )
        }
        let milestone = nowUnixMs &+ UInt64(max(0, etaSecs)) * 1_000
        return .multiDayWidget(milestoneUnixMs: milestone)
    }
}

/// OP Stack 3-signature withdrawal lifecycle (`Initiate -> Prove -> Finalize` + `ProofInvalidated`).
public enum OpStackWithdrawalPhase: String, Codable, Hashable, CaseIterable, Sendable {
    case initiate = "1. Initiate (L2)"
    case prove = "2. Prove Root (L1)"
    case finalize = "3. Finalize (7d)"
    case proofInvalidated = "Proof Invalidated"

    public var stepIndex: Int {
        switch self {
        case .initiate: return 0
        case .prove: return 1
        case .finalize: return 2
        case .proofInvalidated: return 1
        }
    }

    public var shortLabel: String {
        switch self {
        case .initiate: return "Initiate"
        case .prove: return "Prove"
        case .finalize: return "Finalize"
        case .proofInvalidated: return "Re-prove"
        }
    }

    public var actionHint: String {
        switch self {
        case .initiate: return "Sign L2 withdrawal initiation transaction."
        case .prove: return "State root proposed — sign L1 fault-proof submission."
        case .finalize: return "7-day challenge window passed — sign L1 final claim."
        case .proofInvalidated: return "Dispute game invalidated prior root — re-prove against latest canonical game."
        }
    }
}

// MARK: - 3:14 AM Sentinel Triage, Overnight Summary & Alert-Pipeline Heartbeat (Fable 5.2 Sample 5)

public enum SentinelWhoMustAct: String, Codable, Hashable, Sendable {
    case guardianHandled = "Guardian Handled"
    case guardianInFlight = "Guardian In Flight"
    case userActionRequired = "You Must Act"
    case multiSigCoSignNeeded = "Co-Sign Needed"

    public var requiresUserAction: Bool {
        self == .userActionRequired || self == .multiSigCoSignNeeded
    }

    public var symbol: GlacierSymbol {
        switch self {
        case .guardianHandled: return .finalSealed
        case .guardianInFlight: return .live
        case .userActionRequired: return .critical
        case .multiSigCoSignNeeded: return .awaitingApproval
        }
    }
}

/// Quiet morning batch summary for overnight Guardian-handled events (`wake_on_handled_guardian = false`).
public struct OvernightSummary: Codable, Equatable, Hashable, Sendable {
    public let eventCount: Int
    public let allHandled: Bool
    public let headline: String
    public let detail: String

    public init(eventCount: Int, allHandled: Bool, headline: String, detail: String) {
        self.eventCount = eventCount
        self.allHandled = allHandled
        self.headline = headline
        self.detail = detail
    }
}

/// Alert-pipeline heartbeat proving silence never masquerades as safety (`10m` warning, `24h` escalation).
public enum PipelineHeartbeat: Codable, Equatable, Hashable, Sendable {
    case healthy(lastSeenSecs: Int)
    case silentWarning10m(silentSecs: Int)
    case silentEscalated24h(silentSecs: Int)

    public var isHealthy: Bool {
        if case .healthy = self { return true }
        return false
    }

    public var isEscalated24h: Bool {
        if case .silentEscalated24h = self { return true }
        return false
    }

    public var shortLabel: String {
        switch self {
        case let .healthy(secs):
            return "Alert pipeline healthy · \(secs)s"
        case let .silentWarning10m(secs):
            return "Not being watched · \(secs / 60)m silent"
        case let .silentEscalated24h(secs):
            return "Not being watched · \(max(24, secs / 3600))h offline"
        }
    }

    public var accessibilitySummary: String {
        switch self {
        case let .healthy(secs):
            return "Alert pipeline healthy, last local ExEx check \(secs) seconds ago."
        case let .silentWarning10m(secs):
            return "Warning: positions are not being watched. No node heartbeat for \(secs / 60) minutes."
        case let .silentEscalated24h(secs):
            return "Critical: positions are not being watched. No node heartbeat for \(max(24, secs / 3600)) hours."
        }
    }

    public static func evaluate(silentSecs: Int) -> PipelineHeartbeat {
        if silentSecs >= 86_400 {
            return .silentEscalated24h(silentSecs: silentSecs)
        }
        if silentSecs >= 600 {
            return .silentWarning10m(silentSecs: silentSecs)
        }
        return .healthy(lastSeenSecs: max(0, silentSecs))
    }
}

/// Strict disarm-only policy pause scope: 1 position x 1h auto-resume, NEVER cancels an in-flight tx!
public struct PolicyPauseCapability: Codable, Equatable, Hashable, Sendable {
    public static let defaultDurationSecs: UInt64 = 3_600

    public let positionId: String
    public let policyId: String
    public let durationSecs: UInt64

    public var cancelsInFlightTx: Bool { false }

    public init(positionId: String, policyId: String, durationSecs: UInt64 = PolicyPauseCapability.defaultDurationSecs) {
        self.positionId = positionId
        self.policyId = policyId
        self.durationSecs = min(max(durationSecs, 3_600), 3_600) // Scoped strictly to 1h auto-resume
    }
}
