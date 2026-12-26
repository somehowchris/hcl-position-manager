#if os(iOS) && canImport(ActivityKit)
import ActivityKit
import Foundation

/// Shared zero-float, zero-PII tone enum mapped 1:1 to SPEC-16 GlacierPalette tokens.
/// IMPORTANT (`NAT-008`): Apple's `UNNotificationServiceExtension` does NOT run for `ActivityKit`
/// APNs push updates — every `ActivityAttributes` and `ContentState` field below MUST remain
/// strictly zero-PII (opaque short IDs, bps labels, chain names, 6-hex digest tails; ZERO raw
/// wallet addresses, balances, or strategy internals). Dynamic Island renders opaque `#000000`
/// with Dark Glacier tokens unconditionally.
public enum HpmActivityTone: String, Codable, Hashable, Sendable {
    case neutral   // glacier / ink
    case active    // signalInk / signalCore
    case sealed    // lagoonInk / lagoonMark
    case caution   // saffronInk / saffronMark (strictly <= 20s TTL or warning)
    case critical  // garnetInk / garnetMark (strictly hazard / expiry / active threat)

    public var ambientTone: HpmAmbientTone {
        switch self {
        case .neutral: return .neutral
        case .active: return .active
        case .sealed: return .sealed
        case .caution: return .caution
        case .critical: return .critical
        }
    }
}

/// Consolidated lifecycle stages for ONE morphing `HpmExecutionActivity` (Fable 5.2 Sample 4 P1):
/// `signing -> signedCheck ("Signed ✓") -> confirming -> bridging -> wave1Ready -> sealed`
/// (plus `collectingSignatures` for multi-sig Safe & `parkedToWidget` for >45m / <7h30m parking!).
public enum HpmExecutionStage: String, Codable, Hashable, Sendable {
    case signing
    case collectingSignatures
    case signedCheck
    case confirming
    case bridging
    case wave1Ready
    case parkedToWidget
    case sealed
    case expired

    public var headline: String {
        switch self {
        case .signing: return "Verify in wallet"
        case .collectingSignatures: return "Collecting co-sigs"
        case .signedCheck: return "Signed \u{2713}"
        case .confirming: return "Confirming"
        case .bridging: return "Bridging"
        case .wave1Ready: return "Approve Wave 1"
        case .parkedToWidget: return "Parked to Widget"
        case .sealed: return "Final Sealed"
        case .expired: return "Expired — Do not sign"
        }
    }

    public var glyphId: String {
        switch self {
        case .signing, .collectingSignatures, .wave1Ready: return "hpm.status.awaiting-approval"
        case .signedCheck: return "hpm.status.succeeded"
        case .confirming: return "hpm.status.live"
        case .bridging: return "hpm.status.bridge-attested"
        case .parkedToWidget: return "hpm.status.queued"
        case .sealed: return "hpm.status.final-sealed"
        case .expired: return "hpm.status.critical"
        }
    }

    public var progressStep: Int {
        switch self {
        case .signing, .collectingSignatures: return 0
        case .signedCheck: return 1
        case .confirming: return 2
        case .bridging, .parkedToWidget: return 3
        case .wave1Ready: return 3
        case .sealed: return 4
        case .expired: return 0
        }
    }
}

/// 0. Consolidated ONE Morphing Execution Live Activity (`Signing -> "Signed ✓" -> Confirming -> Bridging -> Sealed`).
/// - Stays pinned over Safe/Rabby/MetaMask so returning via the tiny iOS breadcrumb becomes optional!
/// - **Compact slots strictly `<= 5` chars** (`compactLead5`, `compactTrail5`) — zero ellipsized hex digests!
/// - **ActivityKit timer tint caveat (`F13`):** SwiftUI `Text(timerInterval:)` does NOT automatically recolor
///   itself at `T-20s` (Saffron) or `T+0s` (Garnet expired) while backgrounded; `LiveActivityManager` schedules
///   explicit `activity.update(...)` state transitions at `T-20s` and `T+0s`!
/// - **Self-parking (`C9`):** Bridges `> 45m` / before `7h30m` (`27,000s`) self-park cleanly ahead of Apple's
///   8-hour OS kill limit with explicit reason + Widget day-ring + local offline milestone notification.
/// - **Zero-PII (`C8`):** ActivityKit APNs pushes bypass `UNNotificationServiceExtension`, so every field here
///   holds strictly opaque short codes, never raw addresses or USD balances.
public struct HpmExecutionActivityAttributes: ActivityAttributes {
    public struct ContentState: Codable, Hashable, Sendable {
        public var stage: HpmExecutionStage
        public var compactLead5: String         // strictly <= 5 chars e.g. "SAFE", "BASE", "ETH"
        public var compactTrail5: String        // strictly <= 5 chars e.g. "Sign", "OK ✓", "4/6", "1/2", "DONE"
        public var statusLine: String           // e.g. "Signed ✓ — monitoring blocks"
        public var walletHashGrouped: String    // wallet-visible safeTxHash / to+#nonce (expanded view only!)
        public var confirmationsText: String    // e.g. "4/6 Base" or "1/2 sigs" or "Day 3/7"
        public var startedAt: Date
        public var deadlineAt: Date?            // Drives zero-push local Text(timerInterval:)
        public var updatedAt: Date              // Drives explicit `context.isStale` "as of HH:mm" dimming
        public var tone: HpmActivityTone
        public var parkReason: String?

        public init(
            stage: HpmExecutionStage,
            compactLead5: String,
            compactTrail5: String,
            statusLine: String,
            walletHashGrouped: String,
            confirmationsText: String,
            startedAt: Date,
            deadlineAt: Date?,
            updatedAt: Date = Date(),
            tone: HpmActivityTone,
            parkReason: String? = nil
        ) {
            self.stage = stage
            self.compactLead5 = HpmAmbientColors.compactSlot5(compactLead5)
            self.compactTrail5 = HpmAmbientColors.compactSlot5(compactTrail5)
            self.statusLine = statusLine
            self.walletHashGrouped = walletHashGrouped
            self.confirmationsText = confirmationsText
            self.startedAt = startedAt
            self.deadlineAt = deadlineAt
            self.updatedAt = updatedAt
            self.tone = tone
            self.parkReason = parkReason
        }
    }

    public let entityId: String
    public let planIdHex6: String       // Internal Plan ID (demoted secondary label, never claimed as wallet BLAKE3!)
    public let targetWalletName: String // e.g. "Safe{Mobile}" | "Rabby"
    public let routeShort: String       // e.g. "ETH → Base"
    public let nonceDisplay: String     // e.g. "#142"

    public init(
        entityId: String = "",
        planIdHex6: String,
        targetWalletName: String,
        routeShort: String,
        nonceDisplay: String
    ) {
        self.entityId = entityId.isEmpty ? planIdHex6 : entityId
        self.planIdHex6 = planIdHex6
        self.targetWalletName = targetWalletName
        self.routeShort = routeShort
        self.nonceDisplay = nonceDisplay
    }
}

/// 1. Cross-Chain Bridge Saga Progress (Wave 0 -> Transit ETA -> Finality -> Wave 1 Ready -> Settled)
public struct HpmSagaActivityAttributes: ActivityAttributes {
    public struct ContentState: Codable, Hashable, Sendable {
        public var phaseIndex: Int              // 0: Wave0, 1: Transit, 2: Finality, 3: Wave1Ready, 4: Settled
        public var totalPhases: Int             // 4 (or 5 with Pre-Async)
        public var statusGlyphId: String        // hpm.status.bridge-pending | bridge-attested | awaiting-approval | final-sealed
        public var phaseLabel: String           // e.g., "Across v3 Transit" / "Approve Wave 1"
        public var confirmationsText: String    // e.g., "4/6 Base"
        public var etaRange: ClosedRange<Date>? // Drives zero-push local Text(timerInterval:) countdown
        public var observedAt: Date             // Genuine observation timestamp for stale "as of HH:mm" (`P1-20`)
        public var tone: HpmActivityTone
        public var redacted: Bool

        public init(
            phaseIndex: Int,
            totalPhases: Int,
            statusGlyphId: String,
            phaseLabel: String,
            confirmationsText: String,
            etaRange: ClosedRange<Date>?,
            observedAt: Date = Date(),
            tone: HpmActivityTone,
            redacted: Bool
        ) {
            self.phaseIndex = phaseIndex
            self.totalPhases = totalPhases
            self.statusGlyphId = statusGlyphId
            self.phaseLabel = phaseLabel
            self.confirmationsText = confirmationsText
            self.etaRange = etaRange
            self.observedAt = observedAt
            self.tone = tone
            self.redacted = redacted
        }
    }

    public let sagaIdShort: String      // 6-hex tail e.g. "9f3a8c"
    public let routeLabel: String       // e.g., "ETH → Base · USDC" (zero raw wallet addresses)
    public let compactRoute: String     // e.g., "ETH→BASE"
    public let bridgeProtocol: String   // e.g., "Across v3"

    public init(sagaIdShort: String, routeLabel: String, compactRoute: String, bridgeProtocol: String) {
        self.sagaIdShort = sagaIdShort
        self.routeLabel = routeLabel
        self.compactRoute = compactRoute
        self.bridgeProtocol = bridgeProtocol
    }
}

/// 2. Pending Transaction Inclusion & Confirmation Counter
public struct HpmTxInclusionActivityAttributes: ActivityAttributes {
    public struct ContentState: Codable, Hashable, Sendable {
        public var stage: String                // "Broadcast" | "Included" | "Confirming" | "Final Sealed" | "Reorged"
        public var statusGlyphId: String        // hpm.status.live | succeeded | final-sealed | caution
        public var currentConfirmations: Int
        public var targetConfirmations: Int     // e.g., 10 Base / 3 ETH
        public var pinnedBlockDisplay: String   // e.g., "#54,218,402"
        public var observedAt: Date
        public var tone: HpmActivityTone

        public init(
            stage: String,
            statusGlyphId: String,
            currentConfirmations: Int,
            targetConfirmations: Int,
            pinnedBlockDisplay: String,
            observedAt: Date = Date(),
            tone: HpmActivityTone
        ) {
            self.stage = stage
            self.statusGlyphId = statusGlyphId
            self.currentConfirmations = currentConfirmations
            self.targetConfirmations = targetConfirmations
            self.pinnedBlockDisplay = pinnedBlockDisplay
            self.observedAt = observedAt
            self.tone = tone
        }
    }

    public let chainLabel: String       // "Ethereum" | "Base" | "Optimism" | "Arbitrum"
    public let txHashShort: String      // "0x7c4e…39b4"
    public let nonceDisplay: String     // "#142"

    public init(chainLabel: String, txHashShort: String, nonceDisplay: String) {
        self.chainLabel = chainLabel
        self.txHashShort = txHashShort
        self.nonceDisplay = nonceDisplay
    }
}

/// 3. External-Wallet Signing Handoff Countdown (VISIBLE OVER SAFE / RABBY / METAMASK — NAT-005!)
public struct HpmSigningHandoffActivityAttributes: ActivityAttributes {
    public struct ContentState: Codable, Hashable, Sendable {
        public var statusLabel: String          // "Match digest in Safe" | "Expiring soon" | "Expired — Do not sign"
        public var statusGlyphId: String        // hpm.status.awaiting-approval | caution | critical
        public var startedAt: Date
        public var expiresAt: Date              // Hardware-clock local countdown (zero per-second pushes)
        public var cautionThresholdAt: Date     // expiresAt - 20s (Saffron Clock Rule)
        public var tone: HpmActivityTone

        public init(
            statusLabel: String,
            statusGlyphId: String,
            startedAt: Date,
            expiresAt: Date,
            cautionThresholdAt: Date,
            tone: HpmActivityTone
        ) {
            self.statusLabel = statusLabel
            self.statusGlyphId = statusGlyphId
            self.startedAt = startedAt
            self.expiresAt = expiresAt
            self.cautionThresholdAt = cautionThresholdAt
            self.tone = tone
        }

        public func effectiveTone(at now: Date) -> HpmActivityTone {
            if now >= expiresAt || tone == .critical { return .critical }
            if now >= cautionThresholdAt || tone == .caution { return .caution }
            return .active
        }

        public func isExpired(at now: Date) -> Bool {
            now >= expiresAt || tone == .critical
        }
    }

    public let executionIdShort: String     // "exec_8a12"
    public let approvalDigestHex6: String   // 6-hex anti-phishing fingerprint e.g. "39b4f2"
    public let targetWalletName: String     // "Safe Mobile" | "Rabby" | "MetaMask" | "Keystone"
    public let chainLabel: String           // "Base"

    public init(executionIdShort: String, approvalDigestHex6: String, targetWalletName: String, chainLabel: String) {
        self.executionIdShort = executionIdShort
        self.approvalDigestHex6 = approvalDigestHex6
        self.targetWalletName = targetWalletName
        self.chainLabel = chainLabel
    }
}

/// 4. Sentinel Active Threat / Autonomous Guardian Unwind Progress
public struct HpmSentinelActivityAttributes: ActivityAttributes {
    public struct ContentState: Codable, Hashable, Sendable {
        public var stageLabel: String           // "Threat Detected" | "GuardV2 Verified" | "Unwind Submitted" | "Protected"
        public var statusGlyphId: String        // hpm.status.critical | caution | live | final-sealed
        public var triggerKind: String          // e.g., "Pool Reserve Drain"
        public var avoidedLossBpsText: String   // e.g., "ΔL 1,420 bps" (redacted to "High Impact" if redacted)
        public var custodyModeLabel: String     // "Action Needed" (Tier 0) | "Guardian Active" (Tier 1/2)
        public var observedAt: Date
        public var tone: HpmActivityTone
        public var redacted: Bool

        public init(
            stageLabel: String,
            statusGlyphId: String,
            triggerKind: String,
            avoidedLossBpsText: String,
            custodyModeLabel: String,
            observedAt: Date = Date(),
            tone: HpmActivityTone,
            redacted: Bool
        ) {
            self.stageLabel = stageLabel
            self.statusGlyphId = statusGlyphId
            self.triggerKind = triggerKind
            self.avoidedLossBpsText = avoidedLossBpsText
            self.custodyModeLabel = custodyModeLabel
            self.observedAt = observedAt
            self.tone = tone
            self.redacted = redacted
        }
    }

    public let chainLabel: String       // "Base · 200ms"
    public let compactChain: String     // "Base"
    public let policyName: String       // "base_clmm_shield" (zero raw addresses)
    public let eventIdShort: String

    public init(chainLabel: String, compactChain: String, policyName: String, eventIdShort: String) {
        self.chainLabel = chainLabel
        self.compactChain = compactChain
        self.policyName = policyName
        self.eventIdShort = eventIdShort
    }
}
#endif
