import Foundation
import SwiftUI

/// App Group shared container identifier used across macOS, iOS, iPadOS, WidgetKit,
/// ActivityKit, NotificationServiceExtension, and watchOS companion (ADR-031 / SPEC-17).
/// Extensions read atomic pre-projected JSON snapshots and NEVER load Rust FFI (< 30 MiB cap).
public enum HpmAppGroup {
    public static let identifier = "group.org.hpm.glacier"
    public static let widgetSnapshotFilename = "widget-snapshot-v1.json"
    public static let watchSnapshotFilename = "watch-snapshot-v1.json"
    public static let preferencesFilename = "ambient-preferences-v1.json"
    public static let silencedAlertsFilename = "silenced-alerts-v1.json"
    public static let maxWatchSnapshotBytes = 16_384
    public static let maxWidgetSnapshotBytes = 32_768
}

/// Zero-float, zero-PII tone mapped 1:1 to SPEC-16 GlacierPalette semantic roles.
public enum HpmAmbientTone: String, Codable, Hashable, Sendable {
    case neutral
    case active
    case sealed
    case caution
    case critical
}

/// Lightweight inline palette used inside WidgetKit, ActivityKit, and watchOS extensions
/// without linking Rust FFI or exceeding the 30 MiB extension memory ceiling.
/// The generated extension provides the same sRGB values as the main app.
public struct HpmAmbientColors: Sendable {
    /// Formats a UTC/local `"as of HH:mm"` label for explicit `isStale` dimming on system surfaces.
    public static func asOfLabel(unixMs: UInt64) -> String {
        let date = Date(timeIntervalSince1970: TimeInterval(unixMs) / 1000.0)
        return "as of \(date.formatted(date: .omitted, time: .shortened))"
    }

    public static func asOfLabel(date: Date) -> String {
        "as of \(date.formatted(date: .omitted, time: .shortened))"
    }

    /// Guarantees Dynamic Island compact slots never exceed 5 characters (zero ellipsized hex digests!).
    public static func compactSlot5(_ text: String) -> String {
        String(text.prefix(5))
    }

    public static func toneColor(_ tone: HpmAmbientTone, scheme: ColorScheme) -> Color {
        switch (tone, scheme) {
        case (.neutral, .dark): return darkGlacier
        case (.neutral, _): return lightGlacier
        case (.active, .dark): return darkSignalInk
        case (.active, _): return lightSignalInk
        case (.sealed, .dark): return darkLagoonInk
        case (.sealed, _): return lightLagoonInk
        case (.caution, .dark): return darkSaffronInk
        case (.caution, _): return lightSaffronInk
        case (.critical, .dark): return darkGarnetInk
        case (.critical, _): return lightGarnetInk
        }
    }
}

/// Interactive ambient preferences stored atomically in App Group container.
public struct HpmAmbientPreferences: Codable, Equatable, Sendable {
    public var privacyRedacted: Bool
    public var baseCurrency: String
    public var silencedAlertIds: [String: UInt64]

    public init(
        privacyRedacted: Bool = false,
        baseCurrency: String = "USDC",
        silencedAlertIds: [String: UInt64] = [:]
    ) {
        self.privacyRedacted = privacyRedacted
        self.baseCurrency = baseCurrency
        self.silencedAlertIds = silencedAlertIds
    }
}

/// Bounded item for Large Widget "Needs You" & Saga digest.
public struct WidgetDigestItem: Codable, Hashable, Identifiable, Sendable {
    public let id: String
    public let title: String
    public let subtitle: String
    public let glyphId: String
    public let gapBpsText: String
    public let tone: HpmAmbientTone
    public let isPassive: Bool
    public let deepLinkUrl: String

    public init(
        id: String,
        title: String,
        subtitle: String,
        glyphId: String,
        gapBpsText: String,
        tone: HpmAmbientTone,
        isPassive: Bool,
        deepLinkUrl: String
    ) {
        self.id = id
        self.title = title
        self.subtitle = subtitle
        self.glyphId = glyphId
        self.gapBpsText = gapBpsText
        self.tone = tone
        self.isPassive = isPassive
        self.deepLinkUrl = deepLinkUrl
    }
}

/// Bounded chain feed heartbeat rendered inside the 4-chain Sentinel strip.
public struct WidgetChainFeed: Codable, Hashable, Identifiable, Sendable {
    public let id: String
    public let shortName: String
    public let cadenceLabel: String
    public let tone: HpmAmbientTone

    public init(id: String, shortName: String, cadenceLabel: String, tone: HpmAmbientTone) {
        self.id = id
        self.shortName = shortName
        self.cadenceLabel = cadenceLabel
        self.tone = tone
    }
}

/// Pre-projected WidgetKit snapshot (<= 32 KiB JSON, zero PII, zero FFI required).
public struct WidgetSnapshotV1: Codable, Equatable, Sendable {
    public let schemaVersion: UInt16
    public let generatedAtUnixMs: UInt64
    public let staleAfterUnixMs: UInt64
    public let privacyRedacted: Bool
    public let baseCurrency: String
    public let netRealizableByCurrency: [String: String]
    public let delta24hByCurrency: [String: String]
    public let firnRatioBps: UInt32
    public let iceRatioBps: UInt32
    public let exitGapBps: UInt32
    public let minHealthFactorBps: UInt32?
    public let policyFloorHfBps: UInt32
    public let shieldStatusLabel: String
    public let shieldGlyphId: String
    public let shieldTone: HpmAmbientTone
    public let pinnedBlockLabel: String
    public let blockAgeLabel: String
    public let activeSagaCount: Int
    public let nextSagaEtaLabel: String?
    public let digestItems: [WidgetDigestItem]
    public let chainFeeds: [WidgetChainFeed]
    public let parkedSagaRoute: String?
    public let parkedSagaDayLabel: String?
    public let parkedSagaDayCurrent: Int?
    public let parkedSagaDayTotal: Int?

    public var parkedSagaDayFraction: Double {
        guard let cur = parkedSagaDayCurrent, let tot = parkedSagaDayTotal, tot > 0 else { return 0 }
        return min(1.0, max(0.0, Double(cur) / Double(tot)))
    }

    public init(
        schemaVersion: UInt16,
        generatedAtUnixMs: UInt64,
        staleAfterUnixMs: UInt64,
        privacyRedacted: Bool,
        baseCurrency: String,
        netRealizableByCurrency: [String: String],
        delta24hByCurrency: [String: String],
        firnRatioBps: UInt32,
        iceRatioBps: UInt32,
        exitGapBps: UInt32,
        minHealthFactorBps: UInt32?,
        policyFloorHfBps: UInt32,
        shieldStatusLabel: String,
        shieldGlyphId: String,
        shieldTone: HpmAmbientTone,
        pinnedBlockLabel: String,
        blockAgeLabel: String,
        activeSagaCount: Int,
        nextSagaEtaLabel: String?,
        digestItems: [WidgetDigestItem],
        chainFeeds: [WidgetChainFeed],
        parkedSagaRoute: String? = "OP→ETH",
        parkedSagaDayLabel: String? = "Day 3/7",
        parkedSagaDayCurrent: Int? = 3,
        parkedSagaDayTotal: Int? = 7
    ) {
        self.schemaVersion = schemaVersion
        self.generatedAtUnixMs = generatedAtUnixMs
        self.staleAfterUnixMs = staleAfterUnixMs
        self.privacyRedacted = privacyRedacted
        self.baseCurrency = baseCurrency
        self.netRealizableByCurrency = netRealizableByCurrency
        self.delta24hByCurrency = delta24hByCurrency
        self.firnRatioBps = firnRatioBps
        self.iceRatioBps = iceRatioBps
        self.exitGapBps = exitGapBps
        self.minHealthFactorBps = minHealthFactorBps
        self.policyFloorHfBps = policyFloorHfBps
        self.shieldStatusLabel = shieldStatusLabel
        self.shieldGlyphId = shieldGlyphId
        self.shieldTone = shieldTone
        self.pinnedBlockLabel = pinnedBlockLabel
        self.blockAgeLabel = blockAgeLabel
        self.activeSagaCount = activeSagaCount
        self.nextSagaEtaLabel = nextSagaEtaLabel
        self.digestItems = digestItems
        self.chainFeeds = chainFeeds
        self.parkedSagaRoute = parkedSagaRoute
        self.parkedSagaDayLabel = parkedSagaDayLabel
        self.parkedSagaDayCurrent = parkedSagaDayCurrent
        self.parkedSagaDayTotal = parkedSagaDayTotal
    }

    public var netRealizableDisplay: String {
        if privacyRedacted { return "••••" }
        return netRealizableByCurrency[baseCurrency] ?? "—"
    }

    public var delta24hDisplay: String {
        if privacyRedacted { return "••••" }
        return delta24hByCurrency[baseCurrency] ?? "—"
    }

    public var minHealthFactorDisplay: String {
        guard let bps = minHealthFactorBps else { return "—" }
        let whole = bps / 10_000
        let hundredths = (bps % 10_000) / 100
        return String(format: "%u.%02u", whole, hundredths)
    }

    public static let placeholder = WidgetSnapshotV1(
        schemaVersion: 1,
        generatedAtUnixMs: 1_795_789_800_000,
        staleAfterUnixMs: 1_795_790_700_000,
        privacyRedacted: false,
        baseCurrency: "USDC",
        netRealizableByCurrency: [
            "USDC": "428,910.40 USDC",
            "ETH": "134.1280 ETH",
            "cbBTC": "4.6142 cbBTC",
        ],
        delta24hByCurrency: [
            "USDC": "+1,240.15 USDC (+29 bps)",
            "ETH": "+0.3880 ETH (+29 bps)",
            "cbBTC": "+0.0134 cbBTC (+29 bps)",
        ],
        firnRatioBps: 10_000,
        iceRatioBps: 9_966,
        exitGapBps: 34,
        minHealthFactorBps: 21_400,
        policyFloorHfBps: 15_000,
        shieldStatusLabel: "Shield OK",
        shieldGlyphId: "hpm.status.succeeded",
        shieldTone: .sealed,
        pinnedBlockLabel: "#54,218,400",
        blockAgeLabel: "Base · 12s",
        activeSagaCount: 1,
        nextSagaEtaLabel: "0:42",
        digestItems: [
            WidgetDigestItem(
                id: "saga-9f3a8c",
                title: "Across v3 · ETH to Base",
                subtitle: "Wave 0 confirmed · 4/6 Base blocks",
                glyphId: "hpm.status.bridge-attested",
                gapBpsText: "0:42",
                tone: .active,
                isPassive: false,
                deepLinkUrl: "hpm://sagas/9f3a8c"
            ),
            WidgetDigestItem(
                id: "policy-aero-compound",
                title: "Aerodrome CL compound ready",
                subtitle: "Threshold optimal · shadow check passed",
                glyphId: "hpm.status.caution",
                gapBpsText: "11 bps",
                tone: .caution,
                isPassive: true,
                deepLinkUrl: "hpm://review/plan_aero_01"
            ),
            WidgetDigestItem(
                id: "pos-pendle-pt",
                title: "Pendle PT-wstETH maturity",
                subtitle: "21d remaining · realizable exit verified",
                glyphId: "hpm.status.simulated",
                gapBpsText: "34 bps",
                tone: .neutral,
                isPassive: true,
                deepLinkUrl: "hpm://strata/pos_pendle_02"
            ),
        ],
        chainFeeds: [
            WidgetChainFeed(id: "eth", shortName: "ETH", cadenceLabel: "12s", tone: .sealed),
            WidgetChainFeed(id: "base", shortName: "Base", cadenceLabel: "200ms", tone: .sealed),
            WidgetChainFeed(id: "op", shortName: "OP", cadenceLabel: "200ms", tone: .sealed),
            WidgetChainFeed(id: "arb", shortName: "Arb", cadenceLabel: "125ms", tone: .sealed),
        ]
    )
}

/// Alert item bounded for WatchSnapshotV1 (capped <= 4 items, SPEC-17 §3.3).
public struct WatchAlertSummary: Codable, Hashable, Identifiable, Sendable {
    public let id: String
    public let title: String
    public let chainLabel: String
    public let severity: UInt8
    public let glyphId: String
    public let avoidedLossBpsText: String
    public let policyId: String
    public let isPassive: Bool
    public let acknowledged: Bool

    public init(
        id: String,
        title: String,
        chainLabel: String,
        severity: UInt8,
        glyphId: String,
        avoidedLossBpsText: String,
        policyId: String,
        isPassive: Bool,
        acknowledged: Bool
    ) {
        self.id = id
        self.title = title
        self.chainLabel = chainLabel
        self.severity = severity
        self.glyphId = glyphId
        self.avoidedLossBpsText = avoidedLossBpsText
        self.policyId = policyId
        self.isPassive = isPassive
        self.acknowledged = acknowledged
    }
}

/// Saga item bounded for WatchSnapshotV1 (capped <= 3 items, SPEC-17 §3.3).
public struct WatchSagaSummary: Codable, Hashable, Identifiable, Sendable {
    public let id: String
    public let routeLabel: String
    public let phaseLabel: String
    public let phaseIndex: Int
    public let totalPhases: Int
    public let etaSeconds: Int
    public let confirmationsText: String
    public let glyphId: String
    public let checkpoints: [String]

    public init(
        id: String,
        routeLabel: String,
        phaseLabel: String,
        phaseIndex: Int,
        totalPhases: Int,
        etaSeconds: Int,
        confirmationsText: String,
        glyphId: String,
        checkpoints: [String]
    ) {
        self.id = id
        self.routeLabel = routeLabel
        self.phaseLabel = phaseLabel
        self.phaseIndex = phaseIndex
        self.totalPhases = totalPhases
        self.etaSeconds = etaSeconds
        self.confirmationsText = confirmationsText
        self.glyphId = glyphId
        self.checkpoints = checkpoints
    }
}

/// Bounded watchOS snapshot contract matching crates/hpm-app-core WatchSnapshotV1 (<= 16,384 bytes, NAT-007).
/// Strictly zero keys, zero raw wallet addresses, zero monetary floats.
public struct WatchSnapshotV1: Codable, Equatable, Sendable {
    public let schemaVersion: UInt16
    public let generatedAtUnixMs: UInt64
    public let staleAfterUnixMs: UInt64
    public let privacyRedacted: Bool
    public let baseCurrency: String
    public let netRealizableDisplay: String
    public let delta24hDisplay: String
    public let exitGapBps: UInt32
    public let minHealthFactorBps: UInt32?
    public let sentinelSeverity: UInt8
    public let sentinelSummary: String
    public let activeAlerts: [WatchAlertSummary]
    public let activeSagas: [WatchSagaSummary]
    public let activeSigningDigestTail: String?
    public let activeSigningWalletHash: String?
    public let activeSigningToShort: String?
    public let activeSigningNonce: UInt64?
    public let activeSigningWalletName: String?
    public let pauseCapabilityNonce: UInt64?

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case generatedAtUnixMs = "generated_at_unix_ms"
        case staleAfterUnixMs = "stale_after_unix_ms"
        case privacyRedacted = "privacy_redacted"
        case baseCurrency = "base_currency"
        case netRealizableDisplay = "net_realizable_display"
        case delta24hDisplay = "delta_24h_display"
        case exitGapBps = "exit_gap_bps"
        case minHealthFactorBps = "min_health_factor_bps"
        case sentinelSeverity = "sentinel_severity"
        case sentinelSummary = "sentinel_summary"
        case activeAlerts = "active_alerts"
        case activeSagas = "active_sagas"
        case activeSigningDigestTail = "active_signing_digest_tail"
        case activeSigningWalletHash = "active_signing_wallet_hash"
        case activeSigningToShort = "active_signing_to_short"
        case activeSigningNonce = "active_signing_nonce"
        case activeSigningWalletName = "active_signing_wallet_name"
        case pauseCapabilityNonce = "pause_capability_nonce"
    }

    public init(
        schemaVersion: UInt16 = 1,
        generatedAtUnixMs: UInt64,
        staleAfterUnixMs: UInt64,
        privacyRedacted: Bool,
        baseCurrency: String,
        netRealizableDisplay: String,
        delta24hDisplay: String,
        exitGapBps: UInt32,
        minHealthFactorBps: UInt32?,
        sentinelSeverity: UInt8,
        sentinelSummary: String,
        activeAlerts: [WatchAlertSummary],
        activeSagas: [WatchSagaSummary],
        activeSigningDigestTail: String?,
        activeSigningWalletHash: String? = nil,
        activeSigningToShort: String? = nil,
        activeSigningNonce: UInt64? = nil,
        activeSigningWalletName: String? = nil,
        pauseCapabilityNonce: UInt64?
    ) {
        self.schemaVersion = schemaVersion
        self.generatedAtUnixMs = generatedAtUnixMs
        self.staleAfterUnixMs = staleAfterUnixMs
        self.privacyRedacted = privacyRedacted
        self.baseCurrency = baseCurrency
        self.netRealizableDisplay = netRealizableDisplay
        self.delta24hDisplay = delta24hDisplay
        self.exitGapBps = exitGapBps
        self.minHealthFactorBps = minHealthFactorBps
        self.sentinelSeverity = sentinelSeverity
        self.sentinelSummary = String(sentinelSummary.prefix(64))
        self.activeAlerts = Array(activeAlerts.prefix(4))
        self.activeSagas = Array(activeSagas.prefix(3))
        self.activeSigningDigestTail = activeSigningDigestTail
        self.activeSigningWalletHash = activeSigningWalletHash.map { String($0.prefix(32)) }
        self.activeSigningToShort = activeSigningToShort.map { String($0.prefix(24)) }
        self.activeSigningNonce = activeSigningNonce
        self.activeSigningWalletName = activeSigningWalletName.map { String($0.prefix(20)) }
        self.pauseCapabilityNonce = pauseCapabilityNonce
    }

    /// Smart Stack relevance score per SPEC-17 §3.3 (range 10..100).
    public var smartStackRelevanceScore: Float {
        if sentinelSeverity >= 3 { return 100 }
        if sentinelSeverity >= 1 { return 90 }
        if activeSigningDigestTail != nil { return 85 }
        if !activeSagas.isEmpty { return 70 }
        return 10
    }

    public var minHealthFactorDisplay: String {
        guard let bps = minHealthFactorBps else { return "—" }
        let whole = bps / 10_000
        let hundredths = (bps % 10_000) / 100
        return String(format: "%u.%02u", whole, hundredths)
    }

    public var statusGlyphId: String {
        switch sentinelSeverity {
        case 3: return "hpm.status.critical"
        case 1, 2: return "hpm.status.caution"
        default: return "hpm.status.succeeded"
        }
    }

    public var tone: HpmAmbientTone {
        switch sentinelSeverity {
        case 3: return .critical
        case 1, 2: return .caution
        default: return .sealed
        }
    }

    /// Encodes JSON while strictly enforcing the NAT-007 16,384-byte ceiling.
    public func encodedBoundedData() -> Data? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        if let data = try? encoder.encode(self), data.count <= HpmAppGroup.maxWatchSnapshotBytes {
            return data
        }
        let pruned = WatchSnapshotV1(
            schemaVersion: schemaVersion,
            generatedAtUnixMs: generatedAtUnixMs,
            staleAfterUnixMs: staleAfterUnixMs,
            privacyRedacted: privacyRedacted,
            baseCurrency: baseCurrency,
            netRealizableDisplay: netRealizableDisplay,
            delta24hDisplay: delta24hDisplay,
            exitGapBps: exitGapBps,
            minHealthFactorBps: minHealthFactorBps,
            sentinelSeverity: sentinelSeverity,
            sentinelSummary: String(sentinelSummary.prefix(48)),
            activeAlerts: Array(activeAlerts.prefix(1)),
            activeSagas: Array(activeSagas.prefix(1)),
            activeSigningDigestTail: activeSigningDigestTail,
            pauseCapabilityNonce: pauseCapabilityNonce
        )
        guard let data = try? encoder.encode(pruned), data.count <= HpmAppGroup.maxWatchSnapshotBytes else {
            return nil
        }
        return data
    }

    public static let placeholder = WatchSnapshotV1(
        generatedAtUnixMs: 1_795_789_800_000,
        staleAfterUnixMs: 1_795_790_700_000,
        privacyRedacted: false,
        baseCurrency: "USDC",
        netRealizableDisplay: "428,910 USDC",
        delta24hDisplay: "+1,240 USDC (+29 bps)",
        exitGapBps: 34,
        minHealthFactorBps: 21_400,
        sentinelSeverity: 0,
        sentinelSummary: "4 chains pinned · ExEx live",
        activeAlerts: [
            WatchAlertSummary(
                id: "evt-aero-caution",
                title: "Compound threshold ready",
                chainLabel: "Base · 200ms",
                severity: 1,
                glyphId: "hpm.status.caution",
                avoidedLossBpsText: "0 bps risk",
                policyId: "base_clmm_shield",
                isPassive: true,
                acknowledged: false
            ),
        ],
        activeSagas: [
            WatchSagaSummary(
                id: "9f3a8c",
                routeLabel: "ETH → Base",
                phaseLabel: "Across v3 Transit",
                phaseIndex: 1,
                totalPhases: 4,
                etaSeconds: 42,
                confirmationsText: "4/6 Base",
                glyphId: "hpm.status.bridge-attested",
                checkpoints: [
                    "Wave 0 deposited on ETH #21,402,881",
                    "Relayer fill observed on Base",
                    "Awaiting 6 Base finality blocks (4/6)",
                    "Wave 1 re-sim & approval gate",
                ]
            ),
        ],
        activeSigningDigestTail: nil,
        pauseCapabilityNonce: 17
    )
}

/// Closed, strictly zero-custody enum of watchOS interactive mutations (NAT-007 / SPEC-17 §1.3 C).
/// PauseAutomationPolicy is disarm-only and mathematically incapable of resuming or signing transactions.
public enum WatchActionIntent: Codable, Equatable, Sendable {
    case silencePassiveAlert(alertId: String, durationSecs: UInt64)
    case acknowledgeSentinelEvent(eventId: String)
    case pauseAutomationPolicy(policyId: String, pauseTtlSecs: UInt64, capabilityToken: String)
    case handoffToCompanion(activityType: String, entityId: String)
}

/// Atomic App Group file persistence shared by main app, WidgetKit, Watch, and NotificationService.
public enum HpmAppGroupStore {
    private static func containerURL() -> URL {
        if let groupURL = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: HpmAppGroup.identifier) {
            return groupURL
        }
        return FileManager.default.temporaryDirectory.appendingPathComponent("org.hpm.glacier.fallback", isDirectory: true)
    }

    public static func writeWidgetSnapshot(_ snapshot: WidgetSnapshotV1) {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let data = try? encoder.encode(snapshot), data.count <= HpmAppGroup.maxWidgetSnapshotBytes else {
            return
        }
        let dir = containerURL()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent(HpmAppGroup.widgetSnapshotFilename)
        try? data.write(to: url, options: [.atomic])
    }

    public static func readWidgetSnapshot() -> WidgetSnapshotV1 {
        let url = containerURL().appendingPathComponent(HpmAppGroup.widgetSnapshotFilename)
        guard let data = try? Data(contentsOf: url),
              data.count <= HpmAppGroup.maxWidgetSnapshotBytes,
              let decoded = try? JSONDecoder().decode(WidgetSnapshotV1.self, from: data)
        else {
            return applyPreferences(to: .placeholder)
        }
        return applyPreferences(to: decoded)
    }

    public static func writeWatchSnapshot(_ snapshot: WatchSnapshotV1) {
        guard let data = snapshot.encodedBoundedData() else { return }
        let dir = containerURL()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent(HpmAppGroup.watchSnapshotFilename)
        try? data.write(to: url, options: [.atomic])
    }

    public static func readWatchSnapshot() -> WatchSnapshotV1 {
        let url = containerURL().appendingPathComponent(HpmAppGroup.watchSnapshotFilename)
        guard let data = try? Data(contentsOf: url),
              data.count <= HpmAppGroup.maxWatchSnapshotBytes,
              let decoded = try? JSONDecoder().decode(WatchSnapshotV1.self, from: data)
        else {
            return .placeholder
        }
        return decoded
    }

    public static func readPreferences() -> HpmAmbientPreferences {
        let url = containerURL().appendingPathComponent(HpmAppGroup.preferencesFilename)
        guard let data = try? Data(contentsOf: url),
              let prefs = try? JSONDecoder().decode(HpmAmbientPreferences.self, from: data)
        else {
            return HpmAmbientPreferences()
        }
        return prefs
    }

    public static func writePreferences(_ prefs: HpmAmbientPreferences) {
        let dir = containerURL()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent(HpmAppGroup.preferencesFilename)
        if let data = try? JSONEncoder().encode(prefs) {
            try? data.write(to: url, options: [.atomic])
        }
    }

    private static func applyPreferences(to snapshot: WidgetSnapshotV1) -> WidgetSnapshotV1 {
        let prefs = readPreferences()
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        let visibleItems = snapshot.digestItems.filter { item in
            guard let untilMs = prefs.silencedAlertIds[item.id] else { return true }
            return nowMs >= untilMs
        }
        return WidgetSnapshotV1(
            schemaVersion: snapshot.schemaVersion,
            generatedAtUnixMs: snapshot.generatedAtUnixMs,
            staleAfterUnixMs: snapshot.staleAfterUnixMs,
            privacyRedacted: prefs.privacyRedacted || snapshot.privacyRedacted,
            baseCurrency: prefs.baseCurrency,
            netRealizableByCurrency: snapshot.netRealizableByCurrency,
            delta24hByCurrency: snapshot.delta24hByCurrency,
            firnRatioBps: snapshot.firnRatioBps,
            iceRatioBps: snapshot.iceRatioBps,
            exitGapBps: snapshot.exitGapBps,
            minHealthFactorBps: snapshot.minHealthFactorBps,
            policyFloorHfBps: snapshot.policyFloorHfBps,
            shieldStatusLabel: snapshot.shieldStatusLabel,
            shieldGlyphId: snapshot.shieldGlyphId,
            shieldTone: snapshot.shieldTone,
            pinnedBlockLabel: snapshot.pinnedBlockLabel,
            blockAgeLabel: snapshot.blockAgeLabel,
            activeSagaCount: snapshot.activeSagaCount,
            nextSagaEtaLabel: snapshot.nextSagaEtaLabel,
            digestItems: visibleItems,
            chainFeeds: snapshot.chainFeeds,
            parkedSagaRoute: snapshot.parkedSagaRoute,
            parkedSagaDayLabel: snapshot.parkedSagaDayLabel,
            parkedSagaDayCurrent: snapshot.parkedSagaDayCurrent,
            parkedSagaDayTotal: snapshot.parkedSagaDayTotal
        )
    }
}
