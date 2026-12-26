import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif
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

// MARK: - Authoritative Operating Mode & Export Authorization (Stage A / P0-01 / P1-03)

/// Authoritative provenance mode matching `hpm_app_core::OperatingMode`.
/// Production launches default fail-closed to `.offlineUnconfigured` (never fixture data!).
public enum OperatingMode: String, Codable, Hashable, CaseIterable, Sendable {
    case live = "live"
    case offlineUnconfigured = "offline_unconfigured"
    case watchOnly = "watch_only"
    case demoLocked = "demo_locked"

    public var isLive: Bool { self == .live }
    public var isDemo: Bool { self == .demoLocked }
    public var isReadOnly: Bool { self != .live }
    public var allowsSigning: Bool { self == .live }

    public var badgeLabel: String {
        switch self {
        case .live: return "Live node"
        case .offlineUnconfigured: return "Not connected"
        case .watchOnly: return "Watch-only"
        case .demoLocked: return "Demo · Locked"
        }
    }

    public var detailNote: String {
        switch self {
        case .live:
            return "Connected to your self-hosted hpm serve node via local eRPC."
        case .offlineUnconfigured:
            return "Connect a local hpm serve node to read live balances, simulate, and export unsigned payloads."
        case .watchOnly:
            return "Read-only portfolio monitoring. Connect a live node to simulate or prepare unsigned payloads."
        case .demoLocked:
            return "Deterministic synthetic demo dataset. Copy, download, QR, and external signing are permanently locked."
        }
    }
}

/// Authoritative fail-closed capability matrix matching `hpm_app_core::ExportAuthorization`.
/// Every copy, download, QR, wallet handoff, JSON inspector, menu item, and shortcut binds strictly here.
public struct ExportAuthorization: Codable, Equatable, Hashable, Sendable {
    public let canCopy: Bool
    public let canDownload: Bool
    public let canDisplayQr: Bool
    public let canLaunchWallet: Bool
    public let canExportUnsignedJson: Bool
    public let canShareCosignerBrief: Bool
    public let blockReason: String?

    public enum CodingKeys: String, CodingKey {
        case canCopy = "can_copy"
        case canDownload = "can_download"
        case canDisplayQr = "can_display_qr"
        case canLaunchWallet = "can_launch_wallet"
        case canExportUnsignedJson = "can_export_unsigned_json"
        case canShareCosignerBrief = "can_share_cosigner_brief"
        case blockReason = "block_reason"
    }

    public init(
        canCopy: Bool,
        canDownload: Bool,
        canDisplayQr: Bool,
        canLaunchWallet: Bool,
        canExportUnsignedJson: Bool,
        canShareCosignerBrief: Bool,
        blockReason: String?
    ) {
        self.canCopy = canCopy
        self.canDownload = canDownload
        self.canDisplayQr = canDisplayQr
        self.canLaunchWallet = canLaunchWallet
        self.canExportUnsignedJson = canExportUnsignedJson
        self.canShareCosignerBrief = canShareCosignerBrief
        self.blockReason = blockReason
    }

    public static func locked(reason: String) -> ExportAuthorization {
        ExportAuthorization(
            canCopy: false,
            canDownload: false,
            canDisplayQr: false,
            canLaunchWallet: false,
            canExportUnsignedJson: false,
            canShareCosignerBrief: false,
            blockReason: reason
        )
    }

    public static func evaluate(
        operatingMode: OperatingMode,
        signGate: SignGateState,
        hasVerifiedUnsignedExecution: Bool,
        hasActiveBlockingIntent: Bool,
        journalCommittedForQr: Bool,
        shelfLifeExpired: Bool,
        hasCosignerBrief: Bool
    ) -> ExportAuthorization {
        guard operatingMode == .live else {
            return .locked(reason: operatingMode.detailNote)
        }
        guard signGate.isArmed else {
            return .locked(reason: signGate.recoverySentence)
        }
        guard hasVerifiedUnsignedExecution else {
            return .locked(reason: "Unsigned execution payload has not been verified by local REVM simulation.")
        }
        let canLaunch = !hasActiveBlockingIntent
        let canQr = journalCommittedForQr
        let canShareBrief = hasCosignerBrief && !shelfLifeExpired
        let reason: String?
        if hasActiveBlockingIntent {
            reason = "Active signing intent requires on-chain nonce reconciliation before starting another handoff."
        } else {
            reason = nil
        }
        return ExportAuthorization(
            canCopy: true,
            canDownload: true,
            canDisplayQr: canQr,
            canLaunchWallet: canLaunch,
            canExportUnsignedJson: true,
            canShareCosignerBrief: canShareBrief,
            blockReason: reason
        )
    }
}

/// Cryptographically bound unsigned execution artifact returned by `POST /v1/execute` (P0-05).
/// "What your wallet will show", QR encodings, WalletConnect requests, and Passkey challenges
/// MUST derive strictly from this struct — never from hardcoded strings or synthetic placeholders.
public struct VerifiedUnsignedExecution: Codable, Equatable, Hashable, Sendable {
    public let executionId: String
    public let planId: String
    public let approvalDigest: String
    public let chainId: UInt64
    public let submitter: String
    public let recipient: String
    public let nonce: UInt64
    public let to: String
    public let valueWei: String
    public let dataHex: String
    public let calldataKeccak: String
    public let maxFeePerGasWei: String
    public let maxPriorityFeePerGasWei: String
    public let gasLimit: UInt64
    public let methodLabel: String
    public let safeTxHash: String?
    public let eip712DomainHash: String?
    public let eip712MessageHash: String?
    public let safeOperation: String?
    public let passkeyRpId: String?
    public let walletConnectUri: String?
    public let erc4527UrPayload: String?
    public let unsignedJson: String

    public enum CodingKeys: String, CodingKey {
        case executionId = "execution_id"
        case planId = "plan_id"
        case approvalDigest = "approval_digest"
        case chainId = "chain_id"
        case submitter
        case recipient
        case nonce
        case to
        case valueWei = "value_wei"
        case dataHex = "data_hex"
        case calldataKeccak = "calldata_keccak"
        case maxFeePerGasWei = "max_fee_per_gas_wei"
        case maxPriorityFeePerGasWei = "max_priority_fee_per_gas_wei"
        case gasLimit = "gas_limit"
        case methodLabel = "method_label"
        case safeTxHash = "safe_tx_hash"
        case eip712DomainHash = "eip712_domain_hash"
        case eip712MessageHash = "eip712_message_hash"
        case safeOperation = "safe_operation"
        case passkeyRpId = "passkey_rp_id"
        case walletConnectUri = "wallet_connect_uri"
        case erc4527UrPayload = "erc4527_ur_payload"
        case unsignedJson = "unsigned_json"
    }

    public init(
        executionId: String,
        planId: String,
        approvalDigest: String,
        chainId: UInt64,
        submitter: String,
        recipient: String,
        nonce: UInt64,
        to: String,
        valueWei: String,
        dataHex: String,
        calldataKeccak: String,
        maxFeePerGasWei: String,
        maxPriorityFeePerGasWei: String,
        gasLimit: UInt64,
        methodLabel: String,
        safeTxHash: String? = nil,
        eip712DomainHash: String? = nil,
        eip712MessageHash: String? = nil,
        safeOperation: String? = nil,
        passkeyRpId: String? = nil,
        walletConnectUri: String? = nil,
        erc4527UrPayload: String? = nil,
        unsignedJson: String
    ) {
        self.executionId = executionId
        self.planId = planId
        self.approvalDigest = approvalDigest
        self.chainId = chainId
        self.submitter = submitter
        self.recipient = recipient
        self.nonce = nonce
        self.to = to
        self.valueWei = valueWei
        self.dataHex = dataHex
        self.calldataKeccak = calldataKeccak
        self.maxFeePerGasWei = maxFeePerGasWei
        self.maxPriorityFeePerGasWei = maxPriorityFeePerGasWei
        self.gasLimit = gasLimit
        self.methodLabel = methodLabel
        self.safeTxHash = safeTxHash
        self.eip712DomainHash = eip712DomainHash
        self.eip712MessageHash = eip712MessageHash
        self.safeOperation = safeOperation
        self.passkeyRpId = passkeyRpId
        self.walletConnectUri = walletConnectUri
        self.erc4527UrPayload = erc4527UrPayload
        self.unsignedJson = unsignedJson
    }

    public var approvalDigestHex6: String {
        String(approvalDigest.replacingOccurrences(of: "0x", with: "").suffix(6)).lowercased()
    }

    /// Parses the authentic 32-byte raw `safeTxHash` bytes for WebAuthn Passkey challenges (P0-05).
    /// Returns `nil` if `safeTxHash` is absent or not an exact 32-byte hex digest.
    public func safeTxHashBytes() -> Data? {
        guard let raw = safeTxHash else { return nil }
        return GlacierHexCodec.decodeHex(raw, exactByteCount: 32)
    }

    /// Derives exact wallet-visible fields for the chosen target strictly from verified execution bytes.
    public func deriveWalletVerification(for target: ExternalWalletTarget) -> WalletVerificationView {
        let toShort = HpmAddressValidator.shortened(to)
        switch target {
        case .safeMobile:
            if let safeHash = safeTxHash, !safeHash.isEmpty {
                return .safe(
                    safeTxHash: safeHash,
                    toShort: toShort,
                    nonce: nonce,
                    operationLabel: safeOperation ?? "Call"
                )
            }
            if let domain = eip712DomainHash, let msg = eip712MessageHash, !domain.isEmpty, !msg.isEmpty {
                return .eip712(domainHash: domain, messageHash: msg)
            }
            return .unavailable(reason: "SafeTx hash not provided for this unsigned transaction. Switch to an EOA wallet or re-plan for Safe.")
        case .passkeySafeCosigner:
            if let safeHash = safeTxHash, safeTxHashBytes() != nil, let rpId = passkeyRpId, !rpId.isEmpty {
                return .passkey(rpId: rpId, challengeShort: HpmAddressValidator.shortenedHex(safeHash))
            }
            return .unavailable(reason: "Passkey Safe co-signing requires a verified 32-byte safeTxHash and configured WebAuthn RP ID.")
        default:
            return .eoa(
                toShort: toShort,
                nonce: nonce,
                valueDisplay: Self.formatWeiDisplay(valueWei),
                methodLabel: methodLabel
            )
        }
    }

    /// Builds an authentic co-signer brief ONLY when verified SafeTx hashes are present.
    public func makeCoSignerBrief(plainSummary: String, shelfLifeUnixMs: UInt64) -> CoSignerBrief? {
        guard let safeHash = safeTxHash, !safeHash.isEmpty,
              let domain = eip712DomainHash, !domain.isEmpty,
              let message = eip712MessageHash, !message.isEmpty else {
            return nil
        }
        let chainPrefix: String
        switch chainId {
        case 1: chainPrefix = "eth"
        case 8453: chainPrefix = "base"
        case 10: chainPrefix = "oeth"
        case 42161: chainPrefix = "arb1"
        default: chainPrefix = String(chainId)
        }
        return CoSignerBrief(
            safeUrl: "https://app.safe.global/transactions/queue?safe=\(chainPrefix):\(submitter)&nonce=\(nonce)",
            plainSummary: plainSummary,
            safeTxHash: safeHash,
            domainHash: domain,
            messageHash: message,
            fixedNonce: nonce,
            shelfLifeUnixMs: shelfLifeUnixMs
        )
    }

    private static func formatWeiDisplay(_ rawWei: String) -> String {
        let trimmed = rawWei.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty || trimmed == "0" {
            return "0 ETH"
        }
        return "\(trimmed) wei"
    }
}

/// Tracks the exact provenance of the active Review Desk strategy (P0-10).
public enum ReviewOrigin: Codable, Equatable, Hashable, Sendable {
    case hclDraft
    case sentinelExit(eventId: String, policyId: String, positionId: String)
    case sagaWave1(sagaId: String, dstChainId: UInt64, deliveredAmountRaw: String, dstBlockHash: String)

    public var badgeLabel: String {
        switch self {
        case .hclDraft: return "HCL Strategy"
        case let .sentinelExit(_, policyId, _): return "Sentinel Exit · \(policyId)"
        case let .sagaWave1(sagaId, _, _, _): return "Saga Wave 1 · #\(sagaId)"
        }
    }
}

/// Honest query lifecycle for arbitrary-address History analytics (P1-11).
public enum HistoryQueryStatus: Codable, Equatable, Hashable, Sendable {
    case idle
    case loading
    case loaded
    case error(String)

    public var isLoading: Bool {
        if case .loading = self { return true }
        return false
    }
}

/// Confirmed pause lifecycle for 1-position x 1h disarm-only Sentinel policy pause (P1-08, P1-22).
public enum PolicyPauseState: Codable, Equatable, Hashable, Sendable {
    case active
    case pendingConfirmation(requestedAtUnixMs: UInt64)
    case pausedConfirmed(untilUnixMs: UInt64)
    case failed(reason: String)

    public func isPausedConfirmed(at nowUnixMs: UInt64) -> Bool {
        if case let .pausedConfirmed(until) = self {
            return nowUnixMs < until
        }
        return false
    }

    public var isPendingConfirmation: Bool {
        if case .pendingConfirmation = self { return true }
        return false
    }

    public func statusLabel(nowUnixMs: UInt64) -> String {
        switch self {
        case .active:
            return "Armed"
        case .pendingConfirmation:
            return "Pending confirmation…"
        case let .pausedConfirmed(until):
            guard nowUnixMs < until else { return "Armed" }
            let mins = max(1, Int((until - nowUnixMs) / 60_000))
            return "Paused (\(mins)m left)"
        case let .failed(reason):
            return "Pause failed: \(reason)"
        }
    }
}

/// Strict EVM address validation & display helpers (zero held-out addresses, ADR-010, P1-11).
public enum HpmAddressValidator: Sendable {
    public static func isValidEvmAddress(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count == 42, trimmed.hasPrefix("0x") || trimmed.hasPrefix("0X") else {
            return false
        }
        let hexPart = trimmed.dropFirst(2)
        return hexPart.unicodeScalars.allSatisfy { scalar in
            ("0"..."9").contains(scalar) || ("a"..."f").contains(scalar) || ("A"..."F").contains(scalar)
        }
    }

    public static func normalizedEvmAddress(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard isValidEvmAddress(trimmed) else { return nil }
        return "0x" + trimmed.dropFirst(2)
    }

    public static func shortened(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.count >= 12, trimmed.hasPrefix("0x") || trimmed.hasPrefix("0X") {
            return "\(trimmed.prefix(6))…\(trimmed.suffix(4))"
        }
        return trimmed
    }

    public static func shortenedHex(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.count >= 16, trimmed.hasPrefix("0x") || trimmed.hasPrefix("0X") {
            return "\(trimmed.prefix(8))…\(trimmed.suffix(6))"
        }
        return trimmed
    }
}

/// Structured HPM-LINK/1 pairing QR payload (`hpm_app_core::link::PairingQrPayload`, P0-09).
public struct PairingQrPayload: Codable, Equatable, Hashable, Sendable {
    public let v: Int
    public let peerName: String
    public let pubkeyHex: String
    public let service: String
    public let nonceHex: String
    public let issuedAtUnixMs: UInt64

    public enum CodingKeys: String, CodingKey {
        case v
        case peerName = "peer_name"
        case pubkeyHex = "pubkey_hex"
        case service
        case nonceHex = "nonce_hex"
        case issuedAtUnixMs = "issued_at_unix_ms"
    }

    public init(
        v: Int = 1,
        peerName: String,
        pubkeyHex: String,
        service: String = "_hpm-link._tcp.local",
        nonceHex: String,
        issuedAtUnixMs: UInt64
    ) {
        self.v = v
        self.peerName = peerName
        self.pubkeyHex = pubkeyHex
        self.service = service
        self.nonceHex = nonceHex
        self.issuedAtUnixMs = issuedAtUnixMs
    }

    public func encodeJson() -> String {
        guard let data = LockedPairingQrJsonCodec.shared.encode(self),
              let json = String(data: data, encoding: .utf8) else {
            return ""
        }
        return json
    }

    public static func decode(from raw: String) -> PairingQrPayload? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let data = Data(trimmed.utf8)
        guard let decoded = LockedPairingQrJsonCodec.shared.decode(data) else {
            return nil
        }
        guard decoded.v == 1,
              !decoded.peerName.isEmpty,
              decoded.pubkeyHex.count == 64,
              decoded.nonceHex.count >= 16 else {
            return nil
        }
        return decoded
    }

    /// Derives a deterministic 6-hex visual SAS from both peers' public keys and pairing nonce.
    public static func deriveVisualSas(localPubkeyHex: String, remotePubkeyHex: String, nonceHex: String) -> String {
        #if canImport(HpmAppFfi)
        if let localData = Data(hpmHexString: localPubkeyHex), localData.count == 32,
           let remoteData = Data(hpmHexString: remotePubkeyHex), remoteData.count == 32,
           let nonceData = Data(hpmHexString: nonceHex), nonceData.count >= 16,
           let sas = try? HpmAppFfi.deriveHpmLinkSas(
               initiatorPk: localData,
               responderPk: remoteData,
               sasSalt: Data(nonceData.prefix(16))
           ) {
            return String(sas.lowercased().prefix(6))
        }
        #endif
        let localLower = localPubkeyHex.lowercased()
        let remoteLower = remotePubkeyHex.lowercased()
        let firstKey = localLower <= remoteLower ? localLower : remoteLower
        let secondKey = localLower <= remoteLower ? remoteLower : localLower
        let material = "HPM-LINK/1:SAS:\(firstKey):\(secondKey):\(nonceHex.lowercased())"
        #if canImport(CryptoKit)
        let digest = SHA256.hash(data: Data(material.utf8))
        return GlacierHexCodec.encodeLowercase(digest.prefix(3), capacityHint: 3)
        #else
        var hash: UInt64 = 14_695_981_039_346_656_037
        for byte in material.utf8 {
            hash ^= UInt64(byte)
            hash &*= 1_099_511_628_211
        }
        return GlacierHexCodec.encodeLowercase(
            [
                UInt8((hash >> 16) & 0xff),
                UInt8((hash >> 8) & 0xff),
                UInt8(hash & 0xff),
            ],
            capacityHint: 3
        )
        #endif
    }

    public static func randomHexBytes(count: Int) -> String {
        guard count > 0 else { return "" }
        var rng = SystemRandomNumberGenerator()
        var out: [UInt8] = []
        out.reserveCapacity(count &* 2)
        var remaining = count
        while remaining >= 8 {
            var word = rng.next()
            for _ in 0..<8 {
                let byte = UInt8(truncatingIfNeeded: word)
                out.append(GlacierHexCodec.lowerHexBytes[Int(byte >> 4)])
                out.append(GlacierHexCodec.lowerHexBytes[Int(byte & 0x0f)])
                word >>= 8
            }
            remaining -= 8
        }
        if remaining > 0 {
            var word = rng.next()
            for _ in 0..<remaining {
                let byte = UInt8(truncatingIfNeeded: word)
                out.append(GlacierHexCodec.lowerHexBytes[Int(byte >> 4)])
                out.append(GlacierHexCodec.lowerHexBytes[Int(byte & 0x0f)])
                word >>= 8
            }
        }
        return String(decoding: out, as: UTF8.self)
    }
}

/// Swift 6 concurrency-safe lock-guarded JSON codec shared by `PairingQrPayload` encode/decode.
private final class LockedPairingQrJsonCodec: @unchecked Sendable {
    static let shared = LockedPairingQrJsonCodec()

    private let lock = NSLock()
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    private init() {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        self.encoder = encoder
        self.decoder = JSONDecoder()
    }

    func encode(_ payload: PairingQrPayload) -> Data? {
        lock.lock()
        defer { lock.unlock() }
        return try? encoder.encode(payload)
    }

    func decode(_ data: Data) -> PairingQrPayload? {
        lock.lock()
        defer { lock.unlock() }
        return try? decoder.decode(PairingQrPayload.self, from: data)
    }
}

/// Pure-Swift, zero-format-overhead ASCII hex LUT encoder & nibble decoder (`Sendable`).
internal enum GlacierHexCodec: Sendable {
    static let lowerHexBytes: [UInt8] = [
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
    ]

    static func encodeLowercase<S: Sequence>(_ bytes: S, capacityHint: Int = 0) -> String where S.Element == UInt8 {
        var out: [UInt8] = []
        if capacityHint > 0 {
            out.reserveCapacity(capacityHint &* 2)
        }
        for byte in bytes {
            out.append(lowerHexBytes[Int(byte >> 4)])
            out.append(lowerHexBytes[Int(byte & 0x0f)])
        }
        return String(decoding: out, as: UTF8.self)
    }

    @inline(__always)
    static func decodeNibble(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 0x30...0x39: return byte &- 0x30
        case 0x61...0x66: return byte &- 0x57
        case 0x41...0x46: return byte &- 0x37
        default: return nil
        }
    }

    static func decodeHex(_ raw: String, exactByteCount: Int? = nil) -> Data? {
        let utf8 = raw.utf8
        let end = utf8.endIndex
        var idx = utf8.startIndex
        var remaining = utf8.count
        if remaining >= 2 {
            let second = utf8.index(after: idx)
            if utf8[idx] == 0x30 && (utf8[second] == 0x78 || utf8[second] == 0x58) {
                idx = utf8.index(after: second)
                remaining -= 2
            }
        }
        guard remaining > 0, (remaining & 1) == 0 else { return nil }
        let byteCount = remaining >> 1
        if let expected = exactByteCount, byteCount != expected {
            return nil
        }
        var out = Data(capacity: byteCount)
        while idx < end {
            let next = utf8.index(after: idx)
            guard let hi = decodeNibble(utf8[idx]),
                  let lo = decodeNibble(utf8[next]) else {
                return nil
            }
            out.append((hi << 4) | lo)
            idx = utf8.index(after: next)
        }
        return out
    }
}

public extension Data {
    init?(hpmHexString: String) {
        guard let decoded = GlacierHexCodec.decodeHex(hpmHexString) else { return nil }
        self = decoded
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

// MARK: - Wallet-Visible Fingerprint & Multi-Sig Co-Signer Models (Fable 5.2 C2/C4, P0-05, P1-06)

/// Exact fields visible inside the user's external wallet during signing (never claiming wallets compute BLAKE3!).
public enum WalletVerificationView: Codable, Equatable, Hashable, Sendable {
    case safe(safeTxHash: String, toShort: String, nonce: UInt64, operationLabel: String)
    case eoa(toShort: String, nonce: UInt64, valueDisplay: String, methodLabel: String)
    case eip712(domainHash: String, messageHash: String)
    case passkey(rpId: String, challengeShort: String)
    case unavailable(reason: String)

    public var isAvailable: Bool {
        if case .unavailable = self { return false }
        return true
    }

    public var kindBadge: String {
        switch self {
        case .safe: return "SafeTx"
        case .eoa: return "EIP-1559"
        case .eip712: return "EIP-712"
        case .passkey: return "Passkey P-256"
        case .unavailable: return "Unavailable"
        }
    }

    /// 6-character tail illuminated by `HoldToArmButton` ONLY when derived from a wallet-visible hash
    /// (safeTxHash / EIP-712 messageHash / Passkey challenge). Returns empty string when unavailable
    /// so UI never conflates an EOA target address or internal planId with a cryptographic wallet hash!
    public func shortFingerprintHex6(fallback: String) -> String {
        let candidate: String?
        switch self {
        case let .safe(hash, _, _, _): candidate = hash
        case let .eip712(_, msgHash): candidate = msgHash
        case let .passkey(_, challenge): candidate = challenge
        case .eoa, .unavailable: candidate = nil
        }
        guard let candidate else {
            return fallback
        }
        let hex = candidate.replacingOccurrences(of: "0x", with: "").unicodeScalars.filter {
            ("0"..."9").contains($0) || ("a"..."f").contains($0) || ("A"..."F").contains($0)
        }
        let str = String(hex.map(Character.init)).lowercased()
        if str.count >= 6 {
            return String(str.suffix(6))
        }
        return fallback
    }

    /// Grouped wallet-visible fingerprint suitable for Apple Watch physical second-screen display.
    /// Returns `nil` when unavailable so the watch never falls back to displaying an internal BLAKE3 digest!
    public var watchGroupedHashOptional: String? {
        switch self {
        case let .safe(hash, _, _, _):
            let clean = hash.replacingOccurrences(of: "…", with: "")
            return clean.isEmpty ? nil : GlacierNumberFormatter.groupHexFingerprint(clean, groupSize: 4)
        case let .eoa(toShort, nonce, _, _):
            return "\(toShort) · #\(nonce)"
        case let .eip712(_, msgHash):
            let clean = msgHash.replacingOccurrences(of: "…", with: "")
            return clean.isEmpty ? nil : GlacierNumberFormatter.groupHexFingerprint(clean, groupSize: 4)
        case let .passkey(_, challenge):
            let clean = challenge.replacingOccurrences(of: "…", with: "")
            return clean.isEmpty ? nil : GlacierNumberFormatter.groupHexFingerprint(clean, groupSize: 4)
        case .unavailable:
            return nil
        }
    }

    public var watchGroupedHash: String {
        watchGroupedHashOptional ?? ""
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
        case let .unavailable(reason):
            return "Wallet verification unavailable. \(reason)"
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

// MARK: - Long-Horizon ActivityKit Parking (<7h30m) & OP Stack 3-Step Withdrawal (Fable 5.2 C9 / P1-18)

/// Exact constants matching `crates/hpm-app-core/src/saga.rs`.
public enum GlacierHorizonConstants: Sendable {
    /// `7h30m` (`27,000` seconds) — 30-minute safety buffer below Apple's 8-hour ActivityKit OS kill limit.
    public static let activityKitSelfParkSecs: Int = 27_000
    /// `24h` (`86,400` seconds) — bridges exceeding 24h immediately move to the Widget day-ring.
    public static let multiDayThresholdSecs: Int = 86_400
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
        case .parkBeforeCutoff: return "Auto-park at 7h30m"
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
            return "Multi-day settlement (>24h). Tracked in Widget day-ring with local offline milestone alert."
        }
    }

    /// Canonical classifier matching `hpm_app_core::saga::classify_live_activity_horizon` 1:1.
    /// Computes the exact 7h30m (`27,000s`) parking deadline from immutable `startedAtUnixMs`,
    /// never shifting it forward on every refresh tick!
    public static func classify(
        startedAtUnixMs: UInt64,
        nowUnixMs: UInt64,
        remainingEtaSecs: Int
    ) -> LiveActivityHorizon {
        let clampedEta = max(0, remainingEtaSecs)
        if clampedEta > GlacierHorizonConstants.multiDayThresholdSecs {
            let milestone = nowUnixMs &+ UInt64(clampedEta) * 1_000
            return .multiDayWidget(milestoneUnixMs: milestone)
        }
        let elapsedSecs: Int
        if nowUnixMs > startedAtUnixMs {
            elapsedSecs = Int(min((nowUnixMs - startedAtUnixMs) / 1_000, UInt64(Int.max / 2)))
        } else {
            elapsedSecs = 0
        }
        if elapsedSecs >= GlacierHorizonConstants.activityKitSelfParkSecs
            || (elapsedSecs + clampedEta) > GlacierHorizonConstants.activityKitSelfParkSecs {
            let parkAt = startedAtUnixMs &+ UInt64(GlacierHorizonConstants.activityKitSelfParkSecs) * 1_000
            return .parkBeforeCutoff(
                parkAtUnixMs: parkAt,
                parkReason: "Scheduled to self-park at 7h30m elapsed (30m before Apple's 8h ActivityKit limit)."
            )
        }
        return .activeIsland
    }

    /// Convenience overload when saga starts at `nowUnixMs`.
    public static func classify(etaSecs: Int, nowUnixMs: UInt64) -> LiveActivityHorizon {
        classify(startedAtUnixMs: nowUnixMs, nowUnixMs: nowUnixMs, remainingEtaSecs: etaSecs)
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
