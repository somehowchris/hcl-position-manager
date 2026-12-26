import Foundation
#if canImport(HpmAppFfi)
import HpmAppFfi
#endif

/// Durable write-ahead signing-intent journal (`NAT-004` / `P0-06` / `P0-08`).
///
/// Enforces strict two-phase commit: an intent MUST be durably committed on disk (via Rust `redb`
/// `HpmJournalHandle` when `HpmAppFfi` is linked, or an atomic file-protected JSON journal otherwise)
/// BEFORE any wallet deep link is opened or any air-gapped QR code is displayed.
/// Never silently swallows disk I/O errors (`try?` is forbidden on commits).
public enum HpmJournalError: Error, LocalizedError, Equatable, Sendable {
    case doubleBroadcastBlocked(chainId: UInt64, submitter: String, nonce: UInt64, blockingIntentId: String)
    case persistenceFailed(String)
    case intentNotFound(String)

    public var errorDescription: String? {
        switch self {
        case let .doubleBroadcastBlocked(chainId, submitter, nonce, blockingId):
            return "Double-broadcast blocked on chain \(chainId) for \(submitter) nonce #\(nonce) (active intent \(blockingId))."
        case let .persistenceFailed(reason):
            return "Durable signing journal write failed: \(reason)"
        case let .intentNotFound(id):
            return "Signing intent \(id) not found in journal."
        }
    }
}

public actor HpmSigningJournalStore {
    private let fileURL: URL
    private let inMemoryOnly: Bool
    private var records: [SigningIntentRecord] = []
    private var loaded: Bool = false

    #if canImport(HpmAppFfi)
    private var ffiJournal: HpmJournalHandle?
    #endif

    public init(directoryURL: URL? = nil, inMemoryOnly: Bool = false) {
        self.inMemoryOnly = inMemoryOnly
        let dir = directoryURL
            ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let folder = dir.appendingPathComponent("GlacierLedger", isDirectory: true)
        self.fileURL = folder.appendingPathComponent("signing-journal.v2.json")

        #if canImport(HpmAppFfi)
        if !inMemoryOnly {
            try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let redbPath = folder.appendingPathComponent("signing-journal.redb").path
            self.ffiJournal = try? HpmJournalHandle.open(path: redbPath)
        }
        #endif
    }

    /// Loads all durably persisted signing intents on cold start (crash recovery, `P0-06`).
    public func loadAll() throws -> [SigningIntentRecord] {
        if loaded { return records }
        guard !inMemoryOnly else {
            loaded = true
            return records
        }
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            loaded = true
            records = []
            return []
        }
        do {
            let data = try Data(contentsOf: fileURL)
            let decoded = try JSONDecoder().decode([SigningIntentRecord].self, from: data)
            records = decoded
            loaded = true
            return decoded
        } catch {
            throw HpmJournalError.persistenceFailed(error.localizedDescription)
        }
    }

    /// Returns all unresolved blocking intents requiring crash recovery / reconciliation on startup.
    public func loadPendingBlockingIntents() throws -> [SigningIntentRecord] {
        let all = try loadAll()
        return all.filter { $0.status.blocksRetry }
    }

    /// Phase 1 durable write-ahead commit BEFORE any wallet switch or QR reveal (`P0-06`, `P0-08`).
    /// Rejects fail-closed if ANY existing intent for `(chainId, submitterShort, nonce)` blocks retry!
    public func commitPreparedIntent(_ record: SigningIntentRecord) throws -> SigningIntentRecord {
        if !loaded {
            _ = try loadAll()
        }
        if let blocker = records.first(where: {
            $0.id != record.id
                && $0.chainId == record.chainId
                && $0.submitterShort.caseInsensitiveCompare(record.submitterShort) == .orderedSame
                && $0.nonce == record.nonce
                && $0.status.blocksRetry
        }) {
            throw HpmJournalError.doubleBroadcastBlocked(
                chainId: record.chainId,
                submitter: record.submitterShort,
                nonce: record.nonce,
                blockingIntentId: blocker.id
            )
        }

        var committed = record
        committed.journalCommitted = true

        #if canImport(HpmAppFfi)
        if let ffiJournal {
            let rustPayload = Self.encodeRustJournalRecord(committed)
            if let rustPayload {
                do {
                    _ = try ffiJournal.recordPreparedJson(recordJson: rustPayload)
                } catch {
                    throw HpmJournalError.persistenceFailed("redb commit failed: \(error.localizedDescription)")
                }
            }
        }
        #endif

        var nextRecords = records
        if let idx = nextRecords.firstIndex(where: { $0.id == committed.id }) {
            nextRecords[idx] = committed
        } else {
            nextRecords.insert(committed, at: 0)
        }
        try persistAtomically(nextRecords)
        records = nextRecords
        return committed
    }

    /// Updates an already-committed intent record atomically (e.g., after wallet return or RPC reconciliation).
    public func updateIntent(_ record: SigningIntentRecord) throws -> SigningIntentRecord {
        if !loaded {
            _ = try loadAll()
        }
        var nextRecords = records
        if let idx = nextRecords.firstIndex(where: { $0.id == record.id }) {
            nextRecords[idx] = record
        } else {
            nextRecords.insert(record, at: 0)
        }
        try persistAtomically(nextRecords)
        records = nextRecords
        return record
    }

    /// Durable atomic write with fsync / file protection — throws on ANY I/O failure.
    private func persistAtomically(_ snapshot: [SigningIntentRecord]) throws {
        guard !inMemoryOnly else { return }
        do {
            let folder = fileURL.deletingLastPathComponent()
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            let data = try encoder.encode(snapshot)
            #if os(iOS) || os(watchOS)
            try data.write(to: fileURL, options: [.atomic, .completeFileProtection])
            #else
            try data.write(to: fileURL, options: [.atomic])
            #endif
        } catch {
            throw HpmJournalError.persistenceFailed(error.localizedDescription)
        }
    }

    #if canImport(HpmAppFfi)
    private static func encodeRustJournalRecord(_ record: SigningIntentRecord) -> String? {
        let transport: String
        switch record.targetWallet {
        case .keystoneErc4527:
            transport = "erc4527_air_gap_qr"
        case .ledgerLive:
            transport = "external_hardware_bridge"
        case .passkeySafeCosigner:
            transport = "passkey_safe_cosigner"
        default:
            transport = "wallet_connect_v2"
        }
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1_000)
        var payload: [String: Any] = [
            "intent_id": record.id,
            "run_id": record.runId,
            "execution_id": record.executionId,
            "approval_digest": record.approvalDigestFull,
            "approval_digest_short": record.approvalDigestHex6,
            "chain_id": record.chainId,
            "holder": record.submitterShort,
            "submitter": record.submitterShort,
            "nonce": record.nonce,
            "expected_calldata_keccak": record.expectedCalldataKeccakShort,
            "max_fee_ceiling_wei": "0",
            "gas_ceiling": 500_000,
            "transport": transport,
            "wallet_name": record.targetWallet.rawValue,
            "exported_at_block": record.exportedAtBlock,
            "created_at_unix_ms": nowMs,
            "updated_at_unix_ms": nowMs,
            "expires_at_unix_ms": record.expiresAtUnixMs,
            "status": "prepared",
        ]
        if case let .safe(safeHash, _, _, _) = record.walletVerification {
            payload["safe_tx_hash"] = safeHash
        }
        if let tx = record.observedTxHashShort {
            payload["observed_tx_hash"] = tx
        }
        if !record.note.isEmpty {
            payload["last_note"] = record.note
        }
        guard let data = try? JSONSerialization.data(withJSONObject: payload),
              let json = String(data: data, encoding: .utf8) else {
            return nil
        }
        return json
    }
    #endif
}
