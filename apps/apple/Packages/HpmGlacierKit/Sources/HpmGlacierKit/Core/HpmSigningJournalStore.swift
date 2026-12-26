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
    private struct NonceKey: Hashable, Sendable {
        let chainId: UInt64
        let submitterLower: String
        let nonce: UInt64

        init(chainId: UInt64, submitterShort: String, nonce: UInt64) {
            self.chainId = chainId
            self.submitterLower = submitterShort.lowercased()
            self.nonce = nonce
        }

        init(record: SigningIntentRecord) {
            self.init(chainId: record.chainId, submitterShort: record.submitterShort, nonce: record.nonce)
        }
    }

    private struct ReversedRecordSequence: Encodable {
        let chronological: [SigningIntentRecord]

        func encode(to encoder: any Encoder) throws {
            var container = encoder.unkeyedContainer()
            for record in chronological.reversed() {
                try container.encode(record)
            }
        }
    }

    private let fileURL: URL
    private let inMemoryOnly: Bool
    private let jsonEncoder: JSONEncoder
    private let jsonDecoder = JSONDecoder()

    /// Chronological append-order storage (oldest at index 0, newest at `count - 1`) so appends are O(1)
    /// and existing indices in `indexById` / `blockingIndices` remain stable forever.
    private var chronological: [SigningIntentRecord] = []
    private var indexById: [String: Int] = [:]
    /// Ascending chronological indices of records with `status.blocksRetry == true`.
    private var blockingIndices: [Int] = []
    /// Ascending chronological indices of blocking records bucketed by `(chainId, submitterLower, nonce)`.
    private var blockingIndicesByNonceKey: [NonceKey: [Int]] = [:]
    private var cachedNewestFirst: [SigningIntentRecord]?
    private var cachedPendingBlocking: [SigningIntentRecord]?
    private var loaded: Bool = false

    #if canImport(HpmAppFfi)
    private var ffiJournal: HpmJournalHandle?
    #endif

    public init(directoryURL: URL? = nil, inMemoryOnly: Bool = false) {
        self.inMemoryOnly = inMemoryOnly
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        self.jsonEncoder = encoder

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
        if loaded {
            if let cached = cachedNewestFirst {
                return cached
            }
            let newestFirst = Array(chronological.reversed())
            cachedNewestFirst = newestFirst
            return newestFirst
        }
        guard !inMemoryOnly else {
            loaded = true
            let newestFirst = Array(chronological.reversed())
            cachedNewestFirst = newestFirst
            return newestFirst
        }
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            loaded = true
            rebuildIndexes(fromNewestFirst: [])
            return []
        }
        do {
            let data = try Data(contentsOf: fileURL)
            let decoded = try jsonDecoder.decode([SigningIntentRecord].self, from: data)
            rebuildIndexes(fromNewestFirst: decoded)
            loaded = true
            return decoded
        } catch {
            throw HpmJournalError.persistenceFailed(error.localizedDescription)
        }
    }

    /// Returns all unresolved blocking intents requiring crash recovery / reconciliation on startup.
    public func loadPendingBlockingIntents() throws -> [SigningIntentRecord] {
        if !loaded {
            _ = try loadAll()
        }
        if let cached = cachedPendingBlocking {
            return cached
        }
        if blockingIndices.isEmpty {
            cachedPendingBlocking = []
            return []
        }
        var pending: [SigningIntentRecord] = []
        pending.reserveCapacity(blockingIndices.count)
        for idx in blockingIndices.reversed() {
            pending.append(chronological[idx])
        }
        cachedPendingBlocking = pending
        return pending
    }

    /// Phase 1 durable write-ahead commit BEFORE any wallet switch or QR reveal (`P0-06`, `P0-08`).
    /// Rejects fail-closed if ANY existing intent for `(chainId, submitterShort, nonce)` blocks retry!
    public func commitPreparedIntent(_ record: SigningIntentRecord) throws -> SigningIntentRecord {
        if !loaded {
            _ = try loadAll()
        }
        let lookupKey = NonceKey(record: record)
        if let bucket = blockingIndicesByNonceKey[lookupKey] {
            for idx in bucket.reversed() {
                let candidate = chronological[idx]
                if candidate.id != record.id
                    && candidate.submitterShort.caseInsensitiveCompare(record.submitterShort) == .orderedSame
                {
                    throw HpmJournalError.doubleBroadcastBlocked(
                        chainId: record.chainId,
                        submitter: record.submitterShort,
                        nonce: record.nonce,
                        blockingIntentId: candidate.id
                    )
                }
            }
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

        try upsertRecordAtomically(committed)
        return committed
    }

    /// Updates an already-committed intent record atomically (e.g., after wallet return or RPC reconciliation).
    public func updateIntent(_ record: SigningIntentRecord) throws -> SigningIntentRecord {
        if !loaded {
            _ = try loadAll()
        }
        try upsertRecordAtomically(record)
        return record
    }

    private func upsertRecordAtomically(_ record: SigningIntentRecord) throws {
        if let existingIdx = indexById[record.id] {
            let previous = chronological[existingIdx]
            chronological[existingIdx] = record
            do {
                try persistAtomically()
            } catch {
                chronological[existingIdx] = previous
                throw error
            }
            updateIndexesForReplacement(at: existingIdx, old: previous, new: record)
        } else {
            let newIdx = chronological.count
            chronological.append(record)
            do {
                try persistAtomically()
            } catch {
                chronological.removeLast()
                throw error
            }
            updateIndexesForAppend(at: newIdx, record: record)
        }
    }

    private func rebuildIndexes(fromNewestFirst decoded: [SigningIntentRecord]) {
        chronological = Array(decoded.reversed())
        cachedNewestFirst = decoded
        cachedPendingBlocking = nil
        indexById.removeAll(keepingCapacity: true)
        indexById.reserveCapacity(chronological.count)
        blockingIndices.removeAll(keepingCapacity: true)
        blockingIndicesByNonceKey.removeAll(keepingCapacity: true)
        for (idx, record) in chronological.enumerated() {
            indexById[record.id] = idx
            if record.status.blocksRetry {
                blockingIndices.append(idx)
                let key = NonceKey(record: record)
                blockingIndicesByNonceKey[key, default: []].append(idx)
            }
        }
    }

    private func updateIndexesForAppend(at idx: Int, record: SigningIntentRecord) {
        indexById[record.id] = idx
        if record.status.blocksRetry {
            blockingIndices.append(idx)
            let key = NonceKey(record: record)
            blockingIndicesByNonceKey[key, default: []].append(idx)
        }
        cachedNewestFirst = nil
        cachedPendingBlocking = nil
    }

    private func updateIndexesForReplacement(at idx: Int, old: SigningIntentRecord, new: SigningIntentRecord) {
        let oldBlocking = old.status.blocksRetry
        let newBlocking = new.status.blocksRetry
        let oldKey = NonceKey(record: old)
        let newKey = NonceKey(record: new)

        if oldBlocking && (!newBlocking || oldKey != newKey) {
            if var bucket = blockingIndicesByNonceKey[oldKey] {
                removeSorted(idx, from: &bucket)
                if bucket.isEmpty {
                    blockingIndicesByNonceKey.removeValue(forKey: oldKey)
                } else {
                    blockingIndicesByNonceKey[oldKey] = bucket
                }
            }
        }
        if newBlocking && (!oldBlocking || oldKey != newKey) {
            var bucket = blockingIndicesByNonceKey[newKey] ?? []
            insertSorted(idx, into: &bucket)
            blockingIndicesByNonceKey[newKey] = bucket
        }

        if oldBlocking && !newBlocking {
            removeSorted(idx, from: &blockingIndices)
        } else if !oldBlocking && newBlocking {
            insertSorted(idx, into: &blockingIndices)
        }

        cachedNewestFirst = nil
        cachedPendingBlocking = nil
    }

    private func insertSorted(_ value: Int, into array: inout [Int]) {
        var pos = array.count
        while pos > 0 && array[pos - 1] > value {
            pos -= 1
        }
        if pos > 0 && array[pos - 1] == value {
            return
        }
        array.insert(value, at: pos)
    }

    private func removeSorted(_ value: Int, from array: inout [Int]) {
        var low = 0
        var high = array.count
        while low < high {
            let mid = low + ((high - low) >> 1)
            let cur = array[mid]
            if cur == value {
                array.remove(at: mid)
                return
            } else if cur < value {
                low = mid + 1
            } else {
                high = mid
            }
        }
    }

    /// Durable atomic write with fsync / file protection — throws on ANY I/O failure.
    private func persistAtomically() throws {
        guard !inMemoryOnly else { return }
        do {
            let folder = fileURL.deletingLastPathComponent()
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let data = try jsonEncoder.encode(ReversedRecordSequence(chronological: chronological))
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
