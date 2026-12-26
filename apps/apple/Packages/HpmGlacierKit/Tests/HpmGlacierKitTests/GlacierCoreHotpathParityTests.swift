import Foundation
import XCTest
@testable import HpmGlacierKit

final class GlacierCoreHotpathParityTests: XCTestCase {
    private func makeIntent(
        id: String,
        chainId: UInt64 = 8453,
        submitterShort: String = "0xAbCd…Ef01",
        nonce: UInt64 = 1,
        status: SigningIntentStatus = .inExternalWallet,
        note: String = "prepared"
    ) -> SigningIntentRecord {
        SigningIntentRecord(
            id: id,
            runId: "run_\(id)",
            executionId: "exec_\(id)",
            approvalDigestFull: "0x000000000000000000000000000000000000000000000000000000000039b4f2",
            approvalDigestHex6: "39b4f2",
            chainId: chainId,
            chainLabel: "Base",
            submitterShort: submitterShort,
            nonce: nonce,
            expectedCalldataKeccakShort: "0xaaaa…aaaa",
            maxFeeCeilingDisplay: "0.004 ETH",
            exportedAtBlock: 21_000_000 + nonce,
            expiresAtUnixMs: 1_795_790_000_000,
            targetWallet: .safeMobile,
            status: status,
            journalCommitted: false,
            observedTxHashShort: nil,
            note: note,
            wcUri: "",
            erc4527UrPayload: "ur:eth-sign-request/\(id)",
            signedCount: 0,
            signatureThreshold: 2,
            shelfLifeUnixMs: 1_795_793_400_000,
            signers: [],
            coSignerBrief: nil,
            walletVerification: .eoa(
                toShort: "0x3333…3333",
                nonce: nonce,
                valueDisplay: "0 ETH",
                methodLabel: "execute()"
            )
        )
    }

    func testSigningJournalStoreIndexedNonceGuardUpdateAndColdStartReloadParity() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("hpm-journal-parity-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let store = HpmSigningJournalStore(directoryURL: tempDir, inMemoryOnly: false)

        let first = makeIntent(id: "intent_1", submitterShort: "0xAbCd…1111", nonce: 7, status: .inExternalWallet)
        let second = makeIntent(id: "intent_2", submitterShort: "0xAbCd…1111", nonce: 8, status: .includedConfirmed)
        let third = makeIntent(id: "intent_3", submitterShort: "0xAbCd…1111", nonce: 9, status: .collectingSignatures)

        _ = try await store.commitPreparedIntent(first)
        _ = try await store.commitPreparedIntent(second)
        _ = try await store.commitPreparedIntent(third)

        // Newest-first ordering matches legacy `insert(at: 0)` semantics.
        let allBefore = try await store.loadAll()
        XCTAssertEqual(allBefore.map(\.id), ["intent_3", "intent_2", "intent_1"])

        let pendingBefore = try await store.loadPendingBlockingIntents()
        XCTAssertEqual(pendingBefore.map(\.id), ["intent_3", "intent_1"])

        // Case-insensitive submitter match at same (chainId, nonce) MUST fail closed.
        let caseVariantDup = makeIntent(id: "intent_dup", submitterShort: "0xabcd…1111", nonce: 7, status: .preflightCertified)
        do {
            _ = try await store.commitPreparedIntent(caseVariantDup)
            XCTFail("Expected doubleBroadcastBlocked for case-insensitive submitter duplicate")
        } catch let error as HpmJournalError {
            XCTAssertEqual(
                error,
                .doubleBroadcastBlocked(chainId: 8453, submitter: "0xabcd…1111", nonce: 7, blockingIntentId: "intent_1")
            )
        }

        // Updating same intent ID in-place is allowed and preserves its exact position in newest-first order.
        var firstUpdated = first
        firstUpdated.status = .reconcilingOnChain
        firstUpdated.note = "reconciling"
        _ = try await store.commitPreparedIntent(firstUpdated)
        let afterSelfUpdate = try await store.loadAll()
        XCTAssertEqual(afterSelfUpdate.map(\.id), ["intent_3", "intent_2", "intent_1"])
        XCTAssertEqual(afterSelfUpdate.last?.status, .reconcilingOnChain)

        // Transitioning blocking -> non-blocking MUST unlock the nonce for a fresh intent.
        var firstCleared = firstUpdated
        firstCleared.status = .walletRejectedClean
        _ = try await store.updateIntent(firstCleared)

        let pendingAfterClear = try await store.loadPendingBlockingIntents()
        XCTAssertEqual(pendingAfterClear.map(\.id), ["intent_3"])

        let retryAtNonce7 = makeIntent(id: "intent_4", submitterShort: "0xabcd…1111", nonce: 7, status: .broadcastTracked)
        let committedRetry = try await store.commitPreparedIntent(retryAtNonce7)
        XCTAssertTrue(committedRetry.journalCommitted)

        let finalAll = try await store.loadAll()
        XCTAssertEqual(finalAll.map(\.id), ["intent_4", "intent_3", "intent_2", "intent_1"])

        let finalPending = try await store.loadPendingBlockingIntents()
        XCTAssertEqual(finalPending.map(\.id), ["intent_4", "intent_3"])

        // Cold-start reload from persisted JSON reproduces identical order, blocking set, and nonce guard.
        let reloaded = HpmSigningJournalStore(directoryURL: tempDir, inMemoryOnly: false)
        let reloadedAll = try await reloaded.loadAll()
        XCTAssertEqual(reloadedAll.map(\.id), ["intent_4", "intent_3", "intent_2", "intent_1"])
        let reloadedPending = try await reloaded.loadPendingBlockingIntents()
        XCTAssertEqual(reloadedPending.map(\.id), ["intent_4", "intent_3"])

        let blockedAfterReload = makeIntent(id: "intent_5", submitterShort: "0xABCD…1111", nonce: 7, status: .preflightCertified)
        do {
            _ = try await reloaded.commitPreparedIntent(blockedAfterReload)
            XCTFail("Expected cold-start reloaded store to block duplicate nonce #7")
        } catch let error as HpmJournalError {
            XCTAssertEqual(
                error,
                .doubleBroadcastBlocked(chainId: 8453, submitter: "0xABCD…1111", nonce: 7, blockingIntentId: "intent_4")
            )
        }
    }

    func testSigningJournalStoreTwoThousandRecordStressBatchParity() async throws {
        let store = HpmSigningJournalStore(inMemoryOnly: true)
        for i in 0..<2_000 {
            let status: SigningIntentStatus = (i % 500 == 0) ? .inExternalWallet : .includedConfirmed
            let rec = makeIntent(id: "stress_\(i)", nonce: UInt64(i), status: status)
            _ = try await store.commitPreparedIntent(rec)
        }

        let all = try await store.loadAll()
        XCTAssertEqual(all.count, 2_000)
        XCTAssertEqual(all.first?.id, "stress_1999")
        XCTAssertEqual(all.last?.id, "stress_0")

        let pending = try await store.loadPendingBlockingIntents()
        XCTAssertEqual(pending.map(\.id), ["stress_1500", "stress_1000", "stress_500", "stress_0"])

        // Verify duplicate check at nonce 1000 blocks via O(1) index.
        let colliding = makeIntent(id: "stress_collision", nonce: 1_000, status: .preflightCertified)
        do {
            _ = try await store.commitPreparedIntent(colliding)
            XCTFail("Expected collision at nonce 1000")
        } catch let error as HpmJournalError {
            XCTAssertEqual(
                error,
                .doubleBroadcastBlocked(chainId: 8453, submitter: "0xAbCd…Ef01", nonce: 1_000, blockingIntentId: "stress_1000")
            )
        }
    }

    func testHandoffContainsForbiddenPiiExhaustiveParity() {
        let hex39 = String(repeating: "a", count: 39)
        let hex40Lower = String(repeating: "a", count: 40)
        let hex40Mixed = String(repeating: "aB12", count: 10)
        let hex41 = String(repeating: "f", count: 41)

        // Exact 40+ hex after lowercase `0x` must be rejected; 39 hex or uppercase `0X` must NOT match 40-hex rule.
        XCTAssertFalse(HpmHandoffPayload.containsForbiddenPii(["k": "0x" + hex39]))
        XCTAssertTrue(HpmHandoffPayload.containsForbiddenPii(["k": "0x" + hex40Lower]))
        XCTAssertTrue(HpmHandoffPayload.containsForbiddenPii(["k": "0x" + hex40Mixed]))
        XCTAssertTrue(HpmHandoffPayload.containsForbiddenPii(["k": "0x" + hex41]))
        XCTAssertFalse(HpmHandoffPayload.containsForbiddenPii(["k": "0X" + hex40Lower]))

        // Overlapping `0x0x...` and `0x0000x...` backtracking edge cases.
        XCTAssertTrue(HpmHandoffPayload.containsForbiddenPii(["k": "0x0x" + hex40Mixed]))
        XCTAssertTrue(HpmHandoffPayload.containsForbiddenPii(["k": "0x0000x" + hex40Lower]))
        XCTAssertTrue(HpmHandoffPayload.containsForbiddenPii(["k": "00x" + hex40Lower]))
        XCTAssertTrue(HpmHandoffPayload.containsForbiddenPii(["k": "prefix_0x" + String(repeating: "c", count: 38) + "0x" + hex40Lower]))
        XCTAssertFalse(HpmHandoffPayload.containsForbiddenPii(["k": "0x0x" + hex39]))
        XCTAssertFalse(HpmHandoffPayload.containsForbiddenPii(["k": "0xx" + hex40Lower]))

        // Dollar sign rejection + empty/unicode safety.
        XCTAssertTrue(HpmHandoffPayload.containsForbiddenPii(["note": "$100"]))
        XCTAssertTrue(HpmHandoffPayload.containsForbiddenPii(["note": "café $"]))
        XCTAssertFalse(HpmHandoffPayload.containsForbiddenPii([:]))
        XCTAssertFalse(HpmHandoffPayload.containsForbiddenPii(["plan_id": "plan_01", "note": "café 🏔️ 0x1234"]))

        // Banned key substrings in mixed case & unicode keys.
        for key in [
            "private_key", "MY_PRIVATE_KEY", "mnemonicPhrase", "SeedWords",
            "KeyStorePath", "userPassword", "apiSecret", "walletBalance", "amountUsd",
            "clé_Secret",
        ] {
            XCTAssertTrue(
                HpmHandoffPayload.containsForbiddenPii([key: "opaque"]),
                "Expected banned key '\(key)' to be rejected"
            )
        }
        XCTAssertFalse(HpmHandoffPayload.containsForbiddenPii(["id": "ok", "plan_id": "p1", "us": "ok"]))
    }

    func testHandoffSanitizeTokenAndHexParity() {
        let payload = HpmHandoffPayload.reviewPlan(
            planId: "plan-01_a.b:c!@#$" + String(repeating: "Z", count: 80),
            executionId: "exec_café_01!@#",
            approvalDigestTail: "0x0x0XAbCdEf1234!@#",
            blockPinHash: "00x1234567890ABCDEF99",
            soloOrJoint: "joint"
        )
        let info = payload.toSanitizedUserInfo()
        XCTAssertEqual(info["plan_id"]?.count, 64)
        XCTAssertTrue(info["plan_id"]?.hasPrefix("plan-01_a.b:c") == true)
        XCTAssertEqual(info["execution_id"], "exec_café_01")
        // `"0x0x0XAbCdEf1234!@#"` -> strip all `"0x"` -> `"0XAbCdEf1234!@#"` -> hex lower -> `"0abcdef1234"` -> suffix(6) = `"ef1234"`
        XCTAssertEqual(info["approval_digest_tail"], "ef1234")
        // `"00x1234567890ABCDEF99"` -> strip `"0x"` -> `"01234567890ABCDEF99"` -> prefix(16) = `"01234567890abcde"`
        XCTAssertEqual(info["block_pin_hash"], "01234567890abcde")
        XCTAssertEqual(info["solo_or_joint"], "joint")
        XCTAssertFalse(HpmHandoffPayload.containsForbiddenPii(info))
    }

    func testGlacierHexCodecAndPairingQrPayloadBitExactParity() {
        // Exhaustive 0x00...0xFF LUT parity against Foundation `String(format: "%02x", ...)`.
        let allBytes = Array(UInt8(0)...UInt8(255))
        let expectedAll = allBytes.map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(GlacierHexCodec.encodeLowercase(allBytes, capacityHint: 256), expectedAll)
        XCTAssertEqual(GlacierHexCodec.encodeLowercase([UInt8](), capacityHint: 0), "")

        // 32-byte and 4 KiB round-trip parity via `Data(hpmHexString:)`.
        let bytes32 = (0..<32).map { UInt8(($0 * 37 + 13) & 0xff) }
        let hex32 = GlacierHexCodec.encodeLowercase(bytes32, capacityHint: 32)
        XCTAssertEqual(Data(hpmHexString: hex32), Data(bytes32))
        XCTAssertEqual(Data(hpmHexString: "0x" + hex32.uppercased()), Data(bytes32))
        XCTAssertEqual(Data(hpmHexString: "0X" + hex32), Data(bytes32))

        let bytes4k = (0..<4_096).map { UInt8(($0 * 131 + 7) & 0xff) }
        let hex4k = GlacierHexCodec.encodeLowercase(bytes4k, capacityHint: 4_096)
        XCTAssertEqual(hex4k.count, 8_192)
        XCTAssertEqual(Data(hpmHexString: hex4k), Data(bytes4k))

        // Invalid hex inputs fail closed.
        XCTAssertNil(Data(hpmHexString: ""))
        XCTAssertNil(Data(hpmHexString: "0x"))
        XCTAssertNil(Data(hpmHexString: "abc"))
        XCTAssertNil(Data(hpmHexString: "0xzz"))
        XCTAssertNil(Data(hpmHexString: "+a"))

        // `randomHexBytes` length & lowercase hex invariants across 0, 1, 7, 8, 16, 32 bytes.
        XCTAssertEqual(PairingQrPayload.randomHexBytes(count: 0), "")
        for byteCount in [1, 7, 8, 16, 32] {
            let randomHex = PairingQrPayload.randomHexBytes(count: byteCount)
            XCTAssertEqual(randomHex.count, byteCount * 2)
            XCTAssertEqual(Data(hpmHexString: randomHex)?.count, byteCount)
            XCTAssertEqual(randomHex, randomHex.lowercased())
        }

        // `PairingQrPayload` JSON codec round-trip, sorted keys, and invalid payload rejection.
        let payload = PairingQrPayload(
            peerName: "MacStudio",
            pubkeyHex: String(repeating: "ab", count: 32),
            nonceHex: "0123456789abcdef0123456789abcdef",
            issuedAtUnixMs: 1_795_789_800_000
        )
        let encoded = payload.encodeJson()
        XCTAssertFalse(encoded.isEmpty)
        XCTAssertEqual(PairingQrPayload.decode(from: encoded), payload)
        XCTAssertNil(PairingQrPayload.decode(from: "   "))
        XCTAssertNil(PairingQrPayload.decode(from: "{not json"))

        // `deriveVisualSas` commutativity and lowercase 6-hex invariant.
        let keyA = String(repeating: "1a", count: 32)
        let keyB = String(repeating: "2b", count: 32)
        let sas1 = PairingQrPayload.deriveVisualSas(localPubkeyHex: keyA, remotePubkeyHex: keyB, nonceHex: payload.nonceHex)
        let sas2 = PairingQrPayload.deriveVisualSas(localPubkeyHex: keyB.uppercased(), remotePubkeyHex: keyA.uppercased(), nonceHex: payload.nonceHex.uppercased())
        XCTAssertEqual(sas1.count, 6)
        XCTAssertEqual(sas1, sas2)
        XCTAssertEqual(sas1, sas1.lowercased())
    }
}
