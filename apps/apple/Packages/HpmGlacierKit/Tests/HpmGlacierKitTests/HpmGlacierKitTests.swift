import Foundation
import XCTest
@testable import HpmGlacierKit

final class HpmGlacierKitTests: XCTestCase {
    func testSaffronClockAndGarnetExpiryBands() {
        XCTAssertEqual(TtlBand.from(remainingSeconds: 21), .nominal)
        XCTAssertEqual(TtlBand.from(remainingSeconds: 20), .warning)
        XCTAssertEqual(TtlBand.from(remainingSeconds: 1), .warning)
        XCTAssertEqual(TtlBand.from(remainingSeconds: 0), .expired)
        XCTAssertEqual(TtlBand.from(remainingSeconds: -5), .expired)
    }

    func testSignGateSixStatesFailClosed() {
        let now: UInt64 = 1_795_789_800_000
        let demo = SignGateState.evaluate(
            connectivity: .online, isFixtureDemo: true, blockingHazards: [],
            executionId: "e1", approvalDigest: "0x39b4f2", digestConfirmed: true,
            requiresDigestConfirmation: false, expiresAtUnixMs: now + 60_000, nowUnixMs: now
        )
        XCTAssertEqual(demo, .lockedDemoMode)
        XCTAssertFalse(demo.isArmed)

        let offline = SignGateState.evaluate(
            connectivity: .offline503, isFixtureDemo: false, blockingHazards: [],
            executionId: "e1", approvalDigest: "0x39b4f2", digestConfirmed: true,
            requiresDigestConfirmation: false, expiresAtUnixMs: now + 60_000, nowUnixMs: now
        )
        if case .lockedOffline = offline {} else { XCTFail("Expected lockedOffline") }

        let hazard = SignGateState.evaluate(
            connectivity: .online, isFixtureDemo: false, blockingHazards: ["E8104"],
            executionId: "e1", approvalDigest: "0x39b4f2", digestConfirmed: true,
            requiresDigestConfirmation: false, expiresAtUnixMs: now + 60_000, nowUnixMs: now
        )
        XCTAssertTrue(hazard.isGarnetLocked)

        let expired = SignGateState.evaluate(
            connectivity: .online, isFixtureDemo: false, blockingHazards: [],
            executionId: "e1", approvalDigest: "0x39b4f2", digestConfirmed: true,
            requiresDigestConfirmation: false, expiresAtUnixMs: now, nowUnixMs: now
        )
        XCTAssertTrue(expired.isGarnetLocked)

        let missing = SignGateState.evaluate(
            connectivity: .online, isFixtureDemo: false, blockingHazards: [],
            executionId: "e1", approvalDigest: "0x39b4f2", digestConfirmed: false,
            requiresDigestConfirmation: true, expiresAtUnixMs: now + 60_000, nowUnixMs: now
        )
        if case .lockedMissingDigest = missing {} else { XCTFail("Expected lockedMissingDigest") }

        let armed = SignGateState.evaluate(
            connectivity: .online, isFixtureDemo: false, blockingHazards: [],
            executionId: "e1", approvalDigest: "0xabcd39b4f2", digestConfirmed: true,
            requiresDigestConfirmation: true, expiresAtUnixMs: now + 18_000, nowUnixMs: now
        )
        XCTAssertTrue(armed.isArmed)
        XCTAssertEqual(armed.digestHex6, "39b4f2")
    }

    func testIntegerFormatterUnicodeMinusAndSwissGrouping() {
        let neg = GlacierNumberFormatter.formatSignedScaled(-5_000_000, scale: 2, symbol: "USDC", locale: .enUS)
        XCTAssertEqual(neg, "\u{2212}50,000.00 USDC")

        let posCh = GlacierNumberFormatter.formatSignedScaled(124_015, scale: 2, symbol: "USDC", showPlus: true, locale: .deCH)
        XCTAssertEqual(posCh, "+1\u{2019}240.15 USDC")
    }

    func testHarnessConfigParsesAllNineEnvVars() {
        let env: [String: String] = [
            "HPM_TEST_FROZEN_CLOCK_MS": "1795789800000",
            "HPM_TEST_DISABLE_MOTION": "1",
            "HPM_TEST_MOTION_PHASE": "0.5",
            "HPM_TEST_THEME": "dark",
            "HPM_TEST_CONTRAST": "more",
            "HPM_TEST_CVD": "plus",
            "HPM_TEST_LOCALE": "de-CH",
            "HPM_TEST_DYNAMIC_TYPE": "AX3",
            "HPM_TEST_FIXTURE_MODE": "1",
        ]
        let cfg = TestHarnessConfig.fromEnvironment(env)
        XCTAssertEqual(cfg.frozenClockMs, 1_795_789_800_000)
        XCTAssertTrue(cfg.disableMotion)
        XCTAssertEqual(cfg.motionPhase, 0.5)
        XCTAssertEqual(cfg.theme, .dark)
        XCTAssertEqual(cfg.contrast, .more)
        XCTAssertEqual(cfg.cvd, .plus)
        XCTAssertEqual(cfg.locale, .deCH)
        XCTAssertEqual(cfg.dynamicType, .ax3)
        XCTAssertTrue(cfg.fixtureMode)

        let rustJson = cfg.toRustCoreConfigJson()
        XCTAssertTrue(rustJson.contains("\"frozen_clock_ms\":1795789800000"))
        XCTAssertTrue(rustJson.contains("\"motion\":\"disabled\""))
        XCTAssertTrue(rustJson.contains("\"motion_phase_bps\":5000"))
        XCTAssertTrue(rustJson.contains("\"dynamic_type\":\"ax3\""))
        XCTAssertTrue(rustJson.contains("\"locale\":\"de-CH\""))
        XCTAssertTrue(rustJson.contains("\"fixture_mode\":true"))
    }

    func testHandoffPayloadsContainZeroPiiOrSecrets() {
        let payload = HpmHandoffPayload.signHandoff(
            intentId: "intent_39b4f2_142",
            runId: "run_01",
            executionId: "exec_8a12",
            approvalDigestTail: "0x99999939b4f2",
            preferredWallet: "Safe{Mobile}"
        )
        let info = payload.toSanitizedUserInfo()
        XCTAssertEqual(info["approval_digest_tail"], "39b4f2")
        XCTAssertFalse(HpmHandoffPayload.containsForbiddenPii(info))
    }

    func testWatchSnapshotStaysUnder16KiB() async throws {
        let bridge = HpmCoreBridge(config: TestHarnessConfig(fixtureMode: true))
        let data = try await bridge.exportBoundedWatchSnapshotJson()
        XCTAssertLessThanOrEqual(data.count, 16_384)
    }

    func testAll16StatusSymbolsAndBrandMarkExist() {
        XCTAssertEqual(GlacierSymbol.allCases.count, 17)
        XCTAssertTrue(GlacierSymbol.allCases.contains(.brandAlpinePeak))
    }

    func testLogExitGapRulerExactDecadeAnchorsAndMonotonicity() {
        XCTAssertEqual(GlacierLogScale.logExitGapPositionBps(0), 0)
        XCTAssertEqual(GlacierLogScale.logExitGapPositionBps(1), 0)
        XCTAssertEqual(GlacierLogScale.logExitGapPositionBps(10), 2_500)
        XCTAssertEqual(GlacierLogScale.logExitGapPositionBps(100), 5_000)
        XCTAssertEqual(GlacierLogScale.logExitGapPositionBps(1_000), 7_500)
        XCTAssertEqual(GlacierLogScale.logExitGapPositionBps(10_000), 10_000)
        XCTAssertEqual(GlacierLogScale.logExitGapPositionBps(50_000), 10_000)

        var prev: UInt16 = 0
        for bps in [1, 2, 5, 10, 25, 38, 100, 150, 250, 500, 1_000, 3_500, 10_000] as [UInt32] {
            let cur = GlacierLogScale.logExitGapPositionBps(bps)
            XCTAssertGreaterThanOrEqual(cur, prev)
            prev = cur
        }
    }

    func testStrataMicrobarHorizonParkingPauseScopeAndLatchReseal() {
        let micro = StrataMicrobarData.from(segments: [
            CompositionSegment(id: "p", kind: .principal, bps: 9_000),
            CompositionSegment(id: "y", kind: .nativeYield, bps: 600),
            CompositionSegment(id: "f", kind: .swapFees, bps: 250),
            CompositionSegment(id: "i", kind: .incentives, bps: 180),
            CompositionSegment(id: "c", kind: .feesPaid, bps: -120),
            CompositionSegment(id: "d", kind: .debt, bps: -400),
        ])
        XCTAssertEqual(micro.costBps, 520)
        XCTAssertEqual(micro.earnedBps, 850)
        XCTAssertEqual(micro.incentiveBps, 180)

        let now: UInt64 = 1_795_789_800_000
        XCTAssertEqual(LiveActivityHorizon.classify(etaSecs: 45, nowUnixMs: now), .activeIsland)
        XCTAssertEqual(LiveActivityHorizon.classify(etaSecs: 3_600, nowUnixMs: now), .activeIsland)
        XCTAssertEqual(LiveActivityHorizon.classify(etaSecs: 27_000, nowUnixMs: now), .activeIsland)
        XCTAssertTrue(LiveActivityHorizon.classify(etaSecs: 27_001, nowUnixMs: now).isParked)
        if case let .multiDayWidget(milestone) = LiveActivityHorizon.classify(etaSecs: 86_401, nowUnixMs: now) {
            XCTAssertEqual(milestone, now + 86_401_000)
        } else {
            XCTFail("Expected .multiDayWidget for >24h horizon")
        }

        let cap = PolicyPauseCapability(positionId: "pos-aero-02", policyId: "base_clmm_shield")
        XCTAssertEqual(cap.durationSecs, 3_600)
        XCTAssertFalse(cap.cancelsInFlightTx)

        XCTAssertEqual(GlacierMotion.latchResealDurationSeconds(gapFraction: 0.0), 0.12, accuracy: 0.0001)
        XCTAssertEqual(GlacierMotion.latchResealDurationSeconds(gapFraction: 1.0), 0.34, accuracy: 0.0001)
        XCTAssertEqual(GlacierConcentricRadius.inner(outer: 12, inset: 6), 6)
        XCTAssertEqual(GlacierConcentricRadius.inner(outer: 6, inset: 6), 4)
        XCTAssertEqual(GlacierPrimaryDestination.allCases.count, 4)
        XCTAssertEqual(PipelineHeartbeat.evaluate(silentSecs: 600).isHealthy, false)
        XCTAssertEqual(PipelineHeartbeat.evaluate(silentSecs: 86_400).isEscalated24h, true)
    }

    // MARK: - Operational Wiring Regression Tests (P0-01 through P1-24)

    func testOfflineUnconfiguredDefaultIsEmptyAndLocked() async {
        let cfg = TestHarnessConfig(fixtureMode: false)
        let bridge = HpmCoreBridge(config: cfg)
        let snap = await bridge.initialSnapshot()

        XCTAssertEqual(snap.shell.operatingMode, .offlineUnconfigured)
        XCTAssertTrue(snap.shell.onboardingSheetPresented)
        XCTAssertTrue(snap.fleet.rows.isEmpty)
        XCTAssertTrue(snap.strata.nodes.isEmpty)
        XCTAssertTrue(snap.sentinel.threats.isEmpty)
        XCTAssertTrue(snap.sagas.activeSagas.isEmpty)
        XCTAssertFalse(snap.review.signGate.isArmed)
        XCTAssertFalse(snap.review.hasActiveTtl)
        XCTAssertFalse(snap.review.exportAuthorization.canCopy)
        XCTAssertFalse(snap.review.exportAuthorization.canDisplayQr)
        XCTAssertFalse(snap.review.exportAuthorization.canLaunchWallet)
        XCTAssertFalse(snap.review.exportAuthorization.canExportUnsignedJson)
        XCTAssertTrue(snap.review.unsignedPayloadJson.isEmpty)
    }

    func testDemoLockedPermanentlyLocksAllExportCapabilities() async {
        let cfg = TestHarnessConfig(frozenClockMs: 1_795_789_800_000, fixtureMode: true)
        let bridge = HpmCoreBridge(config: cfg)
        let snap = await bridge.initialSnapshot()

        XCTAssertEqual(snap.shell.operatingMode, .demoLocked)
        XCTAssertEqual(snap.review.signGate, .lockedDemoMode)
        XCTAssertFalse(snap.review.exportAuthorization.canCopy)
        XCTAssertFalse(snap.review.exportAuthorization.canDownload)
        XCTAssertFalse(snap.review.exportAuthorization.canDisplayQr)
        XCTAssertFalse(snap.review.exportAuthorization.canLaunchWallet)
        XCTAssertFalse(snap.review.exportAuthorization.canExportUnsignedJson)
        XCTAssertFalse(snap.review.exportAuthorization.canShareCosignerBrief)
        XCTAssertFalse(snap.fleet.rows.isEmpty)
    }

    func testUnfrozenTickAdvancesClockAndExpiresTtlWithdrawingJson() async {
        let cfg = TestHarnessConfig(
            frozenClockMs: nil,
            fixtureMode: false,
            simulatedLiveArmedForTests: true
        )
        let bridge = HpmCoreBridge(config: cfg)
        let initial = await bridge.initialSnapshot()
        let startMs = initial.shell.nowUnixMs
        XCTAssertTrue(initial.review.signGate.isArmed)
        XCTAssertTrue(initial.review.exportAuthorization.canExportUnsignedJson)

        let (midAck, midSnap) = await bridge.dispatch(.tick(nowUnixMs: startMs + 10_000))
        XCTAssertGreaterThan(midAck.sliceRevs.clockRev, initial.sliceRevs.clockRev)
        XCTAssertEqual(midAck.sliceRevs.shellRev, initial.sliceRevs.shellRev)
        XCTAssertEqual(midSnap.shell.nowUnixMs, startMs + 10_000)
        XCTAssertLessThan(midSnap.review.certRemainingSecs, initial.review.certRemainingSecs)

        let (_, expiredSnap) = await bridge.dispatch(.tick(nowUnixMs: initial.review.certExpiresAtUnixMs + 1_000))
        XCTAssertEqual(expiredSnap.review.verdictKind, .expired)
        XCTAssertEqual(expiredSnap.review.certRemainingSecs, 0)
        XCTAssertTrue(expiredSnap.review.signGate.isGarnetLocked)
        XCTAssertFalse(expiredSnap.review.exportAuthorization.canExportUnsignedJson)
        XCTAssertTrue(expiredSnap.review.unsignedPayloadJson.isEmpty)
    }

    func testHclEditAndSnapshotRefreshSynchronouslyInvalidateCertification() async {
        let startMs: UInt64 = 1_795_789_800_000
        let cfg = TestHarnessConfig(
            frozenClockMs: startMs,
            fixtureMode: false,
            simulatedLiveArmedForTests: true
        )
        let bridge = HpmCoreBridge(config: cfg)
        let initial = await bridge.initialSnapshot()
        XCTAssertTrue(initial.review.signGate.isArmed)
        XCTAssertFalse(initial.review.sourceStale)

        let (_, edited) = await bridge.dispatch(.updateHclSource("strategy \"edited\" { max_slippage_bps = 25 }\n"))
        XCTAssertTrue(edited.review.sourceStale)
        XCTAssertFalse(edited.review.signGate.isArmed)
        XCTAssertFalse(edited.review.hasActiveTtl)
        XCTAssertFalse(edited.review.exportAuthorization.canCopy)
        XCTAssertTrue(edited.review.unsignedPayloadJson.isEmpty)

        // Fresh bridge: refreshSnapshot must also synchronously invalidate stale certification
        let bridge2 = HpmCoreBridge(config: cfg)
        let (_, refreshed) = await bridge2.dispatch(.refreshSnapshot)
        XCTAssertTrue(refreshed.review.sourceStale)
        XCTAssertFalse(refreshed.review.signGate.isArmed)
    }

    func testVerifiedUnsignedExecutionDerivesWalletFieldsAnd32BytePasskeyChallenge() {
        let safeHash = "0x9f3a8c71e2b44f0a11223344556677889900aabbccddeeff0011223344556677"
        let exec = VerifiedUnsignedExecution(
            executionId: "exec_test_01",
            planId: "plan_abc123",
            approvalDigest: "0xdeadbeef0000000000000000000000000000000000000000000000000039b4f2",
            chainId: 8453,
            submitter: "0x1111111111111111111111111111111111111111",
            recipient: "0x2222222222222222222222222222222222222222",
            nonce: 142,
            to: "0x3333333333333333333333333333333333333333",
            valueWei: "0",
            dataHex: "0x12345678",
            calldataKeccak: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            maxFeePerGasWei: "2000000000",
            maxPriorityFeePerGasWei: "100000000",
            gasLimit: 350_000,
            methodLabel: "guardedExecute()",
            safeTxHash: safeHash,
            eip712DomainHash: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            eip712MessageHash: "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            safeOperation: "DelegateCall",
            passkeyRpId: "safe.local.example",
            walletConnectUri: nil,
            erc4527UrPayload: "ur:eth-sign-request/test",
            unsignedJson: "{\"chainId\":8453,\"nonce\":142}"
        )

        XCTAssertEqual(exec.approvalDigestHex6, "39b4f2")
        XCTAssertNotEqual(exec.planId, exec.approvalDigestHex6)

        let challenge = exec.safeTxHashBytes()
        XCTAssertEqual(challenge?.count, 32)
        XCTAssertEqual(challenge?.first, 0x9f)
        XCTAssertEqual(challenge?.last, 0x77)

        if case let .safe(hash, _, nonce, op) = exec.deriveWalletVerification(for: .safeMobile) {
            XCTAssertEqual(hash, safeHash)
            XCTAssertEqual(nonce, 142)
            XCTAssertEqual(op, "DelegateCall")
        } else {
            XCTFail("Expected .safe wallet verification")
        }

        if case let .eoa(_, nonce, valueDisplay, method) = exec.deriveWalletVerification(for: .rabby) {
            XCTAssertEqual(nonce, 142)
            XCTAssertEqual(valueDisplay, "0 ETH")
            XCTAssertEqual(method, "guardedExecute()")
        } else {
            XCTFail("Expected .eoa wallet verification")
        }

        if case let .passkey(rpId, _) = exec.deriveWalletVerification(for: .passkeySafeCosigner) {
            XCTAssertEqual(rpId, "safe.local.example")
        } else {
            XCTFail("Expected .passkey wallet verification")
        }
    }

    func testDurableTwoPhaseSigningJournalCommitRecoveryAndDoubleBroadcastGuard() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("hpm-journal-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let journal1 = HpmSigningJournalStore(directoryURL: tempDir, inMemoryOnly: false)
        let record = SigningIntentRecord(
            id: "intent_01",
            runId: "run_01",
            executionId: "exec_01",
            approvalDigestFull: "0x000000000000000000000000000000000000000000000000000000000039b4f2",
            approvalDigestHex6: "39b4f2",
            chainId: 8453,
            chainLabel: "Base",
            submitterShort: "0x1111…1111",
            nonce: 42,
            expectedCalldataKeccakShort: "0xaaaa…aaaa",
            maxFeeCeilingDisplay: "0.004 ETH",
            exportedAtBlock: 21_000_000,
            expiresAtUnixMs: 1_795_790_000_000,
            targetWallet: .safeMobile,
            status: .inExternalWallet,
            journalCommitted: false,
            observedTxHashShort: nil,
            note: "Exported",
            wcUri: "",
            erc4527UrPayload: "ur:eth-sign-request/test",
            signedCount: 1,
            signatureThreshold: 2,
            shelfLifeUnixMs: 1_795_793_400_000,
            signers: [],
            coSignerBrief: nil,
            walletVerification: .eoa(toShort: "0x3333…3333", nonce: 42, valueDisplay: "0 ETH", methodLabel: "execute()")
        )

        let committed = try await journal1.commitPreparedIntent(record)
        XCTAssertTrue(committed.journalCommitted)

        // Second intent with same (chainId, submitter, nonce) while first blocks retry MUST fail closed!
        let duplicate = SigningIntentRecord(
            id: "intent_02",
            runId: "run_02",
            executionId: "exec_02",
            approvalDigestFull: record.approvalDigestFull,
            approvalDigestHex6: record.approvalDigestHex6,
            chainId: 8453,
            chainLabel: "Base",
            submitterShort: "0x1111…1111",
            nonce: 42,
            expectedCalldataKeccakShort: record.expectedCalldataKeccakShort,
            maxFeeCeilingDisplay: record.maxFeeCeilingDisplay,
            exportedAtBlock: 21_000_001,
            expiresAtUnixMs: 1_795_790_000_000,
            targetWallet: .rabby,
            status: .preflightCertified,
            journalCommitted: false,
            observedTxHashShort: nil,
            note: "Duplicate",
            wcUri: "",
            erc4527UrPayload: "",
            signedCount: 0,
            signatureThreshold: 1,
            shelfLifeUnixMs: 1_795_793_400_000,
            signers: [],
            coSignerBrief: nil,
            walletVerification: record.walletVerification
        )
        do {
            _ = try await journal1.commitPreparedIntent(duplicate)
            XCTFail("Expected doubleBroadcastBlocked error")
        } catch let error as HpmJournalError {
            if case let .doubleBroadcastBlocked(chainId, _, nonce, blockingId) = error {
                XCTAssertEqual(chainId, 8453)
                XCTAssertEqual(nonce, 42)
                XCTAssertEqual(blockingId, "intent_01")
            } else {
                XCTFail("Unexpected journal error: \(error)")
            }
        }

        // Simulate cold-start crash recovery in a fresh journal instance reading from disk
        let journal2 = HpmSigningJournalStore(directoryURL: tempDir, inMemoryOnly: false)
        let recovered = try await journal2.loadPendingBlockingIntents()
        XCTAssertEqual(recovered.count, 1)
        XCTAssertEqual(recovered.first?.id, "intent_01")
        XCTAssertTrue(recovered.first?.journalCommitted == true)

        // Verify bridge two-phase handoff emits persistSigningIntent before marking journalCommitted
        let cfg = TestHarnessConfig(frozenClockMs: 1_795_789_800_000, fixtureMode: false, simulatedLiveArmedForTests: true)
        let bridge = HpmCoreBridge(config: cfg)
        let (ack, pendingSnap) = await bridge.dispatch(.initiateExternalSigningHandoff)
        XCTAssertTrue(ack.effects.contains(where: {
            if case .persistSigningIntent = $0 { return true }
            return false
        }))
        XCTAssertEqual(pendingSnap.handoff.activeIntent?.journalCommitted, false)
        XCTAssertFalse(pendingSnap.review.exportAuthorization.canDisplayQr)

        if let pendingIntent = pendingSnap.handoff.activeIntent {
            var persisted = pendingIntent
            persisted.journalCommitted = true
            let (_, committedSnap) = await bridge.dispatch(.signingIntentPersisted(persisted))
            XCTAssertEqual(committedSnap.handoff.activeIntent?.journalCommitted, true)
            XCTAssertTrue(committedSnap.review.exportAuthorization.canDisplayQr)

            // Honest RPC reconciliation outcome: nonce strictly unused enables retry/dismiss
            let (_, reconciled) = await bridge.dispatch(
                .applyReconciliationOutcome(intentId: persisted.id, outcome: .nonceStrictlyUnused)
            )
            XCTAssertEqual(reconciled.handoff.activeIntent?.status, .walletRejectedClean)
            XCTAssertEqual(reconciled.handoff.activeIntent?.canRetry, true)
            XCTAssertEqual(reconciled.handoff.activeIntent?.canDismiss, true)
        } else {
            XCTFail("Expected pending signing intent")
        }
    }

    func testPairingQrPayloadRoundTripAndDerivedVisualSas() async {
        let localKey = String(repeating: "a1", count: 32)
        let remoteKey = String(repeating: "b2", count: 32)
        let nonce = "0123456789abcdef0123456789abcdef"

        let payload = PairingQrPayload(
            peerName: "DeskMac",
            pubkeyHex: remoteKey,
            nonceHex: nonce,
            issuedAtUnixMs: 1_795_789_800_000
        )
        let encoded = payload.encodeJson()
        let decoded = PairingQrPayload.decode(from: encoded)
        XCTAssertEqual(decoded, payload)

        // Commutative SAS derivation: both peers compute identical 6-hex SAS
        let sasA = PairingQrPayload.deriveVisualSas(localPubkeyHex: localKey, remotePubkeyHex: remoteKey, nonceHex: nonce)
        let sasB = PairingQrPayload.deriveVisualSas(localPubkeyHex: remoteKey, remotePubkeyHex: localKey, nonceHex: nonce)
        XCTAssertEqual(sasA.count, 6)
        XCTAssertEqual(sasA, sasB)

        // End-to-end pairing command lifecycle in HpmCoreBridge
        let bridge = HpmCoreBridge(config: TestHarnessConfig(fixtureMode: true))
        let (_, started) = await bridge.dispatch(.startHpmLinkPairing(localDeviceName: "iPhone"))
        XCTAssertFalse(started.handoff.hpmLink.qrPairingPayload.isEmpty)
        XCTAssertTrue(started.handoff.hpmLink.sasCodeHex6.isEmpty)

        let (_, registered) = await bridge.dispatch(.registerHpmLinkPeer(qrPayloadJson: encoded))
        XCTAssertEqual(registered.handoff.hpmLink.peerDeviceName, "DeskMac")
        XCTAssertEqual(registered.handoff.hpmLink.sasCodeHex6.count, 6)
        XCTAssertFalse(registered.handoff.hpmLink.sasConfirmed)

        let (_, confirmed) = await bridge.dispatch(.confirmHpmLinkSas)
        XCTAssertTrue(confirmed.handoff.hpmLink.sasConfirmed)
        XCTAssertTrue(confirmed.handoff.hpmLink.isPaired)
    }

    func testSentinelExitAndSagaWave1BindReviewOrigin() async {
        let cfg = TestHarnessConfig(frozenClockMs: 1_795_789_800_000, fixtureMode: false, simulatedLiveArmedForTests: true)
        let bridge = HpmCoreBridge(config: cfg)
        let snap = await bridge.initialSnapshot()

        if let threat = snap.sentinel.threats.first {
            let (_, afterSentinel) = await bridge.dispatch(.prepareSentinelExit(eventId: threat.id))
            XCTAssertEqual(afterSentinel.shell.selectedRoute, .review)
            if case let .sentinelExit(evtId, policyId, _) = afterSentinel.review.reviewOrigin {
                XCTAssertEqual(evtId, threat.id)
                XCTAssertEqual(policyId, threat.policyId)
            } else {
                XCTFail("Expected .sentinelExit ReviewOrigin")
            }
        } else {
            XCTFail("Expected fixture threat")
        }

        if let saga = snap.sagas.activeSagas.first {
            // Unfinalized saga MUST refuse binding Review Desk fail-closed!
            let (_, refusedSaga) = await bridge.dispatch(.prepareSagaWave1Review(sagaId: saga.id))
            if case .sagaWave1 = refusedSaga.review.reviewOrigin {
                XCTFail("Unfinalized saga must not bind .sagaWave1 ReviewOrigin")
            }

            // Advance to SettledReserved + complete destination Wave-1 re-simulation, then bind!
            var cur = refusedSaga
            for _ in 0..<5 {
                if let s = cur.sagas.activeSagas.first(where: { $0.id == saga.id }), s.phase == .settledReserved {
                    break
                }
                (_, cur) = await bridge.dispatch(.simulateSagaAdvance(sagaId: saga.id))
            }
            _ = await bridge.dispatch(.resimulateSagaWave1(sagaId: saga.id))
            let (_, afterSaga) = await bridge.dispatch(.prepareSagaWave1Review(sagaId: saga.id))
            XCTAssertEqual(afterSaga.shell.selectedRoute, .review)
            if case let .sagaWave1(sagaId, _, _, _) = afterSaga.review.reviewOrigin {
                XCTAssertEqual(sagaId, saga.id)
            } else {
                XCTFail("Expected .sagaWave1 ReviewOrigin after SettledReserved + Wave-1 re-sim")
            }
        } else {
            XCTFail("Expected fixture saga")
        }
    }

    func testFleetTotalsReconcileExactlyFromRowsAndFlagPartialTotals() async {
        let bridge = HpmCoreBridge(config: TestHarnessConfig(fixtureMode: true))
        let snap = await bridge.initialSnapshot()

        let expectedMark = snap.fleet.rows.reduce(Int64(0)) { $0 &+ $1.markUnits }
        let expectedRealizable = snap.fleet.rows.filter { $0.availability == .priced }.reduce(Int64(0)) { $0 &+ $1.realizableUnits }
        let hasUnpriced = snap.fleet.rows.contains { $0.availability != .priced }

        XCTAssertEqual(snap.fleet.totalMarkUnits, expectedMark)
        XCTAssertEqual(snap.fleet.totalRealizableUnits, expectedRealizable)
        XCTAssertEqual(snap.fleet.isPartialTotal, hasUnpriced)
    }

    func testHistoryAddressValidatorAndSubmitQueryClearsStalePoints() async {
        XCTAssertFalse(HpmAddressValidator.isValidEvmAddress("not-an-address"))
        XCTAssertFalse(HpmAddressValidator.isValidEvmAddress("0x1234"))
        let validAddr = "0x1234567890abcdef1234567890abcdef12345678"
        XCTAssertTrue(HpmAddressValidator.isValidEvmAddress(validAddr))

        let demoBridge = HpmCoreBridge(config: TestHarnessConfig(fixtureMode: true))
        let (_, invalidSnap) = await demoBridge.dispatch(.submitHistoryQuery(address: "0xBAD"))
        XCTAssertNotNil(invalidSnap.history.addressValidationError)

        // DemoLocked refuses live RPC history queries fail-closed!
        let (_, demoRefused) = await demoBridge.dispatch(.submitHistoryQuery(address: validAddr))
        if case .error = demoRefused.history.queryStatus {
            // expected fail-closed refusal in DemoLocked
        } else {
            XCTFail("Expected DemoLocked to refuse RPC history query")
        }

        // Live backend clears stale points, sets .loading, and emits .fetchHistoryAnalytics!
        let liveBridge = HpmCoreBridge(config: TestHarnessConfig(fixtureMode: false, apiBaseUrl: "http://127.0.0.1:8787"))
        _ = await liveBridge.dispatch(.backendConnectionSucceeded(apiBaseUrl: "http://127.0.0.1:8787", serverNowUnixMs: 1_795_789_800_000))
        let (ack, submittedSnap) = await liveBridge.dispatch(.submitHistoryQuery(address: validAddr))
        XCTAssertNil(submittedSnap.history.addressValidationError)
        XCTAssertEqual(submittedSnap.history.queryStatus, .loading)
        XCTAssertTrue(submittedSnap.history.points.isEmpty)
        XCTAssertTrue(ack.effects.contains(where: {
            if case .fetchHistoryAnalytics = $0 { return true }
            return false
        }))
    }

    func testDeepLinkRejectsDuplicateQueryParamsAndForeignHost() throws {
        let dupUrl = try XCTUnwrap(URL(string: "hpm://sign-return?intent=a&intent=b"))
        XCTAssertNil(HpmDeepLink.parse(dupUrl))

        let foreignUniversal = try XCTUnwrap(URL(string: "https://evil.example/hpm/v1/open/review/plan_1"))
        XCTAssertNil(HpmDeepLink.parse(foreignUniversal, allowedUniversalLinkHost: "desk.local"))

        let allowedUniversal = try XCTUnwrap(URL(string: "https://desk.local/hpm/v1/open/review/plan_1"))
        XCTAssertEqual(HpmDeepLink.parse(allowedUniversal, allowedUniversalLinkHost: "desk.local"), .review(planId: "plan_1"))
    }

    func testConnectivityOffline503WireAliasDecodesCleanly() throws {
        let data = Data("\"offline_503\"".utf8)
        let decoded = try JSONDecoder().decode(HpmConnectivityState.self, from: data)
        XCTAssertEqual(decoded, .offline503)
    }

    func testPolicyPauseLifecyclePendingToConfirmedAndAutoExpiry() async {
        let startMs: UInt64 = 1_795_789_800_000
        let cfg = TestHarnessConfig(frozenClockMs: startMs, fixtureMode: false, simulatedLiveArmedForTests: true)
        let bridge = HpmCoreBridge(config: cfg)

        let (ack, pendingSnap) = await bridge.dispatch(
            .pauseAutomationPolicy(policyId: "base_clmm_shield", positionId: "pos-aero-02", durationSecs: 3_600)
        )
        XCTAssertTrue(pendingSnap.sentinel.pauseState(for: "base_clmm_shield", nowUnixMs: startMs).isPendingConfirmation)
        XCTAssertTrue(ack.effects.contains(where: {
            if case .pausePolicyRemote = $0 { return true }
            return false
        }))

        let untilMs = startMs + 3_600_000
        let (_, confirmedSnap) = await bridge.dispatch(
            .applyPausePolicyResult(policyId: "base_clmm_shield", confirmed: true, pausedUntilUnixMs: untilMs, errorReason: nil)
        )
        XCTAssertTrue(confirmedSnap.sentinel.pauseState(for: "base_clmm_shield", nowUnixMs: startMs + 1_000).isPausedConfirmed(at: startMs + 1_000))
        XCTAssertFalse(confirmedSnap.sentinel.pauseState(for: "base_clmm_shield", nowUnixMs: untilMs + 1).isPausedConfirmed(at: untilMs + 1))
    }

    // MARK: - 10WH Performance & Concurrency Regression Tests (Ranks #4, #5, #9)

    @MainActor
    func testIdleTicksIsolateShellRevAndPreventRedundantAmbientSync() async {
        // 1. Unconfigured idle store: 60 1 Hz ticks must advance `clockRev`/`clockUnixMs`
        //    without touching `shellRev` or firing `onAmbientSync` once.
        let idleStore = HpmCoreStore(
            config: TestHarnessConfig(frozenClockMs: nil, fixtureMode: false),
            journalStore: HpmSigningJournalStore(inMemoryOnly: true)
        )
        let idleSyncCalls = LockedBox<Int>(0)
        idleStore.onAmbientSync = { _ in
            idleSyncCalls.withLock { $0 += 1 }
        }
        let initialShellRev = idleStore.sliceRevs.shellRev
        let initialClockRev = idleStore.sliceRevs.clockRev
        let initialClockMs = idleStore.clockUnixMs

        for step in 1...60 {
            let tickMs = initialClockMs + UInt64(step) * 1_000
            let ack = await idleStore.send(.tick(nowUnixMs: tickMs))
            XCTAssertEqual(ack.sliceRevs.shellRev, initialShellRev, "Idle 1 Hz tick must never bump shellRev")
            XCTAssertEqual(ack.sliceRevs.clockRev, initialClockRev + UInt64(step))
        }
        XCTAssertEqual(idleStore.clockUnixMs, initialClockMs + 60_000)
        XCTAssertEqual(idleSyncCalls.withLock { $0 }, 0, "Idle 1 Hz ticks must never trigger ambient disk/Watch writes")

        // 2. Non-ambient UI chrome mutations bump `shellRev` but keep `AmbientSyncDigest` unchanged -> 0 ambient writes.
        _ = await idleStore.send(.toggleInspector)
        _ = await idleStore.send(.selectRoute(.fleet))
        _ = await idleStore.send(.setCommandPalette(true))
        XCTAssertGreaterThan(idleStore.sliceRevs.shellRev, initialShellRev)
        XCTAssertEqual(idleSyncCalls.withLock { $0 }, 0, "UI-only shell mutations must not trigger redundant ambient writes")

        // 3. Real ambient mutation (privacy mode) changes `AmbientSyncDigest` -> exactly 1 ambient sync.
        _ = await idleStore.send(.togglePrivacy)
        XCTAssertEqual(idleSyncCalls.withLock { $0 }, 1)

        // 4. Subsequent non-ambient toggle produces 0 additional ambient writes.
        _ = await idleStore.send(.toggleInspector)
        XCTAssertEqual(idleSyncCalls.withLock { $0 }, 1)

        // 5. Fixture demo store: 30 ticks while TTL counts down must keep `shellRev` constant and 0 ambient syncs,
        //    and `AmbientSyncDigest` ignores volatile wall-clock timestamps.
        let demoStore = HpmCoreStore(
            config: TestHarnessConfig(frozenClockMs: nil, fixtureMode: true),
            journalStore: HpmSigningJournalStore(inMemoryOnly: true)
        )
        let demoSyncCalls = LockedBox<Int>(0)
        demoStore.onAmbientSync = { _ in
            demoSyncCalls.withLock { $0 += 1 }
        }
        let demoShellRev = demoStore.sliceRevs.shellRev
        let demoStartMs = demoStore.clockUnixMs
        let demoInitialAge = demoStore.clock.pinnedBlockAgeSecs
        for step in 1...30 {
            let ack = await demoStore.send(.tick(nowUnixMs: demoStartMs + UInt64(step) * 1_000))
            XCTAssertEqual(ack.sliceRevs.shellRev, demoShellRev)
        }
        XCTAssertEqual(demoStore.clock.pinnedBlockAgeSecs, demoInitialAge + 30)
        XCTAssertEqual(demoSyncCalls.withLock { $0 }, 0)

        var snapA = await demoStore.bridge.initialSnapshot()
        var snapB = snapA
        snapB.shell.nowUnixMs &+= 55_000
        snapB.shell.pinnedBlockAgeSecs += 55
        XCTAssertEqual(AmbientSyncDigest(snapshot: snapA), AmbientSyncDigest(snapshot: snapB))
        snapA.shell.privacyMode = .redacted
        XCTAssertNotEqual(AmbientSyncDigest(snapshot: snapA), AmbientSyncDigest(snapshot: snapB))
    }

    func testStrataSliceVisibleNodesAndHasChildrenParityAnd5000NodeScale() throws {
        func makeNode(id: String, parentId: String?, depth: Int) -> StrataPositionNode {
            StrataPositionNode(
                id: id,
                name: "Node \(id)",
                protocolName: "Pendle",
                chainName: "Base",
                depth: depth,
                isLookThroughOnly: depth > 0,
                ownedUnits: depth == 0 ? 100_000 : 0,
                markUnits: 100_000,
                exitGapBps: 25,
                symbol: .succeeded,
                composition: [],
                parentId: parentId
            )
        }

        func naiveVisibleNodes(nodes: [StrataPositionNode], expandedIds: Set<String>) -> [StrataPositionNode] {
            nodes.filter { node in
                guard let parentId = node.parentId else { return true }
                var cursor: String? = parentId
                while let pid = cursor {
                    if !expandedIds.contains(pid) { return false }
                    cursor = nodes.first(where: { $0.id == pid })?.parentId
                }
                return true
            }
        }

        // 1. Parity on tricky tree: out-of-order descendants, collapsed ancestor with expanded child, orphan parentId.
        let trickyNodes: [StrataPositionNode] = [
            makeNode(id: "g1", parentId: "c1", depth: 2),
            makeNode(id: "r1", parentId: nil, depth: 0),
            makeNode(id: "c1", parentId: "r1", depth: 1),
            makeNode(id: "r2", parentId: nil, depth: 0),
            makeNode(id: "c2", parentId: "r2", depth: 1),
            makeNode(id: "g2", parentId: "c2", depth: 2),
            makeNode(id: "orphan-hidden", parentId: "missing-collapsed", depth: 1),
            makeNode(id: "orphan-shown", parentId: "missing-expanded", depth: 1),
        ]
        let trickyExpanded: Set<String> = ["r1", "c1", "c2", "missing-expanded"]
        var trickySlice = StrataSlice(
            ownedTotalUnits: 200_000,
            lookThroughExposureUnits: 400_000,
            baseCurrency: "USDC",
            hasIncompleteLeaf: false,
            isPartialTotal: false,
            isFixtureData: true,
            nodes: trickyNodes,
            expandedIds: trickyExpanded,
            selectedNodeId: "g1",
            attribution: []
        )

        XCTAssertEqual(trickySlice.visibleNodes, naiveVisibleNodes(nodes: trickyNodes, expandedIds: trickyExpanded))
        XCTAssertEqual(trickySlice.selectedNode?.id, "g1")
        for node in trickyNodes {
            XCTAssertEqual(
                trickySlice.hasChildren(node.id),
                trickyNodes.contains(where: { $0.parentId == node.id })
            )
        }

        // Expanding `r2` reveals `c2` and `g2` in exact canonical order.
        trickySlice.expandedIds.insert("r2")
        XCTAssertEqual(trickySlice.visibleNodes, naiveVisibleNodes(nodes: trickyNodes, expandedIds: trickySlice.expandedIds))

        // Codable round-trip rebuilds `visibleNodes`, `parentIds`, and `selectedNode`.
        let encoded = try JSONEncoder().encode(trickySlice)
        let decoded = try JSONDecoder().decode(StrataSlice.self, from: encoded)
        XCTAssertEqual(decoded, trickySlice)
        XCTAssertEqual(decoded.visibleNodes, trickySlice.visibleNodes)
        XCTAssertEqual(decoded.parentIds, trickySlice.parentIds)
        XCTAssertEqual(decoded.selectedNode?.id, "g1")

        // 2. Defensive cycle guard: cyclic parent links never hang.
        let cyclicNodes = [
            makeNode(id: "cyc-a", parentId: "cyc-b", depth: 1),
            makeNode(id: "cyc-b", parentId: "cyc-a", depth: 1),
        ]
        let cyclicSlice = StrataSlice(
            ownedTotalUnits: 0,
            lookThroughExposureUnits: 0,
            baseCurrency: "USDC",
            hasIncompleteLeaf: false,
            isPartialTotal: false,
            isFixtureData: true,
            nodes: cyclicNodes,
            expandedIds: ["cyc-a", "cyc-b"],
            selectedNodeId: nil,
            attribution: []
        )
        XCTAssertTrue(cyclicSlice.visibleNodes.isEmpty)

        // 3. 5,000-node 4-layer hierarchy (1,250 roots x depth 4 = 5,000 nodes).
        var largeNodes: [StrataPositionNode] = []
        largeNodes.reserveCapacity(5_000)
        var largeExpanded: Set<String> = []
        for rootIdx in 0..<1_250 {
            let rId = "r-\(rootIdx)"
            let l1Id = "l1-\(rootIdx)"
            let l2Id = "l2-\(rootIdx)"
            let l3Id = "l3-\(rootIdx)"
            largeNodes.append(makeNode(id: rId, parentId: nil, depth: 0))
            largeNodes.append(makeNode(id: l1Id, parentId: rId, depth: 1))
            largeNodes.append(makeNode(id: l2Id, parentId: l1Id, depth: 2))
            largeNodes.append(makeNode(id: l3Id, parentId: l2Id, depth: 3))
            if rootIdx % 2 == 0 {
                largeExpanded.insert(rId)
                largeExpanded.insert(l1Id)
                largeExpanded.insert(l2Id)
            }
        }
        let largeSlice = StrataSlice(
            ownedTotalUnits: 0,
            lookThroughExposureUnits: 0,
            baseCurrency: "USDC",
            hasIncompleteLeaf: false,
            isPartialTotal: false,
            isFixtureData: true,
            nodes: largeNodes,
            expandedIds: largeExpanded,
            selectedNodeId: "l3-1248",
            attribution: []
        )
        // 625 expanded trees x 4 nodes + 625 collapsed roots x 1 node = 3,125 visible nodes.
        XCTAssertEqual(largeSlice.visibleNodes.count, 3_125)
        XCTAssertTrue(largeSlice.hasChildren("r-0"))
        XCTAssertTrue(largeSlice.hasChildren("l2-1249"))
        XCTAssertFalse(largeSlice.hasChildren("l3-1249"))
        XCTAssertEqual(largeSlice.selectedNode?.id, "l3-1248")
    }

    func testFleetSliceFilteredRowsMemoizationAndExactParity() throws {
        func naiveFilteredRows(rows: [FleetPositionRow], searchQuery: String, chainFilter: String) -> [FleetPositionRow] {
            rows.filter { row in
                let chainOk = chainFilter == "All" || row.chainName.caseInsensitiveCompare(chainFilter) == .orderedSame
                guard chainOk else { return false }
                let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if q.isEmpty { return true }
                return row.name.lowercased().contains(q)
                    || row.protocolName.lowercased().contains(q)
                    || row.chainName.lowercased().contains(q)
                    || row.statusLabel.lowercased().contains(q)
            }
        }

        let chains = ["Ethereum", "Base", "Optimism", "Arbitrum"]
        let protocols = ["Aave v3", "Aerodrome", "Morpho Blue", "Pendle v2", "Velodrome"]
        var rows: [FleetPositionRow] = []
        rows.reserveCapacity(5_000)
        for i in 0..<5_000 {
            let chain = chains[i % chains.count]
            let proto = protocols[i % protocols.count]
            let attention = (i % 50 == 0)
            rows.append(FleetPositionRow(
                id: "row-\(i)",
                name: "\(proto) Pool #\(i)",
                protocolName: proto,
                chainName: chain,
                holderShort: "0x1111…0001",
                markUnits: Int64(100_000 + i),
                realizableUnits: Int64(99_500 + i),
                delta24hUnits: Int64(i % 200),
                exitGapBps: Int64((i % 90) + 5),
                healthFactorBps: i % 3 == 0 ? 16_200 : 0,
                statusSymbol: attention ? .caution : .succeeded,
                statusLabel: i % 3 == 0 ? "HF 1.62" : "Verified",
                needsAttention: attention,
                attentionReason: attention ? "Review threshold" : nil
            ))
        }

        var fleet = FleetSlice(
            totalMarkUnits: 0,
            totalRealizableUnits: 0,
            inTransitUnits: 0,
            awaitingWave1Units: 0,
            totalDelta24hUnits: 0,
            fleetGapBps: 0,
            minHealthFactorBps: 16_200,
            baseCurrency: "USDC",
            searchQuery: "",
            chainFilter: "All",
            rows: rows,
            selectedRowId: nil,
            silencedRowIds: [],
            silencedRowExpiries: [:],
            isPartialTotal: false,
            isFixtureData: true,
            lastObservedAtUnixMs: nil
        )

        XCTAssertEqual(fleet.filteredRows.count, 5_000)
        XCTAssertEqual(fleet.distinctChainCount, 4)
        XCTAssertEqual(fleet.needsYouRows.count, 100)

        let cases: [(query: String, chain: String)] = [
            ("  AaVe  ", "All"),
            ("slipstream", "Base"),
            ("aero", "base"),
            ("HF 1.62", "Arbitrum"),
            ("Pool #4999", "All"),
            ("   ", "Optimism"),
        ]
        for testCase in cases {
            fleet.searchQuery = testCase.query
            fleet.chainFilter = testCase.chain
            XCTAssertEqual(
                fleet.filteredRows,
                naiveFilteredRows(rows: rows, searchQuery: testCase.query, chainFilter: testCase.chain),
                "Parity mismatch for query=\(testCase.query) chain=\(testCase.chain)"
            )
        }

        fleet.silencedRowIds.insert("row-0")
        XCTAssertEqual(fleet.needsYouRows.count, 99)

        let encoded = try JSONEncoder().encode(fleet)
        let decoded = try JSONDecoder().decode(FleetSlice.self, from: encoded)
        XCTAssertEqual(decoded.filteredRows, fleet.filteredRows)
        XCTAssertEqual(decoded.needsYouRows, fleet.needsYouRows)
        XCTAssertEqual(decoded.distinctChainCount, 4)
    }

    func testRailMapCanvasResolveVisibleGraphParityAnd200Node400EdgeScale() {
        let chains = ["Ethereum L1", "Base L2"]
        var nodes: [RailMapNode] = []
        nodes.reserveCapacity(200)
        for i in 0..<200 {
            let chain = chains[i % 2]
            nodes.append(RailMapNode(
                id: "n-\(i)",
                title: "Step \(i)",
                protocolName: i % 10 == 0 ? "Across v3" : "Aave v3",
                chainId: i % 2 == 0 ? 1 : 8453,
                chainName: chain,
                laneIndex: i % 2,
                columnIndex: i / 2,
                symbol: .succeeded,
                bundleId: i % 4 == 0 ? "B-\(i / 4)" : nil,
                isAsyncBoundary: i % 10 == 0,
                amountSummary: "10,000 USDC",
                gasEstimate: "120k gas",
                selectorHex: "0x69328dec",
                targetContractShort: "0x8787…4134",
                loweredCalldataPreview: "0x69328dec",
                focusLine: i + 1
            ))
        }
        var edges: [RailMapEdge] = []
        edges.reserveCapacity(400)
        for i in 0..<200 {
            edges.append(RailMapEdge(
                id: "e-next-\(i)",
                fromNodeId: "n-\(i)",
                toNodeId: "n-\((i + 1) % 200)",
                assetLabel: "USDC",
                isAsync: (i % 2) != ((i + 1) % 2)
            ))
            edges.append(RailMapEdge(
                id: "e-skip-\(i)",
                fromNodeId: "n-\(i)",
                toNodeId: "n-\((i + 2) % 200)",
                assetLabel: "USDC",
                isAsync: false
            ))
        }

        for filter in ["All", "Base L2", "Ethereum L1"] {
            let slice = RailMapSlice(
                layoutHash: "blake3:test200",
                orderingMode: "ParallelPreAsync",
                lanes: chains,
                nodes: nodes,
                edges: edges,
                bundles: [],
                selectedNodeId: "n-0",
                chainFilter: filter,
                isFixtureData: true
            )
            let graph = RailMapCanvasView.resolveVisibleGraph(for: slice)

            let expectedVisible = filter == "All"
                ? nodes
                : nodes.filter { $0.chainName.caseInsensitiveCompare(filter) == .orderedSame }
            let expectedIds = Set(expectedVisible.map(\.id))
            let expectedEdges = edges.compactMap { edge -> RailMapResolvedEdge? in
                guard expectedIds.contains(edge.fromNodeId),
                      expectedIds.contains(edge.toNodeId),
                      let from = expectedVisible.first(where: { $0.id == edge.fromNodeId }),
                      let to = expectedVisible.first(where: { $0.id == edge.toNodeId }) else {
                    return nil
                }
                return RailMapResolvedEdge(edge: edge, fromNode: from, toNode: to)
            }

            XCTAssertEqual(graph.visibleNodes, expectedVisible)
            XCTAssertEqual(graph.resolvedEdges, expectedEdges)
            XCTAssertEqual(graph.nodesById.count, expectedVisible.count)
            XCTAssertEqual(graph.maxColumnIndex, 99)
        }
    }

    func testHistorySlicePinnedPointO1LookupAndCodableParity() throws {
        var points: [HistoryPoint] = []
        points.reserveCapacity(2_000)
        for i in 0..<2_000 {
            let idx64 = Int64(i)
            let unixMs: UInt64 = 1_795_000_000_000 + UInt64(i) * 86_400_000
            let markUnits: Int64? = 10_000_000 + idx64 * 1_000
            let realizableUnits: Int64? = 9_950_000 + idx64 * 1_000
            let exitGapBps: Int64? = 50
            let blockPins: [String: String] = ["BASE": "#\(i)"]
            points.append(HistoryPoint(
                id: "pt-\(i)",
                timestampLabel: "Day \(i)",
                unixMs: unixMs,
                markUnits: markUnits,
                realizableUnits: realizableUnits,
                exitGapBps: exitGapBps,
                blockPins: blockPins,
                isIncomplete: false
            ))
        }
        var slice = HistorySlice(
            queryAddress: "0x1111000000000000000000000000000000000001",
            completedAddress: "0x1111000000000000000000000000000000000001",
            queryStatus: .loaded,
            addressValidationError: nil,
            isFixtureData: true,
            windowLabel: "90d",
            backfillCompleted: 2_000,
            backfillTotal: 2_000,
            backfillEtaLabel: "Complete",
            points: points,
            pinnedPointId: "pt-1234",
            showReconcileTab: false,
            twrIndexBps: 10_200
        )

        XCTAssertEqual(slice.pinnedPoint?.id, "pt-1234")
        XCTAssertEqual(slice.resolvedPinnedPointId, "pt-1234")

        slice.pinnedPointId = "non-existent"
        XCTAssertEqual(slice.pinnedPoint?.id, "pt-1999")
        XCTAssertEqual(slice.resolvedPinnedPointId, "pt-1999")

        slice.pinnedPointId = nil
        XCTAssertEqual(slice.pinnedPoint?.id, "pt-1999")

        let encoded = try JSONEncoder().encode(slice)
        var decoded = try JSONDecoder().decode(HistorySlice.self, from: encoded)
        decoded.pinnedPointId = "pt-42"
        XCTAssertEqual(decoded.pinnedPoint?.id, "pt-42")

        decoded.points = []
        XCTAssertNil(decoded.pinnedPoint)
        XCTAssertNil(decoded.resolvedPinnedPointId)
    }

    func testPortfolioFailureCancelsPendingSagasAndReleasesRequest() async {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [MockStreamingSseURLProtocol.self]
        let executor = HpmApiEffectExecutor(configuration: configuration)
        let started = AsyncStream<Void>.makeStream()
        let stalled = AsyncStream<Void>.makeStream()
        let cancelled = expectation(description: "The failed refresh stops the pending sagas request")
        let finished = expectation(description: "The tracked refresh completes")

        MockStreamingSseURLProtocol.scriptBox.withLock { factory in
            factory = { request in
                switch request.url?.path {
                case "/v1/sagas":
                    return [.perform {
                        started.continuation.finish()
                        for await _ in stalled.stream {}
                        if Task.isCancelled { cancelled.fulfill() }
                    }]
                case "/v1/positions":
                    // Deliver the error only once the parallel sagas request is in flight.
                    return [
                        .perform { for await _ in started.stream {} },
                        .respond(statusCode: 503, headers: [:]),
                        .send("unavailable"),
                        .finish,
                    ]
                default:
                    return [.respond(statusCode: 404, headers: [:]), .finish]
                }
            }
        }
        defer {
            MockStreamingSseURLProtocol.scriptBox.withLock { $0 = nil }
            started.continuation.finish()
            stalled.continuation.finish()
        }

        let request = await executor.startRequest(requestSeq: 1) {
            let result = await executor.refreshPortfolioSnapshot(
                apiBaseUrl: "https://example.invalid", sessionToken: nil, ownerAddress: nil
            )
            guard case let .failure(error) = result else { return XCTFail("Expected a failed refresh") }
            XCTAssertEqual(error, .httpStatus(503, "unavailable"))
        }
        defer { request.cancel() }
        Task {
            await request.value
            finished.fulfill()
        }
        await fulfillment(of: [cancelled, finished], timeout: 5)
        let remaining = await executor.trackedRequestCount
        XCTAssertEqual(remaining, 0)
    }

    @MainActor
    func testApiExecutorFinishesOnlyItsOwnStoreRequest() async {
        let executor = HpmApiEffectExecutor(configuration: .ephemeral)
        let original = await executor.startRequest(requestSeq: 1) {
            try? await Task.sleep(for: .seconds(30))
        }
        let replacement = await executor.startRequest(requestSeq: 1) {
            try? await Task.sleep(for: .seconds(30))
        }
        defer { replacement.cancel() }
        await original.value
        XCTAssertTrue(original.isCancelled)
        let completed = await executor.startRequest(requestSeq: 2) {}
        await completed.value
        let remaining = await executor.trackedRequestCount
        XCTAssertEqual(remaining, 1)
        XCTAssertFalse(replacement.isCancelled)
        await executor.cancelRequest(requestSeq: 1)
        XCTAssertTrue(replacement.isCancelled)
        await replacement.value
        let finalCount = await executor.trackedRequestCount
        XCTAssertEqual(finalCount, 0)
    }

    @MainActor
    func testApiExecutorReleasesCompletedRequestsAndKeepsReplacementsCancellable() async throws {
        let executor = HpmApiEffectExecutor(configuration: .ephemeral)
        func pending() -> Task<Void, Never> {
            Task { _ = try? await Task.sleep(for: .seconds(30)) }
        }
        let original = pending()
        let replacement = pending()
        defer {
            original.cancel()
            replacement.cancel()
        }
        await executor.registerTask(original, requestSeq: 1)
        await executor.registerTask(replacement, requestSeq: 1)
        await original.value
        XCTAssertTrue(original.isCancelled)

        // Exercise the race where the effect finishes before its registration.
        for seq in UInt64(2)...33 {
            let completed = Task {}
            await completed.value
            await executor.registerTask(completed, requestSeq: seq)
        }
        let deadline = ContinuousClock.now.advanced(by: .seconds(2))
        while await executor.trackedRequestCount > 1, ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(1))
        }
        let remaining = await executor.trackedRequestCount
        XCTAssertEqual(remaining, 1)
        XCTAssertFalse(replacement.isCancelled)
        await executor.cancelRequest(requestSeq: 1)
        XCTAssertTrue(replacement.isCancelled, "Finishing the old request must not unregister its replacement")
        let afterCancellation = await executor.trackedRequestCount
        XCTAssertEqual(afterCancellation, 0)
    }

    func testApiExecutorTransportProfileSseParserBackoffAndLiveMockReconnect() async throws {
        // 1. Verify dedicated SSE session (unbounded resource lifetime + 20s idle request watchdog + no cache) vs REST session (URLCache + 120s).
        let defaultExecutor = HpmApiEffectExecutor()
        let profile = defaultExecutor.transportProfile
        XCTAssertTrue(profile.sseTimeoutForResource.isInfinite, "SSE resource timeout must be unbounded (.infinity)")
        XCTAssertEqual(
            profile.sseTimeoutForRequest,
            HpmApiEffectExecutor.defaultSseIdleTimeoutSeconds,
            "SSE request timeout must enforce the 20s per-read idle watchdog"
        )
        XCTAssertEqual(profile.sseCachePolicyRawValue, URLRequest.CachePolicy.reloadIgnoringLocalCacheData.rawValue)
        XCTAssertTrue(profile.restHasUrlCache, "REST session must enable URLCache for ETag / 304")
        XCTAssertEqual(profile.restCachePolicyRawValue, URLRequest.CachePolicy.useProtocolCachePolicy.rawValue)
        XCTAssertEqual(profile.restTimeoutForResource, 120)
        XCTAssertEqual(profile.analyzeRequestTimeout, 120)

        // 2. Verify SSE line parser (`id:`, `event:`, `data:`, `retry:`, comments, NUL id guard).
        var parser = HpmSseLineParser()
        XCTAssertNil(parser.ingest(line: ": heartbeat"))
        XCTAssertNil(parser.ingest(line: "retry: 2500"))
        XCTAssertEqual(parser.serverRetryMs, 2_500)
        XCTAssertNil(parser.ingest(line: "id: 42"))
        XCTAssertNil(parser.ingest(line: "event: portfolio_updated"))
        let emitted1 = parser.ingest(line: "data: {\"seq\":42}")
        XCTAssertEqual(emitted1?.event, "portfolio_updated")
        XCTAssertEqual(emitted1?.data, "{\"seq\":42}")
        XCTAssertEqual(parser.lastEventId, "42")
        XCTAssertNil(parser.ingest(line: "id: bad\0value"))
        XCTAssertEqual(parser.lastEventId, "42")
        let emitted2 = parser.ingest(line: "data: {\"seq\":43}")
        XCTAssertEqual(emitted2?.event, "message")

        // 3. Verify exponential reconnect backoff with 30s cap.
        XCTAssertEqual(HpmApiEffectExecutor.sseReconnectDelayMs(attempt: 0), 1_000)
        XCTAssertEqual(HpmApiEffectExecutor.sseReconnectDelayMs(attempt: 1), 2_000)
        XCTAssertEqual(HpmApiEffectExecutor.sseReconnectDelayMs(attempt: 2), 4_000)
        XCTAssertEqual(HpmApiEffectExecutor.sseReconnectDelayMs(attempt: 3), 8_000)
        XCTAssertEqual(HpmApiEffectExecutor.sseReconnectDelayMs(attempt: 4), 16_000)
        XCTAssertEqual(HpmApiEffectExecutor.sseReconnectDelayMs(attempt: 5), 30_000)
        XCTAssertEqual(HpmApiEffectExecutor.sseReconnectDelayMs(attempt: 12), 30_000)
        XCTAssertEqual(HpmApiEffectExecutor.sseReconnectDelayMs(attempt: 1, serverRetryMs: 2_500), 5_000)

        // 4. End-to-end mock URLProtocol test: SSE reconnect + Last-Event-ID + parallel portfolio + analyze 120s timeout.
        let mockCfg = URLSessionConfiguration.ephemeral
        mockCfg.protocolClasses = [MockHpmURLProtocol.self]
        let mockExecutor = HpmApiEffectExecutor(configuration: mockCfg)
        defer {
            MockHpmURLProtocol.handlerBox.withLock { $0 = nil }
        }

        let sseLastEventHeaders = LockedBox<[String?]>([])
        let receivedEvents = LockedBox<[(String, String)]>([])
        let sseAttempts = LockedBox<Int>(0)
        let analyzeTimeouts = LockedBox<[TimeInterval]>([])
        let seenPortfolioPaths = LockedBox<Set<String>>([])

        MockHpmURLProtocol.handlerBox.withLock { handler in
            handler = { request in
                guard let url = request.url else { throw URLError(.badURL) }
                switch url.path {
                case "/v1/events":
                    let attempt = sseAttempts.withLock { count -> Int in
                        count += 1
                        return count
                    }
                    sseLastEventHeaders.withLock { $0.append(request.value(forHTTPHeaderField: "Last-Event-ID")) }
                    let body: String
                    if attempt == 1 {
                        body = "id: 42\nevent: portfolio_updated\ndata: {\"seq\":42}\n\n"
                    } else if attempt == 2 {
                        body = "id: 43\nevent: saga_updated\ndata: {\"seq\":43}\n\n"
                    } else {
                        guard let resp = HTTPURLResponse(url: url, statusCode: 403, httpVersion: "HTTP/1.1", headerFields: nil) else {
                            throw URLError(.badServerResponse)
                        }
                        return (resp, Data())
                    }
                    guard let resp = HTTPURLResponse(
                        url: url,
                        statusCode: 200,
                        httpVersion: "HTTP/1.1",
                        headerFields: ["Content-Type": "text/event-stream"]
                    ) else {
                        throw URLError(.badServerResponse)
                    }
                    return (resp, Data(body.utf8))

                case "/v1/positions":
                    seenPortfolioPaths.withLock { _ = $0.insert(url.path) }
                    let json = """
                    {"observed_unix_ms":1795789800000,"owner":"0x1111000000000000000000000000000000000001","block_refs":[{"chain":"base","number":54218400,"hash":"0x7c4e00000000000000000000000000000000b4f2"}],"positions":[]}
                    """
                    guard let resp = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"]) else {
                        throw URLError(.badServerResponse)
                    }
                    return (resp, Data(json.utf8))

                case "/v1/sagas":
                    seenPortfolioPaths.withLock { _ = $0.insert(url.path) }
                    let json = """
                    {"sagas":[{"saga_id":"0x9f3a8c00","src_chain":"eth","dst_chain":"base","protocol":"Across v3","state":"dest_fill_observed","dst_block_number":54218398,"dst_block_hash":"0x5c11000000000000000000000000000000009a02"}]}
                    """
                    guard let resp = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"]) else {
                        throw URLError(.badServerResponse)
                    }
                    return (resp, Data(json.utf8))

                case "/v1/analyze":
                    analyzeTimeouts.withLock { $0.append(request.timeoutInterval) }
                    let json = """
                    {"address":"0x1111000000000000000000000000000000000001","lot_accounting_warnings":[],"export":{"summary":{"cumulative_twr_bps":10120},"series":[{"timestamp_unix_secs":1795789800,"onchain_mark_base_raw":"50000000000","swap_realizable_base_raw":"49810000000","inefficiency_gap_bps":38,"completeness":"complete","chain":"base","block_number":54218400,"block_hash":"0x7c4e00000000000000000000000000000000b4f2"}]}}
                    """
                    guard let resp = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"]) else {
                        throw URLError(.badServerResponse)
                    }
                    return (resp, Data(json.utf8))

                default:
                    throw URLError(.unsupportedURL)
                }
            }
        }

        // Start SSE stream; attempt 1 yields id=42 then EOF -> reconnects with Last-Event-ID: 42 -> attempt 2 yields id=43.
        await mockExecutor.startSseStream(
            apiBaseUrl: "http://127.0.0.1:8787",
            sessionToken: "tok_test",
            lastEventId: nil,
            initialBackoffMs: 15
        ) { eventName, dataStr in
            receivedEvents.withLock { $0.append((eventName, dataStr)) }
        }

        for _ in 0..<100 {
            if receivedEvents.withLock({ $0.count }) >= 2 {
                break
            }
            try await Task.sleep(for: .milliseconds(20))
        }
        let trackedIdBeforeCancel = await mockExecutor.currentLastSseEventId()
        await mockExecutor.cancelAll()
        let trackedIdAfterCancel = await mockExecutor.currentLastSseEventId()

        let headers = sseLastEventHeaders.withLock { $0 }
        let events = receivedEvents.withLock { $0 }
        XCTAssertGreaterThanOrEqual(headers.count, 2)
        XCTAssertNil(headers[0])
        XCTAssertEqual(headers[1], "42", "SSE reconnect MUST forward Last-Event-ID from prior stream")
        XCTAssertEqual(events.count, 2)
        XCTAssertEqual(events[0].0, "portfolio_updated")
        XCTAssertEqual(events[1].0, "saga_updated")
        XCTAssertEqual(trackedIdBeforeCancel, "43")
        XCTAssertNil(trackedIdAfterCancel, "cancelAll() must clear saved SSE cursor")

        // Parallel refreshPortfolioSnapshot hits both /v1/positions and /v1/sagas.
        let portfolioRes = await mockExecutor.refreshPortfolioSnapshot(
            apiBaseUrl: "http://127.0.0.1:8787",
            sessionToken: nil,
            ownerAddress: "0x1111000000000000000000000000000000000001"
        )
        switch portfolioRes {
        case let .success(portfolio):
            XCTAssertEqual(portfolio.pinnedBlock, 54_218_400)
            XCTAssertEqual(portfolio.sagas.count, 1)
            XCTAssertEqual(portfolio.sagas.first?.id, "9f3a8c00")
        case let .failure(err):
            XCTFail("Unexpected portfolio failure: \(err)")
        }
        XCTAssertEqual(seenPortfolioPaths.withLock { $0 }, ["/v1/positions", "/v1/sagas"])

        // fetchHistoryAnalytics applies 120s timeout and formats UTC month-day via cached formatter.
        let histRes = await mockExecutor.fetchHistoryAnalytics(
            apiBaseUrl: "http://127.0.0.1:8787",
            sessionToken: nil,
            address: "0x1111000000000000000000000000000000000001",
            windowLabel: "7d"
        )
        switch histRes {
        case let .success(hist):
            XCTAssertEqual(hist.points.count, 1)
            XCTAssertEqual(hist.points.first?.timestampLabel, "Nov 27")
            XCTAssertEqual(hist.twrIndexBps, 10_120)
        case let .failure(err):
            XCTFail("Unexpected history failure: \(err)")
        }
        XCTAssertEqual(analyzeTimeouts.withLock { $0 }, [120])
    }

    @MainActor
    func testUnchangedBalanceBackendRefreshAdvancesFreshnessWhileIdleTicksStayZero() async {
        // Use simulatedLiveArmedForTests (operatingMode == .live) with in-memory journal so zero sockets spawn.
        let store = HpmCoreStore(
            config: TestHarnessConfig(frozenClockMs: nil, fixtureMode: false, simulatedLiveArmedForTests: true),
            journalStore: HpmSigningJournalStore(inMemoryOnly: true)
        )
        let deliveredStaleAfterMs = LockedBox<[UInt64]>([])
        store.onAmbientSync = { snapshot in
            let observed = snapshot.fleet.lastObservedAtUnixMs ?? 0
            let staleAfter = observed > 0 ? (observed &+ 900_000) : 0
            deliveredStaleAfterMs.withLock { $0.append(staleAfter) }
        }

        let t0: UInt64 = store.clockUnixMs &+ 120_000
        let row = FleetPositionRow(
            id: "pos-freshness-1",
            name: "WETH / USDC",
            protocolName: "Aerodrome",
            chainName: "Base",
            holderShort: "0x1111…0001",
            markUnits: 10_000_000,
            realizableUnits: 9_980_000,
            delta24hUnits: 12_000,
            exitGapBps: 20,
            healthFactorBps: 0,
            statusSymbol: .succeeded,
            statusLabel: "Verified",
            needsAttention: false,
            attentionReason: nil
        )
        let node = StrataPositionNode(
            id: "pos-freshness-1",
            name: "WETH / USDC",
            protocolName: "Aerodrome",
            chainName: "Base",
            depth: 0,
            isLookThroughOnly: false,
            ownedUnits: 9_980_000,
            markUnits: 10_000_000,
            exitGapBps: 20,
            symbol: .succeeded,
            composition: [],
            parentId: nil
        )

        func makePortfolio(observedMs: UInt64) -> HpmRemotePortfolioResultCodable {
            HpmRemotePortfolioResultCodable(from: HpmRemotePortfolioResult(
                observedUnixMs: observedMs,
                pinnedChainLabel: "Base",
                pinnedBlock: 54_218_400,
                pinnedBlockHashShort: "0x7c4e…b4f2",
                rows: [row],
                strataNodes: [node],
                sagas: []
            ))
        }

        // 1. Initial backend observation at t0 commits staleAfter = t0 + 900_000.
        _ = await store.send(.applyPortfolioResult(makePortfolio(observedMs: t0)))
        let countAfterInitial = deliveredStaleAfterMs.withLock { $0.count }
        XCTAssertEqual(countAfterInitial, 1)
        XCTAssertEqual(deliveredStaleAfterMs.withLock { $0.last }, t0 + 900_000)

        // Expire fixture cert first so subsequent 60 idle ticks don't transition activeGlowWinner mid-loop.
        _ = await store.send(.tick(nowUnixMs: t0))
        let countBeforeIdleTicks = deliveredStaleAfterMs.withLock { $0.count }

        // 2. 60 idle 1 Hz ticks produce 0 additional ambient syncs and never mutate lastObservedAtUnixMs.
        let shellRevBeforeTicks = store.sliceRevs.shellRev
        for step in 1...60 {
            _ = await store.send(.tick(nowUnixMs: t0 + UInt64(step) * 1_000))
        }
        XCTAssertEqual(store.sliceRevs.shellRev, shellRevBeforeTicks)
        XCTAssertEqual(store.fleet.lastObservedAtUnixMs, t0)
        XCTAssertEqual(deliveredStaleAfterMs.withLock { $0.count }, countBeforeIdleTicks)

        // 3. Rapid unchanged-balance refresh 10s later (< 60s threshold) is coalesced.
        _ = await store.send(.applyPortfolioResult(makePortfolio(observedMs: t0 + 10_000)))
        XCTAssertEqual(deliveredStaleAfterMs.withLock { $0.count }, countBeforeIdleTicks)

        // 4. Genuine unchanged-balance refresh 120s later (>= 60s threshold) advances staleAfterUnixMs!
        _ = await store.send(.applyPortfolioResult(makePortfolio(observedMs: t0 + 120_000)))
        XCTAssertEqual(deliveredStaleAfterMs.withLock { $0.count }, countBeforeIdleTicks + 1)
        XCTAssertEqual(deliveredStaleAfterMs.withLock { $0.last }, t0 + 120_000 + 900_000)
    }

    func testWatchRelayStateMachineActivationRetryAndPostSuccessCommit() {
        var relay = HpmWatchRelayStateMachine<String, String>(minFreshnessAdvanceMs: 60_000)
        let t0: UInt64 = 1_795_789_800_000

        let criticalV1 = HpmPendingWatchDelivery(
            snapshot: "snap-v1",
            digest: "digest-v1",
            isAvailable: true,
            staleAfterUnixMs: t0 + 900_000,
            urgent: true,
            criticalSeverity: 3,
            criticalAlertIds: ["evt-1"]
        )

        // 1. Snapshot arriving while WCSession is activating must queue as pending without poisoning dedup.
        if case .deferredPendingActivation = relay.enqueue(criticalV1, sessionActivated: false) {
            // expected
        } else {
            XCTFail("Expected .deferredPendingActivation before WCSession activates")
        }
        XCTAssertNil(relay.freshnessGate.lastCommittedDigest)
        XCTAssertEqual(relay.pendingDelivery?.snapshot, "snap-v1")

        // 2. Activation completes -> flushes pending snapshot with complication escalation.
        if case let .transmit(delivery, useComplication) = relay.flushPendingOnActivation() {
            XCTAssertEqual(delivery.snapshot, "snap-v1")
            XCTAssertTrue(useComplication)

            // 3. Simulated updateApplicationContext throw -> failure retains pending & does NOT commit digest.
            relay.recordDeliveryFailure(delivery)
            XCTAssertNil(relay.freshnessGate.lastCommittedDigest)
            XCTAssertEqual(relay.pendingDelivery?.snapshot, "snap-v1")
        } else {
            XCTFail("Expected .transmit when flushing pending delivery on activation")
        }

        // 4. Retry identical snapshot after activation -> MUST NOT be suppressed, then commits on success.
        if case let .transmit(delivery, useComplication) = relay.enqueue(criticalV1, sessionActivated: true) {
            XCTAssertEqual(delivery.snapshot, "snap-v1")
            XCTAssertTrue(useComplication)
            relay.recordDeliverySuccess(delivery)
        } else {
            XCTFail("Expected retry .transmit after previous submission failure")
        }
        XCTAssertEqual(relay.freshnessGate.lastCommittedDigest, "digest-v1")
        XCTAssertEqual(relay.freshnessGate.lastCommittedStaleAfterUnixMs, t0 + 900_000)
        XCTAssertNil(relay.pendingDelivery)

        // 5. Duplicate within 60s window is skipped.
        let duplicateSoon = HpmPendingWatchDelivery(
            snapshot: "snap-v1-soon",
            digest: "digest-v1",
            isAvailable: true,
            staleAfterUnixMs: t0 + 915_000,
            urgent: true,
            criticalSeverity: 3,
            criticalAlertIds: ["evt-1"]
        )
        if case .skipDuplicate = relay.enqueue(duplicateSoon, sessionActivated: true) {
            // expected
        } else {
            XCTFail("Expected .skipDuplicate within freshness window")
        }

        // 6. Unchanged-content freshness refresh after 120s transmits via applicationContext (NO complication burn!).
        let freshnessRefresh = HpmPendingWatchDelivery(
            snapshot: "snap-v1-fresh",
            digest: "digest-v1",
            isAvailable: true,
            staleAfterUnixMs: t0 + 120_000 + 900_000,
            urgent: true,
            criticalSeverity: 3,
            criticalAlertIds: ["evt-1"]
        )
        if case let .transmit(delivery, useComplication) = relay.enqueue(freshnessRefresh, sessionActivated: true) {
            XCTAssertEqual(delivery.snapshot, "snap-v1-fresh")
            XCTAssertFalse(useComplication, "Freshness-only refresh must NOT burn watchOS complication budget")
            relay.recordDeliverySuccess(delivery)
        } else {
            XCTFail("Expected freshness-refresh .transmit after >= 60s")
        }
        XCTAssertEqual(relay.freshnessGate.lastCommittedStaleAfterUnixMs, t0 + 120_000 + 900_000)

        // 7. New critical alert ID escalates and authorizes complication transfer again.
        let newCritical = HpmPendingWatchDelivery(
            snapshot: "snap-v2",
            digest: "digest-v2",
            isAvailable: true,
            staleAfterUnixMs: t0 + 125_000 + 900_000,
            urgent: true,
            criticalSeverity: 3,
            criticalAlertIds: ["evt-1", "evt-2"]
        )
        if case let .transmit(delivery, useComplication) = relay.enqueue(newCritical, sessionActivated: true) {
            XCTAssertTrue(useComplication)
            relay.recordDeliverySuccess(delivery)
        } else {
            XCTFail("Expected complication .transmit on new critical alert escalation")
        }

        // 8. If a subsequent transient snapshot fails and state reverts to the already-committed
        //    snapshot, stale pendingDelivery is cleared rather than delivered later.
        let transientFail = HpmPendingWatchDelivery(
            snapshot: "snap-v3-transient",
            digest: "digest-v3",
            isAvailable: true,
            staleAfterUnixMs: t0 + 130_000 + 900_000,
            urgent: false,
            criticalSeverity: 0,
            criticalAlertIds: []
        )
        if case let .transmit(delivery, _) = relay.enqueue(transientFail, sessionActivated: true) {
            relay.recordDeliveryFailure(delivery)
            XCTAssertEqual(relay.pendingDelivery?.snapshot, "snap-v3-transient")
        } else {
            XCTFail("Expected .transmit for snap-v3-transient")
        }
        if case .skipDuplicate = relay.enqueue(newCritical, sessionActivated: true) {
            XCTAssertNil(relay.pendingDelivery, "Reverting to committed state must clear obsolete failed pending delivery")
        } else {
            XCTFail("Expected .skipDuplicate when state reverts to last committed snapshot")
        }
    }

    func testSseCursorResetsAcrossCancelAllAndBackendSwitch() async throws {
        let mockCfg = URLSessionConfiguration.ephemeral
        mockCfg.protocolClasses = [MockHpmURLProtocol.self]
        let executor = HpmApiEffectExecutor(configuration: mockCfg)
        defer {
            MockHpmURLProtocol.handlerBox.withLock { $0 = nil }
        }

        let headersByHost = LockedBox<[String: [String?]]>([:])
        let attemptsByHost = LockedBox<[String: Int]>([:])
        let receivedIds = LockedBox<[String]>([])

        MockHpmURLProtocol.handlerBox.withLock { handler in
            handler = { request in
                guard let url = request.url, let port = url.port else { throw URLError(.badURL) }
                let key = "\(url.host ?? ""):\(port)"
                let attempt = attemptsByHost.withLock { map -> Int in
                    let next = (map[key] ?? 0) + 1
                    map[key] = next
                    return next
                }
                headersByHost.withLock { map in
                    var list = map[key] ?? []
                    list.append(request.value(forHTTPHeaderField: "Last-Event-ID"))
                    map[key] = list
                }

                let body: String
                switch (port, attempt) {
                case (8787, 1):
                    body = "id: 900\nevent: portfolio_updated\ndata: {\"node\":\"A1\"}\n\n"
                case (8787, 2):
                    body = "id: 901\nevent: portfolio_updated\ndata: {\"node\":\"A2\"}\n\n"
                case (9797, 1):
                    body = "id: 1\nevent: portfolio_updated\ndata: {\"node\":\"B1\"}\n\n"
                case (9797, 2):
                    body = "id: 2\nevent: portfolio_updated\ndata: {\"node\":\"B2\"}\n\n"
                case (9898, 1):
                    body = "id: 10\nevent: portfolio_updated\ndata: {\"node\":\"C1\"}\n\n"
                default:
                    guard let stopResp = HTTPURLResponse(url: url, statusCode: 403, httpVersion: "HTTP/1.1", headerFields: nil) else {
                        throw URLError(.badServerResponse)
                    }
                    return (stopResp, Data())
                }

                guard let resp = HTTPURLResponse(
                    url: url,
                    statusCode: 200,
                    httpVersion: "HTTP/1.1",
                    headerFields: ["Content-Type": "text/event-stream"]
                ) else {
                    throw URLError(.badServerResponse)
                }
                return (resp, Data(body.utf8))
            }
        }

        // 1. Node A receives id=900, reconnects with Last-Event-ID=900, receives id=901.
        await executor.startSseStream(
            apiBaseUrl: "http://127.0.0.1:8787",
            sessionToken: "tokA",
            lastEventId: nil,
            initialBackoffMs: 15
        ) { _, data in
            receivedIds.withLock { $0.append(data) }
        }
        for _ in 0..<100 {
            if receivedIds.withLock({ $0.count }) >= 2 { break }
            try await Task.sleep(for: .milliseconds(15))
        }
        let cursorOnA = await executor.currentLastSseEventId()
        XCTAssertEqual(cursorOnA, "901")

        // 2. cancelAll() resets cursor before connecting to Node B (which has lower sequence numbers 1, 2).
        await executor.cancelAll()
        let cursorAfterCancel = await executor.currentLastSseEventId()
        XCTAssertNil(cursorAfterCancel)

        await executor.startSseStream(
            apiBaseUrl: "http://127.0.0.1:9797",
            sessionToken: "tokB",
            lastEventId: nil,
            initialBackoffMs: 15
        ) { _, data in
            receivedIds.withLock { $0.append(data) }
        }
        for _ in 0..<100 {
            if receivedIds.withLock({ $0.count }) >= 4 { break }
            try await Task.sleep(for: .milliseconds(15))
        }
        let cursorOnB = await executor.currentLastSseEventId()
        XCTAssertEqual(cursorOnB, "2")

        // 3. Direct switch from Node B -> Node C WITHOUT cancelAll() also resets foreign cursor.
        await executor.startSseStream(
            apiBaseUrl: "http://127.0.0.1:9898",
            sessionToken: nil,
            lastEventId: nil,
            initialBackoffMs: 15
        ) { _, data in
            receivedIds.withLock { $0.append(data) }
        }
        for _ in 0..<100 {
            if receivedIds.withLock({ $0.count }) >= 5 { break }
            try await Task.sleep(for: .milliseconds(15))
        }
        await executor.cancelAll()

        let map = headersByHost.withLock { $0 }
        let hostAHeaders: [String] = (map["127.0.0.1:8787"] ?? []).prefix(2).map { $0 ?? "<nil>" }
        let hostBHeaders: [String] = (map["127.0.0.1:9797"] ?? []).prefix(2).map { $0 ?? "<nil>" }
        let hostCHeaders: [String] = (map["127.0.0.1:9898"] ?? []).prefix(1).map { $0 ?? "<nil>" }
        XCTAssertEqual(hostAHeaders, ["<nil>", "900"])
        XCTAssertEqual(hostBHeaders, ["<nil>", "1"])
        XCTAssertEqual(
            hostCHeaders,
            ["<nil>"],
            "Node C must NOT inherit Node B's cursor"
        )
    }

    func testSseIdleWatchdogSurvivesKeepalivesPastDoubleTimeoutAndReconnectsOnStall() async throws {
        let keepaliveCfg = URLSessionConfiguration.ephemeral
        keepaliveCfg.protocolClasses = [MockStreamingSseURLProtocol.self]
        let keepaliveExecutor = HpmApiEffectExecutor(configuration: keepaliveCfg)

        let stallCfg = URLSessionConfiguration.ephemeral
        stallCfg.protocolClasses = [MockStreamingSseURLProtocol.self]
        let stallExecutor = HpmApiEffectExecutor(configuration: stallCfg)

        defer {
            MockStreamingSseURLProtocol.scriptBox.withLock { $0 = nil }
        }

        let keepaliveAttempts = LockedBox<Int>(0)
        let keepaliveEvents = LockedBox<[(String, String, Int)]>([])
        let stallAttempts = LockedBox<Int>(0)
        let stallHeaders = LockedBox<[String?]>([])
        let stallEvents = LockedBox<[(String, String)]>([])

        // Route scripts strictly by port so any late-arriving reconnect from subtest (a)
        // on :8788 can never consume attempt #1 or record Last-Event-ID in subtest (b) on :8789.
        MockStreamingSseURLProtocol.scriptBox.withLock { box in
            box = { request in
                guard let port = request.url?.port else {
                    return [
                        .respond(statusCode: 403, headers: [:]),
                        .finish,
                    ]
                }
                switch port {
                case 8788:
                    let attempt = keepaliveAttempts.withLock { n -> Int in
                        n += 1
                        return n
                    }
                    if attempt == 1 {
                        var actions: [MockStreamingSseURLProtocol.ScriptAction] = [
                            .respond(statusCode: 200, headers: ["Content-Type": "text/event-stream"]),
                        ]
                        // 8 keepalives every 60ms = 480ms (> 2.4x the 200ms idle timeout).
                        for _ in 0..<8 {
                            actions.append(.sleepMs(60))
                            actions.append(.send(": keepalive\n\n"))
                        }
                        actions.append(.send("id: 77\nevent: portfolio_updated\ndata: {\"alive\":true}\n\n"))
                        actions.append(.finish)
                        return actions
                    }
                    return [
                        .respond(statusCode: 403, headers: [:]),
                        .finish,
                    ]
                case 8789:
                    let attempt = stallAttempts.withLock { n -> Int in
                        n += 1
                        return n
                    }
                    stallHeaders.withLock { $0.append(request.value(forHTTPHeaderField: "Last-Event-ID")) }
                    if attempt == 1 {
                        return [
                            .respond(statusCode: 200, headers: ["Content-Type": "text/event-stream"]),
                            .send("id: 50\nevent: portfolio_updated\ndata: {\"phase\":\"before_stall\"}\n\n"),
                            .stallForever,
                        ]
                    } else if attempt == 2 {
                        return [
                            .respond(statusCode: 200, headers: ["Content-Type": "text/event-stream"]),
                            .send("id: 51\nevent: portfolio_updated\ndata: {\"phase\":\"after_reconnect\"}\n\n"),
                            .finish,
                        ]
                    }
                    return [
                        .respond(statusCode: 403, headers: [:]),
                        .finish,
                    ]
                default:
                    return [
                        .respond(statusCode: 403, headers: [:]),
                        .finish,
                    ]
                }
            }
        }

        // (a) Keepalives within the idle window keep the stream alive past 2x the idle timeout
        //     without dropping or reconnecting.
        let keepaliveClock = ContinuousClock()
        let keepaliveStart = keepaliveClock.now
        await keepaliveExecutor.startSseStream(
            apiBaseUrl: "http://127.0.0.1:8788",
            sessionToken: nil,
            lastEventId: nil,
            initialBackoffMs: 20,
            idleTimeoutMs: 200
        ) { eventName, data in
            let attemptAtDelivery = keepaliveAttempts.withLock { $0 }
            keepaliveEvents.withLock { $0.append((eventName, data, attemptAtDelivery)) }
        }
        for _ in 0..<250 {
            if keepaliveEvents.withLock({ !$0.isEmpty }) { break }
            try await Task.sleep(for: .milliseconds(20))
        }
        let keepaliveElapsed = keepaliveStart.duration(to: keepaliveClock.now)
        let keepaliveCursor = await keepaliveExecutor.currentLastSseEventId()
        await keepaliveExecutor.cancelAll()

        let deliveredKeepalive = keepaliveEvents.withLock { $0 }
        XCTAssertEqual(deliveredKeepalive.count, 1)
        XCTAssertEqual(deliveredKeepalive.first?.0, "portfolio_updated")
        XCTAssertEqual(deliveredKeepalive.first?.1, "{\"alive\":true}")
        XCTAssertEqual(
            deliveredKeepalive.first?.2,
            1,
            "Active keepalives every 60ms must keep attempt #1 alive past 2x the 200ms idle timeout"
        )
        XCTAssertEqual(keepaliveCursor, "77")
        XCTAssertGreaterThanOrEqual(keepaliveElapsed, Duration.milliseconds(400))

        // (b) A silent/stalled half-open stream times out after the configured idle timeout (100ms)
        //     and triggers automatic reconnect forwarding the latest `Last-Event-ID`.
        let stallStart = keepaliveClock.now
        await stallExecutor.startSseStream(
            apiBaseUrl: "http://127.0.0.1:8789",
            sessionToken: nil,
            lastEventId: nil,
            initialBackoffMs: 20,
            idleTimeoutMs: 100
        ) { eventName, data in
            stallEvents.withLock { $0.append((eventName, data)) }
        }
        for _ in 0..<250 {
            if stallEvents.withLock({ $0.count }) >= 2 { break }
            try await Task.sleep(for: .milliseconds(20))
        }
        let stallElapsed = stallStart.duration(to: keepaliveClock.now)
        let stallCursor = await stallExecutor.currentLastSseEventId()
        await stallExecutor.cancelAll()

        let deliveredStall = stallEvents.withLock { $0 }
        XCTAssertEqual(deliveredStall.count, 2, "Stalled SSE stream must time out and reconnect cleanly")
        XCTAssertEqual(deliveredStall.first?.1, "{\"phase\":\"before_stall\"}")
        XCTAssertEqual(deliveredStall.last?.1, "{\"phase\":\"after_reconnect\"}")
        XCTAssertEqual(stallCursor, "51")
        let observedHeaders = stallHeaders.withLock { $0 }
        XCTAssertGreaterThanOrEqual(observedHeaders.count, 2)
        XCTAssertNil(observedHeaders[0])
        XCTAssertEqual(observedHeaders[1], "50", "Reconnect after idle timeout must preserve Last-Event-ID")
        XCTAssertGreaterThanOrEqual(stallElapsed, Duration.milliseconds(80))
    }

    func testDecodeRustHclAnalysisJsonMapsDiagnosticsAndOutlineWithoutDoubleParsing() throws {
        let rustJson = """
        {
          "version": 3,
          "ok": false,
          "source_blake3_hex": "deadbeef",
          "error_count": 1,
          "warning_count": 1,
          "diagnostics": [
            {
              "id": "E1002:4:9:0",
              "code": "E1002",
              "hpm_code": "HPM-E1002",
              "severity": "error",
              "line": 4,
              "col": 9,
              "end_line": 4,
              "end_col": 18,
              "message": "Unknown chain slug",
              "help": "Use base, ethereum, optimism, or arbitrum",
              "quick_fix_count": 1
            },
            {
              "id": "W4012:12:3:1",
              "code": "W4012",
              "hpm_code": "HPM-W4012",
              "severity": "warning",
              "line": 12,
              "col": 3,
              "end_line": 12,
              "end_col": 22,
              "message": "Slippage ceiling exceeds soft guideline",
              "help": null,
              "quick_fix_count": 0
            }
          ],
          "symbols": [
            {
              "kind": "workspace",
              "name": "glacier_desk",
              "secondary_label": null,
              "depth": 0,
              "line": 1,
              "col": 1,
              "end_line": 3
            },
            {
              "kind": "resource",
              "name": "aave_v3_supply",
              "secondary_label": "base_usdc",
              "depth": 0,
              "line": 5,
              "col": 1,
              "end_line": 14
            }
          ],
          "completions": [],
          "flow_summary": {
            "mode": "ast_fallback",
            "schema_generation": "v2",
            "program_id": null,
            "node_count": 1,
            "edge_count": 0,
            "position_count": 1,
            "action_count": 0,
            "chains": ["base"]
          }
        }
        """

        let decoded = try XCTUnwrap(HpmCoreBridge.decodeRustHclAnalysisJson(rustJson, latencyUs: 420))
        XCTAssertEqual(decoded.latencyUs, 420)
        XCTAssertEqual(decoded.diagnostics.count, 2)
        XCTAssertEqual(decoded.diagnostics[0].id, "E1002:4:9:0")
        XCTAssertEqual(decoded.diagnostics[0].code, "E1002")
        XCTAssertEqual(decoded.diagnostics[0].severity, .error)
        XCTAssertEqual(decoded.diagnostics[0].line, 4)
        XCTAssertEqual(decoded.diagnostics[0].column, 9)
        XCTAssertEqual(decoded.diagnostics[0].quickFixLabel, "Use base, ethereum, optimism, or arbitrum")
        XCTAssertEqual(decoded.diagnostics[1].severity, .warning)
        XCTAssertEqual(decoded.outline, [
            "L1 · workspace \"glacier_desk\"",
            "L5 · resource \"aave_v3_supply\" \"base_usdc\"",
        ])

        // Malformed JSON returns nil so analyzeHcl falls back safely to HpmStateReducer.analyzeHclOffline.
        XCTAssertNil(HpmCoreBridge.decodeRustHclAnalysisJson("{not-json", latencyUs: 10))
    }
}

private final class LockedBox<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value

    init(_ initial: Value) {
        self.value = initial
    }

    func withLock<R>(_ body: (inout Value) -> R) -> R {
        lock.lock()
        defer { lock.unlock() }
        return body(&value)
    }
}

private final class MockStreamingSseURLProtocol: URLProtocol, @unchecked Sendable {
    enum ScriptAction: Sendable {
        case respond(statusCode: Int, headers: [String: String])
        case send(String)
        case perform(@Sendable () async -> Void)
        case sleepMs(UInt64)
        case finish
        case stallForever
    }

    typealias ScriptFactory = @Sendable (URLRequest) -> [ScriptAction]
    static let scriptBox = LockedBox<ScriptFactory?>(nil)

    private let stateBox = LockedBox<(stopped: Bool, task: Task<Void, Never>?)>((false, nil))

    override class func canInit(with request: URLRequest) -> Bool { true }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    private func deliver(_ action: ScriptAction) -> Bool {
        let isStopped = stateBox.withLock { $0.stopped }
        guard !isStopped, let url = request.url else { return false }
        switch action {
        case let .respond(statusCode, headers):
            if let resp = HTTPURLResponse(
                url: url,
                statusCode: statusCode,
                httpVersion: "HTTP/1.1",
                headerFields: headers
            ) {
                client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
            }
            return true
        case let .send(chunk):
            client?.urlProtocol(self, didLoad: Data(chunk.utf8))
            return true
        case .finish:
            client?.urlProtocolDidFinishLoading(self)
            return false
        case .perform, .sleepMs, .stallForever:
            return true
        }
    }

    override func startLoading() {
        guard let factory = Self.scriptBox.withLock({ $0 }) else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        let actions = factory(request)
        let task = Task.detached { [weak self] in
            for action in actions {
                if Task.isCancelled { return }
                switch action {
                case let .perform(body):
                    await body()
                case let .sleepMs(ms):
                    try? await Task.sleep(for: .milliseconds(Int(ms)))
                case .stallForever:
                    while !Task.isCancelled {
                        try? await Task.sleep(for: .seconds(60))
                    }
                    return
                case .respond, .send, .finish:
                    guard let self, self.deliver(action) else { return }
                }
            }
        }
        let alreadyStopped = stateBox.withLock { state -> Bool in
            if state.stopped { return true }
            state.task = task
            return false
        }
        if alreadyStopped {
            task.cancel()
        }
    }

    override func stopLoading() {
        let taskToCancel: Task<Void, Never>? = stateBox.withLock { state in
            state.stopped = true
            let t = state.task
            state.task = nil
            return t
        }
        taskToCancel?.cancel()
    }
}

private final class MockHpmURLProtocol: URLProtocol {
    typealias Handler = @Sendable (URLRequest) throws -> (HTTPURLResponse, Data)
    static let handlerBox = LockedBox<Handler?>(nil)

    override class func canInit(with request: URLRequest) -> Bool { true }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let handler = Self.handlerBox.withLock({ $0 }) else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        do {
            let (response, data) = try handler(request)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}
