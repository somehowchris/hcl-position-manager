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
        XCTAssertGreaterThan(midAck.sliceRevs.shellRev, initial.sliceRevs.shellRev)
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
