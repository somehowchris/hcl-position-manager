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
        XCTAssertTrue(LiveActivityHorizon.classify(etaSecs: 3_600, nowUnixMs: now).isParked)
        XCTAssertTrue(LiveActivityHorizon.classify(etaSecs: 27_001, nowUnixMs: now).isParked)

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
}
