package dev.hpm.glacier

import dev.hpm.glacier.bridge.ConnectivityState
import dev.hpm.glacier.bridge.ContrastPreference
import dev.hpm.glacier.bridge.CvdPreference
import dev.hpm.glacier.bridge.ExportAuthorizationEvaluator
import dev.hpm.glacier.bridge.OperatingMode
import dev.hpm.glacier.bridge.SignGateEvaluator
import dev.hpm.glacier.bridge.SignGateState
import dev.hpm.glacier.bridge.TestHarnessConfig
import dev.hpm.glacier.bridge.ThemePreference
import dev.hpm.glacier.bridge.TtlBand
import dev.hpm.glacier.design.GlacierAmountFormatter
import dev.hpm.glacier.notifications.LiveProgressNotifier
import dev.hpm.glacier.signing.IsoQrCodeEncoder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Unit tests verifying:
 * - Fail-closed 6-state `SignGateState` (`NAT-002`) & `ExportAuthorizationEvaluator` (`P0-01`, `P0-06`).
 * - TTL Saffron (`<= 20s`) / Garnet (`0s`) thresholds & Android 16 `shortCriticalText <= 6 chars` (`P2-05`).
 * - Pure integer `formatRawUnits` preventing 10,000x 6-decimal USDC scaling bugs (`P1-09`) & prose redaction (`P2-13`).
 * - Pure-Kotlin ISO/IEC 18004 QR Code encoder (`P0-09`).
 * - `TestHarnessConfig` parsing across all 9 canonical `HPM_TEST_*` flags.
 */
class SignGateStateTest {

    private val baseNowMs = 1_795_876_200_000L

    @Test
    fun readyStateArmsWhenCertificateValidAndPinFresh() {
        val state = SignGateEvaluator.evaluate(
            connectivity = ConnectivityState.ONLINE,
            isDemoLocked = false,
            isSimulating = false,
            hasBlockingHazard = false,
            hazardGuardCode = "",
            hazardReasons = emptyList(),
            pinAgeSeconds = 12L,
            executionId = "exec_8a12",
            approvalDigestHex = "0x9c81d4e70a39b4f2",
            expiresAtUnixMs = baseNowMs + 60_000L,
            nowUnixMs = baseNowMs,
        )
        assertTrue(state is SignGateState.Ready)
        val ready = state as SignGateState.Ready
        assertTrue(ready.isArmed)
        assertFalse(ready.isGarnetAuthority)
        assertEquals("39b4f2", ready.digestFingerprint6)
        assertEquals("d4e70a", GlacierAmountFormatter.formatDigestFingerprint6("0x39b4f29c81d4e70a"))
        assertEquals(TtlBand.REST, ready.ttlBand)
    }

    @Test
    fun ttlBandTransitionsToSaffronStrictlyAtOrBelow20SecondsAndGarnetAtZero() {
        assertEquals(TtlBand.REST, SignGateEvaluator.ttlBandFor(21L))
        assertEquals(TtlBand.CAUTION, SignGateEvaluator.ttlBandFor(20L))
        assertEquals(TtlBand.CAUTION, SignGateEvaluator.ttlBandFor(1L))
        assertEquals(TtlBand.EXPIRED, SignGateEvaluator.ttlBandFor(0L))
        assertEquals(TtlBand.EXPIRED, SignGateEvaluator.ttlBandFor(-5L))

        val expired = SignGateEvaluator.evaluate(
            connectivity = ConnectivityState.ONLINE,
            isDemoLocked = false,
            isSimulating = false,
            hasBlockingHazard = false,
            hazardGuardCode = "",
            hazardReasons = emptyList(),
            pinAgeSeconds = 10L,
            executionId = "exec_8a12",
            approvalDigestHex = "0x39b4f2",
            expiresAtUnixMs = baseNowMs,
            nowUnixMs = baseNowMs,
        )
        assertTrue(expired is SignGateState.Expired)
        assertFalse(expired.isArmed)
        assertTrue(expired.isGarnetAuthority)
        assertTrue(expired.lockReason!!.contains("Expired"))
    }

    @Test
    fun hazardBlocksApprovalWithGarnetAuthorityAboveAllOtherConditions() {
        val blocked = SignGateEvaluator.evaluate(
            connectivity = ConnectivityState.ONLINE,
            isDemoLocked = false,
            isSimulating = false,
            hasBlockingHazard = true,
            hazardGuardCode = "E7041",
            hazardReasons = listOf("Recipient redirect"),
            pinAgeSeconds = 1L,
            executionId = "exec_8a12",
            approvalDigestHex = "0x39b4f2",
            expiresAtUnixMs = baseNowMs + 120_000L,
            nowUnixMs = baseNowMs,
        )
        assertTrue(blocked is SignGateState.BlockedByHazard)
        assertFalse(blocked.isArmed)
        assertTrue(blocked.isGarnetAuthority)
    }

    @Test
    fun offlineStalePinMissingCertAndPendingSimAllLockWithoutGarnet() {
        val offline = SignGateEvaluator.evaluate(
            connectivity = ConnectivityState.OFFLINE_503,
            isDemoLocked = false,
            isSimulating = false,
            hasBlockingHazard = false,
            hazardGuardCode = "",
            hazardReasons = emptyList(),
            pinAgeSeconds = 5L,
            executionId = "exec_8a12",
            approvalDigestHex = "0x39b4f2",
            expiresAtUnixMs = baseNowMs + 60_000L,
            nowUnixMs = baseNowMs,
        )
        assertTrue(offline is SignGateState.StaleBlockPin && offline.offline)
        assertFalse(offline.isArmed)
        assertFalse(offline.isGarnetAuthority)

        val stale = SignGateEvaluator.evaluate(
            connectivity = ConnectivityState.ONLINE,
            isDemoLocked = false,
            isSimulating = false,
            hasBlockingHazard = false,
            hazardGuardCode = "",
            hazardReasons = emptyList(),
            pinAgeSeconds = 121L,
            executionId = "exec_8a12",
            approvalDigestHex = "0x39b4f2",
            expiresAtUnixMs = baseNowMs + 60_000L,
            nowUnixMs = baseNowMs,
        )
        assertTrue(stale is SignGateState.StaleBlockPin && !stale.offline)
        assertFalse(stale.isArmed)

        val demo = SignGateEvaluator.evaluate(
            connectivity = ConnectivityState.ONLINE,
            isDemoLocked = true,
            isSimulating = false,
            hasBlockingHazard = false,
            hazardGuardCode = "",
            hazardReasons = emptyList(),
            pinAgeSeconds = 2L,
            executionId = "exec_8a12",
            approvalDigestHex = "0x39b4f2",
            expiresAtUnixMs = baseNowMs + 60_000L,
            nowUnixMs = baseNowMs,
        )
        assertTrue(demo is SignGateState.MissingCertificate && demo.demoMode)
        assertFalse(demo.isArmed)

        val pending = SignGateEvaluator.evaluate(
            connectivity = ConnectivityState.ONLINE,
            isDemoLocked = false,
            isSimulating = true,
            hasBlockingHazard = false,
            hazardGuardCode = "",
            hazardReasons = emptyList(),
            pinAgeSeconds = 2L,
            executionId = "exec_8a12",
            approvalDigestHex = "0x39b4f2",
            expiresAtUnixMs = baseNowMs + 60_000L,
            nowUnixMs = baseNowMs,
        )
        assertTrue(pending is SignGateState.SimulationPending)
        assertFalse(pending.isArmed)
    }

    @Test
    fun exportAuthorizationLocksDemoOfflineMissingExecutionAndUnconfirmedCaution() {
        val readyGate = SignGateState.Ready(
            executionId = "exec_1",
            approvalDigestHex = "0x9c81d4e70a39b4f2",
            digestFingerprint6 = "39b4f2",
            remainingSeconds = 90L,
            expiresAtUnixMs = baseNowMs + 90_000L,
            ttlBand = TtlBand.REST,
        )
        val demoAuth = ExportAuthorizationEvaluator.evaluate(
            operatingMode = OperatingMode.DEMO_LOCKED,
            gate = readyGate,
            hasVerifiedUnsignedExecution = true,
            requiresCautionConfirmation = false,
            cautionConfirmed = true,
            hasBlockingActiveIntent = false,
            journalCommittedForQr = true,
        )
        assertFalse(demoAuth.canLaunchWallet)
        assertFalse(demoAuth.canExportUnsignedJson)
        assertFalse(demoAuth.canDisplayQr)

        val noExecAuth = ExportAuthorizationEvaluator.evaluate(
            operatingMode = OperatingMode.LIVE,
            gate = readyGate,
            hasVerifiedUnsignedExecution = false,
            requiresCautionConfirmation = false,
            cautionConfirmed = true,
            hasBlockingActiveIntent = false,
            journalCommittedForQr = false,
        )
        assertFalse(noExecAuth.canLaunchWallet)

        val unconfirmedCaution = ExportAuthorizationEvaluator.evaluate(
            operatingMode = OperatingMode.LIVE,
            gate = readyGate,
            hasVerifiedUnsignedExecution = true,
            requiresCautionConfirmation = true,
            cautionConfirmed = false,
            hasBlockingActiveIntent = false,
            journalCommittedForQr = false,
        )
        assertFalse(unconfirmedCaution.canLaunchWallet)
        assertTrue(unconfirmedCaution.requiresCautionConfirmation)

        val liveReady = ExportAuthorizationEvaluator.evaluate(
            operatingMode = OperatingMode.LIVE,
            gate = readyGate,
            hasVerifiedUnsignedExecution = true,
            requiresCautionConfirmation = true,
            cautionConfirmed = true,
            hasBlockingActiveIntent = false,
            journalCommittedForQr = false,
        )
        assertTrue(liveReady.canLaunchWallet)
        assertTrue(liveReady.canExportUnsignedJson)
        assertFalse("QR requires durable journal commit first", liveReady.canDisplayQr)
    }

    @Test
    fun liveSigningChipSummaryEnforcesDigestExpiryAndApi36ShortChipLimit() {
        val expiredChip = LiveProgressNotifier.signingChipSummary("39b4f2", "Safe{Mobile}", 0L, TtlBand.EXPIRED)
        assertEquals("Expired \u2014 Do not sign", expiredChip.title)
        assertEquals("EXP", expiredChip.shortCriticalText)
        assertFalse(expiredChip.isOngoing)

        val warnChip = LiveProgressNotifier.signingChipSummary("39b4f2", "Rabby", 18L, TtlBand.CAUTION)
        assertTrue(warnChip.chipText.contains("39b4f2"))
        assertTrue(warnChip.chipText.contains("00:18"))
        assertTrue(warnChip.shortCriticalText.length <= 6)
        assertEquals("39b4f2", warnChip.shortCriticalText)
        assertTrue(warnChip.isOngoing)
    }

    @Test
    fun formatterUsesUnicodeMinusSwissGroupingRawSixDecimalScalingAndProseRedaction() {
        val neg = GlacierAmountFormatter.formatScaledInteger(-124050L, 2, "USDC", "en-US")
        assertEquals("\u22121,240.50 USDC", neg)

        val posCh = GlacierAmountFormatter.formatScaledInteger(42891040L, 2, "USDC", "de-CH", explicitPlus = true)
        assertEquals("+428\u2019910.40 USDC", posCh)

        // P1-09: 6-decimal micro-USDC raw units MUST divide by 10^6 (NOT 10^2)!
        assertEquals(
            "42,630.50 USDC",
            GlacierAmountFormatter.formatRawUnits(42_630_500_000L, rawDecimals = 6, displayDecimals = 2, symbol = "USDC", localeTag = "en-US"),
        )
        assertEquals(
            "428\u2019910.40 USDC",
            GlacierAmountFormatter.formatRawUnits(428_910_400_000L, rawDecimals = 6, displayDecimals = 2, symbol = "USDC", localeTag = "de-CH"),
        )

        // P2-13: Prose redaction masks monetary figures while preserving bps/timings
        assertEquals(
            "\u2022\u2022\u2022\u2022 at risk on Base (27 bps)",
            GlacierAmountFormatter.redactMonetaryProse("$142,000 at risk on Base (27 bps)", redacted = true),
        )
        assertEquals(
            "Ready to claim \u2022\u2022\u2022\u2022 on Ethereum L1",
            GlacierAmountFormatter.redactMonetaryProse("Ready to claim 50,000.00 USDC on Ethereum L1", redacted = true),
        )

        assertEquals("2.14", GlacierAmountFormatter.formatHealthFactorBps(21_400))
        assertEquals("\u2014", GlacierAmountFormatter.formatHealthFactorBps(null))
        assertEquals("\u2022\u2022\u2022\u2022", GlacierAmountFormatter.PRIVACY_MASK)
    }

    @Test
    fun isoQrCodeEncoderProducesValidSquareMatrixWithFinderPatterns() {
        val payload = """{"chainId":8453,"to":"0x3333333333333333333333333333333333333333","nonce":42,"data":"0x"}"""
        val matrix = IsoQrCodeEncoder.encodeText(payload)
        assertNotNull(matrix)
        val m = matrix!!
        assertEquals(17 + m.version * 4, m.size)
        assertEquals(m.size * m.size, m.modules.size)
        // All 3 finder centers + mandatory dark module at (8, size - 8)
        assertTrue(m.isDark(3, 3))
        assertTrue(m.isDark(m.size - 4, 3))
        assertTrue(m.isDark(3, m.size - 4))
        assertTrue(m.isDark(8, m.size - 8))
        // Deterministic re-encode
        assertEquals(m, IsoQrCodeEncoder.encodeText(payload))
    }

    @Test
    fun testHarnessConfigParsesAllNineCanonicalFlags() {
        val cfg = TestHarnessConfig.fromMap(
            mapOf(
                "HPM_TEST_FROZEN_CLOCK_MS" to "1795876200000",
                "HPM_TEST_DISABLE_MOTION" to "1",
                "HPM_TEST_MOTION_PHASE" to "0.5",
                "HPM_TEST_THEME" to "dark",
                "HPM_TEST_CONTRAST" to "more",
                "HPM_TEST_CVD" to "plus",
                "HPM_TEST_LOCALE" to "de-CH",
                "HPM_TEST_DYNAMIC_TYPE" to "AX3",
                "HPM_TEST_FIXTURE_MODE" to "1",
            ),
        )
        assertEquals(1_795_876_200_000L, cfg.frozenClockMs)
        assertTrue(cfg.disableMotion)
        assertEquals(0.5f, cfg.motionPhase)
        assertEquals(ThemePreference.DARK, cfg.theme)
        assertEquals(ContrastPreference.MORE, cfg.contrast)
        assertEquals(CvdPreference.PLUS, cfg.cvd)
        assertEquals("de-CH", cfg.locale)
        assertEquals("AX3", cfg.dynamicType)
        assertEquals(1.35f, cfg.dynamicTypeFontScaleOverride)
        assertEquals(5_000, cfg.motionPhaseBps)
        assertTrue(cfg.fixtureMode)

        val rustJson = cfg.toRustCoreConfigJson()
        assertTrue(rustJson.contains("\"frozen_clock_ms\":1795876200000"))
        assertTrue(rustJson.contains("\"motion\":\"disabled\""))
        assertTrue(rustJson.contains("\"motion_phase_bps\":5000"))
        assertTrue(rustJson.contains("\"theme\":\"dark\""))
        assertTrue(rustJson.contains("\"contrast\":\"more\""))
        assertTrue(rustJson.contains("\"cvd\":\"plus\""))
        assertTrue(rustJson.contains("\"dynamic_type\":\"ax3\""))
        assertTrue(rustJson.contains("\"locale\":\"de-CH\""))
        assertTrue(rustJson.contains("\"fixture_mode\":true"))

        val xxlJson = TestHarnessConfig.fromMap(mapOf("HPM_TEST_DYNAMIC_TYPE" to "XXLarge")).toRustCoreConfigJson()
        assertTrue(xxlJson.contains("\"dynamic_type\":\"x_x_large\""))
    }
}
