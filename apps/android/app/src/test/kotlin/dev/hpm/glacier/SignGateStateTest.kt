package dev.hpm.glacier

import dev.hpm.glacier.bridge.ConnectivityState
import dev.hpm.glacier.bridge.ContrastPreference
import dev.hpm.glacier.bridge.CvdPreference
import dev.hpm.glacier.bridge.SignGateEvaluator
import dev.hpm.glacier.bridge.SignGateState
import dev.hpm.glacier.bridge.TestHarnessConfig
import dev.hpm.glacier.bridge.ThemePreference
import dev.hpm.glacier.bridge.TtlBand
import dev.hpm.glacier.design.GlacierAmountFormatter
import dev.hpm.glacier.notifications.LiveProgressNotifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Unit tests verifying the single authoritative 6-state fail-closed `SignGateState` (`NAT-002`),
 * TTL Saffron (`<= 20s`) / Garnet (`0s`) thresholds (`NAT-005`), numeric formatting (`SPEC-16 §4.3`),
 * and `TestHarnessConfig` parsing across all 9 canonical `HPM_TEST_*` flags.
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
    fun liveSigningChipSummaryEnforcesDigestAndExpiryWording() {
        val expiredChip = LiveProgressNotifier.signingChipSummary("39b4f2", "Safe{Mobile}", 0L, TtlBand.EXPIRED)
        assertEquals("Expired \u2014 Do not sign", expiredChip.title)
        assertFalse(expiredChip.isOngoing)

        val warnChip = LiveProgressNotifier.signingChipSummary("39b4f2", "Rabby", 18L, TtlBand.CAUTION)
        assertTrue(warnChip.chipText.contains("39b4f2"))
        assertTrue(warnChip.chipText.contains("00:18"))
        assertTrue(warnChip.isOngoing)
    }

    @Test
    fun formatterUsesUnicodeMinusAndSwissGroupingWithoutFloats() {
        val neg = GlacierAmountFormatter.formatScaledInteger(-124050L, 2, "USDC", "en-US")
        assertEquals("\u22121,240.50 USDC", neg)

        val posCh = GlacierAmountFormatter.formatScaledInteger(42891040L, 2, "USDC", "de-CH", explicitPlus = true)
        assertEquals("+428\u2019910.40 USDC", posCh)

        assertEquals("2.14", GlacierAmountFormatter.formatHealthFactorBps(21_400))
        assertEquals("\u2014", GlacierAmountFormatter.formatHealthFactorBps(null))
        assertEquals("\u2022\u2022\u2022\u2022", GlacierAmountFormatter.PRIVACY_MASK)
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
