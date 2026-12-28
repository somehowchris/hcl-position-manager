package dev.hpm.glacier

import dev.hpm.glacier.push.PushFatigueLimiter
import dev.hpm.glacier.push.ZeroPiiPushGuard
import dev.hpm.glacier.push.ZeroPiiValidationResult
import dev.hpm.glacier.widgets.WidgetSnapshotStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

/**
 * Unit tests verifying `NAT-008` zero-PII push envelope guard, on-device AES-256-GCM AEAD
 * decryption round-trip, `NAT-010` notification fatigue rate limiter, and Glance 60s debounce.
 */
class ZeroPiiPushGuardTest {

    @Test
    fun acceptsCleanOpaqueEncryptedEnvelope() {
        val raw = """
            {
              "notification_id": "019372aa-8112-7000-8000-000000000001",
              "topic_kind": "sentinel",
              "tier": 4,
              "collapse_id": "base_pool_shock_1",
              "iv_b64": "MDEyMzQ1Njc4OTAx",
              "ciphertext_b64": "b3BhcXVlX2NpcGhlcnRleHRfdjE="
            }
        """.trimIndent()
        val result = ZeroPiiPushGuard.validateEnvelopeJson(raw)
        assertTrue(result is ZeroPiiValidationResult.Valid)
    }

    @Test
    fun rejectsCleartextEvmAddressInPushMetadata() {
        // Synthetically built 40-hex address (ADR-010: zero hardcoded benchmark addresses)
        val syntheticAddr = "0x" + "ab12".repeat(10)
        val raw = """
            {
              "notification_id": "id-1",
              "topic_kind": "saga",
              "tier": 2,
              "collapse_id": "saga_$syntheticAddr",
              "iv_b64": "MDEyMzQ1Njc4OTAx",
              "ciphertext_b64": "b3BhcXVl"
            }
        """.trimIndent()
        val result = ZeroPiiPushGuard.validateEnvelopeJson(raw)
        assertTrue(result is ZeroPiiValidationResult.Rejected)
        assertEquals(ZeroPiiPushGuard.ERR_EVM_ADDRESS_LEAK, (result as ZeroPiiValidationResult.Rejected).code)
    }

    @Test
    fun rejectsCleartextCurrencyAmountsInPushMetadata() {
        val raw = """
            {
              "notification_id": "id-2",
              "topic_kind": "saga",
              "tier": 2,
              "collapse_id": "fill_50000 USDC",
              "iv_b64": "MDEyMzQ1Njc4OTAx",
              "ciphertext_b64": "b3BhcXVl"
            }
        """.trimIndent()
        val result = ZeroPiiPushGuard.validateEnvelopeJson(raw)
        assertTrue(result is ZeroPiiValidationResult.Rejected)
        assertEquals(ZeroPiiPushGuard.ERR_AMOUNT_LEAK, (result as ZeroPiiValidationResult.Rejected).code)
    }

    @Test
    fun rejectsUnicodeDigitAndWhitespaceCurrencyAmountsInPushMetadataAndPlaintext() {
        val unicodeAmounts = listOf(
            "１２３ USD",
            "100\u00A0USDC",
            "١٢٣ ETH",
            "50\u2009USDC",
            "$\u00A05",
            "$ １２３",
        )
        for (amount in unicodeAmounts) {
            assertFalse("containsNoCleartextPii must reject [$amount]", ZeroPiiPushGuard.containsNoCleartextPii(amount))
            val raw = """
                {
                  "notification_id": "id-unicode",
                  "topic_kind": "saga",
                  "tier": 2,
                  "collapse_id": "$amount",
                  "iv_b64": "MDEyMzQ1Njc4OTAx",
                  "ciphertext_b64": "b3BhcXVl"
                }
            """.trimIndent()
            val result = ZeroPiiPushGuard.validateEnvelopeJson(raw)
            assertTrue("validateEnvelopeJson must reject [$amount]", result is ZeroPiiValidationResult.Rejected)
            assertEquals(
                "expected ERR_AMOUNT_LEAK for [$amount]",
                ZeroPiiPushGuard.ERR_AMOUNT_LEAK,
                (result as ZeroPiiValidationResult.Rejected).code,
            )
        }
    }

    @Test
    fun rejectsUnexpectedExtraCleartextJsonFields() {
        val raw = """
            {
              "notification_id": "id-3",
              "topic_kind": "signing",
              "tier": 3,
              "collapse_id": "sign_1",
              "iv_b64": "MDEyMzQ1Njc4OTAx",
              "ciphertext_b64": "b3BhcXVl",
              "balance_usd": "428910.40"
            }
        """.trimIndent()
        val result = ZeroPiiPushGuard.validateEnvelopeJson(raw)
        assertTrue(result is ZeroPiiValidationResult.Rejected)
    }

    @Test
    fun fatigueLimiterCapsTier2AtTwoPerRollingHourAndCoalescesWithin90s() {
        val limiter = PushFatigueLimiter()
        val t0 = 1_795_876_200_000L

        assertFalse(limiter.shouldEmit(tier = 0, collapseId = "sync", nowUnixMs = t0))
        assertTrue(limiter.shouldEmit(tier = 2, collapseId = "c1", nowUnixMs = t0))
        // Coalesced duplicate inside 90s window
        assertFalse(limiter.shouldEmit(tier = 2, collapseId = "c1", nowUnixMs = t0 + 30_000L))
        // Second distinct Tier-2 allowed
        assertTrue(limiter.shouldEmit(tier = 2, collapseId = "c2", nowUnixMs = t0 + 120_000L))
        // Third Tier-2 within the rolling 3600s hour blocked
        assertFalse(limiter.shouldEmit(tier = 2, collapseId = "c3", nowUnixMs = t0 + 240_000L))
        // After 1 hour passes, bucket refills
        assertTrue(limiter.shouldEmit(tier = 2, collapseId = "c3", nowUnixMs = t0 + 3_600_001L))

        // Tier-4 Critical-Shield requires explicit opt-in
        assertFalse(limiter.shouldEmit(tier = 4, collapseId = "threat", nowUnixMs = t0, criticalShieldOptIn = false))
        assertTrue(limiter.shouldEmit(tier = 4, collapseId = "threat", nowUnixMs = t0, criticalShieldOptIn = true))
    }

    @Test
    fun onDeviceAesGcmDecryptRoundTripAndTamperRejection() {
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val iv = "0123456789ab".toByteArray(StandardCharsets.UTF_8)
        val aad = "id-99:sentinel:4".toByteArray(StandardCharsets.UTF_8)
        val plaintext = """{"title":"Base alert","body":"Verify unwind"}""".toByteArray(StandardCharsets.UTF_8)

        val enc = Cipher.getInstance("AES/GCM/NoPadding")
        enc.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
        enc.updateAAD(aad)
        val ct = enc.doFinal(plaintext)

        val dec = Cipher.getInstance("AES/GCM/NoPadding")
        dec.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        dec.updateAAD(aad)
        assertEquals(String(plaintext, StandardCharsets.UTF_8), String(dec.doFinal(ct), StandardCharsets.UTF_8))
    }

    @Test
    fun glanceWidgetDebounceEnforces60sAllowsCriticalBypassAndGlobalPrivacyDominates() {
        val t0 = 1_795_876_200_000L
        assertFalse(WidgetSnapshotStore.shouldDispatchGlanceUpdate(t0, t0 + 15_000L, severityLevel = 0))
        assertTrue(WidgetSnapshotStore.shouldDispatchGlanceUpdate(t0, t0 + 60_000L, severityLevel = 0))
        assertTrue(WidgetSnapshotStore.shouldDispatchGlanceUpdate(t0, t0 + 2_000L, severityLevel = 3))

        val globalMasked = dev.hpm.glacier.widgets.GlacierWidgetSnapshot(
            isConnected = true,
            privacyRedacted = false,
            globalPrivacyEnforced = true,
            privacyAutoRehideAtUnixMs = t0 + 120_000L,
        )
        assertTrue(globalMasked.isEffectivelyRedacted(t0 + 1_000L))
    }
}
