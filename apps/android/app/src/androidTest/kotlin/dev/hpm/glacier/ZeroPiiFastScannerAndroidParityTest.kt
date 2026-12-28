package dev.hpm.glacier

import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.hpm.glacier.push.ZeroPiiPushGuard
import dev.hpm.glacier.push.ZeroPiiValidationResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * On-device Android ART/ICU parity tests for [ZeroPiiPushGuard] against Android's native
 * `Regex` engine (where Unicode digit and whitespace classes are enabled by default).
 */
@RunWith(AndroidJUnit4::class)
class ZeroPiiFastScannerAndroidParityTest {

    private val androidNativeHex40Regex = Regex("0x[0-9a-fA-F]{40}")
    private val androidNativeAmountRegex = Regex(
        """(?i)(\$\s*\d|(?<![a-z0-9])\d[\d,.'\u2019]*(?:\.\d+)?[\s_]*(?:usdc|usdt|eth|weth|wsteth|btc|cbbtc|dai|usd|eur|chf)(?![a-z0-9]))""",
    )

    @Test
    fun zeroPiiGuardMatchesAndroidNativeUnicodeRegexSemanticsOnDevice() {
        val unicodeAmounts = listOf(
            "１２３ USD",
            "100\u00A0USDC",
            "١٢٣ ETH",
            "50\u2009USDC",
            "$\u00A05",
            "$ １２３",
            "1\u2019234.56 CHF",
            "100\u202FUSDT",
            "१२३\u3000EUR",
        )
        val probeCases = unicodeAmounts + listOf(
            "50000 USDC",
            "clean_collapse_id_99",
            "café clean metadata",
            "notification_id_１２３_opaque",
            "100 usdc\u017F",
            "a\u017F100 usdc",
            "100 u\u017Fdc",
            "100 USDC café",
            "café 100 USDC",
        )

        for (sample in probeCases) {
            val expectedSafe =
                !androidNativeHex40Regex.containsMatchIn(sample) && !androidNativeAmountRegex.containsMatchIn(sample)
            assertEquals(
                "Android native regex parity mismatch on [$sample]",
                expectedSafe,
                ZeroPiiPushGuard.containsNoCleartextPii(sample),
            )
        }

        for (amount in unicodeAmounts) {
            assertFalse("On-device guard must reject [$amount]", ZeroPiiPushGuard.containsNoCleartextPii(amount))
            val raw = """
                {
                  "notification_id": "id-device",
                  "topic_kind": "saga",
                  "tier": 2,
                  "collapse_id": "$amount",
                  "iv_b64": "MDEyMzQ1Njc4OTAx",
                  "ciphertext_b64": "b3BhcXVl"
                }
            """.trimIndent()
            val result = ZeroPiiPushGuard.validateEnvelopeJson(raw)
            assertTrue("Envelope must be rejected on device for [$amount]", result is ZeroPiiValidationResult.Rejected)
            assertEquals(
                ZeroPiiPushGuard.ERR_AMOUNT_LEAK,
                (result as ZeroPiiValidationResult.Rejected).code,
            )
        }
    }
}
