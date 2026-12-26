package dev.hpm.glacier

import dev.hpm.glacier.push.ZeroPiiFastScanner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest
import java.util.Random

/**
 * Exhaustive parity and adversarial fuzz tests for [ZeroPiiFastScanner] against the original
 * regex and lowercased-substring `ZeroPiiPushGuard` rules.
 */
class ZeroPiiFastScannerParityTest {

    private val refHex40Regex = Regex("0x[0-9a-fA-F]{40}")
    private val refAmountRegex = Regex(
        """(?i)(\$\s*\d|(?<![a-z0-9])\d[\d,.'\u2019]*(?:\.\d+)?[\s_]*(?:usdc|usdt|eth|weth|wsteth|btc|cbbtc|dai|usd|eur|chf)(?![a-z0-9]))""",
    )
    private val refBannedKeys = listOf(
        "private_key",
        "mnemonic",
        "seed_phrase",
        "wallet_address",
        "balance_usd",
    )

    private fun refFindBannedKey(raw: String): String? {
        val lower = raw.lowercase()
        for (banned in refBannedKeys) {
            if (lower.contains("\"$banned\"")) return banned
        }
        return null
    }

    @Test
    fun overlappingHexPrefixesAndBoundaryEdgesMatchRegexExactly() {
        val hex40 = "0123456789abcdef0123456789ABCDEF01234567"
        val cases = listOf(
            "0x$hex40",
            "0X$hex40",
            "0x0x$hex40",
            "0xdead0x$hex40",
            "0x${hex40.dropLast(1)}z",
            "0x${hex40}deadbeef",
            "0x",
            "",
        )
        for (s in cases) {
            assertEquals("hex40 mismatch on [$s]", refHex40Regex.containsMatchIn(s), ZeroPiiFastScanner.containsEvmHex40(s))
        }
    }

    @Test
    fun currencyAmountsWhitespaceAndWordBoundariesMatchRegexExactly() {
        val cases = listOf(
            "$5",
            "$   \t\n0",
            "$ $5",
            "\$abc",
            "100$5",
            "50000 USDC",
            "1,234.56_usdc",
            "1\u2019234.56 CHF",
            "123 45 usdc",
            "100_10usdc",
            "a5eth",
            "5etha",
            "a1,2eth",
            "1..usdc",
            "0_wstETH",
            "12,345.6789_usdx_99.9_ethx",
            "100\u00A0usdc",
            "$\u00A05",
        )
        for (s in cases) {
            assertEquals("amount mismatch on [$s]", refAmountRegex.containsMatchIn(s), ZeroPiiFastScanner.containsCurrencyAmount(s))
        }
    }

    @Test
    fun bannedQuotedKeysEscapedQuotesKelvinSignAndPrecedenceMatchExactly() {
        assertEquals("mnemonic", ZeroPiiFastScanner.findFirstBannedQuotedKey("\"mnemonic\""))
        assertEquals("private_key", ZeroPiiFastScanner.findFirstBannedQuotedKey("{\"balance_usd\":1,\"PRIVATE_KEY\":2}"))
        assertEquals("private_key", ZeroPiiFastScanner.findFirstBannedQuotedKey("{\"private_\u212Aey\":1}"))
        assertEquals("seed_phrase", ZeroPiiFastScanner.findFirstBannedQuotedKey("{\"wallet_address\":1,\"Seed_Phrase\":2}"))
        // Escaped quote before key still contains literal `"` before and after in raw JSON string when unescaped at end
        assertNull(ZeroPiiFastScanner.findFirstBannedQuotedKey("{\"msg\":\"\\\"private_key\\\"\"}"))
        assertEquals(
            refFindBannedKey("{\"msg\":\"\\\"private_key\\\"\"}"),
            ZeroPiiFastScanner.findFirstBannedQuotedKey("{\"msg\":\"\\\"private_key\\\"\"}"),
        )
        assertEquals(
            refFindBannedKey("{\"msg\":\"\\\"private_key\"}"),
            ZeroPiiFastScanner.findFirstBannedQuotedKey("{\"msg\":\"\\\"private_key\"}"),
        )
        assertFalse(ZeroPiiFastScanner.containsEvmHex40("clean_collapse_id_99"))
        assertTrue(ZeroPiiFastScanner.containsCurrencyAmount("fill_50000 USDC"))
    }

    @Test
    fun adversarial20000FuzzCorpusMatchesOriginalRegexesBitForBit() {
        val rng = Random(0x5EED_C6_2026L)
        val atoms = arrayOf(
            "0x", "0X", "deadbeef", "0123456789abcdef0123456789abcdef01234567", "0", "x",
            "$", " ", "\t", "\n", "\u000B", "\u00A0", "_", ".", ",", "'", "\u2019",
            "42", "1,234.56", "999", "a5eth", "5etha", "a1,2eth",
            "usdc", "USDC", "usdt", "usd", "eth", "WETH", "wstETH", "btc", "cbBTC", "DAI", "eur", "CHF",
            "\"", "\\\"", "\"private_key\"", "\"PRIVATE_KEY\"", "\"private_\u212Aey\"",
            "\"mnemonic\"", "\"Seed_Phrase\"", "\"wallet_address\"", "\"BALANCE_USD\"",
            "\"private_key", "private_key\"", "ciphertext_b64", "AAAA",
        )
        val mdRef = MessageDigest.getInstance("SHA-256")
        val mdFast = MessageDigest.getInstance("SHA-256")

        for (t in 0 until 20_000) {
            val parts = 1 + rng.nextInt(7)
            val sb = StringBuilder()
            for (k in 0 until parts) {
                sb.append(atoms[rng.nextInt(atoms.size)])
            }
            val s = sb.toString()

            val rHex = refHex40Regex.containsMatchIn(s)
            val fHex = ZeroPiiFastScanner.containsEvmHex40(s)
            assertEquals("hex40 fuzz mismatch #$t on [$s]", rHex, fHex)

            val rAmt = refAmountRegex.containsMatchIn(s)
            val fAmt = ZeroPiiFastScanner.containsCurrencyAmount(s)
            assertEquals("amount fuzz mismatch #$t on [$s]", rAmt, fAmt)

            val rBan = refFindBannedKey(s)
            val fBan = ZeroPiiFastScanner.findFirstBannedQuotedKey(s)
            assertEquals("banned fuzz mismatch #$t on [$s]", rBan, fBan)

            val bits = ((if (rHex) 1 else 0) or (if (rAmt) 2 else 0)).toByte()
            mdRef.update(bits)
            mdFast.update(((if (fHex) 1 else 0) or (if (fAmt) 2 else 0)).toByte())
            if (rBan != null) mdRef.update(rBan.toByteArray())
            if (fBan != null) mdFast.update(fBan.toByteArray())
        }
        assertEquals(
            mdRef.digest().joinToString("") { "%02x".format(it) },
            mdFast.digest().joinToString("") { "%02x".format(it) },
        )
    }
}
