package dev.hpm.glacier

import dev.hpm.glacier.push.ZeroPiiFastScanner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest
import java.util.Random
import java.util.regex.Pattern

/**
 * Exhaustive parity and adversarial fuzz tests for [ZeroPiiFastScanner] against the original
 * regex and lowercased-substring `ZeroPiiPushGuard` rules, compiling the reference amount
 * `Pattern` with `Pattern.UNICODE_CHARACTER_CLASS` on host JVMs to match Android ART/ICU's
 * Unicode-by-default `\d`, `\s`, and `(?i)` semantics.
 */
class ZeroPiiFastScannerParityTest {

    private val refHex40Regex = Regex("0x[0-9a-fA-F]{40}")
    private val refAmountPattern: Pattern = Pattern.compile(
        """(?i)(\$\s*\d|(?<![a-z0-9])\d[\d,.'\u2019]*(?:\.\d+)?[\s_]*(?:usdc|usdt|eth|weth|wsteth|btc|cbbtc|dai|usd|eur|chf)(?![a-z0-9]))""",
        Pattern.UNICODE_CHARACTER_CLASS,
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
    fun currencyAmountsWhitespaceAndWordBoundariesMatchUnicodePatternExactly() {
        val mustMatch = listOf(
            "$5",
            "$   \t\n0",
            "$ $5",
            "100$5",
            "50000 USDC",
            "1,234.56_usdc",
            "1\u2019234.56 CHF",
            "123 45 usdc",
            "100_10usdc",
            "a1,2eth",
            "1..usdc",
            "0_wstETH",
            // Android UNICODE_CHARACTER_CLASS digits & whitespace (P1 regression guard)
            "１２３ USD",
            "100\u00A0USDC",
            "100\u00A0usdc",
            "$\u00A05",
            "$ １２３",
            "$\u2009１２３",
            "١٢٣ ETH",
            "50\u2009USDC",
            "100\u202FUSDT",
            "१२३\u3000EUR",
            "100 USDC café",
            "café 100 USDC",
            "100 u\u017Fdc",
        )
        for (s in mustMatch) {
            assertTrue("expected reference Unicode Pattern to match [$s]", refAmountPattern.matcher(s).find())
            assertTrue("expected ZeroPiiFastScanner to match [$s]", ZeroPiiFastScanner.containsCurrencyAmount(s))
        }

        val mustNotMatch = listOf(
            "\$abc",
            "a5eth",
            "5etha",
            "12,345.6789_usdx_99.9_ethx",
            "café clean metadata",
            "notification_id_１２３_opaque",
            "100 usdc\u017F",
            "a\u017F100 usdc",
            "clean\u00A0collapse\u2009id",
        )
        for (s in mustNotMatch) {
            assertFalse("expected reference Unicode Pattern not to match [$s]", refAmountPattern.matcher(s).find())
            assertFalse("expected ZeroPiiFastScanner not to match [$s]", ZeroPiiFastScanner.containsCurrencyAmount(s))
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
    fun adversarial20000FuzzCorpusMatchesOriginalUnicodeRegexesBitForBit() {
        val rng = Random(0x5EED_C6_2026L)
        val atoms = arrayOf(
            "0x", "0X", "deadbeef", "0123456789abcdef0123456789abcdef01234567", "0", "x",
            "$", " ", "\t", "\n", "\u000B", "\u00A0", "\u2009", "\u202F", "\u3000", "_", ".", ",", "'", "\u2019",
            "42", "1,234.56", "999", "１２３", "١٢٣", "१२३", "a5eth", "5etha", "a1,2eth",
            "usdc", "USDC", "u\u017Fdc", "\u017F", "usdt", "usd", "eth", "WETH", "wstETH",
            "btc", "cbBTC", "DAI", "eur", "CHF", "café",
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

            val rAmt = refAmountPattern.matcher(s).find()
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
