package dev.hpm.glacier.bridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

/**
 * Exhaustive parity tests for zero-allocation hot paths in [FixtureHpmCoreClient] and
 * [EvmFormatValidator]:
 * - `5,000` randomized EVM address & B256 hex checks against reference `trim().substring(2)`.
 * - `500` randomized HCL files with `\n`, `\r\n`, `\r`, mixed line endings, and Unicode whitespace.
 * - `formatMicroUsdc` edge cases (`0`, `-1`, `1`, `Long.MIN_VALUE`, `Long.MAX_VALUE`) + `2,000` fuzz values.
 * - Single-pass `HydrateLiveSnapshot` aggregation parity.
 */
class FixtureHclAndEvmValidatorHotpathTest {

    private fun refIsValidHex(raw: String, expectedHexChars: Int): Boolean {
        val trimmed = raw.trim()
        if (!trimmed.startsWith("0x") && !trimmed.startsWith("0X")) return false
        val body = trimmed.substring(2)
        if (body.length != expectedHexChars) return false
        return body.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
    }

    private fun refAnalyzeHcl(source: String): List<HclDiagnostic> {
        val out = mutableListOf<HclDiagnostic>()
        source.lines().forEachIndexed { idx, line ->
            val trimmed = line.trim()
            if (trimmed.contains("private_key") || trimmed.contains("mnemonic")) {
                out += HclDiagnostic(
                    code = "E4012",
                    severity = DiagnosticSeverity.ERROR,
                    line = idx + 1,
                    column = 1,
                    message = "Signer custody attributes are forbidden in HCL strategies (INV-CLI-06).",
                )
            }
            if (trimmed.startsWith("slippage_bps") && trimmed.contains("500")) {
                out += HclDiagnostic(
                    code = "W2104",
                    severity = DiagnosticSeverity.WARNING,
                    line = idx + 1,
                    column = 1,
                    message = "Slippage ceiling 500 bps exceeds default institutional band (<= 100 bps).",
                    quickFixLabel = "Lower to 50 bps",
                )
            }
        }
        return out
    }

    private fun refFormatMicroUsdc(microUnits: Long, explicitPlus: Boolean): String {
        val isNeg = microUnits < 0L
        val absVal = if (microUnits == Long.MIN_VALUE) Long.MAX_VALUE else if (isNeg) -microUnits else microUnits
        val whole = absVal / 1_000_000L
        val cents = (absVal % 1_000_000L) / 10_000L
        val raw = whole.toString()
        val grouped = if (raw.length <= 3) {
            raw
        } else {
            val sb = StringBuilder(raw.length + raw.length / 3)
            val rem = raw.length % 3
            for (i in raw.indices) {
                if (i > 0 && (i - rem) % 3 == 0) sb.append(',')
                sb.append(raw[i])
            }
            sb.toString()
        }
        val sign = when {
            isNeg -> "\u2212"
            explicitPlus && absVal > 0L -> "+"
            else -> ""
        }
        return "$sign$grouped.${cents.toString().padStart(2, '0')} USDC"
    }

    @Test
    fun evmFormatValidatorMatchesReferenceAcross5000RandomizedInputs() {
        val rng = Random(0x10_18_0007L)
        val hexChars = "0123456789abcdefABCDEF"
        val badChars = "gGzZ_- /!@\u00a0\u2000"
        val prefixes = arrayOf("0x", "0X", "1x", "0y", "", "0")
        val ws = arrayOf("", " ", "  ", "\t", "\n", "\r\n", "\u2000", " \t\n ")

        val edgeCases = listOf(
            "",
            "   ",
            "\t\r\n\u2000",
            "0x",
            "0X",
            "0x" + "a".repeat(39),
            "0x" + "a".repeat(40),
            "0X" + "A".repeat(40),
            "  \t0x" + "0123456789abcdefABCDEF0123456789abcdef01" + "\u2000\n",
            "0x" + "a".repeat(41),
            "0x" + "f".repeat(63),
            "0x" + "f".repeat(64),
            "0X" + "0123456789abcdef".repeat(4),
            "0x" + "f".repeat(65),
            "\u00a00x" + "a".repeat(40), // NBSP is NOT Char.isWhitespace()
        )
        for (raw in edgeCases) {
            assertEquals("Address mismatch on [$raw]", refIsValidHex(raw, 40), EvmFormatValidator.isValidAddress(raw))
            assertEquals("B256 mismatch on [$raw]", refIsValidHex(raw, 64), EvmFormatValidator.isValidB256Hex(raw))
        }

        var validAddrs = 0
        var validHashes = 0
        repeat(5_000) { idx ->
            val targetLen = when (rng.nextInt(5)) {
                0 -> 40
                1 -> 64
                2 -> 39
                3 -> 65
                else -> rng.nextInt(0, 72)
            }
            val prefix = prefixes[rng.nextInt(prefixes.size)]
            val body = StringBuilder(targetLen)
            val injectBad = rng.nextInt(4) == 0
            val badPos = if (injectBad && targetLen > 0) rng.nextInt(targetLen) else -1
            for (i in 0 until targetLen) {
                if (i == badPos) {
                    body.append(badChars[rng.nextInt(badChars.length)])
                } else {
                    body.append(hexChars[rng.nextInt(hexChars.length)])
                }
            }
            val candidate = ws[rng.nextInt(ws.size)] + prefix + body + ws[rng.nextInt(ws.size)]
            val expAddr = refIsValidHex(candidate, 40)
            val actAddr = EvmFormatValidator.isValidAddress(candidate)
            assertEquals("Address mismatch #$idx [$candidate]", expAddr, actAddr)
            if (actAddr) validAddrs++

            val expHash = refIsValidHex(candidate, 64)
            val actHash = EvmFormatValidator.isValidB256Hex(candidate)
            assertEquals("B256 mismatch #$idx [$candidate]", expHash, actHash)
            if (actHash) validHashes++
        }
        assertTrue("Expected both valid addresses and hashes covered", validAddrs > 50 && validHashes > 50)
    }

    @Test
    fun analyzeHclMatchesReferenceAcross500RandomizedFilesAndAllLineEndings() {
        val client = FixtureHpmCoreClient(
            config = TestHarnessConfig(fixtureMode = true, frozenClockMs = 1_795_876_200_000L),
            journalStore = InMemorySigningIntentStore(),
        )
        val deterministicCases = listOf(
            "",
            "\n\r\n\r",
            "workspace \"clean\" {\n  slippage_bps = 50\n}",
            "private_key = \"never\"",
            "  \t\u2000slippage_bps = 500\r\n",
            "\r\r\nfoo\nbar\rprivate_key = 1\r\n  slippage_bps = 500 # mnemonic\r",
            "  # slippage_bps = 500\nslippage_bps = 50\nslippage_bps_cap = 500",
            "mnemonic = \"seed\" # private_key",
            "prefix slippage_bps = 500\n500 slippage_bps = 10",
            "slippage_bps = 500",
        )
        for (src in deterministicCases) {
            assertEquals("Deterministic analyzeHcl mismatch for [$src]", refAnalyzeHcl(src), client.analyzeHcl(src))
        }

        val rng = Random(0x10_18_0077L)
        val lineEndings = arrayOf("\n", "\r\n", "\r")
        val templates = arrayOf(
            "workspace \"rebalance\" {",
            "  position \"aave_v3\" { amount = 1_000 }",
            "  guard \"slip\" { max_bps = 50 }",
            "  private_key = \"forbidden\"",
            "  mnemonic = \"forbidden\"",
            "  private_key = \"a\" # mnemonic",
            "  slippage_bps = 500",
            "\t\u2000slippage_bps = 500 # private_key",
            "  slippage_bps = 50",
            "  # slippage_bps = 500",
            "  slippage_bps_limit = 5000",
            "  foo slippage_bps = 500",
            "",
            "}",
        )
        var totalDiags = 0
        repeat(500) { idx ->
            val mode = idx % 4
            val lineCount = rng.nextInt(0, 60)
            val sb = StringBuilder(lineCount * 28)
            for (l in 0 until lineCount) {
                if (l > 0) {
                    val sep = when (mode) {
                        0 -> "\n"
                        1 -> "\r\n"
                        2 -> "\r"
                        else -> lineEndings[rng.nextInt(lineEndings.size)]
                    }
                    sb.append(sep)
                }
                sb.append(templates[rng.nextInt(templates.size)])
            }
            if (rng.nextBoolean()) {
                sb.append(lineEndings[rng.nextInt(lineEndings.size)])
            }
            val src = sb.toString()
            val expected = refAnalyzeHcl(src)
            val actual = client.analyzeHcl(src)
            assertEquals("Randomized analyzeHcl mismatch #$idx", expected, actual)
            totalDiags += actual.size
        }
        assertTrue("Expected substantial diagnostic coverage, got $totalDiags", totalDiags > 500)
    }

    @Test
    fun analyzeHclManySlippageLinesWithout500RunsInLinearTime() {
        val client = FixtureHpmCoreClient(
            config = TestHarnessConfig(fixtureMode = true, frozenClockMs = 1_795_876_200_000L),
            journalStore = InMemorySigningIntentStore(),
        )
        val lineCount = 5_000
        val noMatchSource = buildString(lineCount * 22) {
            repeat(lineCount) {
                append("  slippage_bps = 50\n")
            }
        }
        assertEquals(refAnalyzeHcl(noMatchSource), client.analyzeHcl(noMatchSource))
        assertTrue(client.analyzeHcl(noMatchSource).isEmpty())

        // Trailing match at line 5,001 + interleaved 500/50 lines verify cursor advance semantics.
        val trailingMatchSource = noMatchSource + "  slippage_bps = 500\n"
        val trailingExpected = refAnalyzeHcl(trailingMatchSource)
        assertEquals(trailingExpected, client.analyzeHcl(trailingMatchSource))
        assertEquals(1, trailingExpected.size)
        assertEquals(lineCount + 1, trailingExpected[0].line)

        val interleavedSource = buildString(lineCount * 24) {
            repeat(lineCount) { idx ->
                if (idx % 250 == 0) {
                    append("  slippage_bps = 500\n")
                } else {
                    append("  slippage_bps = 50\n")
                }
            }
        }
        assertEquals(refAnalyzeHcl(interleavedSource), client.analyzeHcl(interleavedSource))

        // Warm JIT briefly, then verify strictly linear scan latency (< 5 ms) on 5,000 lines.
        repeat(5) {
            assertTrue(client.analyzeHcl(noMatchSource).isEmpty())
        }
        var bestNs = Long.MAX_VALUE
        repeat(5) {
            val startNs = System.nanoTime()
            val result = client.analyzeHcl(noMatchSource)
            val elapsedNs = System.nanoTime() - startNs
            assertTrue(result.isEmpty())
            if (elapsedNs < bestNs) bestNs = elapsedNs
        }
        val bestMs = bestNs / 1_000_000.0
        assertTrue(
            "Expected strictly linear analyzeHcl (< 5 ms) on $lineCount slippage_bps=50 lines, best=${"%.3f".format(bestMs)} ms",
            bestMs < 5.0,
        )
    }

    @Test
    fun formatMicroUsdcMatchesReferenceOnEdgesAnd2000RandomizedValues() {
        val edges = longArrayOf(
            0L,
            1L,
            -1L,
            9_999L,
            10_000L,
            -10_000L,
            999_999L,
            1_000_000L,
            -1_000_000L,
            999_999_999L,
            1_000_000_000L,
            42_630_500_000L,
            -42_630_500_000L,
            Long.MAX_VALUE,
            Long.MIN_VALUE,
            Long.MIN_VALUE + 1L,
        )
        for (v in edges) {
            assertEquals(refFormatMicroUsdc(v, false), FixtureHpmCoreClient.formatMicroUsdc(v, false))
            assertEquals(refFormatMicroUsdc(v, true), FixtureHpmCoreClient.formatMicroUsdc(v, true))
        }

        val rng = Random(0x10_18_0777L)
        repeat(2_000) {
            val v = rng.nextLong()
            assertEquals(refFormatMicroUsdc(v, false), FixtureHpmCoreClient.formatMicroUsdc(v, false))
            assertEquals(refFormatMicroUsdc(v, true), FixtureHpmCoreClient.formatMicroUsdc(v, true))
        }
    }

    @Test
    fun hydrateLiveSnapshotSinglePassComputesExactAggregatesAndMinHealthFactor() {
        val client = FixtureHpmCoreClient(
            config = TestHarnessConfig(fixtureMode = true, frozenClockMs = 1_795_876_200_000L),
            journalStore = InMemorySigningIntentStore(),
        )
        val rows = listOf(
            LiveFleetRowInput(
                id = "pos_1",
                label = "Aave V3 USDC",
                protocol = "Aave V3",
                chain = "Base",
                firnMarkRaw = 100_000_000_000L,
                iceRealizableRaw = 99_500_000_000L,
                delta24hRaw = 1_250_000_000L,
                exitGapBps = 50,
                healthFactorBps = 24_500,
                needsAttention = false,
                attentionReason = null,
            ),
            LiveFleetRowInput(
                id = "pos_2",
                label = "Aero CLM",
                protocol = "Aerodrome",
                chain = "Base",
                firnMarkRaw = 50_000_000_000L,
                iceRealizableRaw = 49_750_000_000L,
                delta24hRaw = -250_000_000L,
                exitGapBps = 50,
                healthFactorBps = null,
                needsAttention = true,
                attentionReason = "Range edge",
            ),
            LiveFleetRowInput(
                id = "pos_3",
                label = "Morpho Vault",
                protocol = "Morpho",
                chain = "Ethereum",
                firnMarkRaw = 50_000_000_000L,
                iceRealizableRaw = 49_950_000_000L,
                delta24hRaw = 0L,
                exitGapBps = 10,
                healthFactorBps = 18_200,
                needsAttention = false,
                attentionReason = null,
            ),
        )
        val result = client.dispatch(
            AppCommand.HydrateLiveSnapshot(
                LiveSnapshotInput(
                    serverNowUnixMs = 1_795_876_255_000L,
                    chainId = 8453L,
                    chainLabel = "Base",
                    blockNumber = 54_219_001L,
                    blockHash = "0x" + "ab".repeat(32),
                    fleetRows = rows,
                ),
            ),
        )
        assertTrue(result.effects.contains(AppEffect.PushWidgetSnapshot))
        val fleet = client.snapshot().fleet
        assertEquals(3, fleet.totalPositions)
        assertEquals("199,200.00 USDC", fleet.netRealizableDisplay)
        assertEquals("200,000.00 USDC", fleet.accountingMarkDisplay)
        assertEquals("+1,000.00 USDC", fleet.delta24hDisplay)
        assertEquals(40, fleet.weightedExitGapBps)
        assertEquals(18_200, fleet.minHealthFactorBps)
        assertEquals("hpm.status.caution", fleet.rows[1].glyphId)
        assertEquals("\u2212250.00 USDC", fleet.rows[1].delta24hDisplay)

        // All-null health factors -> null minHealthFactorBps
        client.dispatch(
            AppCommand.HydrateLiveSnapshot(
                LiveSnapshotInput(
                    serverNowUnixMs = 1_795_876_260_000L,
                    chainId = 8453L,
                    chainLabel = "Base",
                    blockNumber = 54_219_002L,
                    blockHash = "0x" + "cd".repeat(32),
                    fleetRows = emptyList(),
                ),
            ),
        )
        val emptyFleet = client.snapshot().fleet
        assertEquals(0, emptyFleet.totalPositions)
        assertEquals("0.00 USDC", emptyFleet.netRealizableDisplay)
        assertEquals(0, emptyFleet.weightedExitGapBps)
        assertEquals(null, emptyFleet.minHealthFactorBps)
    }
}
