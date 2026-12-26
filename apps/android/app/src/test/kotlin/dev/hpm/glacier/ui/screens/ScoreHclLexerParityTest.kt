package dev.hpm.glacier.ui.screens

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.regex.Pattern
import kotlin.random.Random

/**
 * Pure-JVM parity suite proving [scanHclTokens] and [isUnverifiedSha256Literal] match
 * the legacy `TOKEN_REGEX` HCL syntax highlighter under Android ART (ICU) /
 * [Pattern.UNICODE_CHARACTER_CLASS] bit-for-bit across all 21 keywords, Unicode word
 * boundaries and decimal digits, all 65,536 BMP code units, edge cases (unclosed quotes,
 * escape sequences, fractional backtracking, hex literals, verified/unverified `sha256:`
 * pins), and 3,000 randomized HCL lines.
 *
 * Compiling the reference pattern explicitly with [Pattern.UNICODE_CHARACTER_CLASS] keeps
 * parity deterministic across JDK 17, JDK 21, JDK 25, and Android ART (avoiding the
 * JDK-8282129 divergence where unflagged `\b` changed from Unicode-aware on JDK 17 to
 * ASCII-only on JDK 19+).
 */
class ScoreHclLexerParityTest {

    private data class SpanRecord(
        val start: Int,
        val end: Int,
        val styleKey: String,
    )

    private val referenceKeywords: Set<String> = setOf(
        "workspace", "module", "provider", "strategy", "recipe", "intent",
        "guard", "protect", "return_allocation", "for_each", "invariants",
        "locals", "policy", "position", "action", "read", "use", "discovery",
        "true", "false", "null",
    )

    private val referencePattern: Pattern = Pattern.compile(
        """(#.*|//.*|"(?:\\.|[^"\\])*"|\b\d[\d_]*(?:\.\d+)?\b|\b[A-Za-z_][A-Za-z0-9_]*\b)""",
        Pattern.UNICODE_CHARACTER_CLASS,
    )

    private fun referenceScan(
        line: String,
        verifiedPrefixes: Set<String>,
    ): List<SpanRecord> {
        val out = mutableListOf<SpanRecord>()
        val matcher = referencePattern.matcher(line)
        while (matcher.find()) {
            val token = matcher.group()
            val start = matcher.start()
            val end = matcher.end()
            val styleKey = when {
                token.startsWith("#") || token.startsWith("//") -> "COMMENT"
                token.startsWith("\"") -> {
                    val unquoted = token.removeSurrounding("\"")
                    val isShaString = unquoted.startsWith("sha256:", ignoreCase = true)
                    val isVerifiedPin = isShaString && verifiedPrefixes.any { prefix ->
                        prefix.isNotBlank() && unquoted.startsWith(prefix, ignoreCase = true)
                    }
                    if (isShaString && !isVerifiedPin) "STRING_UNVERIFIED_SHA" else "STRING_DEFAULT"
                }
                Character.isDigit(token.codePointAt(0)) -> "NUMBER"
                token in referenceKeywords -> "KEYWORD"
                else -> "IDENTIFIER"
            }
            out += SpanRecord(start, end, styleKey)
        }
        return out
    }

    private fun fastScan(
        line: String,
        verifiedPrefixes: Set<String>,
    ): List<SpanRecord> {
        val out = mutableListOf<SpanRecord>()
        scanHclTokens(line) { start, end, kind ->
            val styleKey = when (kind) {
                HclTokenKind.COMMENT -> "COMMENT"
                HclTokenKind.STRING ->
                    if (isUnverifiedSha256Literal(line, start, end, verifiedPrefixes)) {
                        "STRING_UNVERIFIED_SHA"
                    } else {
                        "STRING_DEFAULT"
                    }
                HclTokenKind.NUMBER -> "NUMBER"
                HclTokenKind.KEYWORD -> "KEYWORD"
                HclTokenKind.IDENTIFIER -> "IDENTIFIER"
            }
            out += SpanRecord(start, end, styleKey)
        }
        return out
    }

    @Test
    fun matchesReferenceOnAllKeywordsAndEdgeCases() {
        val verifiedPrefixes = setOf(
            "sha256:9f86d081884c",
            "SHA256:abcdef012345",
            "   ",
            "sha256:longprefixvalue",
        )
        val edgeCases = listOf(
            "",
            "   ",
            "# pure hash comment with \"quotes\" and workspace 123",
            "// pure slash comment with # and 45.67",
            "/ not a comment / 42",
            "workspace \"rebalance\" { module = \"sha256:9f86d081884c7d65\" }",
            "pin = \"sha256:deadbeef0000\" # unverified pin",
            "pin2 = \"SHA256:abcdef0123459999\" // case-insensitive verified",
            "short_pin = \"sha256:long\" \"extra\"",
            "escaped = \"hello \\\"world\\\" \\\\ end\" + \"\"",
            "unclosed = \"missing end quote workspace 123.45 # comment",
            "adv_unclosed = \"\\\"\\\"\\\"\\\"\\\" workspace 99",
            "numbers = [0, 42, 1_000_000, 3.1415, 123_.45, 123., 123.4.5]",
            "backtrack_nums = 123abc 123.45abc 123.45_6 0x1a2b 99_foo _leading 7_",
            "unicode_boundary = café123 123é —workspace— true…false",
            "éworkspace workspaceé café123 123é 123.45é é123.45",
            "combining = a\u0301 workspace\u0301 123\u0301 workspace\u200C 123\u200D workspace\uFF3F 123\uFF3F",
            "unicode_digits = ١٢٣ ١٢٣_٤٥.٦٧ 123.١٢٣ १२३é",
            "supplementary = \uD835\uDC00workspace workspace\uD835\uDC00 \uD835\uDFCE\uD835\uDFCF \uD835\uDFCE_\uD835\uDFCF.\uD835\uDFD0",
            "keywords_all = " + referenceKeywords.joinToString(" "),
            "near_misses = workspace_1 modules true0 return_allocation_x use_case",
            "multiline_str_comment = \"line1\nline2\" # after\nworkspace 1",
            "escape_before_nl = \"abc\\\n\" workspace",
        )

        for (line in edgeCases) {
            assertEquals(
                "Mismatch on line: [$line]",
                referenceScan(line, verifiedPrefixes),
                fastScan(line, verifiedPrefixes),
            )
        }

        // Explicit assertions for PR #253 Codex P2 Unicode word boundary cases
        // (must match Android ART ICU and JDK 17+ Pattern.UNICODE_CHARACTER_CLASS).
        assertEquals(emptyList<SpanRecord>(), fastScan("éworkspace", emptySet()))
        assertEquals(emptyList<SpanRecord>(), fastScan("workspaceé", emptySet()))
        assertEquals(emptyList<SpanRecord>(), fastScan("café123", emptySet()))
        assertEquals(emptyList<SpanRecord>(), fastScan("123é", emptySet()))
        assertEquals(listOf(SpanRecord(0, 3, "NUMBER")), fastScan("123.45é", emptySet()))
        assertEquals(listOf(SpanRecord(5, 7, "NUMBER")), fastScan("é123.45", emptySet()))
        assertEquals(
            listOf(
                SpanRecord(0, 16, "IDENTIFIER"),
                SpanRecord(33, 42, "KEYWORD"),
                SpanRecord(44, 48, "KEYWORD"),
                SpanRecord(49, 54, "KEYWORD"),
            ),
            fastScan("unicode_boundary = café123 123é —workspace— true…false", emptySet()),
        )
        assertEquals(emptyList<SpanRecord>(), fastScan("\uD835\uDC00workspace", emptySet()))
        assertEquals(emptyList<SpanRecord>(), fastScan("workspace\uD835\uDC00", emptySet()))
        assertEquals(listOf(SpanRecord(0, 4, "NUMBER")), fastScan("\uD835\uDFCE\uD835\uDFCF", emptySet()))
    }

    @Test
    fun matchesUnicodeBoundariesAndDigitsAcrossAll65536BmpCodeUnits() {
        for (code in 0..0xFFFF) {
            val ch = code.toChar()
            // Test every single BMP code unit (0x0000..0xFFFF) in leading/trailing identifier,
            // number, and standalone positions against Pattern.UNICODE_CHARACTER_CLASS.
            val sample = "${ch}workspace workspace${ch} ${ch}123 123${ch} $ch"
            assertEquals(
                "BMP mismatch at U+${code.toString(16).uppercase().padStart(4, '0')}",
                referenceScan(sample, emptySet()),
                fastScan(sample, emptySet()),
            )
        }
    }

    @Test
    fun matchesReferenceAcross3000RandomizedHclLines() {
        val rng = Random(0x10_18_0005L)
        val verifiedPrefixes = setOf(
            "sha256:112233445566",
            "sha256:aabbccddeeff",
            "",
            "  ",
        )
        val keywords = referenceKeywords.toList()
        val fragments = listOf(
            " ", "  ", "\t", "=", "{", "}", "[", "]", "(", ")", ",", ".", ":", "/", "//", "#", "\"", "\\\"", "\\\\",
            "0", "42", "1_000", "3.14", "123abc", "123.45abc", "123.45_6", "0xdeadbeef", "99_", "7_.5",
            "foo_bar", "slippage_bps", "_ident1", "A1_b2", "café", "é", "\u2014", "\u0301", "\u200C", "\uFF3F",
            "١٢٣", "\uD835\uDC00", "\uD835\uDFCE",
            "\"plain\"", "\"escaped \\\"quote\\\"\"", "\"sha256:1122334455667788\"",
            "\"SHA256:aabbccddeeff0011\"", "\"sha256:0000000000000000\"", "\"sha256:1122\"",
            "\"unclosed", "# trailing comment", "// trailing comment",
        )

        var totalTokensChecked = 0
        repeat(3_000) { idx ->
            val pieceCount = rng.nextInt(0, 18)
            val sb = StringBuilder(pieceCount * 8)
            repeat(pieceCount) {
                if (rng.nextInt(4) == 0) {
                    sb.append(keywords[rng.nextInt(keywords.size)])
                } else {
                    sb.append(fragments[rng.nextInt(fragments.size)])
                }
                if (rng.nextBoolean()) sb.append(' ')
            }
            val line = sb.toString()
            val expected = referenceScan(line, verifiedPrefixes)
            val actual = fastScan(line, verifiedPrefixes)
            assertEquals("Mismatch on randomized line #$idx: [$line]", expected, actual)
            totalTokensChecked += actual.size
        }
        assertTrue("Expected substantial token coverage, checked $totalTokensChecked", totalTokensChecked > 9_000)
    }

    @Test
    fun adversarialRepeatedEscapedQuotesScansInLinearTimeWithoutStackOverflow() {
        // Legacy `(?:\\.|[^"\\])*` regex throws StackOverflowError on long strings in java.util.regex.Pattern;
        // the iterative single-pass lexer handles 10,000+ escaped quotes and long closed strings in O(N).
        val prefix = "\"" + "\\\"".repeat(10_000) + " "
        val adversarialUnclosed = "${prefix}workspace 123"
        val startNs = System.nanoTime()
        val actualUnclosed = fastScan(adversarialUnclosed, emptySet())
        val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
        assertEquals(
            listOf(
                SpanRecord(prefix.length, prefix.length + "workspace".length, "KEYWORD"),
                SpanRecord(prefix.length + "workspace ".length, adversarialUnclosed.length, "NUMBER"),
            ),
            actualUnclosed,
        )
        assertTrue("Expected linear scan (< 500 ms), took ${elapsedMs}ms", elapsedMs < 500L)

        val longClosed = "\"" + "a".repeat(20_000) + "\" workspace"
        val actualClosed = fastScan(longClosed, emptySet())
        assertEquals(
            listOf(
                SpanRecord(0, 20_002, "STRING_DEFAULT"),
                SpanRecord(20_003, 20_012, "KEYWORD"),
            ),
            actualClosed,
        )
    }
}
