package dev.hpm.glacier.bridge

import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Test

class ScoreSourceLinesTest {
    @Test
    fun matchesKotlinLineBoundariesAndAllowsDirectJumps() {
        val multiline = "α\rβ\n\r\n\r\r\n\uD83D\uDD0E\u2028text\n"
        for (source in listOf("", "\n", "\r", "\r\n", "a\r\nb", "last", multiline.repeat(100))) {
            val expected = source.lines()
            val lines = ScoreSourceIndex(source).openLines()
            assertEquals(expected.size, lines.size)
            for (index in expected.indices.reversed()) assertEquals(expected[index], lines[index])
            assertThrows(IndexOutOfBoundsException::class.java) { lines[-1] }
            assertThrows(IndexOutOfBoundsException::class.java) { lines[lines.size] }
        }
    }

    private val slice = ScoreSlice(
        workspaceName = "local",
        fileRelPath = "score.hcl",
        sourceHcl = "one\ntwo\n",
        analyzeLatencyUs = 0,
        diagnostics = emptyList(),
        moduleCatalog = emptyList(),
        diffSummary = emptyList(),
    )

    @Test
    fun jumpsToOneBasedFocusAndReusesTextOnlyWithinTheView() {
        val focused = slice.copy(sourceHcl = "row\r\n".repeat(127) + "target\r", focusLine = 128)
        val lines = focused.openSourceLines()
        val index = requireNotNull(focused.focusLine) - 1
        val target = lines[index]
        assertEquals("target", target)
        assertEquals("", lines.last())
        assertEquals("row", lines.first())
        assertSame(target, lines[index])
        assertNotSame(lines, focused.openSourceLines())
    }

    @Test
    fun keepsIndexLocalToSliceAndOutOfWireFormat() {
        val lines = slice.openSourceLines()
        assertEquals(listOf("changed"), slice.copy(sourceHcl = "changed").openSourceLines())
        assertEquals(listOf("one", "two", ""), lines)
        val wire = Json.encodeToString(ScoreSlice.serializer(), slice)
        assertFalse("sourceIndex" in wire)
        val restored = Json.decodeFromString(ScoreSlice.serializer(), wire)
        assertEquals(slice, restored)
        assertEquals(lines, restored.openSourceLines())
    }
}
