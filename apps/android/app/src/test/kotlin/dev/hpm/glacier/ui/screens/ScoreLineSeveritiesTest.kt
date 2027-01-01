package dev.hpm.glacier.ui.screens

import dev.hpm.glacier.bridge.DiagnosticSeverity
import dev.hpm.glacier.bridge.HclDiagnostic
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ScoreLineSeveritiesTest {
    private fun finding(line: Int, severity: DiagnosticSeverity) =
        HclDiagnostic("test", severity, line, 1, "test")

    @Test
    fun strongestSeverityWinsRegardlessOfOrderAndDensity() {
        val findings = listOf(
            finding(4, DiagnosticSeverity.WARNING),
            finding(1, DiagnosticSeverity.INFO),
            finding(3, DiagnosticSeverity.INFO),
            finding(4, DiagnosticSeverity.ERROR),
            finding(3, DiagnosticSeverity.WARNING),
            finding(4, DiagnosticSeverity.INFO),
        )
        for (count in listOf(4, 20_000)) {
            for (items in listOf(findings, findings.reversed())) {
                val byLine = ScoreLineSeverities(items, count)
                assertEquals(DiagnosticSeverity.INFO, byLine[1])
                assertNull(byLine[2])
                assertEquals(DiagnosticSeverity.WARNING, byLine[3])
                assertEquals(DiagnosticSeverity.ERROR, byLine[4])
            }
        }
    }

    @Test
    fun onlySourceLinesReceiveUnderlines() {
        assertNull(ScoreLineSeverities(emptyList(), 1)[1])
        val items = listOf(0, -1, Int.MIN_VALUE, 3, Int.MAX_VALUE).map { finding(it, DiagnosticSeverity.ERROR) }
        val short = ScoreLineSeverities(items, 2)
        assertNull(short[1])
        assertNull(short[2])
        assertNull(short[3])
        val longer = ScoreLineSeverities(items, 3)
        assertEquals(DiagnosticSeverity.ERROR, longer[3])
    }
}
