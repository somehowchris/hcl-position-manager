package dev.hpm.glacier.ui.screens

import dev.hpm.glacier.bridge.DiagnosticSeverity
import dev.hpm.glacier.bridge.HclDiagnostic

/** Only the strongest severity affects a source row. Keep the full diagnostics list for the panel. */
internal class ScoreLineSeverities(diagnostics: List<HclDiagnostic>, lineCount: Int) {
    // Don't allocate an entry per line for large files with just a few findings.
    private val dense = if (lineCount <= 8L * diagnostics.size) {
        arrayOfNulls<DiagnosticSeverity>(lineCount)
    } else {
        null
    }
    private val sparse = if (dense == null && diagnostics.isNotEmpty()) HashMap<Int, DiagnosticSeverity>() else null

    init {
        for (item in diagnostics) {
            val line = item.line
            if (line !in 1..lineCount) continue
            val previous = get(line)
            if (previous == DiagnosticSeverity.ERROR) continue
            if (previous == DiagnosticSeverity.WARNING && item.severity != DiagnosticSeverity.ERROR) continue
            if (dense != null) dense[line - 1] = item.severity else sparse?.put(line, item.severity)
        }
    }

    operator fun get(line: Int): DiagnosticSeverity? = dense?.getOrNull(line - 1) ?: sparse?.get(line)
}
