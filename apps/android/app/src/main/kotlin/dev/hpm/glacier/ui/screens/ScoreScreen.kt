package dev.hpm.glacier.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.dp
import dev.hpm.glacier.bridge.DiagnosticSeverity
import dev.hpm.glacier.bridge.HclDiagnostic
import dev.hpm.glacier.bridge.ScoreSlice
import dev.hpm.glacier.design.GlacierColorScheme
import dev.hpm.glacier.design.GlacierPillTone
import dev.hpm.glacier.design.GlacierStatusGlyph
import dev.hpm.glacier.design.GlacierStatusGlyphView
import dev.hpm.glacier.design.LocalGlacierColors
import dev.hpm.glacier.design.LocalGlacierSpacing
import dev.hpm.glacier.design.LocalGlacierType
import dev.hpm.glacier.design.StatusPill
import dev.hpm.glacier.design.glacierMinTouchTarget
import dev.hpm.glacier.design.glacierTestTag

private val HCL_KEYWORDS: Set<String> = setOf(
    "workspace", "module", "provider", "strategy", "recipe", "intent",
    "guard", "protect", "return_allocation", "for_each", "invariants",
    "locals", "policy", "position", "action", "read", "use", "discovery",
    "true", "false", "null",
)

private val TOKEN_REGEX = Regex(
    """(#.*|//.*|"(?:\\.|[^"\\])*"|\b\d[\d_]*(?:\.\d+)?\b|\b[A-Za-z_][A-Za-z0-9_]*\b)""",
)

/**
 * Monochrome-by-weight Glacier Ink HCL syntax highlighter (`SPEC-16 §4.4`, Fable 5.2 re-hue):
 * - Block/control keywords: `hclKeyword` Medium (`500` — `#4a1d3e` Light, `#eccde2` mauve Dark!)
 * - Verified SHA-256 module pins & non-hash strings: `lagoonInk`
 * - Unverified `"sha256:..."` strings: `ink2` (never imply verified manifest pin!)
 * - Numeric literals: `ink` (`tnum`)
 * - Comments: `ink3` upright (**ZERO italics!**)
 * - Identifiers / attributes / punctuation: `ink`
 */
fun highlightHclLine(
    line: String,
    colors: GlacierColorScheme,
    diagnosticSeverity: DiagnosticSeverity?,
    verifiedSha256Prefixes: Set<String> = emptySet(),
): AnnotatedString = buildAnnotatedString {
    append(line)
    val baseDecoration = when (diagnosticSeverity) {
        DiagnosticSeverity.ERROR -> TextDecoration.Underline
        DiagnosticSeverity.WARNING -> TextDecoration.Underline
        else -> TextDecoration.None
    }
    if (baseDecoration != TextDecoration.None) {
        addStyle(
            SpanStyle(
                background = if (diagnosticSeverity == DiagnosticSeverity.ERROR) colors.emberWash else colors.saffronWash,
                textDecoration = baseDecoration,
            ),
            start = 0,
            end = line.length,
        )
    }

    for (match in TOKEN_REGEX.findAll(line)) {
        val token = match.value
        val start = match.range.first
        val end = match.range.last + 1
        val style = when {
            token.startsWith("#") || token.startsWith("//") ->
                SpanStyle(color = colors.ink3, fontWeight = FontWeight.Normal)
            token.startsWith("\"") -> {
                val unquoted = token.removeSurrounding("\"")
                val isShaString = unquoted.startsWith("sha256:", ignoreCase = true)
                val isVerifiedPin = isShaString && verifiedSha256Prefixes.any { prefix ->
                    prefix.isNotBlank() && unquoted.startsWith(prefix, ignoreCase = true)
                }
                val strColor = when {
                    isShaString && !isVerifiedPin -> colors.ink2
                    else -> colors.lagoonInk
                }
                SpanStyle(color = strColor, fontWeight = FontWeight.Normal)
            }
            token.first().isDigit() ->
                SpanStyle(color = colors.ink, fontWeight = FontWeight.Normal)
            token in HCL_KEYWORDS ->
                SpanStyle(color = colors.hclKeyword, fontWeight = FontWeight.Medium)
            else ->
                SpanStyle(color = colors.ink, fontWeight = FontWeight.Normal)
        }
        addStyle(style, start, end)
    }
}

/**
 * Strategy Score read-only mobile HCL viewer (`SPEC-16 §4.4`, `SPEC-17 §1.3`).
 *
 * Read-only by default on phones to prevent fat-finger strategy typos, with `< 5 ms`
 * offline `hpm-hcl` diagnostics, virtualized `LazyColumn` line rendering with per-line
 * `remember`-cached monochrome-by-weight syntax spans, unified diff view, deep-linked
 * `focusLine` highlight from `HazardSlab`, and `HPM-LINK/1` handoff to Desktop.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ScoreScreen(
    slice: ScoreSlice,
    onCompile: () -> List<HclDiagnostic>,
    onSimulate: () -> Unit,
    onOpenHpmLink: () -> Unit,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val spacing = LocalGlacierSpacing.current
    val listState = rememberLazyListState()
    var liveDiagnostics by remember(slice.diagnostics) { mutableStateOf(slice.diagnostics) }
    var compileNotice by remember { mutableStateOf<String?>(null) }
    var compileNoticeSeverity by remember { mutableStateOf<DiagnosticSeverity?>(null) }

    val diagByLine = remember(liveDiagnostics) {
        liveDiagnostics.groupBy { it.line }.mapValues { (_, list) ->
            when {
                list.any { it.severity == DiagnosticSeverity.ERROR } -> DiagnosticSeverity.ERROR
                list.any { it.severity == DiagnosticSeverity.WARNING } -> DiagnosticSeverity.WARNING
                else -> DiagnosticSeverity.INFO
            }
        }
    }
    val lines = remember(slice.sourceHcl) { slice.sourceHcl.lines() }
    val verifiedSha256Prefixes = remember(slice.moduleCatalog) {
        slice.moduleCatalog
            .filter { it.verified && it.sha256Short.startsWith("sha256:", ignoreCase = true) }
            .map { it.sha256Short.substringBefore("\u2026").substringBefore("...") }
            .filter { it.length >= 13 } // "sha256:" + >= 6 hex chars
            .toSet()
    }
    val latencyMsText = "${slice.analyzeLatencyUs / 1000}.${(slice.analyzeLatencyUs % 1000) / 100} ms"

    LaunchedEffect(slice.focusLine) {
        val target = slice.focusLine
        if (target != null && target in 1..lines.size) {
            // 3 header items precede line 1 (header, actions, editor_top_cap)
            listState.animateScrollToItem((target + 2).coerceAtLeast(0))
        }
    }

    LazyColumn(
        state = listState,
        modifier = Modifier
            .fillMaxSize()
            .glacierTestTag("hpm.score.editor", "Read-only HCL source viewer for ${slice.fileRelPath}"),
        contentPadding = PaddingValues(spacing.md),
    ) {
        item(key = "score_header", contentType = "header") {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(bottom = spacing.lg),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Strategy Score", style = type.pageTitle, color = colors.ink)
                    Text("${slice.fileRelPath} \u00b7 intel $latencyMsText", style = type.hash, color = colors.ink3)
                }
                StatusPill(
                    glyph = GlacierStatusGlyph.SIMULATED,
                    label = if (slice.isReadOnlyMobile) "Read-only" else "Editable",
                    tone = GlacierPillTone.NEUTRAL,
                )
            }
        }

        // Action bar (>= 48dp touch targets)
        item(key = "score_actions", contentType = "actions") {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(bottom = spacing.lg),
                verticalArrangement = Arrangement.spacedBy(spacing.sm),
            ) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        onClick = {
                            val checked = onCompile()
                            liveDiagnostics = checked
                            val errorCount = checked.count { it.severity == DiagnosticSeverity.ERROR }
                            val warnCount = checked.count { it.severity == DiagnosticSeverity.WARNING }
                            when {
                                errorCount > 0 -> {
                                    compileNoticeSeverity = DiagnosticSeverity.ERROR
                                    compileNotice = "Offline hpm-hcl check failed ($errorCount errors, $warnCount warnings, $latencyMsText)."
                                }
                                warnCount > 0 -> {
                                    compileNoticeSeverity = DiagnosticSeverity.WARNING
                                    compileNotice = "Offline hpm-hcl check passed with $warnCount warnings ($latencyMsText)."
                                }
                                else -> {
                                    compileNoticeSeverity = DiagnosticSeverity.INFO
                                    compileNotice = "Offline hpm-hcl check passed (0 errors, $latencyMsText)."
                                }
                            }
                        },
                        border = BorderStroke(1.dp, colors.lineControl),
                        modifier = Modifier
                            .glacierMinTouchTarget()
                            .glacierTestTag("hpm.score.compile-btn", "Run offline HCL compile check"),
                    ) {
                        Text("Check HCL", style = type.label, color = colors.ink)
                    }
                    Button(
                        onClick = onSimulate,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.action,
                            contentColor = colors.onAction,
                        ),
                        modifier = Modifier
                            .glacierMinTouchTarget()
                            .glacierTestTag("hpm.score.simulate-btn", "Simulate strategy locally"),
                    ) {
                        Text("Simulate locally", style = type.label)
                    }
                    OutlinedButton(
                        onClick = onOpenHpmLink,
                        border = BorderStroke(1.dp, colors.lineHair),
                        modifier = Modifier
                            .glacierMinTouchTarget()
                            .glacierTestTag("hpm.score.handoff-desktop-btn", "Hand off to desktop IDE"),
                    ) {
                        Text("Edit on Desktop", style = type.label, color = colors.ink2)
                    }
                }

                compileNotice?.let {
                    val noticeColor = when (compileNoticeSeverity) {
                        DiagnosticSeverity.ERROR -> colors.emberInk
                        DiagnosticSeverity.WARNING -> colors.saffronInk
                        else -> colors.lagoonInk
                    }
                    Text(text = it, style = type.label, color = noticeColor)
                }
            }
        }

        // Opaque Layer-B code viewer top rule (ZERO translucency behind code per SPEC-16 §4.4!)
        item(key = "editor_top_cap", contentType = "editor_cap") {
            Spacer(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(colors.surface, RoundedCornerShape(topStart = 8.dp, topEnd = 8.dp))
                    .border(
                        colors.controlBorderWidthDp.dp,
                        colors.lineHair,
                        RoundedCornerShape(topStart = 8.dp, topEnd = 8.dp),
                    )
                    .height(8.dp),
            )
        }

        // Virtualized HCL source lines — remember(rawLine, ...) avoids re-running TOKEN_REGEX on recomposition!
        itemsIndexed(
            items = lines,
            key = { idx, _ -> "hcl_line_${idx + 1}" },
            contentType = { _, _ -> "code_line" },
        ) { idx, rawLine ->
            val lineNo = idx + 1
            ScoreCodeLineRow(
                lineNo = lineNo,
                rawLine = rawLine,
                isFocused = slice.focusLine == lineNo,
                severity = diagByLine[lineNo],
                verifiedSha256Prefixes = verifiedSha256Prefixes,
            )
        }

        item(key = "editor_bottom_cap", contentType = "editor_cap") {
            Spacer(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(colors.surface, RoundedCornerShape(bottomStart = 8.dp, bottomEnd = 8.dp))
                    .border(
                        colors.controlBorderWidthDp.dp,
                        colors.lineHair,
                        RoundedCornerShape(bottomStart = 8.dp, bottomEnd = 8.dp),
                    )
                    .height(8.dp),
            )
        }

        // Diagnostics list (hpm.score.diagnostics-list)
        item(key = "diagnostics_header", contentType = "section_header") {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = spacing.lg, bottom = 8.dp)
                    .glacierTestTag("hpm.score.diagnostics-list", "HCL diagnostics (${liveDiagnostics.size})"),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                HorizontalDivider(color = colors.lineHair)
                Spacer(modifier = Modifier.height(2.dp))
                Text("Diagnostics (${liveDiagnostics.size})", style = type.title, color = colors.ink)
            }
        }

        itemsIndexed(
            items = liveDiagnostics,
            key = { idx, diag -> "diag_${idx}_${diag.code}_${diag.line}_${diag.column}" },
            contentType = { _, _ -> "diagnostic" },
        ) { _, diag ->
            val (glyph, fg, bg, border) = when (diag.severity) {
                DiagnosticSeverity.ERROR -> Quad(GlacierStatusGlyph.FAILED, colors.emberInk, colors.emberWash, colors.emberInk)
                DiagnosticSeverity.WARNING -> Quad(GlacierStatusGlyph.CAUTION, colors.saffronInk, colors.saffronWash, colors.cautionBorder)
                DiagnosticSeverity.INFO -> Quad(GlacierStatusGlyph.SUCCEEDED, colors.lagoonInk, colors.lagoonWash, colors.lagoonInk)
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(bottom = 8.dp)
                    .background(bg, RoundedCornerShape(6.dp))
                    .border(1.dp, border, RoundedCornerShape(6.dp))
                    .padding(10.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.Top,
            ) {
                GlacierStatusGlyphView(glyph = glyph, size = 16.dp)
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text("${diag.code} \u00b7 line ${diag.line}:${diag.column}", style = type.hash, color = fg)
                    Text(diag.message, style = type.body, color = colors.ink)
                    diag.quickFixLabel?.let { qf ->
                        Text("Suggested: $qf", style = type.axisTick, color = fg)
                    }
                }
            }
        }

        // Unified HCL Diff summary
        if (slice.diffSummary.isNotEmpty()) {
            item(key = "diff_header", contentType = "section_header") {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = spacing.lg, bottom = 4.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    HorizontalDivider(color = colors.lineHair)
                    Spacer(modifier = Modifier.height(4.dp))
                    Text("Pending plan diff", style = type.title, color = colors.ink)
                }
            }
            itemsIndexed(
                items = slice.diffSummary,
                key = { idx, _ -> "diff_$idx" },
                contentType = { _, _ -> "diff_line" },
            ) { _, line ->
                val diffColor = when {
                    line.startsWith("+") -> colors.lagoonInk
                    line.startsWith("-") -> colors.emberInk
                    else -> colors.saffronInk
                }
                Text(
                    text = line,
                    style = type.code,
                    color = diffColor,
                    modifier = Modifier.padding(vertical = 2.dp),
                )
            }
        }

        // ADR-025 SHA-256 Protocol Module Catalog
        item(key = "catalog_header", contentType = "section_header") {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = spacing.lg, bottom = 6.dp)
                    .glacierTestTag("hpm.score.module-catalog", "ADR-025 verified protocol module catalog"),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                HorizontalDivider(color = colors.lineHair)
                Spacer(modifier = Modifier.height(2.dp))
                Text("ADR-025 pinned modules", style = type.title, color = colors.ink)
            }
        }

        items(
            items = slice.moduleCatalog,
            key = { it.moduleId },
            contentType = { "module_pin" },
        ) { mod ->
            Column(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 6.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(mod.protocolName, style = type.bodyMediumWeight, color = colors.ink)
                        Text(mod.chainScope, style = type.axisTick, color = colors.ink3)
                    }
                    Text(
                        text = if (mod.verified) mod.sha256Short else "${mod.sha256Short} (unverified)",
                        style = type.hash,
                        color = if (mod.verified) colors.lagoonInk else colors.ink2,
                    )
                }
                HorizontalDivider(color = colors.lineHair)
            }
        }
    }
}

@Composable
private fun ScoreCodeLineRow(
    lineNo: Int,
    rawLine: String,
    isFocused: Boolean,
    severity: DiagnosticSeverity?,
    verifiedSha256Prefixes: Set<String>,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val highlighted = remember(rawLine, colors, severity, verifiedSha256Prefixes) {
        highlightHclLine(rawLine, colors, severity, verifiedSha256Prefixes)
    }
    // focusLine uses semantic focusLineWash (ice wash — fixes saffron-wash editor leak!)
    val rowBg = when {
        isFocused -> colors.focusLineWash
        severity == DiagnosticSeverity.ERROR -> colors.emberWash.copy(alpha = 0.55f)
        else -> colors.surface
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(rowBg)
            .padding(horizontal = 10.dp, vertical = 1.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = lineNo.toString().padStart(2, ' '),
            style = type.hash,
            color = if (isFocused) colors.signalInk else colors.ink3,
            modifier = Modifier.width(28.dp),
        )
        Spacer(modifier = Modifier.width(8.dp))
        Text(
            text = highlighted,
            style = type.code,
            softWrap = false,
            modifier = Modifier
                .weight(1f)
                .horizontalScroll(rememberScrollState()),
        )
    }
}

private data class Quad<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)
