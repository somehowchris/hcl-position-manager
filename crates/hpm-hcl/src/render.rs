//! Zero-`dyn` `miette` graphical diagnostic renderer for [`Diagnostic`] and
//! [`DiagnosticEnvelope`] (`SPEC-01 §8.3`).
//!
//! A shared `LineTable` locates snippets in `O(log L)` and lets
//! single-label diagnostics scan only the lines they display, across all themes.
//! Two labels can use independent snippets or share one when a multiline
//! highlight follows another label on separate lines.
//! Other layouts lazily share a `NamedSource` and a `GraphicalReportHandler` per pass.

use core::fmt::Write as _;
use std::sync::Arc;

use hpm_domain::{Diagnostic, DiagnosticEnvelope, Severity, SourceFile, SourceSpan};
use miette::{
    GraphicalReportHandler, GraphicalTheme, LabeledSpan, MietteDiagnostic, NamedSource, Report,
    Severity as MietteSeverity,
};

/// Visual color/glyph style for rendered `miette` reports.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed terminal rendering style switch replacing boolean flags"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RenderTheme {
    /// Unicode box drawing without ANSI color escapes (ideal for deterministic snapshots & logs).
    UnicodeNoColor,
    /// Plain ASCII box drawing without ANSI color escapes.
    AsciiNoColor,
    /// Full Unicode box drawing with ANSI terminal colors.
    UnicodeColor,
}

/// Width passed to `miette::GraphicalReportHandler::with_width`.
const MIETTE_RENDER_WIDTH: usize = 120;
/// Tab stops start at column zero of the source text, after the gutter.
const MIETTE_TAB_WIDTH: usize = 4;
/// Conservative safe upper bound for printable ASCII message lines so `textwrap` is identity.
const FAST_MAX_MESSAGE_LEN: usize = 108;
/// Conservative safe upper bound for printable ASCII help / fix-it lines so `textwrap` is identity.
const FAST_MAX_HELP_LINE_LEN: usize = 100;
/// Conservative bound for the text attached to a highlight.
const FAST_MAX_LABEL_LEN: usize = 100;
/// Conservative safe upper bound for rendered file path inside the header box.
const FAST_MAX_PATH_LEN: usize = 80;

/// Converts a single [`Diagnostic`] into a [`miette::Report`] attached to `source`.
#[must_use]
pub fn diagnostic_to_miette_report(diag: &Diagnostic, source: &SourceFile) -> Report {
    let miette_diag = build_miette_diagnostic(diag, source);
    let named = NamedSource::new(source.path(), source.text().to_owned()).with_language("hcl");
    Report::new(miette_diag).with_source_code(named)
}

/// Renders a single [`Diagnostic`] into a formatted `miette` graphical string.
#[must_use]
pub fn render_diagnostic(diag: &Diagnostic, source: &SourceFile, theme: RenderTheme) -> String {
    let mut out = String::with_capacity(256);
    let table = LineTable::new(source.text());
    let mut fallback: Option<SharedMietteFallback> = None;
    render_single_into(&mut out, diag, source, &table, theme, &mut fallback);
    out
}

/// Renders every diagnostic inside a [`DiagnosticEnvelope`] in canonical order.
#[must_use]
pub fn render_envelope(
    envelope: &DiagnosticEnvelope,
    source: &SourceFile,
    theme: RenderTheme,
) -> String {
    if envelope.diagnostics.is_empty() {
        return String::new();
    }
    let table = LineTable::new(source.text());
    let mut fallback: Option<SharedMietteFallback> = None;
    let mut out = String::with_capacity(envelope.diagnostics.len().saturating_mul(256));
    for (idx, diag) in envelope.diagnostics.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        render_single_into(&mut out, diag, source, &table, theme, &mut fallback);
    }
    out
}

struct SharedMietteFallback {
    handler: GraphicalReportHandler,
    source: Arc<NamedSource<Arc<str>>>,
}

impl SharedMietteFallback {
    fn new(source: &SourceFile, theme: RenderTheme) -> Self {
        Self {
            handler: make_handler(theme),
            source: Arc::new(
                NamedSource::new(source.path(), Arc::<str>::from(source.text()))
                    .with_language("hcl"),
            ),
        }
    }
}

fn render_single_into(
    out: &mut String,
    diag: &Diagnostic,
    source: &SourceFile,
    table: &LineTable,
    theme: RenderTheme,
    fallback: &mut Option<SharedMietteFallback>,
) {
    if try_render_fast_snippet(out, diag, source, table, theme) {
        return;
    }
    let shared = fallback.get_or_insert_with(|| SharedMietteFallback::new(source, theme));
    let miette_diag = build_miette_diagnostic(diag, source);
    let report = Report::new(miette_diag).with_source_code(Arc::clone(&shared.source));
    if shared.handler.render_report(out, report.as_ref()).is_err() {
        let loc = diag.primary_span.map_or_else(
            || source.path().to_owned(),
            |s| {
                let lc = source.line_col(s.start);
                format!("{}:{}:{}", source.path(), lc.line, lc.col)
            },
        );
        let _ = writeln!(out, "[{}] {loc}: {}", diag.code, diag.message);
    }
}

fn build_miette_diagnostic(diag: &Diagnostic, source: &SourceFile) -> MietteDiagnostic {
    let severity = match diag.severity {
        Severity::Error => MietteSeverity::Error,
        Severity::Warning => MietteSeverity::Warning,
        Severity::Note => MietteSeverity::Advice,
    };

    let mut miette_diag = MietteDiagnostic::new(diag.message.clone())
        .with_code(diag.code.as_str())
        .with_severity(severity);

    if let Some(help) = build_help_text(diag) {
        miette_diag = miette_diag.with_help(help);
    }

    let mut labels: Vec<LabeledSpan> = Vec::with_capacity(diag.labels.len().max(1));
    for lbl in &diag.labels {
        if lbl.span.file_id == source.id() {
            let (offset, len) = clamp_utf8_span(source, lbl.span);
            let labeled = if lbl.is_primary {
                LabeledSpan::new_primary_with_span(Some(lbl.message.clone()), (offset, len))
            } else {
                LabeledSpan::new_with_span(Some(lbl.message.clone()), (offset, len))
            };
            labels.push(labeled);
        }
    }
    if labels.is_empty()
        && let Some(span) = diag.primary_span
        && span.file_id == source.id()
    {
        let (offset, len) = clamp_utf8_span(source, span);
        labels.push(LabeledSpan::at(offset..offset.saturating_add(len), "here"));
    }

    if !labels.is_empty() {
        miette_diag = miette_diag.with_labels(labels);
    }

    miette_diag
}

fn make_handler(theme: RenderTheme) -> GraphicalReportHandler {
    let graphical_theme = match theme {
        RenderTheme::UnicodeNoColor => GraphicalTheme::unicode_nocolor(),
        RenderTheme::AsciiNoColor => GraphicalTheme::none(),
        RenderTheme::UnicodeColor => GraphicalTheme::unicode(),
    };
    GraphicalReportHandler::new_themed(graphical_theme)
        .with_width(MIETTE_RENDER_WIDTH)
        .tab_width(MIETTE_TAB_WIDTH)
}

fn build_help_text(diag: &Diagnostic) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(help) = &diag.help {
        parts.push(help.clone());
    }
    for rem in &diag.remediations {
        if rem.edits.is_empty() {
            parts.push(format!("fix-it: {}", rem.message));
        } else if rem.edits.len() == 1
            && let Some(only) = rem.edits.first()
        {
            parts.push(format!("fix-it ({}): `{}`", rem.message, only.replacement));
        } else {
            let replacements: Vec<&str> =
                rem.edits.iter().map(|e| e.replacement.as_str()).collect();
            parts.push(format!(
                "fix-it ({}): [{}]",
                rem.message,
                replacements
                    .iter()
                    .map(|r| format!("`{r}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n"))
    }
}

/// Maximum cached wrapped footer entries per `LineTable` render pass (`O(1)` bounded memory).
const MAX_FOOTER_CACHE_ENTRIES: usize = 64;

/// Lazily initialized, bounded cache of `miette`-wrapped help footers rendered without scanning
/// any source text (`MietteDiagnostic::new("x").with_help(...)`).
struct FooterWrapCache {
    theme: RenderTheme,
    handler: Option<GraphicalReportHandler>,
    entries: std::collections::HashMap<String, String>,
}

impl FooterWrapCache {
    fn new() -> Self {
        Self {
            theme: RenderTheme::UnicodeNoColor,
            handler: None,
            entries: std::collections::HashMap::new(),
        }
    }

    fn reset_for_theme(&mut self, theme: RenderTheme) {
        if self.theme != theme {
            self.entries.clear();
            self.handler = None;
            self.theme = theme;
        }
    }
}

/// Precomputed byte-offset index of every line start in a source file (`\n`, `\r\n`, or `\r`).
struct LineTable {
    starts: Vec<usize>,
    ends_with_newline: bool,
    has_bare_cr: bool,
    footer_cache: core::cell::RefCell<FooterWrapCache>,
}

impl LineTable {
    fn new(text: &str) -> Self {
        let bytes = text.as_bytes();
        let mut starts = Vec::with_capacity(bytes.len().saturating_div(32).saturating_add(2));
        starts.push(0);
        let mut has_bare_cr = false;
        let mut i = 0usize;
        while let Some(&b) = bytes.get(i) {
            if b == b'\r' {
                if bytes.get(i.saturating_add(1)).copied() == Some(b'\n') {
                    i = i.saturating_add(2);
                } else {
                    has_bare_cr = true;
                    i = i.saturating_add(1);
                }
                starts.push(i);
            } else if b == b'\n' {
                i = i.saturating_add(1);
                starts.push(i);
            } else {
                i = i.saturating_add(1);
            }
        }
        let ends_with_newline = !bytes.is_empty() && starts.last().copied() == Some(bytes.len());
        Self {
            starts,
            ends_with_newline,
            has_bare_cr,
            footer_cache: core::cell::RefCell::new(FooterWrapCache::new()),
        }
    }

    fn line_of(&self, offset: usize) -> usize {
        match self.starts.binary_search(&offset) {
            Ok(idx) => idx,
            Err(insert_pos) => insert_pos.saturating_sub(1),
        }
    }

    fn line_start(&self, line_idx: usize) -> Option<usize> {
        self.starts.get(line_idx).copied()
    }

    fn line_slice<'a>(&self, text: &'a str, line_idx: usize) -> Option<&'a str> {
        self.line_range(text, line_idx, line_idx)
    }

    /// Complete lines, including internal LF or CRLF separators but no final terminator.
    fn line_range<'a>(&self, text: &'a str, first: usize, last: usize) -> Option<&'a str> {
        let start = self.line_start(first)?;
        let end = self
            .line_start(last.saturating_add(1))
            .unwrap_or(text.len());
        let raw = text.get(start..end)?;
        let stripped = raw.strip_suffix('\n').unwrap_or(raw);
        Some(stripped.strip_suffix('\r').unwrap_or(stripped))
    }

    const fn logical_line_count(&self, text: &str) -> usize {
        if text.is_empty() {
            return 0;
        }
        if self.ends_with_newline {
            self.starts.len().saturating_sub(1)
        } else {
            self.starts.len()
        }
    }
}

#[derive(Clone, Copy)]
struct FastThemeGlyphs {
    sev_icon: &'static str,
    sev_prefix: &'static str,
    sev_suffix: &'static str,
    link_prefix: &'static str,
    link_suffix: &'static str,
    lineno_prefix: &'static str,
    lineno_suffix: &'static str,
    hl_prefix: &'static str,
    hl_suffix: &'static str,
    help_prefix: &'static str,
    help_suffix: &'static str,
    hbar: char,
    underline: char,
    vbar: char,
    vbar_break: char,
    ltop: char,
    lbot: char,
    lcross: char,
    rarrow: char,
    underbar: char,
    label_bot: &'static str,
}

const fn fast_theme_glyphs(theme: RenderTheme, severity: Severity) -> FastThemeGlyphs {
    match theme {
        RenderTheme::UnicodeNoColor => FastThemeGlyphs {
            sev_icon: match severity {
                Severity::Error => "×",
                Severity::Warning => "⚠",
                Severity::Note => "☞",
            },
            sev_prefix: "",
            sev_suffix: "",
            link_prefix: "",
            link_suffix: "",
            lineno_prefix: "",
            lineno_suffix: "",
            hl_prefix: "",
            hl_suffix: "",
            help_prefix: "",
            help_suffix: "",
            hbar: '─',
            underline: '─',
            vbar: '│',
            vbar_break: '·',
            ltop: '╭',
            lbot: '╰',
            lcross: '├',
            rarrow: '▶',
            underbar: '┬',
            label_bot: "╰──",
        },
        RenderTheme::AsciiNoColor => FastThemeGlyphs {
            sev_icon: match severity {
                Severity::Error => "x",
                Severity::Warning => "!",
                Severity::Note => ">",
            },
            sev_prefix: "",
            sev_suffix: "",
            link_prefix: "",
            link_suffix: "",
            lineno_prefix: "",
            lineno_suffix: "",
            hl_prefix: "",
            hl_suffix: "",
            help_prefix: "",
            help_suffix: "",
            hbar: '-',
            underline: '^',
            vbar: '|',
            vbar_break: ':',
            ltop: ',',
            lbot: '`',
            lcross: '|',
            rarrow: '>',
            underbar: '|',
            label_bot: "`--",
        },
        RenderTheme::UnicodeColor => FastThemeGlyphs {
            sev_icon: match severity {
                Severity::Error => "×",
                Severity::Warning => "⚠",
                Severity::Note => "☞",
            },
            sev_prefix: match severity {
                Severity::Error => "\x1b[31m",
                Severity::Warning => "\x1b[33m",
                Severity::Note => "\x1b[36m",
            },
            sev_suffix: "\x1b[0m",
            link_prefix: "\x1b[36;1;4m",
            link_suffix: "\x1b[0m",
            lineno_prefix: "\x1b[2m",
            lineno_suffix: "\x1b[0m",
            hl_prefix: "\x1b[35;1m",
            hl_suffix: "\x1b[0m",
            help_prefix: "\x1b[36m",
            help_suffix: "\x1b[0m",
            hbar: '─',
            underline: '─',
            vbar: '│',
            vbar_break: '·',
            ltop: '╭',
            lbot: '╰',
            lcross: '├',
            rarrow: '▶',
            underbar: '┬',
            label_bot: "╰──",
        },
    }
}

fn is_printable_ascii(s: &str) -> bool {
    s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

fn is_wrap_identity_ascii(s: &str, max_len: usize) -> bool {
    !s.is_empty() && s.len() <= max_len && !s.ends_with(' ') && is_printable_ascii(s)
}

fn help_is_fast_safe(diag: &Diagnostic) -> bool {
    if let Some(help) = &diag.help {
        if help.is_empty() {
            return false;
        }
        for line in help.split('\n') {
            if !is_wrap_identity_ascii(line, FAST_MAX_HELP_LINE_LEN) {
                return false;
            }
        }
    }
    for rem in &diag.remediations {
        if !is_printable_ascii(rem.message.as_str()) {
            return false;
        }
        let line_len = if rem.edits.is_empty() {
            // "fix-it: " + message
            8usize.saturating_add(rem.message.len())
        } else if rem.edits.len() == 1
            && let Some(only) = rem.edits.first()
        {
            if !is_printable_ascii(only.replacement.as_str()) {
                return false;
            }
            // "fix-it (" + message + "): `" + replacement + "`"
            13usize
                .saturating_add(rem.message.len())
                .saturating_add(only.replacement.len())
        } else {
            // "fix-it (" + message + "): [" + "`r`, `r`" + "]"
            let mut total = 13usize.saturating_add(rem.message.len());
            for (idx, edit) in rem.edits.iter().enumerate() {
                if !is_printable_ascii(edit.replacement.as_str()) {
                    return false;
                }
                if idx > 0 {
                    total = total.saturating_add(2);
                }
                total = total
                    .saturating_add(2)
                    .saturating_add(edit.replacement.len());
            }
            total
        };
        if line_len > FAST_MAX_HELP_LINE_LEN {
            return false;
        }
        if rem.edits.is_empty() && (rem.message.is_empty() || rem.message.ends_with(' ')) {
            return false;
        }
    }
    true
}

fn write_fast_help_lines(out: &mut String, diag: &Diagnostic, glyphs: &FastThemeGlyphs) {
    let mut emitted = false;
    let write_prefix = |buf: &mut String, first: &mut bool| {
        if *first {
            buf.push_str("        ");
        } else {
            buf.push_str(glyphs.help_prefix);
            buf.push_str("  help: ");
            buf.push_str(glyphs.help_suffix);
            *first = true;
        }
    };

    if let Some(help) = &diag.help {
        for line in help.split('\n') {
            write_prefix(out, &mut emitted);
            out.push_str(line);
            out.push('\n');
        }
    }
    for rem in &diag.remediations {
        write_prefix(out, &mut emitted);
        if rem.edits.is_empty() {
            out.push_str("fix-it: ");
            out.push_str(rem.message.as_str());
        } else if rem.edits.len() == 1
            && let Some(only) = rem.edits.first()
        {
            out.push_str("fix-it (");
            out.push_str(rem.message.as_str());
            out.push_str("): `");
            out.push_str(only.replacement.as_str());
            out.push('`');
        } else {
            out.push_str("fix-it (");
            out.push_str(rem.message.as_str());
            out.push_str("): [");
            for (idx, edit) in rem.edits.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                out.push('`');
                out.push_str(edit.replacement.as_str());
                out.push('`');
            }
            out.push(']');
        }
        out.push('\n');
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FastHelpMode {
    InlineAscii,
    CachedMietteFooter,
}

struct FastSnippetPlan<'a> {
    glyphs: &'a FastThemeGlyphs,
    help_mode: FastHelpMode,
    path: &'a str,
    line_no: usize,
    last_line_no: usize,
    byte_col0: usize,
    underline_col0: usize,
    span_len: usize,
    highlighted: &'a str,
    before_line: Option<&'a str>,
    after_line: Option<&'a str>,
    lbl_msg: &'a str,
}

// Without an underline, miette copies even wide or combining characters verbatim.
// Only an initial run of tabs can be expanded without tracking character widths.
fn unmarked_line_safe(line: &str) -> bool {
    let text = line.trim_start_matches('\t');
    is_printable_ascii(text) || (!text.is_ascii() && !text.contains(char::is_control))
}

// The header counts source bytes. For the underline, each initial tab advances
// a full tab stop and each printable ASCII byte through the span adds one cell.
fn underline_column(line: &str, byte_col0: usize, span_len: usize) -> Option<usize> {
    let (prefix, rest) = line.split_at_checked(byte_col0)?;
    let (span, suffix) = rest.split_at_checked(span_len)?;
    let ascii = prefix.trim_start_matches('\t');
    if !is_printable_ascii(ascii) || !is_printable_ascii(span) || suffix.contains(char::is_control)
    {
        return None;
    }
    let tabs = prefix.len().checked_sub(ascii.len())?;
    tabs.checked_mul(MIETTE_TAB_WIDTH)?.checked_add(ascii.len())
}

struct SecondHighlight<'a> {
    plan: FastSnippetPlan<'a>,
    shared: Option<SharedContext<'a>>,
}

struct SharedContext<'a> {
    between: &'a str,
    anchor_right: bool,
}

fn plan_fast_snippet<'a>(
    diag: &'a Diagnostic,
    source: &'a SourceFile,
    table: &LineTable,
    glyphs: &'a FastThemeGlyphs,
) -> Option<(FastSnippetPlan<'a>, Option<SecondHighlight<'a>>)> {
    if table.has_bare_cr {
        return None;
    }
    let path = source.path();
    // `miette` never wraps `[path:line:col]`, so allow real OS paths well past `PATH_MAX`
    // while keeping `FAST_MAX_PATH_LEN` anchored.
    let max_path_len = FAST_MAX_PATH_LEN.saturating_mul(64);
    if path.is_empty() || path.len() > max_path_len || !is_printable_ascii(path) {
        return None;
    }
    if !is_wrap_identity_ascii(diag.message.as_str(), FAST_MAX_MESSAGE_LEN) {
        return None;
    }
    let help_mode = if help_is_fast_safe(diag) {
        FastHelpMode::InlineAscii
    } else {
        FastHelpMode::CachedMietteFooter
    };

    // Match build_miette_diagnostic: only synthesize "here" without in-file labels.
    let mut labels = diag
        .labels
        .iter()
        .filter(|label| label.span.file_id == source.id())
        .map(|label| (label.span, label.message.as_str(), label.is_primary));
    let mut first = labels.next().or_else(|| {
        diag.primary_span
            .filter(|span| span.file_id == source.id())
            .map(|span| (span, "here", true))
    })?;
    let plan = |(span, msg, _)| plan_fast_label(source, table, glyphs, help_mode, span, msg);
    let Some(mut second) = labels.next() else {
        return Some((plan(first)?, None));
    };
    if labels.next().is_some() {
        return None;
    }
    // miette assigns colors in source order, independent of which label is primary.
    if first.0.start > second.0.start {
        core::mem::swap(&mut first, &mut second);
    }
    let left = plan(first)?;
    let right = plan(second)?;
    // In miette 7.6, render_snippets merges when left.line() + left.line_count()
    // reaches right.line(). With one context line, line() is zero-based and
    // line_count() counts newlines from the start of the file through the trailing
    // context. Merely checking whether the displayed ranges overlap is insufficient.
    let left_start = left.line_no.saturating_sub(2);
    let left_count = left.last_line_no.checked_add(1)?;
    let shared = if left_start.checked_add(left_count)? >= right.line_no.saturating_sub(2) {
        // A multiline trailing operand can share a gutter with an earlier
        // highlight if the two never occupy the same source line.
        if right.line_no == right.last_line_no {
            return None;
        }
        if left.last_line_no >= right.line_no {
            return None;
        }
        // Plans are one-based. Keep terminators to retain blank lines in the gap.
        let start = table.line_start(left.last_line_no)?;
        let end = table.line_start(right.line_no.checked_sub(1)?)?;
        let between = source.text().get(start..end)?;
        if !between.lines().all(unmarked_line_safe) {
            return None;
        }
        Some(SharedContext {
            between,
            // Anchor to the first primary label in source order or the first label.
            anchor_right: second.2 && !first.2,
        })
    } else {
        None
    };
    Some((
        left,
        Some(SecondHighlight {
            plan: right,
            shared,
        }),
    ))
}

fn plan_fast_label<'a>(
    source: &'a SourceFile,
    table: &LineTable,
    glyphs: &'a FastThemeGlyphs,
    help_mode: FastHelpMode,
    span: SourceSpan,
    lbl_msg: &'a str,
) -> Option<FastSnippetPlan<'a>> {
    let text = source.text();
    let total_lines = table.logical_line_count(text);
    if lbl_msg.len() > FAST_MAX_LABEL_LEN || !is_printable_ascii(lbl_msg) {
        return None;
    }

    let (offset, span_len) = clamp_utf8_span(source, span);
    let span_end = offset.checked_add(span_len)?;
    // Keep 0-length spans on the shared miette fallback to preserve miette's exact boundary rules.
    if span_len == 0 || span_end > text.len() {
        return None;
    }

    let li = table.line_of(offset);
    let end_li = table.line_of(span_end.saturating_sub(1));
    if end_li >= total_lines {
        return None;
    }
    let line_start = table.line_start(li)?;
    let cur_line = table.line_slice(text, li)?;
    let byte_col0 = offset.checked_sub(line_start)?;
    let highlighted = if li == end_li {
        cur_line
    } else {
        table.line_range(text, li, end_li)?
    };
    // miette's context rules change when the first or last byte is a terminator.
    if byte_col0 >= cur_line.len() || byte_col0.saturating_add(span_len) > highlighted.len() {
        return None;
    }

    let before_line = li
        .checked_sub(1)
        .and_then(|prev| table.line_slice(text, prev));
    let after_line = end_li
        .checked_add(1)
        .filter(|&next| next < total_lines)
        .and_then(|next| table.line_slice(text, next));

    let mut context = before_line.into_iter().chain(after_line);
    let underline_col0 = if li == end_li {
        if !context.all(unmarked_line_safe) {
            return None;
        }
        underline_column(cur_line, byte_col0, span_len)?
    } else {
        if !is_printable_ascii(cur_line)
            || !context.all(is_printable_ascii)
            || !highlighted.lines().skip(1).all(unmarked_line_safe)
        {
            return None;
        }
        byte_col0
    };

    Some(FastSnippetPlan {
        glyphs,
        help_mode,
        path: source.path(),
        line_no: li.saturating_add(1),
        last_line_no: end_li.saturating_add(1),
        byte_col0,
        underline_col0,
        span_len,
        highlighted,
        before_line,
        after_line,
        lbl_msg,
    })
}

/// Renders a wrapped / non-ASCII `help` footer via sourceless `MietteDiagnostic::new("x")`
/// cached inside `table.footer_cache`, guaranteeing byte-exact `textwrap` Knuth-Plass parity
/// with zero source-file scanning.
fn write_cached_miette_footer(
    out: &mut String,
    diag: &Diagnostic,
    table: &LineTable,
    theme: RenderTheme,
) -> bool {
    let help_key: std::borrow::Cow<'_, str> = if diag.remediations.is_empty() {
        match diag.help.as_deref() {
            Some(help) => std::borrow::Cow::Borrowed(help),
            None => return true,
        }
    } else {
        match build_help_text(diag) {
            Some(built) => std::borrow::Cow::Owned(built),
            None => return true,
        }
    };

    let Ok(mut cache) = table.footer_cache.try_borrow_mut() else {
        return false;
    };
    cache.reset_for_theme(theme);
    if let Some(cached) = cache.entries.get(help_key.as_ref()) {
        out.push_str(cached);
        return true;
    }

    let handler = cache.handler.get_or_insert_with(|| make_handler(theme));
    let miette_diag = MietteDiagnostic::new("x").with_help(String::from(help_key.as_ref()));
    let report = Report::new(miette_diag);
    let mut rendered = String::with_capacity(help_key.len().saturating_add(64));
    if handler
        .render_report(&mut rendered, report.as_ref())
        .is_err()
    {
        return false;
    }
    let Some((_, footer)) = rendered.split_once('\n') else {
        return false;
    };
    out.push_str(footer);
    if cache.entries.len() < MAX_FOOTER_CACHE_ENTRIES {
        cache
            .entries
            .insert(help_key.into_owned(), String::from(footer));
    }
    true
}

fn write_fast_header(out: &mut String, diag: &Diagnostic, glyphs: &FastThemeGlyphs) {
    // Header: `<sev_prefix><code><sev_suffix>\n\n  <sev_prefix><sev_icon><sev_suffix> <message>\n`
    let _ = writeln!(
        out,
        "{}{}{}\n",
        glyphs.sev_prefix,
        diag.code.as_str(),
        glyphs.sev_suffix
    );
    let _ = writeln!(
        out,
        "  {}{}{} {}",
        glyphs.sev_prefix, glyphs.sev_icon, glyphs.sev_suffix, diag.message
    );
}

/// Render supported highlights with the same layout as miette.
/// Returns `false` without changing `out` when the full handler is needed.
fn try_render_fast_snippet(
    out: &mut String,
    diag: &Diagnostic,
    source: &SourceFile,
    table: &LineTable,
    theme: RenderTheme,
) -> bool {
    let glyphs = fast_theme_glyphs(theme, diag.severity);
    let Some((plan, second)) = plan_fast_snippet(diag, source, table, &glyphs) else {
        return false;
    };
    let saved_len = out.len();
    write_fast_header(out, diag, &glyphs);
    if let Some(SecondHighlight {
        plan: mut other,
        shared,
    }) = second
    {
        let mut second_glyphs = glyphs;
        if theme == RenderTheme::UnicodeColor {
            second_glyphs.hl_prefix = "\x1b[33;1m";
        }
        other.glyphs = &second_glyphs;
        if let Some(shared) = shared {
            emit_fast_snippet_body(out, &plan, Some((&other, shared)));
        } else {
            emit_fast_snippet_body(out, &plan, None);
            emit_fast_snippet_body(out, &other, None);
        }
    } else {
        emit_fast_snippet_body(out, &plan, None);
    }
    match plan.help_mode {
        FastHelpMode::InlineAscii => {
            write_fast_help_lines(out, diag, &glyphs);
            true
        }
        FastHelpMode::CachedMietteFooter => {
            if write_cached_miette_footer(out, diag, table, theme) {
                true
            } else {
                out.truncate(saved_len);
                false
            }
        }
    }
}

fn write_numbered_source_line(
    out: &mut String,
    plan: &FastSnippetPlan<'_>,
    line_no: usize,
    lineno_w: usize,
    mut content: &str,
    gutter: usize,
) {
    let glyphs = plan.glyphs;
    let _ = write!(
        out,
        " {}{:>w$}{} {} ",
        glyphs.lineno_prefix,
        line_no,
        glyphs.lineno_suffix,
        glyphs.vbar,
        w = lineno_w
    );
    if plan.line_no != plan.last_line_no && (plan.line_no..=plan.last_line_no).contains(&line_no) {
        // The two highlights may use different colors in a single gutter.
        // miette styles the three arrow glyphs individually.
        let (on, off) = (glyphs.hl_prefix, glyphs.hl_suffix);
        if line_no == plan.line_no || line_no == plan.last_line_no {
            let corner = if line_no == plan.line_no {
                glyphs.ltop
            } else {
                glyphs.lcross
            };
            let _ = write!(
                out,
                "{on}{corner}{off}{on}{}{off}{on}{}{off} ",
                glyphs.hbar, glyphs.rarrow
            );
        } else {
            let _ = write!(out, "{on}{}{off}   ", glyphs.vbar);
        }
    } else {
        push_spaces(out, gutter);
    }
    // Each leading tab starts exactly on a tab stop.
    while let Some(rest) = content.strip_prefix('\t') {
        push_spaces(out, MIETTE_TAB_WIDTH);
        content = rest;
    }
    out.push_str(content);
    out.push('\n');
}

fn write_highlight(out: &mut String, plan: &FastSnippetPlan<'_>, lineno_w: usize, gutter: usize) {
    let glyphs = plan.glyphs;
    let line_no = plan.line_no;
    if line_no == plan.last_line_no {
        write_numbered_source_line(out, plan, line_no, lineno_w, plan.highlighted, gutter);
        write_single_line_label(out, plan, lineno_w, gutter);
    } else {
        for (number, line) in (line_no..=plan.last_line_no).zip(plan.highlighted.lines()) {
            write_numbered_source_line(out, plan, number, lineno_w, line, gutter);
        }
        // miette paints the corner, three gutter bars, final bar and label separately.
        let (on, off) = (glyphs.hl_prefix, glyphs.hl_suffix);
        let bar = glyphs.hbar;
        push_spaces(out, lineno_w.saturating_add(2));
        let _ = writeln!(
            out,
            "{} {on}{}{off}{on}{bar}{bar}{bar}{off}{on}{bar}{off} {on}{}{off}",
            glyphs.vbar_break, glyphs.lbot, plan.lbl_msg
        );
    }
}

fn emit_fast_snippet_body(
    out: &mut String,
    plan: &FastSnippetPlan<'_>,
    shared: Option<(&FastSnippetPlan<'_>, SharedContext<'_>)>,
) {
    let glyphs = plan.glyphs;
    let (last, anchor) = match &shared {
        Some((other, context)) => (*other, if context.anchor_right { *other } else { plan }),
        None => (plan, plan),
    };
    let line_no = anchor.line_no;
    let col1 = anchor.byte_col0.saturating_add(1);
    let max_shown_line = last
        .last_line_no
        .saturating_add(usize::from(last.after_line.is_some()));
    let lineno_w = decimal_digits(max_shown_line);

    // Top border: `<spaces>╭─[<link_prefix><path>:<line>:<col><link_suffix>]\n`
    push_spaces(out, lineno_w.saturating_add(2));
    let _ = writeln!(
        out,
        "{}{}[{}{}:{line_no}:{col1}{}]",
        glyphs.ltop, glyphs.hbar, glyphs.link_prefix, plan.path, glyphs.link_suffix
    );

    // Non-overlapping highlights need at most one four-column gutter.
    // Reserve it on every line, including a preceding single-line underline.
    let gutter = if plan.line_no != plan.last_line_no || last.line_no != last.last_line_no {
        4
    } else {
        0
    };
    if let Some(prev) = plan.before_line {
        write_numbered_source_line(
            out,
            plan,
            plan.line_no.saturating_sub(1),
            lineno_w,
            prev,
            gutter,
        );
    }
    write_highlight(out, plan, lineno_w, gutter);
    if let Some((other, context)) = shared {
        for (number, line) in (plan.last_line_no.saturating_add(1)..).zip(context.between.lines()) {
            write_numbered_source_line(out, plan, number, lineno_w, line, gutter);
        }
        write_highlight(out, other, lineno_w, gutter);
    }
    if let Some(next) = last.after_line {
        write_numbered_source_line(out, last, max_shown_line, lineno_w, next, gutter);
    }

    // Bottom border: `<spaces>╰────\n`
    push_spaces(out, lineno_w.saturating_add(2));
    out.push(glyphs.lbot);
    push_repeat(out, glyphs.hbar, 4);
    out.push('\n');
}

fn write_single_line_label(
    out: &mut String,
    plan: &FastSnippetPlan<'_>,
    lineno_w: usize,
    gutter: usize,
) {
    let glyphs = plan.glyphs;
    let col0 = plan.underline_col0;
    let len = plan.span_len;
    // Underline bar (`vbar_offset = start + len / 2`, matching `miette::GraphicalReportHandler`)
    let mid = len / 2;
    out.push(' ');
    push_spaces(out, lineno_w);
    let _ = write!(out, " {} ", glyphs.vbar_break);
    push_spaces(out, gutter);
    out.push_str(glyphs.hl_prefix);
    push_spaces(out, col0);
    push_repeat(out, glyphs.underline, mid);
    out.push(glyphs.underbar);
    push_repeat(
        out,
        glyphs.underline,
        len.saturating_sub(mid).saturating_sub(1),
    );
    out.push_str(glyphs.hl_suffix);
    out.push('\n');

    // Label connector line (matches `FancySpan::label_parts` + `write_label_text` styling)
    out.push(' ');
    push_spaces(out, lineno_w);
    let _ = write!(out, " {} ", glyphs.vbar_break);
    push_spaces(out, gutter.saturating_add(col0).saturating_add(mid));
    let _ = writeln!(
        out,
        "{}{} {}{}{}{}",
        glyphs.hl_prefix,
        glyphs.label_bot,
        glyphs.hl_prefix,
        plan.lbl_msg,
        glyphs.hl_suffix,
        glyphs.hl_suffix
    );
}

const fn decimal_digits(mut n: usize) -> usize {
    let mut digits = 1usize;
    while n >= 10 {
        n /= 10;
        digits = digits.saturating_add(1);
    }
    digits
}

fn push_spaces(out: &mut String, count: usize) {
    for _ in 0..count {
        out.push(' ');
    }
}

fn push_repeat(out: &mut String, ch: char, count: usize) {
    for _ in 0..count {
        out.push(ch);
    }
}

/// Clamps any [`SourceSpan`] strictly onto valid UTF-8 character boundaries inside `source` so
/// `miette` rendering can NEVER panic on multibyte UTF-8 characters or EOF spans.
fn clamp_utf8_span(source: &SourceFile, span: SourceSpan) -> (usize, usize) {
    let text = source.text();
    let max_len = text.len();
    let raw_start = usize::try_from(span.start).unwrap_or(max_len).min(max_len);
    let raw_end = usize::try_from(span.end).unwrap_or(max_len).min(max_len);
    let start = text.floor_char_boundary(raw_start);
    let end = text.ceil_char_boundary(raw_end.max(start));
    let len = end.saturating_sub(start);
    (start, len)
}

#[cfg(test)]
mod tests {
    use core::fmt::Write as _;

    use hpm_domain::{
        DiagCode, Diagnostic, DiagnosticEnvelope, DiagnosticLabel, FileId, FixApplicability,
        Remediation, Severity, SourceFile, SourceSpan, TextEdit,
    };

    use super::{
        LineTable, RenderTheme, diagnostic_to_miette_report, make_handler, render_diagnostic,
        render_envelope, try_render_fast_snippet,
    };

    fn reference_render_envelope(
        envelope: &DiagnosticEnvelope,
        source: &SourceFile,
        theme: RenderTheme,
    ) -> String {
        let handler = make_handler(theme);
        let mut out = String::new();
        for (idx, diag) in envelope.diagnostics.iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            let report = diagnostic_to_miette_report(diag, source);
            let mut single = String::new();
            let rendered = handler.render_report(&mut single, report.as_ref());
            assert!(rendered.is_ok(), "miette reference render failed");
            out.push_str(&single);
        }
        out
    }

    fn make_diag_with_severity(
        severity: Severity,
        code: DiagCode,
        msg: &str,
        span: SourceSpan,
        label_msg: Option<&str>,
    ) -> Diagnostic {
        let mut diag = Diagnostic::new(code, msg).with_span(span);
        diag.severity = severity;
        if let Some(lm) = label_msg {
            diag = diag.with_label(DiagnosticLabel {
                span,
                message: lm.to_owned(),
                is_primary: true,
            });
        }
        diag
    }

    fn attach_help_and_edits(diag: Diagnostic, span: SourceSpan, variant: usize) -> Diagnostic {
        match variant {
            0 => diag,
            1 => diag.with_help("check block schema"),
            2 => diag
                .with_help("check block schema\nsecond help line")
                .with_remediation(Remediation {
                    message: "remove field".to_owned(),
                    applicability: FixApplicability::MachineApplicable,
                    edits: Vec::new(),
                }),
            _ => diag
                .with_help("replace value")
                .with_remediation(Remediation {
                    message: "single edit".to_owned(),
                    applicability: FixApplicability::MachineApplicable,
                    edits: vec![TextEdit {
                        span,
                        replacement: "\"mainnet\"".to_owned(),
                    }],
                })
                .with_remediation(Remediation {
                    message: "multi edit".to_owned(),
                    applicability: FixApplicability::MaybeIncorrect,
                    edits: vec![
                        TextEdit {
                            span,
                            replacement: "a".to_owned(),
                        },
                        TextEdit {
                            span,
                            replacement: "b".to_owned(),
                        },
                    ],
                }),
        }
    }

    #[test]
    fn fast_path_matches_miette_byte_for_byte_across_severities_themes_and_span_lengths() {
        let src = SourceFile::new(
            FileId(0),
            "strategy.hcl",
            "line_zero_context = true\nposition \"alpha_beta_gamma\" {\n  chain = \"base\"\n  protocol = \"aave_v3\"\n}\n",
        )
        .expect("source file");

        let line2_start = "line_zero_context = true\n".len();
        let mut env = DiagnosticEnvelope::default();
        let severities = [Severity::Error, Severity::Warning, Severity::Note];

        for span_len in 0usize..=16usize {
            let sev = severities
                .get(span_len % severities.len())
                .copied()
                .expect("severity index");
            let start = u32::try_from(line2_start + (span_len % 5)).expect("u32");
            let end = start + u32::try_from(span_len).expect("u32");
            let span = SourceSpan::new(FileId(0), start, end);
            let label = if span_len == 3 {
                Some("")
            } else if span_len == 4 {
                None
            } else {
                Some("invalid token")
            };
            let diag =
                make_diag_with_severity(sev, DiagCode::E1001, "unexpected attribute", span, label);
            env.push(attach_help_and_edits(diag, span, span_len % 4));
        }

        let table = LineTable::new(src.text());
        for theme in [
            RenderTheme::UnicodeNoColor,
            RenderTheme::AsciiNoColor,
            RenderTheme::UnicodeColor,
        ] {
            let actual = render_envelope(&env, &src, theme);
            let expected = reference_render_envelope(&env, &src, theme);
            assert_eq!(actual, expected, "mismatch for theme {theme:?}");

            // Confirm single-diagnostic API matches too and non-zero spans hit fast path on NoColor.
            for (i, diag) in env.diagnostics.iter().enumerate() {
                let single_actual = render_diagnostic(diag, &src, theme);
                let mut single_env = DiagnosticEnvelope::default();
                single_env.push(diag.clone());
                let single_expected = reference_render_envelope(&single_env, &src, theme);
                assert_eq!(
                    single_actual, single_expected,
                    "render_diagnostic mismatch on idx={i} theme={theme:?}"
                );
                if matches!(
                    theme,
                    RenderTheme::UnicodeNoColor | RenderTheme::AsciiNoColor
                ) && let Some(sp) = diag.primary_span
                    && sp.end > sp.start
                {
                    let mut probe = String::new();
                    assert!(
                        try_render_fast_snippet(&mut probe, diag, &src, &table, theme),
                        "expected fast path on idx={i} theme={theme:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn fast_path_matches_miette_on_line_boundaries_crlf_and_trailing_newline_variants() {
        let cases = [
            ("single_no_nl.hcl", "locals { x = 1 }"),
            ("single_with_nl.hcl", "locals { x = 1 }\n"),
            ("two_lines_no_nl.hcl", "first = 1\nsecond = 2"),
            ("two_lines_with_nl.hcl", "first = 1\nsecond = 2\n"),
            ("crlf_lines.hcl", "first = 1\r\nsecond = 2\r\nthird = 3\r\n"),
            (
                "crlf_no_trailing.hcl",
                "first = 1\r\nsecond = 2\r\nthird = 3",
            ),
            ("empty_context_lines.hcl", "\nmiddle = 42\n\n"),
            (
                "gutter_width_rollover.hcl",
                "l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nl10\nl11\n",
            ),
        ];

        for (name, text) in cases {
            let src = SourceFile::new(FileId(0), name, text).expect("source");
            let mut env = DiagnosticEnvelope::default();
            let mut cursor = 0usize;
            for line in text.split('\n') {
                let clean = line.strip_suffix('\r').unwrap_or(line);
                if !clean.is_empty() {
                    let start = u32::try_from(cursor).expect("u32");
                    let end = start + u32::try_from(clean.len().min(4)).expect("u32");
                    let span = SourceSpan::new(FileId(0), start, end);
                    env.push(
                        make_diag_with_severity(
                            Severity::Error,
                            DiagCode::E1002,
                            "boundary check",
                            span,
                            Some("here"),
                        )
                        .with_help("verify line"),
                    );
                }
                cursor = cursor.saturating_add(line.len()).saturating_add(1);
            }
            for theme in [RenderTheme::UnicodeNoColor, RenderTheme::AsciiNoColor] {
                let actual = render_envelope(&env, &src, theme);
                let expected = reference_render_envelope(&env, &src, theme);
                assert_eq!(actual, expected, "boundary mismatch on {name} ({theme:?})");
            }
        }
    }

    const THEMES: [RenderTheme; 3] = [
        RenderTheme::UnicodeNoColor,
        RenderTheme::AsciiNoColor,
        RenderTheme::UnicodeColor,
    ];

    #[test]
    fn printable_source_and_context_match_miette_past_the_report_width() {
        for (width, eol) in [
            (8, "\n"),
            (100, "\r\n"),
            (101, "\n"),
            (120, "\r\n"),
            (121, "\n"),
            (65_536, "\r\n"),
        ] {
            // A highlight on line 99 makes the gutter grow to fit context line 100.
            let prefix = eol.repeat(97);
            let before = format!("{prefix}before{eol}");
            let line = format!(" {}~ ", "x".repeat(width - 3));
            let text = format!("{before}{line}{eol}after");
            let src = SourceFile::new(FileId(0), "wide.hcl", text).expect("source");
            let start = before.len();
            let end = start + width;
            let mut env = DiagnosticEnvelope::default();
            for (offset, len) in [
                (prefix.len(), 1),    // wide following context
                (start, width),       // even and odd underlines
                (end - 2, 2),         // '~' and trailing space
                (end - 1, 1),         // last column
                (end + eol.len(), 1), // wide preceding context, EOF without newline
            ] {
                let span = SourceSpan::new(
                    FileId(0),
                    u32::try_from(offset).expect("offset"),
                    u32::try_from(offset + len).expect("end"),
                );
                let diag = Diagnostic::new(DiagCode::E1001, "unexpected value")
                    .with_span(span)
                    .with_help("a long help message that wraps across lines ".repeat(4));
                env.push(diag);
            }
            let table = LineTable::new(src.text());
            for theme in THEMES {
                for diag in &env.diagnostics {
                    let mut out = String::new();
                    assert!(
                        try_render_fast_snippet(&mut out, diag, &src, &table, theme),
                        "expected fast path for width {width}, {theme:?}, {:?}",
                        diag.primary_span
                    );
                }
                assert_eq!(
                    render_envelope(&env, &src, theme),
                    reference_render_envelope(&env, &src, theme),
                    "width {width}, {theme:?}"
                );
            }
        }
    }

    #[test]
    fn wide_source_preserves_display_width_and_wrapping_fallbacks() {
        let wide = "x".repeat(128);
        for (text, message, label) in [
            (format!("{wide}\t\nhere"), "message", "label"),
            (format!("here\n{wide}é\t"), "message", "label"),
            (format!("{wide}\there"), "message", "label"),
            (format!("{wide}界here"), "message", "label"),
            (format!("here{wide}\x1f"), "message", "label"),
            (format!("{wide}\x7fhere"), "message", "label"),
            (format!("{wide}here"), wide.as_str(), "label"),
            (format!("{wide}here"), "message", wide.as_str()),
        ] {
            let start = u32::try_from(text.find("here").expect("highlight")).expect("offset");
            let src = SourceFile::new(FileId(0), "wide.hcl", text.as_str()).expect("source");
            let diag = make_diag_with_severity(
                Severity::Warning,
                DiagCode::W2005,
                message,
                SourceSpan::new(FileId(0), start, start + 4),
                Some(label),
            );
            let table = LineTable::new(src.text());
            let mut env = DiagnosticEnvelope::default();
            env.push(diag.clone());
            for theme in THEMES {
                let mut out = String::new();
                assert!(
                    !try_render_fast_snippet(&mut out, &diag, &src, &table, theme),
                    "expected fallback for {text:?}, {theme:?}"
                );
                assert!(out.is_empty(), "fallback must leave the buffer untouched");
                assert_eq!(
                    render_envelope(&env, &src, theme),
                    reference_render_envelope(&env, &src, theme),
                    "{theme:?}"
                );
            }
        }
    }

    #[test]
    fn highlight_padding_beyond_rust_format_width_limit() {
        // miette 7.6 passes the start column as a dynamic format width, which
        // panics above u16::MAX. Check the first such column directly.
        let start = u32::from(u16::MAX) + 1;
        let padding = " ".repeat(usize::try_from(start).expect("offset"));
        let src = SourceFile::new(FileId(0), "wide.hcl", format!("{padding}x")).expect("source");
        let diag = Diagnostic::new(DiagCode::E1001, "error").with_span(SourceSpan::new(
            FileId(0),
            start,
            start + 1,
        ));
        let expected = format!(
            "E1001\n\n  × error\n   ╭─[wide.hcl:1:65537]\n 1 │ {padding}x\n   · {padding}┬\n   · {padding}╰── here\n   ╰────\n"
        );
        assert_eq!(
            render_diagnostic(&diag, &src, RenderTheme::UnicodeNoColor),
            expected
        );
    }

    #[test]
    fn mixed_layouts_with_multiple_labels_tabs_and_unicode_match_miette() {
        let wide_line = format!("value = \"{}\"", "a".repeat(125));
        let text =
            format!("first = \"café € 🚀\"\n\tindented = 1\n{wide_line}\nalpha = 1\nbeta = 2\n");
        let src = SourceFile::new(FileId(0), "exotic.hcl", text.as_str()).expect("source");
        let mut env = DiagnosticEnvelope::default();

        // 1. Non-ASCII line
        env.push(make_diag_with_severity(
            Severity::Error,
            DiagCode::E1001,
            "unicode value",
            SourceSpan::new(FileId(0), 0, 5),
            Some("utf8"),
        ));

        // 2. Tab-indented line
        let tab_pos = text.find('\t').expect("tab");
        env.push(make_diag_with_severity(
            Severity::Warning,
            DiagCode::W2005,
            "tabbed line",
            SourceSpan::new(
                FileId(0),
                u32::try_from(tab_pos + 1).expect("u32"),
                u32::try_from(tab_pos + 9).expect("u32"),
            ),
            Some("tabbed"),
        ));

        // 3. Wide line with tabbed context
        let wide_pos = text.find("value =").expect("wide");
        env.push(make_diag_with_severity(
            Severity::Error,
            DiagCode::E1002,
            "wide line",
            SourceSpan::new(
                FileId(0),
                u32::try_from(wide_pos).expect("u32"),
                u32::try_from(wide_pos + 5).expect("u32"),
            ),
            Some("wide"),
        ));

        // 4. Multi-line span across alpha & beta
        let alpha_pos = text.find("alpha = 1").expect("alpha");
        let beta_end = text.len().saturating_sub(1);
        env.push(make_diag_with_severity(
            Severity::Error,
            DiagCode::E1003,
            "multiline span",
            SourceSpan::new(
                FileId(0),
                u32::try_from(alpha_pos).expect("u32"),
                u32::try_from(beta_end).expect("u32"),
            ),
            Some("spans two lines"),
        ));

        // 5. Multi-label diagnostic
        let mut multi_lbl = Diagnostic::new(DiagCode::E1004, "two labels")
            .with_span(SourceSpan::new(
                FileId(0),
                u32::try_from(alpha_pos).expect("u32"),
                u32::try_from(alpha_pos + 5).expect("u32"),
            ))
            .with_label(DiagnosticLabel {
                span: SourceSpan::new(
                    FileId(0),
                    u32::try_from(alpha_pos).expect("u32"),
                    u32::try_from(alpha_pos + 5).expect("u32"),
                ),
                message: "first".to_owned(),
                is_primary: true,
            })
            .with_label(DiagnosticLabel {
                span: SourceSpan::new(
                    FileId(0),
                    u32::try_from(alpha_pos + 8).expect("u32"),
                    u32::try_from(alpha_pos + 9).expect("u32"),
                ),
                message: "second".to_owned(),
                is_primary: false,
            });
        multi_lbl.severity = Severity::Note;
        env.push(multi_lbl);

        // 6. Diagnostic with no in-file span at all
        env.push(Diagnostic::new(
            DiagCode::E0001,
            "global error without span",
        ));

        for theme in [
            RenderTheme::UnicodeNoColor,
            RenderTheme::AsciiNoColor,
            RenderTheme::UnicodeColor,
        ] {
            let actual = render_envelope(&env, &src, theme);
            let expected = reference_render_envelope(&env, &src, theme);
            assert_eq!(actual, expected, "fallback mismatch for {theme:?}");
        }
    }

    #[test]
    fn fallback_handles_empty_remediation_earlier_unicode_and_bare_cr_identically() {
        // 1. Earlier non-ASCII line does not break fast-path ASCII diagnostic on a later line;
        //    empty remediation message falls back cleanly so textwrap trimming matches miette.
        let text = "header = \"café € 🚀\"\nline_two = 2\nline_three = 3\nalpha = 1\nbeta = 2\n";
        let src = SourceFile::new(FileId(0), "mixed.hcl", text).expect("source");
        let alpha_pos = text.find("alpha = 1").expect("alpha");
        let span = SourceSpan::new(
            FileId(0),
            u32::try_from(alpha_pos).expect("u32"),
            u32::try_from(alpha_pos + 5).expect("u32"),
        );
        let mut env = DiagnosticEnvelope::default();
        env.push(make_diag_with_severity(
            Severity::Error,
            DiagCode::E1001,
            "ascii diag after earlier utf8",
            span,
            Some("here"),
        ));
        env.push(
            make_diag_with_severity(
                Severity::Error,
                DiagCode::E1001,
                "empty fix-it message",
                span,
                Some("here"),
            )
            .with_remediation(Remediation {
                message: String::new(),
                applicability: FixApplicability::MachineApplicable,
                edits: Vec::new(),
            }),
        );
        for theme in [RenderTheme::UnicodeNoColor, RenderTheme::AsciiNoColor] {
            assert_eq!(
                render_envelope(&env, &src, theme),
                reference_render_envelope(&env, &src, theme),
                "mixed utf8 / empty remediation mismatch for {theme:?}"
            );
        }

        // 2. Bare CR line ending file falls back cleanly to miette.
        let bare_cr_src =
            SourceFile::new(FileId(0), "bare_cr.hcl", "first = 1\rsecond = 2\r").expect("source");
        let mut bare_cr_env = DiagnosticEnvelope::default();
        bare_cr_env.push(make_diag_with_severity(
            Severity::Error,
            DiagCode::E1001,
            "bare cr line",
            SourceSpan::new(FileId(0), 10, 16),
            Some("second"),
        ));
        for theme in [RenderTheme::UnicodeNoColor, RenderTheme::AsciiNoColor] {
            assert_eq!(
                render_envelope(&bare_cr_env, &bare_cr_src, theme),
                reference_render_envelope(&bare_cr_env, &bare_cr_src, theme),
                "bare CR mismatch for {theme:?}"
            );
        }
    }

    #[derive(Clone, Copy)]
    enum Layout {
        Indexed,
        Fallback,
    }

    fn assert_layout_parity(src: &SourceFile, env: &DiagnosticEnvelope, expected: Layout) {
        let table = LineTable::new(src.text());
        for theme in THEMES {
            for diag in &env.diagnostics {
                let mut out = String::from("prefix");
                let hit = try_render_fast_snippet(&mut out, diag, src, &table, theme);
                match expected {
                    Layout::Indexed => assert!(hit, "{theme:?}, {diag:?}"),
                    Layout::Fallback => {
                        assert!(!hit, "{theme:?}, {diag:?}");
                        assert_eq!(out, "prefix", "declined layout must leave output untouched");
                    }
                }
            }
            assert_eq!(
                render_envelope(env, src, theme),
                reference_render_envelope(env, src, theme),
                "{theme:?}, {:?}",
                src.text()
            );
        }
    }

    #[test]
    #[expect(
        clippy::unicode_not_nfc,
        reason = "the fixture must exercise a combining accent separately from the preceding e"
    )]
    fn single_line_tabs_and_unmarked_utf8_match_miette() {
        let wide_context = format!("\n{}é", "x".repeat(128));
        for (before, marked, after) in [
            ("\t", "x", ""),
            ("\t\t", "here", "\n"),
            ("\t   ", "abc", "東京"),
            ("  decimals = ", "missing_0", " # 東京\n}"),
            ("", "here", wide_context.as_str()),
            ("\t# 🐱\r\n\t\t  decimals = ", "missing", " # é\r\n\t# π"),
            ("\n\n\n\n\n\n\n\t\t\n\t", "x", "\n\t# €\n"),
        ] {
            let text = format!("{before}{marked}{after}");
            let src = SourceFile::new(FileId(0), "tabs.hcl", text).expect("source");
            let start = u32::try_from(before.len()).expect("start");
            let end = start + u32::try_from(marked.len()).expect("length");
            let span = SourceSpan::new(FileId(0), start, end);
            let mut env = DiagnosticEnvelope::default();
            env.push(Diagnostic::new(DiagCode::E2002, "unknown name").with_span(span));
            env.push(
                make_diag_with_severity(
                    Severity::Warning,
                    DiagCode::W2005,
                    "warning",
                    span,
                    Some("check this"),
                )
                .with_help("long help that wraps across multiple lines ".repeat(4)),
            );
            if after.is_empty() {
                let past_eof = SourceSpan::new(FileId(0), start, u32::MAX);
                env.push(Diagnostic::new(DiagCode::E2002, "clamped").with_span(past_eof));
            }
            assert_layout_parity(&src, &env, Layout::Indexed);
        }
    }

    #[test]
    fn uncertain_single_line_layouts_decline_without_touching_output() {
        for (text, start, end) in [
            ("\tx", 0, 1),        // marked tab
            ("\t\tx", 1, 3),      // starts inside indentation
            (" \tx", 2, 3),       // tab after space
            ("\tx\ty", 1, 4),     // tab inside span
            ("\tx界\t", 1, 2),    // tab after wide text
            ("\tπx", 3, 4),       // Unicode before span
            ("\tx界", 1, 3),      // end rounds up into wide character
            ("\t界x", 2, 5),      // start rounds down into wide character
            ("\txé\u{85}", 1, 2), // C1 control in suffix
            ("\tπ\x1b\nx", 5, 6), // escape in context
            ("\tx\n\t# \x7f", 1, 2),
            ("\tx\r\nnext", 1, 3),  // includes CR
            ("\tx\r\nnext", 2, 4),  // starts on CR
            ("\tx\n", 1, u32::MAX), // clamped end includes LF
            ("\tx", 1, 1),          // empty
            ("\tx", 9, u32::MAX),   // clamped to EOF
        ] {
            let src = SourceFile::new(FileId(0), "tabs.hcl", text).expect("source");
            let span = SourceSpan::new(FileId(0), start, end);
            let mut env = DiagnosticEnvelope::default();
            env.push(Diagnostic::new(DiagCode::E2002, "unknown name").with_span(span));
            assert_layout_parity(&src, &env, Layout::Fallback);
        }
    }

    #[test]
    fn multiline_highlights_match_miette_across_themes_and_context_boundaries() {
        let tall = format!("x {{\n{}}}", "  y\n".repeat(100));
        for (before, block, after) in [
            ("", "{\n}", ""),
            ("", "asset \"x\" {\r\n}", "\r\n"),
            (
                "",
                "asset \"x\" {\n\tchain = \"base\" # €\n\tnative = true\n}",
                "",
            ),
            ("", "{\nπ\n}", " # 🐱東京"),
            (
                "before\r\n  ",
                "x {\r\n\t\t\r\n\t  # café\n\t}",
                "\r\nafter",
            ),
            ("\n  ", "use \"x\" {\n\n    a = 1\r\n  }", " # end\n\n"),
            ("café\nprevious\n", "x {\r\n  y\r\n}", "\r\nnext"),
            // The following context grows the gutter from one to two digits.
            (
                "\n\nprevious\n",
                "asset \"x\" {\n  a\n  b\n  c\n  d\n}",
                "\nnext\n",
            ),
            ("start\n", tall.as_str(), ""),
        ] {
            let text = format!("{before}{block}{after}");
            let src = SourceFile::new(FileId(0), "blocks.hcl", text).expect("source");
            let span = SourceSpan::new(
                FileId(0),
                u32::try_from(before.len()).expect("start"),
                u32::try_from(before.len() + block.len()).expect("end"),
            );
            let mut env = DiagnosticEnvelope::default();
            env.push(Diagnostic::new(DiagCode::E1004, "invalid asset").with_span(span));
            env.push(
                make_diag_with_severity(
                    Severity::Warning,
                    DiagCode::W2005,
                    "warning",
                    span,
                    Some(""),
                )
                .with_help("long help that wraps across multiple lines ".repeat(4)),
            );
            let mut note = Diagnostic::new(DiagCode::E2012, "node limit")
                .with_span(SourceSpan::new(FileId(0), 0, 1))
                .with_label(DiagnosticLabel {
                    span,
                    message: "this block".to_owned(),
                    is_primary: false,
                });
            note.severity = Severity::Note;
            env.push(attach_help_and_edits(note, span, 3));
            assert_layout_parity(&src, &env, Layout::Indexed);
        }
    }

    #[test]
    #[expect(
        clippy::unicode_not_nfc,
        reason = "test byte offsets across a base character and its separate combining accent"
    )]
    fn multiline_end_inside_utf8_after_leading_tabs_matches_miette() {
        // Keep the accent decomposed (U+0065 followed by U+0301).
        let text = "before\r\n  asset {\r\n\t\t# é 東京\r\n\t🐱 }\r\nafter";
        let src = SourceFile::new(FileId(0), "utf8.hcl", text).expect("source");
        let start = u32::try_from(text.find("asset").expect("start")).expect("offset");
        let emoji = text.find('🐱').expect("emoji");
        let mut env = DiagnosticEnvelope::default();
        for bytes in 1..='🐱'.len_utf8() {
            let end = u32::try_from(emoji + bytes).expect("offset");
            env.push(
                Diagnostic::new(DiagCode::E1004, "invalid asset").with_span(SourceSpan::new(
                    FileId(0),
                    start,
                    end,
                )),
            );
        }
        assert_layout_parity(&src, &env, Layout::Indexed);
    }

    #[test]
    fn uncertain_multiline_layouts_decline_without_touching_output() {
        for (text, start, end, label) in [
            ("\t{\n}", 1, 4, "tab before start"),
            ("π{\n}", 2, 5, "unicode before start"),
            ("{\n \tx\n}", 0, 7, "tab after space"),
            ("{\n\tx\t}", 0, 6, "tab after text"),
            ("{\nπ\t\n}", 0, 7, "tab after unicode"),
            ("{\n\tπ\x1b\n}", 0, 8, "escape"),
            ("{\n\u{85}\n}", 0, 6, "C1 control"),
            ("{\n}\x7f", 0, 3, "control after end"),
            ("{\n}\nπ", 0, 3, "context"),
            ("{\r}", 0, 3, "bare CR"),
            ("{\r\nx\r\n}", 1, 7, "starts on CR"),
            ("{\r\nx\r\n}", 2, 7, "starts on LF"),
            ("{\r\nx\r\n}", 0, 5, "ends on CR"),
            ("{\n}\nnext", 0, 4, "ends on LF"),
            ("{\n}", 0, 3, "two\nlines"),
            ("{\n}", 0, 3, "é"),
        ] {
            let src = SourceFile::new(FileId(0), "blocks.hcl", text).expect("source");
            let mut env = DiagnosticEnvelope::default();
            env.push(make_diag_with_severity(
                Severity::Error,
                DiagCode::E1004,
                "invalid block",
                SourceSpan::new(FileId(0), start, end),
                Some(label),
            ));
            assert_layout_parity(&src, &env, Layout::Fallback);
        }
    }

    #[test]
    fn envelope_500_diagnostics_matches_miette_reference_exactly() {
        let mut text = String::with_capacity(256 * 1024);
        let mut env = DiagnosticEnvelope::default();
        for i in 0usize..500usize {
            let start = text.len();
            let _ = write!(
                text,
                "position \"p_{i}\" {{\n  chain = \"base\"\n  protocol = \"aave_v3\"\n  base_currency = asset.usdc\n}}\n"
            );
            let span_len = 1 + (i % 8);
            let span = SourceSpan::new(
                FileId(0),
                u32::try_from(start).expect("u32"),
                u32::try_from(start + span_len).expect("u32"),
            );
            env.push(
                make_diag_with_severity(
                    Severity::Error,
                    DiagCode::E1001,
                    &format!("unknown attr on p_{i}"),
                    span,
                    Some("here"),
                )
                .with_help("remove invalid attribute")
                .with_remediation(Remediation {
                    message: "delete".to_owned(),
                    applicability: FixApplicability::MachineApplicable,
                    edits: vec![TextEdit {
                        span,
                        replacement: String::new(),
                    }],
                }),
            );
        }
        let src = SourceFile::new(FileId(0), "big.hcl", text).expect("source");
        for theme in [RenderTheme::UnicodeNoColor, RenderTheme::AsciiNoColor] {
            let actual = render_envelope(&env, &src, theme);
            let expected = reference_render_envelope(&env, &src, theme);
            assert_eq!(actual, expected, "500-diag parity mismatch on {theme:?}");
        }
    }

    #[test]
    fn duplicate_declarations_respect_miettes_context_merge_boundary() {
        let header = "workspace \"test\" {\n schema_version = \"1.0.0\"\n}\n";
        let asset = "asset \"usdc\" {\n chain = \"base\"\n native = true\n decimals = 18\n}\n";
        // The first block occupies lines 4..=8. Even line 13 merges with it
        // (despite the gap), while line 14 starts an independent snippet.
        for (padding, layout) in [
            (0, Layout::Fallback),
            (4, Layout::Fallback),
            (5, Layout::Indexed),
            (91, Layout::Indexed),
        ] {
            let text = format!("{header}{asset}{}{asset}", "# gap\n".repeat(padding));
            for source in [text.replace('\n', "\r\n"), text] {
                let src = SourceFile::new(FileId(0), "assets.hcl", source).expect("source");
                let env = crate::compile_source(&src, None, &crate::CompileOptions::default())
                    .diagnostics;
                assert_eq!(env.diagnostics.len(), 1, "expected one diagnostic: {env:?}");
                let diag = env.diagnostics.first().expect("diagnostic");
                assert_eq!(diag.code, DiagCode::E2001, "duplicate asset");
                assert_eq!(diag.labels.len(), 2, "declaration and redeclaration");
                assert_layout_parity(&src, &env, layout);
            }
        }
    }

    #[test]
    fn multiline_right_operand_shares_a_gutter_with_the_left_operand() {
        for text in [
            "  amount\n  left\n  )\n\n# gap\n  right(\n  value\n  )\ntail",
            "left\n)\nright(\n)",
        ] {
            for text in [text.to_owned(), text.replace('\n', "\r\n")] {
                let src =
                    SourceFile::new(FileId(0), "operands.hcl", text.as_str()).expect("source");
                let offset =
                    |needle| u32::try_from(text.find(needle).expect("operand")).expect("offset");
                let right_end = u32::try_from(text.rfind(')').expect("end")).expect("offset") + 1;
                let mut env = DiagnosticEnvelope::default();
                for end in [offset("left") + 4, offset(")") + 1] {
                    for (first, second) in
                        [(true, false), (false, true), (true, true), (false, false)]
                    {
                        let mut diag = Diagnostic::new(DiagCode::E3020, "asset mismatch")
                            .with_label(DiagnosticLabel {
                                span: SourceSpan::new(src.id(), offset("left"), end),
                                message: "expected".to_owned(),
                                is_primary: first,
                            })
                            .with_label(DiagnosticLabel {
                                span: SourceSpan::new(src.id(), offset("right"), right_end),
                                message: "provided".to_owned(),
                                is_primary: second,
                            })
                            .with_help("insert a conversion");
                        env.push(diag.clone());
                        diag.labels.reverse();
                        env.push(diag);
                    }
                }
                assert_layout_parity(&src, &env, Layout::Indexed);
            }
        }
    }

    #[test]
    fn multiline_operands_decline_shared_rows_and_control_characters_in_gaps() {
        let src = SourceFile::new(
            FileId(0),
            "operands.hcl",
            "\n\n\n\na\nb\nc\nd\ne\n\x1b\nf\ng\nh",
        )
        .expect("source");
        let mut env = DiagnosticEnvelope::default();
        for (start, end) in [(6, 9), (18, 21)] {
            env.push(
                Diagnostic::new(DiagCode::E3020, "asset mismatch")
                    .with_label(DiagnosticLabel {
                        span: SourceSpan::new(src.id(), 4, 7),
                        message: "expected".to_owned(),
                        is_primary: false,
                    })
                    .with_label(DiagnosticLabel {
                        span: SourceSpan::new(src.id(), start, end),
                        message: "provided".to_owned(),
                        is_primary: true,
                    }),
            );
        }
        assert_layout_parity(&src, &env, Layout::Fallback);
    }

    #[test]
    fn separated_labels_share_one_header_and_help_in_source_order() {
        let text = "first\nend\ncontext\n\n\n\ncontext\nsecond\nend";
        let src = SourceFile::new(FileId(0), "pairs.hcl", text).expect("source");
        let right = u32::try_from(text.find("second").expect("second")).expect("offset");
        let mut env = DiagnosticEnvelope::default();
        for (left_len, right_len) in [(5, 6), (5, 10), (9, 6), (9, 10)] {
            let first = SourceSpan::new(src.id(), 0, left_len);
            let second = SourceSpan::new(src.id(), right, right + right_len);
            let mut diag = make_diag_with_severity(
                Severity::Warning,
                DiagCode::W2005,
                "two labels",
                first,
                Some("first"),
            )
            .with_label(DiagnosticLabel {
                span: SourceSpan::new(FileId(1), 0, 1),
                message: "ignored".to_owned(),
                is_primary: false,
            })
            .with_label(DiagnosticLabel {
                span: second,
                message: "second".to_owned(),
                is_primary: false,
            });
            env.push(attach_help_and_edits(diag.clone(), second, 3));
            diag.labels.reverse();
            env.push(diag.with_help("wrapped help with café ".repeat(8)));
        }
        assert_layout_parity(&src, &env, Layout::Indexed);
    }

    #[test]
    fn unsupported_second_label_declines_the_whole_report() {
        let src = SourceFile::new(FileId(0), "pairs.hcl", "one\n\n\n\n\ntwo\n\n\n\n\n\x1b")
            .expect("source");
        let span = |start, end| SourceSpan::new(src.id(), start, end);
        let label = |span, msg: &str| DiagnosticLabel {
            span,
            message: msg.to_owned(),
            is_primary: false,
        };
        let diag =
            Diagnostic::new(DiagCode::E2001, "duplicate").with_label(label(span(0, 3), "first"));
        let mut env = DiagnosticEnvelope::default();
        for other in [
            label(span(1, 2), "overlap"),
            label(span(8, 8), "empty"),
            label(span(8, 11), "two\nlines"),
            label(span(8, 11), "café"),
            label(span(16, 17), "control"),
        ] {
            env.push(diag.clone().with_label(other));
        }
        env.push(
            diag.with_label(label(span(8, 9), "a"))
                .with_label(label(span(9, 10), "b")),
        );
        assert_layout_parity(&src, &env, Layout::Fallback);
    }

    #[test]
    fn unicode_color_fast_path_matches_miette_byte_for_byte_across_all_variants() {
        let cases = [
            ("single_no_nl.hcl", "locals { x = 1 }"),
            ("single_with_nl.hcl", "locals { x = 1 }\n"),
            ("two_lines_no_nl.hcl", "first = 1\nsecond = 2"),
            ("crlf_lines.hcl", "first = 1\r\nsecond = 2\r\nthird = 3\r\n"),
            ("crlf_eof.hcl", "first = 1\r\nsecond = 2\r\nthird = 3"),
            ("empty_context.hcl", "\nmiddle = 42\n\n"),
            (
                "gutter_rollover.hcl",
                "l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nl10\nl11\n",
            ),
        ];
        let severities = [Severity::Error, Severity::Warning, Severity::Note];

        for (case_idx, (name, text)) in cases.iter().enumerate() {
            let src = SourceFile::new(FileId(0), *name, *text).expect("source");
            let table = LineTable::new(src.text());
            let mut env = DiagnosticEnvelope::default();
            let mut cursor = 0usize;
            for (line_idx, line) in text.split('\n').enumerate() {
                let clean = line.strip_suffix('\r').unwrap_or(line);
                if !clean.is_empty() {
                    // Test 1-byte span, mid-line span, and whole-line span.
                    let span_specs = [
                        (0usize, 1usize),
                        (0usize, clean.len()),
                        (clean.len().saturating_sub(1), 1usize),
                    ];
                    for (spec_idx, (rel_start, span_len)) in span_specs.iter().enumerate() {
                        let start = u32::try_from(cursor + rel_start).expect("u32");
                        let end = start + u32::try_from(*span_len).expect("u32");
                        let span = SourceSpan::new(FileId(0), start, end);
                        let sev = severities
                            .get((case_idx + line_idx + spec_idx) % severities.len())
                            .copied()
                            .expect("severity");
                        let lbl = match (line_idx + spec_idx) % 3 {
                            0 => Some(""),
                            1 => None,
                            _ => Some("color label"),
                        };
                        let diag = attach_help_and_edits(
                            make_diag_with_severity(
                                sev,
                                DiagCode::E1002,
                                "unicode color differential check",
                                span,
                                lbl,
                            ),
                            span,
                            (case_idx + line_idx + spec_idx) % 4,
                        );
                        let mut probe = String::new();
                        assert!(
                            try_render_fast_snippet(
                                &mut probe,
                                &diag,
                                &src,
                                &table,
                                RenderTheme::UnicodeColor,
                            ),
                            "expected UnicodeColor fast path hit on {name} line={line_idx} spec={spec_idx}"
                        );
                        let mut single_env = DiagnosticEnvelope::default();
                        single_env.push(diag.clone());
                        let expected_single =
                            reference_render_envelope(&single_env, &src, RenderTheme::UnicodeColor);
                        assert_eq!(
                            probe, expected_single,
                            "UnicodeColor fast path mismatch on {name} line={line_idx} spec={spec_idx}"
                        );
                        env.push(diag);
                    }
                }
                cursor = cursor.saturating_add(line.len()).saturating_add(1);
            }
            let actual = render_envelope(&env, &src, RenderTheme::UnicodeColor);
            let expected = reference_render_envelope(&env, &src, RenderTheme::UnicodeColor);
            assert_eq!(actual, expected, "UnicodeColor batch mismatch on {name}");
        }
    }

    #[test]
    fn unicode_color_wrap_boundaries_match_miette_exactly() {
        let src = SourceFile::new(
            FileId(0),
            "bounds.hcl",
            "line_one = 1\nline_two = 2\nline_three = 3\n",
        )
        .expect("source");
        let table = LineTable::new(src.text());
        let span = SourceSpan::new(FileId(0), 13, 21);
        for msg_len in [107usize, 108, 109] {
            for help_len in [99usize, 100, 101] {
                let msg = "m".repeat(msg_len);
                let help = "h".repeat(help_len);
                let diag = make_diag_with_severity(
                    Severity::Warning,
                    DiagCode::W2005,
                    &msg,
                    span,
                    Some("bound"),
                )
                .with_help(help);
                let mut probe = String::new();
                let hit_fast = try_render_fast_snippet(
                    &mut probe,
                    &diag,
                    &src,
                    &table,
                    RenderTheme::UnicodeColor,
                );
                let expect_fast = msg_len <= 108;
                assert_eq!(
                    hit_fast, expect_fast,
                    "unexpected fast-path gate for msg_len={msg_len} help_len={help_len}"
                );
                let actual = render_diagnostic(&diag, &src, RenderTheme::UnicodeColor);
                let mut single_env = DiagnosticEnvelope::default();
                single_env.push(diag);
                let expected =
                    reference_render_envelope(&single_env, &src, RenderTheme::UnicodeColor);
                assert_eq!(
                    actual, expected,
                    "UnicodeColor wrap-boundary mismatch for msg_len={msg_len} help_len={help_len}"
                );
            }
        }
    }

    #[test]
    fn unicode_color_batch_and_fallbacks_match_miette_exactly() {
        // 1. 500-diagnostic mixed batch under UnicodeColor.
        let mut text = String::with_capacity(64 * 1024);
        let mut batch_env = DiagnosticEnvelope::default();
        let severities = [Severity::Error, Severity::Warning, Severity::Note];
        for i in 0usize..500usize {
            let start = text.len();
            let _ = write!(
                text,
                "position \"p_{i}\" {{\n  chain = \"base\"\n  protocol = \"aave_v3\"\n}}\n"
            );
            let span_len = 1 + (i % 8);
            let sp = SourceSpan::new(
                FileId(0),
                u32::try_from(start).expect("u32"),
                u32::try_from(start + span_len).expect("u32"),
            );
            let sev = severities.get(i % 3).copied().expect("sev");
            let diag = attach_help_and_edits(
                make_diag_with_severity(
                    sev,
                    DiagCode::E1001,
                    &format!("color batch {i}"),
                    sp,
                    Some("here"),
                ),
                sp,
                i % 4,
            );
            batch_env.push(diag);
        }
        let batch_src = SourceFile::new(FileId(0), "color_batch.hcl", text).expect("source");
        assert_eq!(
            render_envelope(&batch_env, &batch_src, RenderTheme::UnicodeColor),
            reference_render_envelope(&batch_env, &batch_src, RenderTheme::UnicodeColor),
            "500-diag UnicodeColor batch mismatch"
        );

        // 2. Fallback edge cases (bare CR, 0-length span) must decline fast path and match miette.
        let bare_cr_src =
            SourceFile::new(FileId(0), "bare_cr_color.hcl", "first = 1\rsecond = 2\r")
                .expect("source");
        let bare_cr_table = LineTable::new(bare_cr_src.text());
        let bare_cr_diag = make_diag_with_severity(
            Severity::Error,
            DiagCode::E1001,
            "bare cr color",
            SourceSpan::new(FileId(0), 10, 16),
            Some("second"),
        );
        let mut probe = String::new();
        assert!(
            !try_render_fast_snippet(
                &mut probe,
                &bare_cr_diag,
                &bare_cr_src,
                &bare_cr_table,
                RenderTheme::UnicodeColor,
            ),
            "bare CR must decline UnicodeColor fast path"
        );
        assert!(
            probe.is_empty(),
            "declined fast path must leave buffer untouched"
        );
        let mut cr_env = DiagnosticEnvelope::default();
        cr_env.push(bare_cr_diag);
        assert_eq!(
            render_envelope(&cr_env, &bare_cr_src, RenderTheme::UnicodeColor),
            reference_render_envelope(&cr_env, &bare_cr_src, RenderTheme::UnicodeColor),
            "bare CR UnicodeColor fallback mismatch"
        );
    }

    #[test]
    fn long_os_path_and_wrapped_e1002_help_footer_cache_match_miette_exactly() {
        let long_path = "/home/operator/worktrees/hcl-position-manager/deployments/production/base-mainnet/strategies/aave_v3_loop.hcl";
        assert!(long_path.len() > 100, "test path must exceed 100 bytes");
        let long_help = "allowed attributes for `position`: `chain`, `protocol`, `pool`, `base_currency`, `collateral`, `debt`, `target_health_factor`, `min_health_factor`, `max_slippage_bps`, `rebalance_threshold_bps`";
        assert!(long_help.len() > 180, "test help must exceed 180 bytes");

        let mut text = String::new();
        let mut env = DiagnosticEnvelope::default();
        // Include > 64 distinct long help strings to exercise bounded cache cap as well as repeated hits.
        for i in 0usize..80usize {
            let start = text.len();
            let _ = write!(
                text,
                "position \"pos_{i}\" {{\n  chain = \"base\"\n  unknown_{i} = true\n}}\n"
            );
            let span = SourceSpan::new(
                FileId(0),
                u32::try_from(start).expect("u32"),
                u32::try_from(start + 8).expect("u32"),
            );
            let help_str = if i < 10 {
                String::from(long_help)
            } else if i == 10 {
                "non-ascii footer café € 🚀 with wrapping ".repeat(4)
            } else if i == 11 {
                String::new()
            } else {
                format!("{long_help} [variant {i}]")
            };
            let diag = make_diag_with_severity(
                Severity::Error,
                DiagCode::E1002,
                &format!("unknown attribute `unknown_{i}` in `position` block"),
                span,
                Some("unexpected attribute"),
            )
            .with_help(help_str);
            env.push(diag);
        }

        let src = SourceFile::new(FileId(0), long_path, text).expect("source");
        let table = LineTable::new(src.text());
        for theme in [
            RenderTheme::UnicodeNoColor,
            RenderTheme::AsciiNoColor,
            RenderTheme::UnicodeColor,
        ] {
            for (i, diag) in env.diagnostics.iter().enumerate() {
                let mut probe = String::new();
                assert!(
                    try_render_fast_snippet(&mut probe, diag, &src, &table, theme),
                    "expected fast path hit on long OS path + wrapped help (idx={i}, theme={theme:?})"
                );
            }
            let actual = render_envelope(&env, &src, theme);
            let expected = reference_render_envelope(&env, &src, theme);
            assert_eq!(
                actual, expected,
                "long OS path + wrapped E1002 help parity mismatch for {theme:?}"
            );
        }
    }
}
