//! Zero-`dyn` `miette` graphical diagnostic renderer for [`Diagnostic`] and
//! [`DiagnosticEnvelope`] (`SPEC-01 §8.3`).
//!
//! Uses `miette::MietteDiagnostic` + `miette::NamedSource` + `miette::GraphicalReportHandler`
//! without writing a single `dyn` trait object in first-party Rust source code. All byte spans
//! are clamped strictly to UTF-8 character boundaries via [`SourceFile::line_col`] and
//! `str::floor_char_boundary` / `str::ceil_char_boundary`.

use core::fmt::Write as _;

use hpm_domain::{Diagnostic, DiagnosticEnvelope, SourceFile};
#[cfg(feature = "fancy-diagnostics")]
use hpm_domain::{Severity, SourceSpan};
#[cfg(feature = "fancy-diagnostics")]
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

/// Converts a single [`Diagnostic`] into a [`miette::Report`] attached to `source`.
#[cfg(feature = "fancy-diagnostics")]
#[must_use]
pub fn diagnostic_to_miette_report(diag: &Diagnostic, source: &SourceFile) -> Report {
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

    let mut labels: Vec<LabeledSpan> = Vec::new();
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

    let named = NamedSource::new(source.path(), source.text().to_owned()).with_language("hcl");
    Report::new(miette_diag).with_source_code(named)
}

/// Renders a single [`Diagnostic`] into a formatted `miette` graphical string (or plain-text
/// summary when `fancy-diagnostics` is disabled, e.g. in `hpm-wasm`).
#[must_use]
pub fn render_diagnostic(diag: &Diagnostic, source: &SourceFile, theme: RenderTheme) -> String {
    #[cfg(feature = "fancy-diagnostics")]
    {
        let report = diagnostic_to_miette_report(diag, source);
        let handler = make_handler(theme);
        let mut out = String::new();
        if handler.render_report(&mut out, report.as_ref()).is_err() {
            write_plain_diagnostic(&mut out, diag, source);
        }
        out
    }
    #[cfg(not(feature = "fancy-diagnostics"))]
    {
        let _ = theme;
        let mut out = String::new();
        write_plain_diagnostic(&mut out, diag, source);
        out
    }
}

fn write_plain_diagnostic(out: &mut String, diag: &Diagnostic, source: &SourceFile) {
    let loc = diag.primary_span.map_or_else(
        || String::from(source.path()),
        |s| {
            let lc = source.line_col(s.start);
            format!("{}:{}:{}", source.path(), lc.line, lc.col)
        },
    );
    let _ = writeln!(out, "[{}] {loc}: {}", diag.code, diag.message);
}

/// Renders every diagnostic inside a [`DiagnosticEnvelope`] in canonical order.
#[must_use]
pub fn render_envelope(
    envelope: &DiagnosticEnvelope,
    source: &SourceFile,
    theme: RenderTheme,
) -> String {
    let mut out = String::new();
    for (idx, diag) in envelope.diagnostics.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let rendered = render_diagnostic(diag, source, theme);
        out.push_str(&rendered);
    }
    out
}

#[cfg(feature = "fancy-diagnostics")]
fn make_handler(theme: RenderTheme) -> GraphicalReportHandler {
    let graphical_theme = match theme {
        RenderTheme::UnicodeNoColor => GraphicalTheme::unicode_nocolor(),
        RenderTheme::AsciiNoColor => GraphicalTheme::none(),
        RenderTheme::UnicodeColor => GraphicalTheme::unicode(),
    };
    GraphicalReportHandler::new_themed(graphical_theme).with_width(120)
}

#[cfg(feature = "fancy-diagnostics")]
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

/// Clamps any [`SourceSpan`] strictly onto valid UTF-8 character boundaries inside `source` so
/// `miette` rendering can NEVER panic on multibyte UTF-8 characters or EOF spans.
#[cfg(feature = "fancy-diagnostics")]
fn clamp_utf8_span(source: &SourceFile, span: SourceSpan) -> (usize, usize) {
    let text = source.text();
    let max_len = text.len();
    let _ = source.line_col(span.start);
    let raw_start = usize::try_from(span.start).unwrap_or(max_len).min(max_len);
    let raw_end = usize::try_from(span.end).unwrap_or(max_len).min(max_len);
    let start = text.floor_char_boundary(raw_start);
    let end = text.ceil_char_boundary(raw_end.max(start));
    let len = end.saturating_sub(start);
    (start, len)
}
