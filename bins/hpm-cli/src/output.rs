//! Glacier Ledger CLI output writer, terminal color/glyph parity (`SPEC-09 §3.3`), and
//! deterministic JSON formatting.
//!
//! Uses `std::io::Write` directly to `stdout`/`stderr` (zero `println!`/`eprintln!`/`dbg!`),
//! honors `NO_COLOR`, renders true Unicode minus `−` (`U+2212`), and NEVER mixes `$` alongside
//! explicit base-currency denominations.

use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fmt::Write as _;
use std::io::{self, IsTerminal as _, Write as _};

use alloy_primitives::U256;
use clap::ValueEnum;
use hpm_domain::AssetId;
use hpm_hcl::{AssetDef, CompiledProgram, ConstMapKey, ConstValue, RenderTheme};
use serde::Serialize;

use crate::error::CliError;

/// True Unicode minus sign (`U+2212`) per `SPEC-09 §3.3`.
pub const UNICODE_MINUS: char = '\u{2212}';

/// Shared Glacier Ledger terminal status glyphs (`SPEC-09 §3.3`).
pub mod glyphs {
    /// Succeeded / sealed / verified pass.
    pub const PASS: &str = "●";
    /// Not started / inactive.
    pub const IDLE: &str = "○";
    /// Queued / pending.
    pub const QUEUED: &str = "◌";
    /// Active / live.
    pub const LIVE: &str = "◉";
    /// Awaiting operator approval / async pause.
    pub const PAUSED: &str = "⏸";
    /// Incomplete / unpriced valuation.
    pub const INCOMPLETE: &str = "◐";
    /// Skipped / no-op.
    pub const SKIPPED: &str = "⊘";
    /// Caution / warning.
    pub const WARN: &str = "▲";
    /// Reverted / failed.
    pub const FAIL: &str = "■";
    /// Hazard / critical anomaly (`DO NOT SIGN`).
    pub const HAZARD: &str = "⬣";
    /// Cross-chain bridge checkpoint (filled).
    pub const BRIDGE_SOLID: &str = "◆";
    /// Cross-chain bridge checkpoint (pending).
    pub const BRIDGE_OPEN: &str = "◇";
}

/// Output format selection (`SPEC-09 §3.1`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed CLI output format ontology matching SPEC-09 §3.1"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// Human-readable Glacier Ledger terminal tables, ASCII DAG, and 6-Zone Safety Screen.
    #[default]
    Human,
    /// Pretty-printed canonical JSON (`schema_version = "1.0.0"`).
    Json,
    /// Single-line newline-delimited JSON.
    Ndjson,
    /// Compact human summary (80-col safe; currently renders the same terse human summary as `human`).
    Compact,
}

/// Terminal ANSI color activation mode (`SPEC-09 §3.1`).
#[expect(clippy::exhaustive_enums, reason = "closed CLI color mode ontology")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum ColorMode {
    /// Enable ANSI colors when stdout is a TTY and `NO_COLOR` is unset.
    #[default]
    Auto,
    /// Always emit ANSI color escapes.
    Always,
    /// Never emit ANSI color escapes (glyphs carry 100% of state).
    Never,
}

/// CLI Glacier Ledger color theme (`SPEC-09 §3.1`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Glacier Ledger CLI theme ontology"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum CliTheme {
    /// Basalt dark terminal palette.
    #[default]
    GlacierDark,
    /// Alabaster light terminal palette.
    GlacierLight,
    /// High-contrast monochrome/signal palette.
    HighContrast,
    /// Color-vision-deficiency-safe (`CVD+`) palette.
    CvdPlus,
}

/// Resolved terminal styling helper honoring `NO_COLOR` and `SPEC-09 §3.3` 16-color parity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TerminalStyle {
    color_active: ColorActivation,
    theme: CliTheme,
}

/// Explicit two-variant color activation switch (zero `bool` fields/params).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ColorActivation {
    Enabled,
    Disabled,
}

impl TerminalStyle {
    /// Resolves effective color activation from CLI flag, `NO_COLOR`, and stdout TTY state.
    #[must_use]
    pub fn resolve(mode: ColorMode, theme: CliTheme) -> Self {
        let no_color = env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        let color_active = match mode {
            ColorMode::Never => ColorActivation::Disabled,
            ColorMode::Always => ColorActivation::Enabled,
            ColorMode::Auto => {
                if !no_color && io::stdout().is_terminal() {
                    ColorActivation::Enabled
                } else {
                    ColorActivation::Disabled
                }
            }
        };
        Self {
            color_active,
            theme,
        }
    }

    /// Returns whether ANSI colors are enabled.
    #[must_use]
    pub const fn is_color_enabled(self) -> bool {
        matches!(self.color_active, ColorActivation::Enabled)
    }

    /// Returns the active CLI theme.
    #[must_use]
    pub const fn theme(self) -> CliTheme {
        self.theme
    }

    /// Maps this terminal style to `hpm_hcl::RenderTheme` for `miette` diagnostics.
    #[must_use]
    pub const fn miette_theme(self) -> RenderTheme {
        if self.is_color_enabled() {
            RenderTheme::UnicodeColor
        } else {
            RenderTheme::UnicodeNoColor
        }
    }

    /// Wraps signal/accent text (`SPEC-09 §3.3`: bright cyan `96` in 16-color ANSI).
    #[must_use]
    pub fn signal(self, text: &str) -> String {
        if self.is_color_enabled() {
            format!("\x1b[96m{text}\x1b[0m")
        } else {
            String::from(text)
        }
    }

    /// Wraps gain/positive text (`SPEC-09 §3.3`: default foreground; glyph + `+` carry polarity).
    #[must_use]
    pub fn gain(self, text: &str) -> String {
        let _ = self;
        String::from(text)
    }

    /// Wraps caution/loss text (`SPEC-09 §3.3`: yellow `33`).
    #[must_use]
    pub fn warn(self, text: &str) -> String {
        if self.is_color_enabled() {
            format!("\x1b[33m{text}\x1b[0m")
        } else {
            String::from(text)
        }
    }

    /// Wraps critical/hazard text (`SPEC-09 §3.3`: reverse-video bold red `7;1;31`).
    #[must_use]
    pub fn critical(self, text: &str) -> String {
        if self.is_color_enabled() {
            format!("\x1b[7;1;31m{text}\x1b[0m")
        } else {
            String::from(text)
        }
    }

    /// Wraps muted/secondary text (dim `2`).
    #[must_use]
    pub fn muted(self, text: &str) -> String {
        if self.is_color_enabled() {
            format!("\x1b[2m{text}\x1b[0m")
        } else {
            String::from(text)
        }
    }

    #[inline]
    pub(crate) fn push_signal(self, out: &mut String, text: &str) {
        if self.is_color_enabled() {
            out.push_str("\x1b[96m");
            out.push_str(text);
            out.push_str("\x1b[0m");
        } else {
            out.push_str(text);
        }
    }

    #[inline]
    pub(crate) fn push_warn(self, out: &mut String, text: &str) {
        if self.is_color_enabled() {
            out.push_str("\x1b[33m");
            out.push_str(text);
            out.push_str("\x1b[0m");
        } else {
            out.push_str(text);
        }
    }

    #[inline]
    pub(crate) fn push_critical(self, out: &mut String, text: &str) {
        if self.is_color_enabled() {
            out.push_str("\x1b[7;1;31m");
            out.push_str(text);
            out.push_str("\x1b[0m");
        } else {
            out.push_str(text);
        }
    }

    #[inline]
    pub(crate) fn push_warn_start(self, out: &mut String) {
        if self.is_color_enabled() {
            out.push_str("\x1b[33m");
        }
    }

    #[inline]
    pub(crate) fn push_critical_start(self, out: &mut String) {
        if self.is_color_enabled() {
            out.push_str("\x1b[7;1;31m");
        }
    }

    #[inline]
    pub(crate) fn push_reset(self, out: &mut String) {
        if self.is_color_enabled() {
            out.push_str("\x1b[0m");
        }
    }
}

/// Writes `text` followed by a newline cleanly to `stdout`.
///
/// # Errors
///
/// Returns [`CliError::Io`] if writing or flushing `stdout` fails.
pub fn write_stdout_line(text: &str) -> Result<(), CliError> {
    let mut out = io::stdout().lock();
    writeln!(out, "{text}").map_err(|e| CliError::io("write stdout", e))?;
    out.flush().map_err(|e| CliError::io("flush stdout", e))
}

/// Writes raw `text` cleanly to `stdout` (without adding an extra newline).
///
/// # Errors
///
/// Returns [`CliError::Io`] if writing or flushing `stdout` fails.
pub fn write_stdout_raw(text: &str) -> Result<(), CliError> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())
        .map_err(|e| CliError::io("write stdout", e))?;
    out.flush().map_err(|e| CliError::io("flush stdout", e))
}

/// Writes `text` followed by a newline cleanly to `stderr`.
///
/// # Errors
///
/// Returns [`CliError::Io`] if writing or flushing `stderr` fails.
pub fn write_stderr_line(text: &str) -> Result<(), CliError> {
    let mut err = io::stderr().lock();
    writeln!(err, "{text}").map_err(|e| CliError::io("write stderr", e))?;
    err.flush().map_err(|e| CliError::io("flush stderr", e))
}

/// Serializes `value` as JSON (`Json` pretty or `Ndjson` compact) and writes it to `stdout`.
///
/// # Errors
///
/// Returns [`CliError::Codec`] on serialization failure or [`CliError::Io`] on write failure.
pub fn write_stdout_json<T: Serialize>(value: &T, format: OutputFormat) -> Result<(), CliError> {
    let rendered = match format {
        OutputFormat::Ndjson => serde_json::to_string(value),
        OutputFormat::Human | OutputFormat::Json | OutputFormat::Compact => {
            serde_json::to_string_pretty(value)
        }
    }
    .map_err(|e| CliError::Codec {
        detail: format!("failed serializing JSON output: {e}"),
    })?;
    write_stdout_line(&rendered)
}

/// Stream only check and plan reports, whose maps have string keys and whose
/// values are JSON-compatible. A late serialization error can leave a prefix
/// on stdout. Keep fallible serializers on [`write_stdout_json`].
pub(crate) fn write_compiler_report(
    out: impl io::Write,
    report: &impl Serialize,
    format: OutputFormat,
) -> Result<(), CliError> {
    let write_error = |e| CliError::io("write stdout", e);
    let mut writer = io::BufWriter::with_capacity(64 * 1024, out);
    let result = match format {
        OutputFormat::Ndjson => serde_json::to_writer(&mut writer, report),
        OutputFormat::Human | OutputFormat::Json | OutputFormat::Compact => {
            serde_json::to_writer_pretty(&mut writer, report)
        }
    }
    .map_err(|err| {
        if err.is_io() {
            write_error(err.into())
        } else {
            CliError::Codec {
                detail: format!("failed serializing JSON output: {err}"),
            }
        }
    })
    .and_then(|()| writer.write_all(b"\n").map_err(write_error));

    // Disarm BufWriter before propagating errors so Drop never retries a
    // failed write or sends an unfinished tail. Only flush after the last write.
    let (mut out, tail) = writer.into_parts();
    result?;
    let tail = tail.map_err(|err| write_error(io::Error::other(err)))?;
    out.write_all(&tail).map_err(write_error)?;
    out.flush().map_err(|e| CliError::io("flush stdout", e))
}

/// Streams a signed raw integer with exact decimal scaling and explicit denomination directly into
/// `out` without intermediate heap allocations (`SPEC-09`).
pub(crate) fn push_scaled_signed_denom(
    out: &mut String,
    raw_signed: &str,
    decimals: u8,
    denom: &str,
) {
    let trimmed = raw_signed.trim();
    let (sign_opt, mag_digits) = trimmed.strip_prefix('-').map_or_else(
        || {
            trimmed.strip_prefix('+').map_or_else(
                || {
                    if trimmed == "0" {
                        (None, trimmed)
                    } else {
                        (Some('+'), trimmed)
                    }
                },
                |rest| (Some('+'), rest),
            )
        },
        |rest| (Some(UNICODE_MINUS), rest),
    );
    if let Some(sign) = sign_opt {
        out.push(sign);
    }
    push_unsigned_digits_scaled(out, mag_digits, decimals);
    out.push(' ');
    out.push_str(denom);
}

/// Formats a signed raw integer with exact decimal scaling and explicit denomination (`SPEC-09`).
///
/// Uses explicit `+` or true Unicode minus `−` (`U+2212`), zero floats, and zero `$` mixing.
#[must_use]
pub fn format_scaled_signed_denom(raw_signed: &str, decimals: u8, denom: &str) -> String {
    let trimmed = raw_signed.trim();
    let mut out =
        String::with_capacity(trimmed.len().saturating_add(denom.len()).saturating_add(16));
    push_scaled_signed_denom(&mut out, trimmed, decimals, denom);
    out
}

/// Streams an unsigned raw integer string with exact decimal scaling and explicit denomination
/// suffix directly into `out` without intermediate heap allocations.
pub(crate) fn push_scaled_unsigned_denom(out: &mut String, raw: &str, decimals: u8, denom: &str) {
    let trimmed = raw.trim();
    push_unsigned_digits_scaled(out, trimmed, decimals);
    out.push(' ');
    out.push_str(denom);
}

/// Formats an unsigned raw integer string (e.g. `"1250000"`) with exact decimal scaling and
/// explicit denomination suffix.
#[must_use]
pub fn format_scaled_unsigned_denom(raw: &str, decimals: u8, denom: &str) -> String {
    let trimmed = raw.trim();
    let mut out =
        String::with_capacity(trimmed.len().saturating_add(denom.len()).saturating_add(16));
    push_scaled_unsigned_denom(&mut out, trimmed, decimals, denom);
    out
}

/// Scales an ASCII digit string by `10^-decimals` using pure string arithmetic (zero floats).
#[must_use]
pub fn format_unsigned_digits_scaled(digits: &str, decimals: u8) -> String {
    let mut out = String::with_capacity(digits.len().saturating_add(16));
    push_unsigned_digits_scaled(&mut out, digits, decimals);
    out
}

const DEC_DIGITS_LUT: [[u8; 2]; 100] = [
    *b"00", *b"01", *b"02", *b"03", *b"04", *b"05", *b"06", *b"07", *b"08", *b"09", *b"10", *b"11",
    *b"12", *b"13", *b"14", *b"15", *b"16", *b"17", *b"18", *b"19", *b"20", *b"21", *b"22", *b"23",
    *b"24", *b"25", *b"26", *b"27", *b"28", *b"29", *b"30", *b"31", *b"32", *b"33", *b"34", *b"35",
    *b"36", *b"37", *b"38", *b"39", *b"40", *b"41", *b"42", *b"43", *b"44", *b"45", *b"46", *b"47",
    *b"48", *b"49", *b"50", *b"51", *b"52", *b"53", *b"54", *b"55", *b"56", *b"57", *b"58", *b"59",
    *b"60", *b"61", *b"62", *b"63", *b"64", *b"65", *b"66", *b"67", *b"68", *b"69", *b"70", *b"71",
    *b"72", *b"73", *b"74", *b"75", *b"76", *b"77", *b"78", *b"79", *b"80", *b"81", *b"82", *b"83",
    *b"84", *b"85", *b"86", *b"87", *b"88", *b"89", *b"90", *b"91", *b"92", *b"93", *b"94", *b"95",
    *b"96", *b"97", *b"98", *b"99",
];

const POW10_19_U64: u64 = 10_000_000_000_000_000_000;
const POW10_19_U128: u128 = 10_000_000_000_000_000_000;
const ZERO_SCALED_DISPLAY: &str = "0.000000";

fn write_u64_digits_rev(mut n: u64, buf: &mut [u8; 80], mut pos: usize) -> usize {
    while n >= 100 {
        let rem = usize::try_from(n.checked_rem(100).unwrap_or(0)).unwrap_or(0);
        n = n.checked_div(100).unwrap_or(0);
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(pos..pos.saturating_add(2)),
            DEC_DIGITS_LUT.get(rem),
        ) {
            dst.copy_from_slice(src);
        }
    }
    if n >= 10 {
        let idx = usize::try_from(n).unwrap_or(0);
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(pos..pos.saturating_add(2)),
            DEC_DIGITS_LUT.get(idx),
        ) {
            dst.copy_from_slice(src);
        }
    } else {
        pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0'.saturating_add(u8::try_from(n).unwrap_or(0));
        }
    }
    pos
}

fn write_u64_fixed_19(n: u64, buf: &mut [u8; 80], end: usize) -> usize {
    let start = end.saturating_sub(19);
    let pos = write_u64_digits_rev(n, buf, end);
    if let Some(pad) = buf.get_mut(start..pos) {
        pad.fill(b'0');
    }
    start
}

/// Formats `value` in base-10 directly into stack buffer `buf` with zero heap allocations.
fn format_u256_stack(value: U256, buf: &mut [u8; 80]) -> &str {
    if value.is_zero() {
        return "0";
    }
    let [l0, l1, l2, l3] = *value.as_limbs();
    let pos = if l1 == 0 && l2 == 0 && l3 == 0 {
        write_u64_digits_rev(l0, buf, 80)
    } else if l2 == 0 && l3 == 0 {
        let mut v = u128::from(l0) | u128::from(l1).checked_shl(64).unwrap_or(0);
        let mut cur_pos = 80usize;
        while v >= POW10_19_U128 {
            let rem = u64::try_from(v.checked_rem(POW10_19_U128).unwrap_or(0)).unwrap_or(0);
            v = v.checked_div(POW10_19_U128).unwrap_or(0);
            cur_pos = write_u64_fixed_19(rem, buf, cur_pos);
        }
        write_u64_digits_rev(u64::try_from(v).unwrap_or(0), buf, cur_pos)
    } else {
        let base = U256::from(POW10_19_U64);
        let mut cur = value;
        let mut cur_pos = 80usize;
        while cur >= base {
            let (q, r) = cur.div_rem(base);
            let [rem_lo, _, _, _] = *r.as_limbs();
            cur_pos = write_u64_fixed_19(rem_lo, buf, cur_pos);
            cur = q;
        }
        let [last_lo, _, _, _] = *cur.as_limbs();
        write_u64_digits_rev(last_lo, buf, cur_pos)
    };
    buf.get(pos..)
        .and_then(|slice| core::str::from_utf8(slice).ok())
        .unwrap_or("0")
}

fn push_unsigned_digits_scaled(out: &mut String, digits: &str, decimals: u8) {
    let clean = digits.trim_start_matches('0');
    if clean.is_empty() {
        if decimals == 0 {
            out.push('0');
        } else {
            let end = usize::from(decimals.min(6)).saturating_add(2);
            if let Some(zero_str) = ZERO_SCALED_DISPLAY.get(..end) {
                out.push_str(zero_str);
            }
        }
        return;
    }
    let dec = usize::from(decimals);
    if dec == 0 {
        push_thousands_commas(out, clean);
        return;
    }
    if clean.len() <= dec {
        out.push_str("0.");
        let pad = dec.saturating_sub(clean.len());
        push_trimmed_fraction(out, pad, clean, dec);
    } else {
        let split_at = clean.len().saturating_sub(dec);
        if clean.is_char_boundary(split_at) {
            let (whole_part, frac_part) = clean.split_at(split_at);
            push_thousands_commas(out, whole_part);
            out.push('.');
            push_trimmed_fraction(out, 0, frac_part, frac_part.len());
        } else {
            push_thousands_commas(out, clean);
        }
    }
}

fn push_trimmed_fraction(out: &mut String, pad_zeros: usize, tail: &str, frac_total_len: usize) {
    const MAX_PLACES: usize = 6;
    if tail.is_ascii() {
        let cap = frac_total_len.min(MAX_PLACES);
        let mut frac_buf = [b'0'; MAX_PLACES];
        let leading_zeros = pad_zeros.min(cap);
        let take_from_tail = cap.saturating_sub(leading_zeros);
        if let (Some(dst), Some(src)) = (
            frac_buf.get_mut(leading_zeros..leading_zeros.saturating_add(take_from_tail)),
            tail.as_bytes().get(..take_from_tail),
        ) {
            dst.copy_from_slice(src);
        }
        let mut trimmed_len = cap;
        while trimmed_len > 0 {
            let prev = trimmed_len.saturating_sub(1);
            if frac_buf.get(prev) == Some(&b'0') {
                trimmed_len = prev;
            } else {
                break;
            }
        }
        let final_len = trimmed_len.max(frac_total_len.min(2));
        if let Some(slice) = frac_buf.get(..final_len)
            && let Ok(s) = core::str::from_utf8(slice)
        {
            out.push_str(s);
        }
        return;
    }

    let mut capped = String::with_capacity(MAX_PLACES);
    let leading_zeros = pad_zeros.min(MAX_PLACES);
    for _ in 0..leading_zeros {
        capped.push('0');
    }
    for ch in tail.chars().take(MAX_PLACES.saturating_sub(leading_zeros)) {
        capped.push(ch);
    }
    let trimmed = capped.trim_end_matches('0');
    out.push_str(trimmed);
    let min_len = frac_total_len.min(2);
    if trimmed.len() < min_len {
        for _ in trimmed.len()..min_len {
            out.push('0');
        }
    }
}

fn push_thousands_commas(out: &mut String, whole: &str) {
    let len = whole.len();
    if len <= 3 {
        out.push_str(whole);
        return;
    }
    if whole.is_ascii() {
        let rem = len.checked_rem(3).unwrap_or(0);
        let first_group = if rem == 0 { 3 } else { rem };
        if let Some(head) = whole.get(..first_group) {
            out.push_str(head);
        }
        let mut idx = first_group;
        while idx < len {
            out.push(',');
            let next = idx.saturating_add(3);
            if let Some(chunk) = whole.get(idx..next) {
                out.push_str(chunk);
            }
            idx = next;
        }
        return;
    }
    for (idx, ch) in whole.chars().enumerate() {
        if idx > 0 && len.saturating_sub(idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
}

/// Formats signed basis points with explicit `+` or true Unicode minus `−` (`U+2212`).
#[must_use]
pub fn format_signed_bps(bps: i64) -> String {
    match bps.cmp(&0) {
        core::cmp::Ordering::Less => format!("{UNICODE_MINUS}{} bps", bps.unsigned_abs()),
        core::cmp::Ordering::Greater => format!("+{bps} bps"),
        core::cmp::Ordering::Equal => String::from("0 bps"),
    }
}

/// Streams a fixed-width ASCII/Unicode progress bar directly into `out` with zero intermediate
/// heap allocations.
pub(crate) fn push_bar(out: &mut String, numerator: u32, denominator: u32, width: usize) {
    const FILLED_16: &str = "████████████████";
    const EMPTY_16: &str = "░░░░░░░░░░░░░░░░";
    if width == 0 {
        return;
    }
    let filled = if denominator == 0 {
        width
    } else {
        let scaled = u64::from(numerator)
            .saturating_mul(u64::try_from(width).unwrap_or(16))
            .checked_div(u64::from(denominator))
            .unwrap_or(0);
        usize::try_from(scaled).unwrap_or(width).min(width)
    };
    let empty = width.saturating_sub(filled);
    out.reserve(width.saturating_mul(3).saturating_add(2));
    out.push('[');
    for _ in 0..(filled / 16) {
        out.push_str(FILLED_16);
    }
    if let Some(rem) = FILLED_16.get(..(filled % 16).saturating_mul(3)) {
        out.push_str(rem);
    }
    for _ in 0..(empty / 16) {
        out.push_str(EMPTY_16);
    }
    if let Some(rem) = EMPTY_16.get(..(empty % 16).saturating_mul(3)) {
        out.push_str(rem);
    }
    out.push(']');
}

/// Renders a fixed-width ASCII/Unicode progress bar for spread / utilization metrics.
#[must_use]
pub fn render_bar(numerator: u32, denominator: u32, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(width.saturating_mul(3).saturating_add(2));
    push_bar(&mut out, numerator, denominator, width);
    out
}

/// Resolves whether the command should emit machine JSON (`--json` flag OR `--format json|ndjson`).
#[must_use]
pub const fn effective_output_format(
    global: OutputFormat,
    json_override: JsonMode,
) -> OutputFormat {
    match json_override {
        JsonMode::ForceJson => match global {
            OutputFormat::Ndjson => OutputFormat::Ndjson,
            OutputFormat::Human | OutputFormat::Json | OutputFormat::Compact => OutputFormat::Json,
        },
        JsonMode::UseGlobal => global,
    }
}

/// Explicit two-variant JSON override switch (zero `bool` function parameters).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed binary JSON override switch replacing bool function parameters"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsonMode {
    /// Honor the global `--format` flag.
    UseGlobal,
    /// Force structured JSON output (`--json`).
    ForceJson,
}

/// Formats basis points with exact zero-float percentage suffix (e.g. `1850 bps (18.50%)`).
#[must_use]
pub fn format_bps_with_pct(bps: u32) -> String {
    let whole_pct = bps / 100;
    let frac_pct = bps % 100;
    format!("{bps} bps ({whole_pct}.{frac_pct:02}%)")
}

const ASSET_INDEX_THRESHOLD: usize = 8;

/// Lookup accelerator mapping [`AssetId`] -> `(decimals, display_label)` while preserving exact
/// first-in-`BTreeMap`-order tie-breaking.
enum AssetDisplayIndex<'a> {
    Scan(&'a BTreeMap<String, AssetDef>),
    Indexed(HashMap<AssetId, (u8, &'a str)>),
}

impl<'a> AssetDisplayIndex<'a> {
    fn from_assets(assets: &'a BTreeMap<String, AssetDef>) -> Self {
        if assets.len() <= ASSET_INDEX_THRESHOLD {
            return Self::Scan(assets);
        }
        let mut map: HashMap<AssetId, (u8, &'a str)> = HashMap::with_capacity(assets.len());
        for (name, def) in assets {
            let label = def.symbol.as_deref().unwrap_or(name.as_str());
            map.entry(def.asset_id).or_insert((def.decimals, label));
        }
        Self::Indexed(map)
    }

    fn for_value(val: &ConstValue, assets: &'a BTreeMap<String, AssetDef>) -> Self {
        if matches!(val, ConstValue::List(_) | ConstValue::Map(_)) {
            Self::from_assets(assets)
        } else {
            Self::Scan(assets)
        }
    }

    fn resolve(&self, asset_id: AssetId) -> (u8, &'a str) {
        match self {
            Self::Scan(assets) => resolve_asset_display(asset_id, assets),
            Self::Indexed(map) => map.get(&asset_id).copied().unwrap_or((18, "UNITS")),
        }
    }
}

/// Looks up `(decimals, display_label)` for an [`AssetId`] from compiled strategy assets.
fn resolve_asset_display(asset_id: AssetId, assets: &BTreeMap<String, AssetDef>) -> (u8, &str) {
    for (name, def) in assets {
        if def.asset_id == asset_id {
            let label = def.symbol.as_deref().unwrap_or(name.as_str());
            return (def.decimals, label);
        }
    }
    (18, "UNITS")
}

/// Streams a [`ConstMapKey`] directly into `out` with zero intermediate allocations.
fn push_const_map_key(out: &mut String, key: &ConstMapKey, index: &AssetDisplayIndex<'_>) {
    match key {
        ConstMapKey::String(s) => out.push_str(s.as_str()),
        ConstMapKey::Asset { asset_id, .. } => {
            let (_, label) = index.resolve(*asset_id);
            out.push_str(label);
            out.push_str(" (");
            let _ = write!(out, "{asset_id}");
            out.push(')');
        }
    }
}

fn format_const_map_key_owned(key: &ConstMapKey, index: &AssetDisplayIndex<'_>) -> String {
    match key {
        ConstMapKey::String(s) => String::from(s.as_str()),
        ConstMapKey::Asset { asset_id, .. } => {
            let (_, label) = index.resolve(*asset_id);
            let mut out = String::with_capacity(label.len().saturating_add(56));
            out.push_str(label);
            out.push_str(" (");
            let _ = write!(out, "{asset_id}");
            out.push(')');
            out
        }
    }
}

const HEX_NIBBLES: &[u8; 16] = b"0123456789abcdef";

fn push_hex_prefixed(out: &mut String, bytes: &[u8]) {
    out.reserve(bytes.len().saturating_mul(2).saturating_add(2));
    out.push_str("0x");
    let mut buf = [[0u8; 2]; 256];
    for chunk in bytes.chunks(256) {
        for (dst, &byte) in buf.iter_mut().zip(chunk) {
            if let (Some(&hi), Some(&lo)) = (
                HEX_NIBBLES.get(usize::from(byte >> 4)),
                HEX_NIBBLES.get(usize::from(byte & 0x0f)),
            ) {
                *dst = [hi, lo];
            }
        }
        let encoded = buf.get(..chunk.len()).unwrap_or(&[]).as_flattened();
        if let Ok(hex_str) = core::str::from_utf8(encoded) {
            out.push_str(hex_str);
        }
    }
}

/// Formats an evaluated HCL [`ConstValue`] for Glacier Ledger human terminal display (`SPEC-09`).
///
/// Uses zero floats, exact integer decimal scaling for typed `Quantity<Asset>`, and deterministic
/// formatting across maps and lists.
#[must_use]
pub fn format_const_value_human(val: &ConstValue, assets: &BTreeMap<String, AssetDef>) -> String {
    let index = AssetDisplayIndex::for_value(val, assets);
    format_const_value_human_with_index(val, &index)
}

fn format_const_value_human_with_index(val: &ConstValue, index: &AssetDisplayIndex<'_>) -> String {
    let mut out = String::new();
    push_const_value_human_depth(&mut out, val, index, 0);
    out
}

fn push_const_value_human_depth(
    out: &mut String,
    val: &ConstValue,
    index: &AssetDisplayIndex<'_>,
    depth: u8,
) {
    if depth >= 8 {
        out.push('…');
        return;
    }
    match val {
        ConstValue::Null => out.push_str("null"),
        ConstValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        ConstValue::Uint256(u) => {
            let mut buf = [0u8; 80];
            out.push_str(format_u256_stack(*u, &mut buf));
        }
        ConstValue::Int256(i) => {
            let _ = write!(out, "{i}");
        }
        ConstValue::Bps(b) => {
            let raw = b.raw();
            let whole_pct = raw / 100;
            let frac_pct = raw % 100;
            let _ = write!(out, "{raw} bps ({whole_pct}.{frac_pct:02}%)");
        }
        ConstValue::Tick(t) => {
            let _ = write!(out, "tick({t})");
        }
        ConstValue::Address(addr) => {
            let _ = write!(out, "{addr:#x}");
        }
        ConstValue::String(s) => out.push_str(s.as_str()),
        ConstValue::Bytes(bytes) => push_hex_prefixed(out, bytes),
        ConstValue::Bytes32(word) => {
            let _ = write!(out, "{word:#x}");
        }
        ConstValue::AssetRef { asset_id, .. } => {
            let (_, label) = index.resolve(*asset_id);
            out.push_str(label);
            out.push_str(" (");
            let _ = write!(out, "{asset_id}");
            out.push(')');
        }
        ConstValue::Quantity(q) => {
            let (decimals, label) = index.resolve(q.asset());
            let mut buf = [0u8; 80];
            let digits = format_u256_stack(q.raw(), &mut buf);
            push_unsigned_digits_scaled(out, digits, decimals);
            out.push(' ');
            out.push_str(label);
        }
        ConstValue::PositionRef { name, .. } => {
            out.push_str("position.");
            out.push_str(name.as_str());
        }
        ConstValue::List(items) => {
            out.reserve(items.len().saturating_mul(16).saturating_add(2));
            out.push('[');
            let next_depth = depth.saturating_add(1);
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                push_const_value_human_depth(out, item, index, next_depth);
            }
            out.push(']');
        }
        ConstValue::Map(entries) => {
            out.reserve(entries.len().saturating_mul(32).saturating_add(4));
            out.push_str("{ ");
            let next_depth = depth.saturating_add(1);
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                push_const_map_key(out, k, index);
                out.push_str(" = ");
                push_const_value_human_depth(out, v, index, next_depth);
            }
            out.push_str(" }");
        }
    }
}

/// Converts an evaluated HCL [`ConstValue`] into a canonical lossless JSON [`serde_json::Value`].
///
/// Exact 256-bit integers serialize as base-10 strings to preserve precision for downstream JSON
/// consumers; `Quantity<Asset>` serializes with `{ raw, formatted, decimals, symbol, asset }`.
#[must_use]
pub fn const_value_to_json(
    val: &ConstValue,
    assets: &BTreeMap<String, AssetDef>,
) -> serde_json::Value {
    let index = AssetDisplayIndex::for_value(val, assets);
    const_value_to_json_depth(val, &index, 0)
}

fn quantity_to_json(
    q: hpm_domain::Quantity<AssetId>,
    index: &AssetDisplayIndex<'_>,
) -> serde_json::Value {
    let (decimals, label) = index.resolve(q.asset());
    let mut buf = [0u8; 80];
    let digits = format_u256_stack(q.raw(), &mut buf);
    let raw_str = String::from(digits);
    let mut formatted =
        String::with_capacity(digits.len().saturating_add(label.len()).saturating_add(16));
    push_unsigned_digits_scaled(&mut formatted, digits, decimals);
    formatted.push(' ');
    formatted.push_str(label);

    let mut obj = serde_json::Map::with_capacity(5);
    obj.insert(String::from("raw"), serde_json::Value::String(raw_str));
    obj.insert(
        String::from("formatted"),
        serde_json::Value::String(formatted),
    );
    obj.insert(
        String::from("decimals"),
        serde_json::Value::Number(serde_json::Number::from(decimals)),
    );
    obj.insert(
        String::from("symbol"),
        serde_json::Value::String(String::from(label)),
    );
    obj.insert(
        String::from("asset"),
        serde_json::Value::String(format!("{}", q.asset())),
    );
    serde_json::Value::Object(obj)
}

fn const_value_to_json_depth(
    val: &ConstValue,
    index: &AssetDisplayIndex<'_>,
    depth: u8,
) -> serde_json::Value {
    if depth >= 8 {
        return serde_json::Value::Null;
    }
    match val {
        ConstValue::Null => serde_json::Value::Null,
        ConstValue::Bool(b) => serde_json::Value::Bool(*b),
        ConstValue::Uint256(u) => {
            let mut buf = [0u8; 80];
            serde_json::Value::String(String::from(format_u256_stack(*u, &mut buf)))
        }
        ConstValue::Int256(i) => serde_json::Value::String(format!("{i}")),
        ConstValue::Bps(b) => serde_json::Value::Number(serde_json::Number::from(b.raw())),
        ConstValue::Tick(t) => serde_json::Value::Number(serde_json::Number::from(*t)),
        ConstValue::Address(addr) => serde_json::Value::String(format!("{addr:#x}")),
        ConstValue::String(s) => serde_json::Value::String(String::from(s.as_str())),
        ConstValue::Bytes(bytes) => {
            let mut hex_str = String::new();
            push_hex_prefixed(&mut hex_str, bytes);
            serde_json::Value::String(hex_str)
        }
        ConstValue::Bytes32(word) => serde_json::Value::String(format!("{word:#x}")),
        ConstValue::AssetRef {
            asset_id,
            decimals,
            standard,
        } => {
            let mut obj = serde_json::Map::with_capacity(3);
            obj.insert(
                String::from("asset"),
                serde_json::Value::String(format!("{asset_id}")),
            );
            obj.insert(
                String::from("decimals"),
                serde_json::Value::Number(serde_json::Number::from(*decimals)),
            );
            obj.insert(
                String::from("receipt_standard"),
                serde_json::Value::String(format!("{standard:?}")),
            );
            serde_json::Value::Object(obj)
        }
        ConstValue::Quantity(q) => quantity_to_json(*q, index),
        ConstValue::PositionRef {
            name,
            receipt_asset,
            receipt_standard,
        } => {
            let mut obj = serde_json::Map::with_capacity(3);
            obj.insert(
                String::from("position"),
                serde_json::Value::String(String::from(name.as_str())),
            );
            obj.insert(
                String::from("receipt_asset"),
                serde_json::Value::String(format!("{receipt_asset}")),
            );
            obj.insert(
                String::from("receipt_standard"),
                serde_json::Value::String(format!("{receipt_standard:?}")),
            );
            serde_json::Value::Object(obj)
        }
        ConstValue::List(items) => {
            let next_depth = depth.saturating_add(1);
            serde_json::Value::Array(
                items
                    .iter()
                    .map(|item| const_value_to_json_depth(item, index, next_depth))
                    .collect(),
            )
        }
        ConstValue::Map(entries) => {
            let next_depth = depth.saturating_add(1);
            let mut obj = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                let key_str = format_const_map_key_owned(k, index);
                let json_val = const_value_to_json_depth(v, index, next_depth);
                obj.insert(key_str, json_val);
            }
            serde_json::Value::Object(obj)
        }
    }
}

/// Serialize CLI output values while borrowing the compiled program. In particular,
/// a list of quantities needs no extra JSON tree or per-element display allocations.
#[derive(Debug)]
pub(crate) struct EvaluatedOutputs<'a>(pub(crate) Option<&'a CompiledProgram>);

#[derive(Serialize)]
struct OutputView<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
    ty: std::fmt::Arguments<'a>,
    value: Option<ValueView<'a>>,
    display: &'a str,
}

struct ValueView<'a> {
    value: &'a ConstValue,
    index: &'a AssetDisplayIndex<'a>,
    formatted: &'a std::cell::Cell<String>,
    depth: u8,
}

impl Serialize for EvaluatedOutputs<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;

        let Some(program) = self.0.filter(|p| !p.outputs.is_empty()) else {
            return serializer.serialize_map(Some(0))?.end();
        };
        let mut outputs = serializer.serialize_map(Some(program.outputs.len()))?;
        let index = AssetDisplayIndex::from_assets(&program.assets);
        let formatted = std::cell::Cell::new(String::new());
        let mut display = String::new();
        for (name, compiled) in &program.outputs {
            display.clear();
            if let Some(cv) = &compiled.const_value {
                push_const_value_human_depth(&mut display, cv, &index, 0);
            } else {
                display.push_str("<symbolic>");
            }
            outputs.serialize_entry(
                name,
                &OutputView {
                    description: compiled.description.as_deref(),
                    ty: format_args!("{:?}", compiled.ty),
                    value: compiled.const_value.as_ref().map(|value| ValueView {
                        value,
                        index: &index,
                        formatted: &formatted,
                        depth: 0,
                    }),
                    display: &display,
                },
            )?;
        }
        outputs.end()
    }
}

impl Serialize for ValueView<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.depth >= 8 {
            return serializer.serialize_none();
        }
        match self.value {
            ConstValue::List(items) => serializer.collect_seq(items.iter().map(|value| Self {
                value,
                depth: self.depth.saturating_add(1),
                ..*self
            })),
            ConstValue::String(text) => serializer.serialize_str(text),
            ConstValue::Uint256(value) => {
                serializer.serialize_str(format_u256_stack(*value, &mut [0; 80]))
            }
            ConstValue::Quantity(q) => {
                // Field order matches the ordered serde_json::Map in quantity_to_json.
                #[derive(Serialize)]
                struct QuantityView<'a> {
                    asset: AssetId,
                    decimals: u8,
                    formatted: &'a str,
                    raw: &'a str,
                    symbol: &'a str,
                }
                let (decimals, symbol) = self.index.resolve(q.asset());
                let mut buf = [0; 80];
                let raw = format_u256_stack(q.raw(), &mut buf);
                let mut formatted = self.formatted.take();
                formatted.clear();
                push_unsigned_digits_scaled(&mut formatted, raw, decimals);
                formatted.push(' ');
                formatted.push_str(symbol);
                let result = QuantityView {
                    asset: q.asset(),
                    decimals,
                    formatted: &formatted,
                    raw,
                    symbol,
                }
                .serialize(serializer);
                self.formatted.set(formatted);
                result
            }
            ConstValue::Map(entries) => {
                // Match serde_json::Map ordering and last-value-wins for duplicate
                // rendered keys, including string and asset keys with matching text.
                let mut ordered = BTreeMap::new();
                for (key, value) in entries {
                    let key = match key {
                        ConstMapKey::String(text) => std::borrow::Cow::Borrowed(text.as_str()),
                        ConstMapKey::Asset { .. } => {
                            std::borrow::Cow::Owned(format_const_map_key_owned(key, self.index))
                        }
                    };
                    ordered.insert(key, value);
                }
                serializer.collect_map(ordered.into_iter().map(|(key, value)| {
                    (
                        key,
                        Self {
                            value,
                            depth: self.depth.saturating_add(1),
                            ..*self
                        },
                    )
                }))
            }
            value => const_value_to_json_depth(value, self.index, self.depth).serialize(serializer),
        }
    }
}

/// Machine-readable JSON representation of an evaluated HCL `output "<name>"` block.
#[derive(Debug, Serialize)]
pub struct EvaluatedOutputJson {
    /// Optional human-readable description from `output.<name>.description`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Semantic IR type of the output expression.
    pub ty: String,
    /// Evaluated compile-time constant value (`null` if purely symbolic runtime SSA).
    pub value: serde_json::Value,
    /// Human-readable Glacier Ledger formatted representation (exact decimal / bps scaling).
    pub display: String,
}

/// Builds a deterministic map of evaluated HCL `output` blocks for `--json` CLI commands.
#[must_use]
pub fn build_evaluated_outputs_json(
    program: &CompiledProgram,
) -> BTreeMap<String, EvaluatedOutputJson> {
    if program.outputs.is_empty() {
        return BTreeMap::new();
    }
    let index = AssetDisplayIndex::from_assets(&program.assets);
    let mut out = BTreeMap::new();
    for (name, compiled) in &program.outputs {
        let (value, display) = compiled.const_value.as_ref().map_or_else(
            || (serde_json::Value::Null, String::from("<symbolic>")),
            |cv| {
                (
                    const_value_to_json_depth(cv, &index, 0),
                    format_const_value_human_with_index(cv, &index),
                )
            },
        );
        out.insert(
            String::from(name.as_str()),
            EvaluatedOutputJson {
                description: compiled.description.as_deref().map(String::from),
                ty: format!("{:?}", compiled.ty),
                value,
                display,
            },
        );
    }
    out
}

/// Renders evaluated HCL `output` blocks in Glacier Ledger terminal format (`SPEC-09 §3.3`).
///
/// Returns `None` when the strategy declares zero `output` blocks.
#[must_use]
pub fn render_evaluated_outputs_human(
    program: &CompiledProgram,
    style: TerminalStyle,
) -> Option<String> {
    if program.outputs.is_empty() {
        return None;
    }
    let index = AssetDisplayIndex::from_assets(&program.assets);
    let key_width = program
        .outputs
        .keys()
        .map(String::len)
        .max()
        .unwrap_or(16)
        .min(36);
    let mut out =
        String::with_capacity(program.outputs.len().saturating_mul(96).saturating_add(256));
    let _ = write!(
        out,
        "├─ {} ({}) ─────────────────────────────────────────────────────",
        style.signal("EVALUATED OUTPUTS"),
        program.outputs.len()
    );
    let mut key_buf = String::new();
    for (name, compiled) in &program.outputs {
        match compiled.const_value.as_ref() {
            Some(ConstValue::Map(entries)) if entries.len() > 4 => {
                let _ = write!(out, "\n│  {name}:");
                for (k, v) in entries {
                    key_buf.clear();
                    push_const_map_key(&mut key_buf, k, &index);
                    let _ = write!(out, "\n│    {key_buf:<28} = ");
                    push_const_value_human_depth(&mut out, v, &index, 0);
                }
            }
            Some(cv) => {
                let _ = write!(out, "\n│  {name:<key_width$} = ");
                push_const_value_human_depth(&mut out, cv, &index, 0);
            }
            None => {
                let _ = write!(
                    out,
                    "\n│  {name:<key_width$} = {}",
                    style.muted("<symbolic>")
                );
            }
        }
    }
    out.push_str(
        "\n╰──────────────────────────────────────────────────────────────────────────────",
    );
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Address, B256, I256};
    use bytes::Bytes;
    use hpm_domain::{Bps, Chain, FileId, Quantity, ReceiptStandard, SourceSpan};

    #[test]
    fn compiler_report_matches_json_and_ndjson_across_buffers() -> Result<(), String> {
        let rows = vec!["Line\nβ\""; 16_384];
        for format in [OutputFormat::Json, OutputFormat::Ndjson] {
            let mut expected = match format {
                OutputFormat::Ndjson => serde_json::to_vec(&rows),
                _ => serde_json::to_vec_pretty(&rows),
            }
            .map_err(|e| e.to_string())?;
            expected.push(b'\n');
            let mut actual = Vec::new();
            write_compiler_report(&mut actual, &rows, format).map_err(|e| e.to_string())?;
            if actual != expected {
                return Err(format!("compiler report changed in {format:?}"));
            }
        }
        Ok(())
    }

    #[test]
    fn compiler_report_discards_buffer_on_serialization_error() {
        // JSON object keys cannot be tuples. The valid prefix is still buffered.
        let report = ("prefix", BTreeMap::from([((1, 2), 3)]));
        for format in [OutputFormat::Json, OutputFormat::Ndjson] {
            let mut out = Vec::new();
            let result = write_compiler_report(&mut out, &report, format);
            assert!(
                matches!(result, Err(CliError::Codec { .. })),
                "expected a codec error"
            );
            assert!(out.is_empty(), "incomplete report leaked to stdout");
        }
    }

    #[test]
    fn compiler_report_propagates_broken_pipe_without_retry() {
        struct BrokenPipe(usize);
        impl io::Write for BrokenPipe {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                self.0 = self.0.saturating_add(1);
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        for count in [1, 16_384] {
            let mut out = BrokenPipe(0);
            let result = write_compiler_report(&mut out, &vec!["row"; count], OutputFormat::Json);
            assert!(
                matches!(result, Err(CliError::Io { context: "write stdout", source }) if source.kind() == io::ErrorKind::BrokenPipe),
                "expected stdout I/O error"
            );
            assert_eq!(out.0, 1, "failed write must not be retried");
        }
    }

    #[test]
    fn compiler_report_distinguishes_flush_failure_from_write_failure() {
        struct FlushFailure;
        impl io::Write for FlushFailure {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
        }
        let result = write_compiler_report(FlushFailure, &"row", OutputFormat::Ndjson);
        assert!(
            matches!(result, Err(CliError::Io { context: "flush stdout", source }) if source.kind() == io::ErrorKind::BrokenPipe),
            "expected stdout flush error"
        );
    }

    fn make_asset_map_with_duplicate_alias(count: usize) -> BTreeMap<String, AssetDef> {
        let mut assets = BTreeMap::new();
        for i in 0..count {
            let mut raw = [0u8; 20];
            raw[0] = 0x22;
            raw[18] = u8::try_from((i >> 8) & 0xFF).unwrap_or(0);
            raw[19] = u8::try_from(i & 0xFF).unwrap_or(0);
            let id = AssetId::erc20(Chain::Base, Address::from(raw));
            let name = format!("asset_{i:03}");
            let symbol = if i % 2 == 0 {
                Some(format!("TKN{i}"))
            } else {
                None
            };
            let decimals = match i % 4 {
                0 => 6,
                1 => 18,
                2 => 8,
                _ => 0,
            };
            assets.insert(
                name.clone(),
                AssetDef {
                    name,
                    asset_id: id,
                    decimals,
                    symbol,
                    receipt_standard: ReceiptStandard::Erc20Fungible,
                    span: SourceSpan::new(FileId(0), 0, 1),
                },
            );
            if i == 0 {
                let dup_name = String::from("zzz_alias_dup_0");
                assets.insert(
                    dup_name.clone(),
                    AssetDef {
                        name: dup_name,
                        asset_id: id,
                        decimals: 18,
                        symbol: Some(String::from("SHOULD_NOT_WIN")),
                        receipt_standard: ReceiptStandard::Erc20Fungible,
                        span: SourceSpan::new(FileId(0), 0, 1),
                    },
                );
            }
        }
        assets
    }

    fn build_parity_values(
        assets: &BTreeMap<String, AssetDef>,
        unknown_id: AssetId,
    ) -> Result<(ConstValue, ConstValue), String> {
        let mut map_entries = Vec::new();
        let mut list_items = Vec::new();
        for def in assets.values() {
            let q = ConstValue::Quantity(Quantity::new(
                def.asset_id,
                U256::from(1_250_000_000_000_000_000u128),
            ));
            map_entries.push((
                ConstMapKey::Asset {
                    asset_id: def.asset_id,
                    standard: ReceiptStandard::Erc20Fungible,
                    source_position: None,
                },
                q.clone(),
            ));
            list_items.push(q);
        }
        map_entries.push((
            ConstMapKey::String(String::from("unknown_qty")),
            ConstValue::Quantity(Quantity::new(unknown_id, U256::MAX)),
        ));
        list_items.extend([
            ConstValue::Null,
            ConstValue::Bool(true),
            ConstValue::Uint256(U256::MAX),
            ConstValue::Int256(I256::MINUS_ONE),
            ConstValue::Bps(Bps::new(1850).map_err(|e| format!("bps: {e}"))?),
            ConstValue::Tick(-60),
            ConstValue::Address(Address::repeat_byte(0xAB)),
            ConstValue::String(String::from("hello")),
            ConstValue::Bytes(Bytes::from_static(&[0xDE, 0xAD, 0xBE, 0xEF])),
            ConstValue::Bytes32(B256::repeat_byte(0x11)),
            ConstValue::AssetRef {
                asset_id: unknown_id,
                decimals: 18,
                standard: ReceiptStandard::Erc20Fungible,
            },
            ConstValue::PositionRef {
                name: String::from("vault"),
                receipt_asset: unknown_id,
                receipt_standard: ReceiptStandard::Erc20Fungible,
            },
        ]);
        Ok((ConstValue::Map(map_entries), ConstValue::List(list_items)))
    }

    #[test]
    fn borrowed_values_match_owned_json_for_mixed_lists_and_duplicate_keys() -> Result<(), String> {
        let unknown = AssetId::erc20(Chain::EthereumMainnet, Address::repeat_byte(0xEE));
        for count in [4, 24] {
            let assets = make_asset_map_with_duplicate_alias(count);
            let index = AssetDisplayIndex::from_assets(&assets);
            let (map, list) = build_parity_values(&assets, unknown)?;
            let duplicate = || ConstMapKey::String(String::from("z\n\"β"));
            let mut nested = ConstValue::Map(vec![
                (duplicate(), ConstValue::Null),
                (ConstMapKey::String(String::from("a")), map),
                (duplicate(), list),
            ]);
            for _ in 0..10 {
                let formatted = std::cell::Cell::new(String::new());
                let borrowed = ValueView {
                    value: &nested,
                    index: &index,
                    formatted: &formatted,
                    depth: 0,
                };
                let owned = const_value_to_json(&nested, &assets);
                let mismatch = serde_json::to_vec_pretty(&borrowed).map_err(|e| e.to_string())?
                    != serde_json::to_vec_pretty(&owned).map_err(|e| e.to_string())?
                    || serde_json::to_vec(&borrowed).map_err(|e| e.to_string())?
                        != serde_json::to_vec(&owned).map_err(|e| e.to_string())?;
                if mismatch {
                    return Err(String::from("borrowed quantity or key ordering changed"));
                }
                nested = ConstValue::List(vec![nested]);
            }
        }
        Ok(())
    }

    #[test]
    fn u256_stack_formatter_matches_display_for_zero_small_and_max() -> Result<(), String> {
        let cases = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(9u64),
            U256::from(10u64),
            U256::from(99u64),
            U256::from(100u64),
            U256::from(999u64),
            U256::from(1_000u64),
            U256::from(9_999_999_999_999_999_999u64),
            U256::from(10_000_000_000_000_000_000u64),
            U256::from(10_000_000_000_000_000_001u64),
            U256::from(u64::MAX),
            U256::from(u128::from(u64::MAX).saturating_add(1)),
            U256::from(
                10_000_000_000_000_000_000u128.saturating_mul(10_000_000_000_000_000_000u128),
            ),
            U256::from(u128::MAX),
            U256::from(u128::MAX).saturating_add(U256::from(1u64)),
            U256::MAX / U256::from(2u64),
            U256::MAX.saturating_sub(U256::from(1u64)),
            U256::MAX,
        ];
        let mut buf = [0u8; 80];
        for val in cases {
            let got = format_u256_stack(val, &mut buf);
            let expected = format!("{val}");
            if got != expected {
                return Err(format!(
                    "format_u256_stack({val}) mismatch: got '{got}', expected '{expected}'"
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn decimal_scaling_and_trailing_zero_trimming_cover_all_edge_cases() -> Result<(), String> {
        let cases: &[(&str, u8, &str)] = &[
            ("0", 0, "0"),
            ("0000", 0, "0"),
            ("0", 1, "0.0"),
            ("0", 2, "0.00"),
            ("0", 6, "0.000000"),
            ("0", 18, "0.000000"),
            ("5", 0, "5"),
            ("1234", 0, "1,234"),
            ("1234567890", 0, "1,234,567,890"),
            ("5", 1, "0.5"),
            ("10", 1, "1.0"),
            ("125", 2, "1.25"),
            ("100", 2, "1.00"),
            ("1000000", 6, "1.00"),
            ("1200000", 6, "1.20"),
            ("1230000", 6, "1.23"),
            ("1234567", 6, "1.234567"),
            ("5", 6, "0.000005"),
            ("123000", 6, "0.123"),
            ("100000", 6, "0.10"),
            ("1", 18, "0.00"),
            ("100000000000000000", 18, "0.10"),
            ("123456789000000000", 18, "0.123456"),
            ("1234567890123456789012", 18, "1,234.56789"),
            (
                "115792089237316195423570985008687907853269984665640564039457584007913129639935",
                18,
                "115,792,089,237,316,195,423,570,985,008,687,907,853,269,984,665,640,564,039,457.584007",
            ),
        ];
        for &(digits, decimals, expected) in cases {
            let got = format_unsigned_digits_scaled(digits, decimals);
            if got != expected {
                return Err(format!(
                    "format_unsigned_digits_scaled({digits}, {decimals}) = '{got}', expected '{expected}'"
                ));
            }
        }

        let signed_cases: &[(&str, u8, &str, &str)] = &[
            ("0", 6, "USDC", "0.000000 USDC"),
            ("+0", 6, "USDC", "+0.000000 USDC"),
            ("-0", 6, "USDC", "\u{2212}0.000000 USDC"),
            ("1250000", 6, "USDC", "+1.25 USDC"),
            ("+1250000", 6, "USDC", "+1.25 USDC"),
            ("-1250000", 6, "USDC", "\u{2212}1.25 USDC"),
        ];
        for &(raw, dec, denom, expected) in signed_cases {
            let got = format_scaled_signed_denom(raw, dec, denom);
            if got != expected {
                return Err(format!(
                    "format_scaled_signed_denom({raw}, {dec}, {denom}) = '{got}', expected '{expected}'"
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn asset_display_index_matches_scan_for_small_and_large_maps_with_tie_breaking()
    -> Result<(), String> {
        let unknown_id = AssetId::erc20(Chain::EthereumMainnet, Address::repeat_byte(0xEE));
        for &count in &[4usize, 7, 8, 9, 24] {
            let assets = make_asset_map_with_duplicate_alias(count);
            let index = AssetDisplayIndex::from_assets(&assets);
            let expect_indexed = assets.len() > ASSET_INDEX_THRESHOLD;
            if matches!(index, AssetDisplayIndex::Indexed(_)) != expect_indexed {
                return Err(format!(
                    "expected indexed={expect_indexed} for {} assets",
                    assets.len()
                ));
            }
            for def in assets.values() {
                let expected = resolve_asset_display(def.asset_id, &assets);
                let actual = index.resolve(def.asset_id);
                if actual != expected {
                    return Err(format!(
                        "resolve mismatch for {:?}: actual={actual:?} vs expected={expected:?}",
                        def.asset_id
                    ));
                }
            }
            if index.resolve(unknown_id) != (18, "UNITS") {
                return Err(format!(
                    "unexpected unknown asset fallback: {:?}",
                    index.resolve(unknown_id)
                ));
            }

            let (map_val, list_val) = build_parity_values(&assets, unknown_id)?;
            let scan_idx = AssetDisplayIndex::Scan(&assets);
            let scan_map_human = format_const_value_human_with_index(&map_val, &scan_idx);
            let scan_list_human = format_const_value_human_with_index(&list_val, &scan_idx);
            let scan_map_json = const_value_to_json_depth(&map_val, &scan_idx, 0);
            let scan_list_json = const_value_to_json_depth(&list_val, &scan_idx, 0);
            if format_const_value_human_with_index(&map_val, &index) != scan_map_human
                || format_const_value_human_with_index(&list_val, &index) != scan_list_human
                || const_value_to_json_depth(&map_val, &index, 0) != scan_map_json
                || const_value_to_json_depth(&list_val, &index, 0) != scan_list_json
            {
                return Err(format!(
                    "indexed human/json parity mismatch for count={count}"
                ));
            }
            if format_const_value_human(&map_val, &assets) != scan_map_human
                || const_value_to_json(&map_val, &assets) != scan_map_json
            {
                return Err(format!(
                    "public human/json parity mismatch for count={count}"
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn render_bar_and_push_hex_prefixed_match_reference_across_boundaries() -> Result<(), String> {
        let bar_cases = [
            (0u32, 0u32, 0usize),
            (5, 10, 0),
            (0, 0, 1),
            (0, 0, 16),
            (0, 0, 35),
            (0, 500, 16),
            (250, 500, 16),
            (500, 500, 16),
            (999, 500, 16),
            (17, 100, 15),
            (17, 100, 17),
            (33, 100, 32),
            (63, 100, 128),
        ];
        for (num, den, width) in bar_cases {
            let expected = if width == 0 {
                String::new()
            } else {
                let filled = if den == 0 {
                    width
                } else {
                    let scaled = u64::from(num)
                        .saturating_mul(u64::try_from(width).unwrap_or(16))
                        .checked_div(u64::from(den))
                        .unwrap_or(0);
                    usize::try_from(scaled).unwrap_or(width).min(width)
                };
                let empty = width.saturating_sub(filled);
                format!("[{}{}]", "█".repeat(filled), "░".repeat(empty))
            };
            let got = render_bar(num, den, width);
            if got != expected {
                return Err(format!(
                    "render_bar({num}, {den}, {width}) = '{got}', expected '{expected}'"
                ));
            }
        }

        let all_bytes: Vec<u8> = (0u8..=255).collect();
        for &len in &[0usize, 1, 2, 31, 255, 256, 257, 513] {
            let mut input = Vec::with_capacity(len);
            for i in 0..len {
                if let Some(&b) = all_bytes.get(i % 256) {
                    input.push(b);
                }
            }
            let mut expected = String::with_capacity(len.saturating_mul(2).saturating_add(2));
            expected.push_str("0x");
            for &b in &input {
                let _ = std::fmt::Write::write_fmt(&mut expected, format_args!("{b:02x}"));
            }
            let mut got = String::new();
            push_hex_prefixed(&mut got, &input);
            if got != expected {
                return Err(format!("push_hex_prefixed mismatch for len={len}"));
            }
        }
        Ok(())
    }
}
