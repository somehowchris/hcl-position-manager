//! Glacier Ledger CLI output writer, terminal color/glyph parity (`SPEC-09 §3.3`), and
//! deterministic JSON formatting.
//!
//! Uses `std::io::Write` directly to `stdout`/`stderr` (zero `println!`/`eprintln!`/`dbg!`),
//! honors `NO_COLOR`, renders true Unicode minus `−` (`U+2212`), and NEVER mixes `$` alongside
//! explicit base-currency denominations.

use std::collections::BTreeMap;
use std::env;
use std::io::{self, IsTerminal as _, Write as _};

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

/// Formats a signed raw integer with exact decimal scaling and explicit denomination (`SPEC-09`).
///
/// Uses explicit `+` or true Unicode minus `−` (`U+2212`), zero floats, and zero `$` mixing.
#[must_use]
pub fn format_scaled_signed_denom(raw_signed: &str, decimals: u8, denom: &str) -> String {
    let trimmed = raw_signed.trim();
    let (sign_str, mag_digits) = trimmed.strip_prefix('-').map_or_else(
        || {
            trimmed.strip_prefix('+').map_or_else(
                || {
                    if trimmed == "0" {
                        (String::new(), trimmed)
                    } else {
                        (String::from("+"), trimmed)
                    }
                },
                |rest| (String::from("+"), rest),
            )
        },
        |rest| (String::from(UNICODE_MINUS), rest),
    );
    let scaled = format_unsigned_digits_scaled(mag_digits, decimals);
    format!("{sign_str}{scaled} {denom}")
}

/// Formats an unsigned raw integer string (e.g. `"1250000"`) with exact decimal scaling and
/// explicit denomination suffix.
#[must_use]
pub fn format_scaled_unsigned_denom(raw: &str, decimals: u8, denom: &str) -> String {
    let scaled = format_unsigned_digits_scaled(raw.trim(), decimals);
    format!("{scaled} {denom}")
}

/// Scales an ASCII digit string by `10^-decimals` using pure string arithmetic (zero floats).
#[must_use]
pub fn format_unsigned_digits_scaled(digits: &str, decimals: u8) -> String {
    let clean = digits.trim_start_matches('0');
    if clean.is_empty() {
        return if decimals == 0 {
            String::from("0")
        } else {
            let frac_zeros = usize::from(decimals.min(6));
            format!("0.{}", "0".repeat(frac_zeros))
        };
    }
    let dec = usize::from(decimals);
    if dec == 0 {
        return insert_thousands_commas(clean);
    }
    if clean.len() <= dec {
        let pad = dec.saturating_sub(clean.len());
        let mut frac = String::with_capacity(dec);
        for _ in 0..pad {
            frac.push('0');
        }
        frac.push_str(clean);
        let frac_trimmed = trim_fraction_display(&frac, 6);
        format!("0.{frac_trimmed}")
    } else {
        let split_at = clean.len().saturating_sub(dec);
        let (whole_part, frac_part) = clean.split_at(split_at);
        let whole_fmt = insert_thousands_commas(whole_part);
        let frac_trimmed = trim_fraction_display(frac_part, 6);
        format!("{whole_fmt}.{frac_trimmed}")
    }
}

fn trim_fraction_display(frac: &str, max_places: usize) -> String {
    let capped = if frac.len() > max_places {
        let mut out = String::with_capacity(max_places);
        for ch in frac.chars().take(max_places) {
            out.push(ch);
        }
        out
    } else {
        String::from(frac)
    };
    let trimmed = capped.trim_end_matches('0');
    if trimmed.len() < 2 {
        let mut padded = String::from(trimmed);
        while padded.len() < 2 && padded.len() < frac.len() {
            padded.push('0');
        }
        padded
    } else {
        String::from(trimmed)
    }
}

fn insert_thousands_commas(whole: &str) -> String {
    let len = whole.len();
    if len <= 3 {
        return String::from(whole);
    }
    let extra = len.checked_div(3).unwrap_or(0);
    let mut out = String::with_capacity(len.saturating_add(extra));
    for (idx, ch) in whole.chars().enumerate() {
        if idx > 0 && len.saturating_sub(idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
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

/// Renders a fixed-width ASCII/Unicode progress bar for spread / utilization metrics.
#[must_use]
pub fn render_bar(numerator: u32, denominator: u32, width: usize) -> String {
    if width == 0 {
        return String::new();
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
    format!("[{}{}]", "█".repeat(filled), "░".repeat(empty))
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

/// Formats a [`ConstMapKey`] deterministically for JSON keys and human output.
fn format_const_map_key(key: &ConstMapKey, assets: &BTreeMap<String, AssetDef>) -> String {
    match key {
        ConstMapKey::String(s) => String::from(s.as_str()),
        ConstMapKey::Asset { asset_id, .. } => {
            let (_, label) = resolve_asset_display(*asset_id, assets);
            format!("{label} ({asset_id})")
        }
    }
}

/// Formats an evaluated HCL [`ConstValue`] for Glacier Ledger human terminal display (`SPEC-09`).
///
/// Uses zero floats, exact integer decimal scaling for typed `Quantity<Asset>`, and deterministic
/// formatting across maps and lists.
#[must_use]
pub fn format_const_value_human(val: &ConstValue, assets: &BTreeMap<String, AssetDef>) -> String {
    format_const_value_human_depth(val, assets, 0)
}

fn format_const_value_human_depth(
    val: &ConstValue,
    assets: &BTreeMap<String, AssetDef>,
    depth: u8,
) -> String {
    if depth >= 8 {
        return String::from("…");
    }
    match val {
        ConstValue::Null => String::from("null"),
        ConstValue::Bool(b) => {
            if *b {
                String::from("true")
            } else {
                String::from("false")
            }
        }
        ConstValue::Uint256(u) => format!("{u}"),
        ConstValue::Int256(i) => format!("{i}"),
        ConstValue::Bps(b) => format_bps_with_pct(b.raw()),
        ConstValue::Tick(t) => format!("tick({t})"),
        ConstValue::Address(addr) => format!("{addr:#x}"),
        ConstValue::String(s) => String::from(s.as_str()),
        ConstValue::Bytes(bytes) => format!("0x{}", hex::encode(bytes)),
        ConstValue::Bytes32(word) => format!("{word:#x}"),
        ConstValue::AssetRef { asset_id, .. } => {
            let (_, label) = resolve_asset_display(*asset_id, assets);
            format!("{label} ({asset_id})")
        }
        ConstValue::Quantity(q) => {
            let (decimals, label) = resolve_asset_display(q.asset(), assets);
            let raw_str = format!("{}", q.raw());
            format_scaled_unsigned_denom(&raw_str, decimals, label)
        }
        ConstValue::PositionRef { name, .. } => format!("position.{name}"),
        ConstValue::List(items) => {
            let mut rendered = String::from("[");
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    rendered.push_str(", ");
                }
                rendered.push_str(&format_const_value_human_depth(
                    item,
                    assets,
                    depth.saturating_add(1),
                ));
            }
            rendered.push(']');
            rendered
        }
        ConstValue::Map(entries) => {
            let mut rendered = String::from("{ ");
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    rendered.push_str(", ");
                }
                let key_str = format_const_map_key(k, assets);
                let val_str = format_const_value_human_depth(v, assets, depth.saturating_add(1));
                rendered.push_str(&key_str);
                rendered.push_str(" = ");
                rendered.push_str(&val_str);
            }
            rendered.push_str(" }");
            rendered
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
    const_value_to_json_depth(val, assets, 0)
}

fn const_value_to_json_depth(
    val: &ConstValue,
    assets: &BTreeMap<String, AssetDef>,
    depth: u8,
) -> serde_json::Value {
    if depth >= 8 {
        return serde_json::Value::Null;
    }
    match val {
        ConstValue::Null => serde_json::Value::Null,
        ConstValue::Bool(b) => serde_json::Value::Bool(*b),
        ConstValue::Uint256(u) => serde_json::Value::String(format!("{u}")),
        ConstValue::Int256(i) => serde_json::Value::String(format!("{i}")),
        ConstValue::Bps(b) => serde_json::Value::Number(serde_json::Number::from(b.raw())),
        ConstValue::Tick(t) => serde_json::Value::Number(serde_json::Number::from(*t)),
        ConstValue::Address(addr) => serde_json::Value::String(format!("{addr:#x}")),
        ConstValue::String(s) => serde_json::Value::String(String::from(s.as_str())),
        ConstValue::Bytes(bytes) => serde_json::Value::String(format!("0x{}", hex::encode(bytes))),
        ConstValue::Bytes32(word) => serde_json::Value::String(format!("{word:#x}")),
        ConstValue::AssetRef {
            asset_id,
            decimals,
            standard,
        } => serde_json::json!({
            "asset": format!("{asset_id}"),
            "decimals": decimals,
            "receipt_standard": format!("{standard:?}"),
        }),
        ConstValue::Quantity(q) => {
            let (decimals, label) = resolve_asset_display(q.asset(), assets);
            let raw_str = format!("{}", q.raw());
            let formatted = format_scaled_unsigned_denom(&raw_str, decimals, label);
            serde_json::json!({
                "raw": raw_str,
                "formatted": formatted,
                "decimals": decimals,
                "symbol": label,
                "asset": format!("{}", q.asset()),
            })
        }
        ConstValue::PositionRef {
            name,
            receipt_asset,
            receipt_standard,
        } => serde_json::json!({
            "position": name,
            "receipt_asset": format!("{receipt_asset}"),
            "receipt_standard": format!("{receipt_standard:?}"),
        }),
        ConstValue::List(items) => serde_json::Value::Array(
            items
                .iter()
                .map(|item| const_value_to_json_depth(item, assets, depth.saturating_add(1)))
                .collect(),
        ),
        ConstValue::Map(entries) => {
            let mut obj = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                let key_str = format_const_map_key(k, assets);
                let json_val = const_value_to_json_depth(v, assets, depth.saturating_add(1));
                obj.insert(key_str, json_val);
            }
            serde_json::Value::Object(obj)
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
    let mut out = BTreeMap::new();
    for (name, compiled) in &program.outputs {
        let (value, display) = compiled.const_value.as_ref().map_or_else(
            || (serde_json::Value::Null, String::from("<symbolic>")),
            |cv| {
                (
                    const_value_to_json(cv, &program.assets),
                    format_const_value_human(cv, &program.assets),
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
    let key_width = program
        .outputs
        .keys()
        .map(String::len)
        .max()
        .unwrap_or(16)
        .min(36);
    let mut lines = Vec::with_capacity(program.outputs.len().saturating_add(2));
    lines.push(format!(
        "├─ {} ({}) ─────────────────────────────────────────────────────",
        style.signal("EVALUATED OUTPUTS"),
        program.outputs.len()
    ));
    for (name, compiled) in &program.outputs {
        match compiled.const_value.as_ref() {
            Some(ConstValue::Map(entries)) if entries.len() > 4 => {
                lines.push(format!("│  {name}:"));
                for (k, v) in entries {
                    let k_str = format_const_map_key(k, &program.assets);
                    let v_str = format_const_value_human(v, &program.assets);
                    lines.push(format!("│    {k_str:<28} = {v_str}"));
                }
            }
            Some(cv) => {
                let formatted = format_const_value_human(cv, &program.assets);
                lines.push(format!("│  {name:<key_width$} = {formatted}"));
            }
            None => {
                lines.push(format!(
                    "│  {name:<key_width$} = {}",
                    style.muted("<symbolic>")
                ));
            }
        }
    }
    lines.push(String::from(
        "╰──────────────────────────────────────────────────────────────────────────────",
    ));
    Some(lines.join("\n"))
}
