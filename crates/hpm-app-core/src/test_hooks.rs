//! Deterministic E2E & visual-CI test harness configuration (`ADR-031 §5`, `SPEC-16 §7.1`, `SPEC-18`).
//!
//! Reads all 9 canonical `HPM_TEST_*` environment variables with zero `f32`/`f64` floats
//! (`HPM_TEST_MOTION_PHASE` parses strictly into integer basis points `0..=10_000`).

use serde::{Deserialize, Serialize};

use crate::model::{ContrastMode, CvdMode, DynamicTypeSize, Locale, ThemeMode};

/// Environment variable names for the 9 canonical deterministic test hooks.
pub const ENV_FROZEN_CLOCK_MS: &str = "HPM_TEST_FROZEN_CLOCK_MS";
/// Disables spring/seal animations when set to `"1"` or `"true"`.
pub const ENV_DISABLE_MOTION: &str = "HPM_TEST_DISABLE_MOTION";
/// Normalized motion phase override (`"0.0"`..`"1.0"`), parsed as `0..=10_000` integer bps.
pub const ENV_MOTION_PHASE: &str = "HPM_TEST_MOTION_PHASE";
/// Theme override (`"system"`, `"light"`, `"dark"`).
pub const ENV_THEME: &str = "HPM_TEST_THEME";
/// Color-vision-deficiency mode override (`"off"` or `"plus"`).
pub const ENV_CVD: &str = "HPM_TEST_CVD";
/// Contrast override (`"standard"` or `"more"`).
pub const ENV_CONTRAST: &str = "HPM_TEST_CONTRAST";
/// Dynamic type scale override (`"default"`, `"xSmall"`, `"small"`, `"medium"`, `"large"`, `"AX1"`..`"AX5"`).
pub const ENV_DYNAMIC_TYPE: &str = "HPM_TEST_DYNAMIC_TYPE";
/// Display locale override (`"en-US"`, `"de-CH"`, `"pseudo"`).
pub const ENV_LOCALE: &str = "HPM_TEST_LOCALE";
/// Deterministic golden fixture mode toggle (`"1"` or `"true"`).
pub const ENV_FIXTURE_MODE: &str = "HPM_TEST_FIXTURE_MODE";

/// All 9 canonical `HPM_TEST_*` environment variable keys in deterministic order.
pub const ALL_TEST_ENV_VARS: [&str; 9] = [
    ENV_FROZEN_CLOCK_MS,
    ENV_DISABLE_MOTION,
    ENV_MOTION_PHASE,
    ENV_THEME,
    ENV_CVD,
    ENV_CONTRAST,
    ENV_DYNAMIC_TYPE,
    ENV_LOCALE,
    ENV_FIXTURE_MODE,
];

/// Canonical motion execution mode derived from `HPM_TEST_DISABLE_MOTION`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed binary motion policy (avoids excessive struct bools)"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotionMode {
    /// Standard platform spring physics.
    #[default]
    Enabled,
    /// Snap springs and animations immediately to settled phase.
    Disabled,
}

/// Canonical frozen-clock default matching `fixtures/ui/manifest.json` (`2026-11-28T14:30:00Z`).
pub const DEFAULT_FROZEN_CLOCK_MS: u64 = 1_795_876_200_000;

/// Unified cross-platform deterministic test harness configuration (`SPEC-16 §7.1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestHarnessConfig {
    /// Frozen Unix timestamp in milliseconds (`HPM_TEST_FROZEN_CLOCK_MS`).
    pub frozen_clock_ms: Option<u64>,
    /// Whether spring and seal animations are disabled (`HPM_TEST_DISABLE_MOTION`).
    pub motion: MotionMode,
    /// Optional normalized animation phase in integer basis points `0..=10_000`
    /// (`HPM_TEST_MOTION_PHASE`, where `"0.0"` = `0`, `"0.5"` = `5_000`, `"1.0"` = `10_000`).
    pub motion_phase_bps: Option<u16>,
    /// Optional theme override (`HPM_TEST_THEME`).
    pub theme: Option<ThemeMode>,
    /// Optional CVD palette override (`HPM_TEST_CVD=off|plus`).
    pub cvd: Option<CvdMode>,
    /// Optional contrast override (`HPM_TEST_CONTRAST=standard|more`).
    pub contrast: Option<ContrastMode>,
    /// Optional dynamic type scale override (`HPM_TEST_DYNAMIC_TYPE`).
    pub dynamic_type: Option<DynamicTypeSize>,
    /// Optional display locale override (`HPM_TEST_LOCALE=en-US|de-CH|pseudo`).
    pub locale: Option<Locale>,
    /// Enables deterministic fixture mode (`HPM_TEST_FIXTURE_MODE=1`).
    pub fixture_mode: bool,
}

impl TestHarnessConfig {
    /// Reads all 9 canonical `HPM_TEST_*` variables from the current process environment.
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Parses all 9 canonical `HPM_TEST_*` variables from an injected lookup closure (used in
    /// multi-threaded unit tests without calling disallowed `std::env::set_var`).
    #[must_use]
    pub fn from_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let frozen_clock_ms = lookup(ENV_FROZEN_CLOCK_MS)
            .as_deref()
            .and_then(|v| v.trim().parse::<u64>().ok());

        let motion = match lookup(ENV_DISABLE_MOTION).as_deref().map(parse_truthy) {
            Some(true) => MotionMode::Disabled,
            Some(false) | None => MotionMode::Enabled,
        };

        let motion_phase_bps = lookup(ENV_MOTION_PHASE)
            .as_deref()
            .and_then(parse_unit_interval_to_bps);

        let theme = lookup(ENV_THEME).as_deref().and_then(parse_theme);
        let cvd = lookup(ENV_CVD).as_deref().and_then(parse_cvd);
        let contrast = lookup(ENV_CONTRAST).as_deref().and_then(parse_contrast);
        let dynamic_type = lookup(ENV_DYNAMIC_TYPE)
            .as_deref()
            .and_then(parse_dynamic_type);
        let locale = lookup(ENV_LOCALE).as_deref().and_then(parse_locale);
        let fixture_mode = lookup(ENV_FIXTURE_MODE)
            .as_deref()
            .is_some_and(parse_truthy);

        Self {
            frozen_clock_ms,
            motion,
            motion_phase_bps,
            theme,
            cvd,
            contrast,
            dynamic_type,
            locale,
            fixture_mode,
        }
    }

    /// Returns a deterministic fixture configuration anchored at [`DEFAULT_FROZEN_CLOCK_MS`].
    #[must_use]
    pub const fn fixture_default() -> Self {
        Self {
            frozen_clock_ms: Some(DEFAULT_FROZEN_CLOCK_MS),
            motion: MotionMode::Disabled,
            motion_phase_bps: Some(10_000),
            theme: Some(ThemeMode::Light),
            cvd: Some(CvdMode::Off),
            contrast: Some(ContrastMode::Standard),
            dynamic_type: Some(DynamicTypeSize::Default),
            locale: Some(Locale::EnUs),
            fixture_mode: true,
        }
    }

    /// Returns `true` when motion is disabled via `HPM_TEST_DISABLE_MOTION=1`.
    #[must_use]
    pub const fn is_motion_disabled(&self) -> bool {
        matches!(self.motion, MotionMode::Disabled)
    }

    /// Returns the effective starting clock in Unix milliseconds (falling back to
    /// [`DEFAULT_FROZEN_CLOCK_MS`] when unset so core construction stays pure and deterministic).
    #[must_use]
    pub const fn initial_clock_ms(&self) -> u64 {
        match self.frozen_clock_ms {
            Some(ms) => ms,
            None => DEFAULT_FROZEN_CLOCK_MS,
        }
    }
}

/// Canonical allowed surfaces in the `hpm.<surface>.<element>[.<id>]` accessibility ID grammar
/// (`SPEC-16 §7.2`, `ADR-031 §5`).
pub const CANONICAL_A11Y_SURFACES: [&str; 13] = [
    "shell", "review", "railmap", "strata", "fleet", "history", "score", "sentinel", "saga",
    "signing", "island", "widget", "watch",
];

/// Validates that `id` conforms strictly to `hpm.<surface>.<element>` or
/// `hpm.<surface>.<element>.<id>` using lowercase kebab-case segments.
#[must_use]
pub fn is_valid_a11y_id(id: &str) -> bool {
    let mut parts = id.split('.');
    let Some(prefix) = parts.next() else {
        return false;
    };
    let Some(surface) = parts.next() else {
        return false;
    };
    let Some(element) = parts.next() else {
        return false;
    };
    let item_id = parts.next();
    if parts.next().is_some() {
        return false;
    }
    if prefix != "hpm" || !CANONICAL_A11Y_SURFACES.contains(&surface) {
        return false;
    }
    is_kebab_segment(element) && item_id.is_none_or(is_id_segment)
}

/// Builds a canonical `hpm.<surface>.<element>` (with optional `.<id>`) accessibility identifier.
#[must_use]
pub fn build_a11y_id(surface: &str, element: &str, item_id: Option<&str>) -> String {
    match item_id {
        Some(item) if !item.is_empty() => format!("hpm.{surface}.{element}.{item}"),
        _ => format!("hpm.{surface}.{element}"),
    }
}

fn is_kebab_segment(seg: &str) -> bool {
    !seg.is_empty()
        && !seg.starts_with('-')
        && !seg.ends_with('-')
        && seg
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_id_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn parse_truthy(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Parses a unit-interval decimal string `"0.0"`..`"1.0"` strictly into integer basis points
/// `0..=10_000` with zero floating-point arithmetic. Rejects negative values, `> 1.0`, or non-digits.
#[must_use]
pub fn parse_unit_interval_to_bps(raw: &str) -> Option<u16> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.starts_with('+') {
        return None;
    }
    let (whole_str, frac_str) = match trimmed.split_once('.') {
        Some((w, f)) => {
            if f.contains('.') {
                return None;
            }
            (w, f)
        }
        None => (trimmed, ""),
    };
    if whole_str.is_empty() || !whole_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if !frac_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let whole: u32 = whole_str.parse().ok()?;
    if whole > 1 {
        return None;
    }
    if whole == 1 {
        if frac_str.bytes().all(|b| b == b'0') {
            return Some(10_000);
        }
        return None;
    }
    // Scale fractional digits to 4 decimal places (`10_000` bps = 1.0000), truncating beyond 4 digits.
    let mut bps: u16 = 0;
    let weights: [u16; 4] = [1_000, 100, 10, 1];
    for (idx, weight) in weights.iter().enumerate() {
        let digit = frac_str
            .as_bytes()
            .get(idx)
            .map_or(0u16, |b| u16::from(b.saturating_sub(b'0')));
        bps = bps.saturating_add(digit.saturating_mul(*weight));
    }
    Some(bps)
}

fn parse_theme(raw: &str) -> Option<ThemeMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "system" => Some(ThemeMode::System),
        "light" => Some(ThemeMode::Light),
        "dark" => Some(ThemeMode::Dark),
        _ => None,
    }
}

fn parse_cvd(raw: &str) -> Option<CvdMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "off" | "0" | "none" => Some(CvdMode::Off),
        "plus" | "cvd+" | "1" | "on" => Some(CvdMode::Plus),
        _ => None,
    }
}

fn parse_contrast(raw: &str) -> Option<ContrastMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "standard" | "normal" => Some(ContrastMode::Standard),
        "more" | "high" | "increased" => Some(ContrastMode::More),
        _ => None,
    }
}

fn parse_dynamic_type(raw: &str) -> Option<DynamicTypeSize> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "default" | "large" => Some(DynamicTypeSize::Default),
        "xsmall" | "xs" => Some(DynamicTypeSize::XSmall),
        "small" | "s" => Some(DynamicTypeSize::Small),
        "medium" | "m" => Some(DynamicTypeSize::Medium),
        "xlarge" | "xl" => Some(DynamicTypeSize::XLarge),
        "xxlarge" | "xxl" => Some(DynamicTypeSize::XXLarge),
        "ax1" => Some(DynamicTypeSize::Ax1),
        "ax2" => Some(DynamicTypeSize::Ax2),
        "ax3" => Some(DynamicTypeSize::Ax3),
        "ax4" => Some(DynamicTypeSize::Ax4),
        "ax5" => Some(DynamicTypeSize::Ax5),
        _ => None,
    }
}

fn parse_locale(raw: &str) -> Option<Locale> {
    match raw.trim().to_ascii_lowercase().replace('_', "-").as_str() {
        "en-us" | "en" => Some(Locale::EnUs),
        "de-ch" => Some(Locale::DeCh),
        "pseudo" | "qps-ploc" => Some(Locale::Pseudo),
        _ => None,
    }
}
