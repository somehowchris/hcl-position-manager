//! Three-Voice Typography, offline bundled Geist fonts, tabular lining numerals (`tnum`/`lnum`),
//! and Dynamic Type zoom ladder (`SPEC-16 §4`).
//!
//! Zero external CDN fetches (`ADR-001`): Instrument Serif (Regular 400), Geist Sans
//! (Regular 400, Medium 500), and Geist Mono (Regular 400) are embedded directly into the
//! desktop binary under SIL Open Font License 1.1.

use crate::glacier_theme::typography as scale;

/// Embedded offline Instrument Serif Regular (`400`) font bytes (SIL OFL 1.1, reconstructed
/// offline from `apps/web/public/fonts/instrument-serif-400-latin.woff2`).
pub const INSTRUMENT_SERIF_REGULAR_BYTES: &[u8] =
    include_bytes!("fonts/InstrumentSerif-Regular.ttf");

/// Embedded offline Geist Sans Regular (`400`) font bytes (SIL OFL 1.1).
pub const GEIST_SANS_REGULAR_BYTES: &[u8] = include_bytes!("fonts/Geist-Regular.ttf");

/// Embedded offline Geist Sans Medium (`500`) font bytes (SIL OFL 1.1).
pub const GEIST_SANS_MEDIUM_BYTES: &[u8] = include_bytes!("fonts/Geist-Medium.ttf");

/// Embedded offline Geist Mono Regular (`400`) font bytes (SIL OFL 1.1).
pub const GEIST_MONO_REGULAR_BYTES: &[u8] = include_bytes!("fonts/GeistMono-Regular.ttf");

/// OpenType feature tags mandated by `SPEC-16 §4` for financial figures & UI sans.
pub const TABULAR_NUMERAL_FEATURES: [&str; 6] = ["tnum", "lnum", "cv02", "cv03", "cv04", "cv11"];

/// Family name for Brand Wordmark Serif (`Glacier` mark, `ui-v3` Instrument Serif Regular 400).
/// Zero italics permitted (`SPEC-16 §4.1`).
pub const FONT_FAMILY_BRAND_SERIF: &str = "Instrument Serif";

/// Family name for Voice 1 — Sculptural Display Lead (`Ready to export.`, `Portfolio Fleet`).
/// Zero italics permitted (`SPEC-16 §4.1`).
pub const FONT_FAMILY_DISPLAY: &str = "Geist";

/// Family name for Voice 2 — UI & Financial Sans (all `<Amount>` figures, buttons, prose).
pub const FONT_FAMILY_SANS: &str = "Geist";

/// Family name for Voice 3 — Technical Monospace (HCL source, EIP-55 addresses, `0x` hashes, ticks).
pub const FONT_FAMILY_MONO: &str = "Geist Mono";

/// Unicode true minus sign (`U+2212`) enforced on all negative financial deltas (`SPEC-16 §4.3`).
pub const UNICODE_MINUS: char = '\u{2212}';

/// Swiss `de-CH` thousands grouping apostrophe (`U+2019`).
pub const DE_CH_GROUP_SEPARATOR: char = '\u{2019}';

/// Left-to-Right Isolate (`U+2066`) for financial amounts in RTL locales (`SPEC-16 §4.3`).
pub const LRI: char = '\u{2066}';

/// Pop Directional Isolate (`U+2069`) paired with [`LRI`].
pub const PDI: char = '\u{2069}';

/// Desktop Dynamic Type scale factor corresponding to `HPM_TEST_DYNAMIC_TYPE` (`SPEC-16 §7.1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TypeScalePreset {
    /// Compact `xSmall` (`0.88x`).
    XSmall,
    /// Standard desktop `default` (`1.0x`).
    #[default]
    Default,
    /// Accessibility `AX3` (`1.30x`, triggers vertical label/value reflow).
    Ax3,
    /// Accessibility `AX5` (`1.65x`, triggers vertical label/value reflow & compact chrome).
    Ax5,
}

impl TypeScalePreset {
    /// Numeric zoom multiplier for desktop logical pixel font sizes.
    #[must_use]
    pub const fn multiplier(self) -> f32 {
        match self {
            Self::XSmall => 0.88,
            Self::Default => 1.0,
            Self::Ax3 => 1.30,
            Self::Ax5 => 1.65,
        }
    }

    /// Whether horizontal 2-column label/value rows MUST stack vertically (`SPEC-16 §4.2`).
    #[must_use]
    pub const fn requires_vertical_reflow(self) -> bool {
        matches!(self, Self::Ax3 | Self::Ax5)
    }

    /// Parse `HPM_TEST_DYNAMIC_TYPE` string tokens.
    #[must_use]
    pub fn from_env_token(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "xsmall" | "xs" => Self::XSmall,
            "ax3" | "large" | "accessibilitylarge" => Self::Ax3,
            "ax5" | "accessibilityextraextralarge" => Self::Ax5,
            _ => Self::Default,
        }
    }
}

/// Scaled desktop typography ladder (`SPEC-16 §4.2`, GPUI/Desktop `px` column).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TypeScale {
    /// Active zoom preset.
    pub preset: TypeScalePreset,
    /// `glacier.verdict` (`52px` base; Verdict hero lead).
    pub verdict_px: f32,
    /// `glacier.pageTitle` (`36px` base; top-level route title).
    pub page_title_px: f32,
    /// `glacier.figure` (`28px` base; primary `<Amount>` figure, tabular lining).
    pub figure_px: f32,
    /// `glacier.title` (`16px` base; section heading).
    pub title_px: f32,
    /// `glacier.bodyLg` (`17px` base; lead prose `<= 68ch`).
    pub body_lg_px: f32,
    /// `glacier.body` (`14px` base; standard UI body & table cells).
    pub body_px: f32,
    /// `glacier.label` (`12px` base; sentence-case labels & table headers).
    pub label_px: f32,
    /// `glacier.code` (`13px` base; HCL Strategy Score editor monospace).
    pub code_px: f32,
    /// `glacier.hash` (`12px` base; `0x` hashes, EIP-55 addresses, block pins).
    pub hash_px: f32,
    /// `glacier.axisTick` (`11px` floor — NEVER shrinks below `11px` per `SPEC-16 §4.2`).
    pub axis_tick_px: f32,
}

impl TypeScale {
    /// Build a desktop typography scale for the requested [`TypeScalePreset`].
    #[must_use]
    pub fn for_preset(preset: TypeScalePreset) -> Self {
        let m = preset.multiplier();
        Self {
            preset,
            verdict_px: (scale::VERDICT.size_px * m).clamp(36.0, 74.0),
            page_title_px: (scale::PAGE_TITLE.size_px * m).clamp(24.0, 52.0),
            figure_px: (scale::FIGURE.size_px * m).clamp(20.0, 44.0),
            title_px: (scale::TITLE.size_px * m).clamp(14.0, 28.0),
            body_lg_px: (scale::BODY_LG.size_px * m).clamp(13.0, 26.0),
            body_px: (scale::BODY.size_px * m).clamp(12.0, 24.0),
            label_px: (scale::LABEL.size_px * m).clamp(11.0, 22.0),
            code_px: (scale::CODE.size_px * m).clamp(11.5, 22.0),
            hash_px: (scale::HASH.size_px * m).clamp(11.0, 20.0),
            axis_tick_px: (scale::AXIS_TICK.size_px * m).max(11.0),
        }
    }
}

/// Wrap a pre-formatted financial string in Unicode LTR isolation (`U+2066`..`U+2069`)
/// and normalize ASCII hyphen-minus leading signs to true Unicode minus `−` (`U+2212`).
#[must_use]
pub fn format_tabular_isolated(raw: &str) -> String {
    let normalized = raw
        .strip_prefix('-')
        .map_or_else(|| raw.to_owned(), |rest| format!("{UNICODE_MINUS}{rest}"));
    format!("{LRI}{normalized}{PDI}")
}

/// Normalize leading ASCII hyphen-minus to true Unicode minus `−` (`U+2212`) without adding
/// directional isolate marks (suitable for monospace tabular font rendering where every glyph
/// width is uniform).
#[must_use]
pub fn normalize_unicode_minus(raw: &str) -> String {
    raw.strip_prefix('-')
        .map_or_else(|| raw.to_owned(), |rest| format!("{UNICODE_MINUS}{rest}"))
}

/// Return the semantic font-bytes slices to register at desktop application startup.
#[must_use]
pub const fn bundled_font_blobs() -> [&'static [u8]; 4] {
    [
        INSTRUMENT_SERIF_REGULAR_BYTES,
        GEIST_SANS_REGULAR_BYTES,
        GEIST_SANS_MEDIUM_BYTES,
        GEIST_MONO_REGULAR_BYTES,
    ]
}
