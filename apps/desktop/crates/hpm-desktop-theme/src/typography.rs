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
        let trimmed = raw.trim();
        match trimmed.len() {
            2 if trimmed.eq_ignore_ascii_case("xs") => Self::XSmall,
            3 if trimmed.eq_ignore_ascii_case("ax3") => Self::Ax3,
            3 if trimmed.eq_ignore_ascii_case("ax5") => Self::Ax5,
            5 if trimmed.eq_ignore_ascii_case("large") => Self::Ax3,
            6 if trimmed.eq_ignore_ascii_case("xsmall") => Self::XSmall,
            18 if trimmed.eq_ignore_ascii_case("accessibilitylarge") => Self::Ax3,
            28 if trimmed.eq_ignore_ascii_case("accessibilityextraextralarge") => Self::Ax5,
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

const fn clamp_finite_f32(value: f32, min: f32, max: f32) -> f32 {
    if value < min {
        min
    } else if value > max {
        max
    } else {
        value
    }
}

const fn max_finite_f32(a: f32, b: f32) -> f32 {
    if a > b { a } else { b }
}

const fn build_type_scale(preset: TypeScalePreset) -> TypeScale {
    let m = preset.multiplier();
    TypeScale {
        preset,
        verdict_px: clamp_finite_f32(scale::VERDICT.size_px * m, 36.0, 74.0),
        page_title_px: clamp_finite_f32(scale::PAGE_TITLE.size_px * m, 24.0, 52.0),
        figure_px: clamp_finite_f32(scale::FIGURE.size_px * m, 20.0, 44.0),
        title_px: clamp_finite_f32(scale::TITLE.size_px * m, 14.0, 28.0),
        body_lg_px: clamp_finite_f32(scale::BODY_LG.size_px * m, 13.0, 26.0),
        body_px: clamp_finite_f32(scale::BODY.size_px * m, 12.0, 24.0),
        label_px: clamp_finite_f32(scale::LABEL.size_px * m, 11.0, 22.0),
        code_px: clamp_finite_f32(scale::CODE.size_px * m, 11.5, 22.0),
        hash_px: clamp_finite_f32(scale::HASH.size_px * m, 11.0, 20.0),
        axis_tick_px: max_finite_f32(scale::AXIS_TICK.size_px * m, 11.0),
    }
}

const TYPE_SCALE_XSMALL: TypeScale = build_type_scale(TypeScalePreset::XSmall);
const TYPE_SCALE_DEFAULT: TypeScale = build_type_scale(TypeScalePreset::Default);
const TYPE_SCALE_AX3: TypeScale = build_type_scale(TypeScalePreset::Ax3);
const TYPE_SCALE_AX5: TypeScale = build_type_scale(TypeScalePreset::Ax5);

impl TypeScale {
    /// Build a desktop typography scale for the requested [`TypeScalePreset`].
    #[expect(
        clippy::missing_const_for_fn,
        reason = "keep non-const signature so callers in sibling modules are unaffected by missing_const_for_fn"
    )]
    #[must_use]
    pub fn for_preset(preset: TypeScalePreset) -> Self {
        match preset {
            TypeScalePreset::XSmall => TYPE_SCALE_XSMALL,
            TypeScalePreset::Default => TYPE_SCALE_DEFAULT,
            TypeScalePreset::Ax3 => TYPE_SCALE_AX3,
            TypeScalePreset::Ax5 => TYPE_SCALE_AX5,
        }
    }
}

/// Wrap a pre-formatted financial string in Unicode LTR isolation (`U+2066`..`U+2069`)
/// and normalize ASCII hyphen-minus leading signs to true Unicode minus `−` (`U+2212`).
#[must_use]
pub fn format_tabular_isolated(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix('-') {
        let cap = LRI
            .len_utf8()
            .saturating_add(UNICODE_MINUS.len_utf8())
            .saturating_add(rest.len())
            .saturating_add(PDI.len_utf8());
        let mut out = String::with_capacity(cap);
        out.push(LRI);
        out.push(UNICODE_MINUS);
        out.push_str(rest);
        out.push(PDI);
        out
    } else {
        let cap = LRI
            .len_utf8()
            .saturating_add(raw.len())
            .saturating_add(PDI.len_utf8());
        let mut out = String::with_capacity(cap);
        out.push(LRI);
        out.push_str(raw);
        out.push(PDI);
        out
    }
}

/// Normalize leading ASCII hyphen-minus to true Unicode minus `−` (`U+2212`) without adding
/// directional isolate marks (suitable for monospace tabular font rendering where every glyph
/// width is uniform).
#[must_use]
pub fn normalize_unicode_minus(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix('-') {
        let mut out = String::with_capacity(UNICODE_MINUS.len_utf8().saturating_add(rest.len()));
        out.push(UNICODE_MINUS);
        out.push_str(rest);
        out
    } else {
        String::from(raw)
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_env_token_matches_ascii_lowercase_for_all_aliases_and_noise() {
        let reference = |raw: &str| match raw.trim().to_ascii_lowercase().as_str() {
            "xsmall" | "xs" => TypeScalePreset::XSmall,
            "ax3" | "large" | "accessibilitylarge" => TypeScalePreset::Ax3,
            "ax5" | "accessibilityextraextralarge" => TypeScalePreset::Ax5,
            _ => TypeScalePreset::Default,
        };
        let cases = [
            "",
            "   ",
            "xs",
            "XS",
            "  xSmAlL \t\n",
            "default",
            "DEFAULT",
            "ax3",
            "AX3",
            "Large",
            "  AccessibilityLarge  ",
            "ax5",
            "Ax5",
            "AccessibilityExtraExtraLarge",
            "ACCESSIBILITYEXTRAEXTRALARGE",
            "ax4",
            "xl",
            "accessibilityextraextralarge!",
            "€xsmall",
        ];
        for raw in cases {
            assert_eq!(
                TypeScalePreset::from_env_token(raw),
                reference(raw),
                "preset mismatch for {raw:?}"
            );
        }
    }

    #[test]
    fn const_type_scale_matches_runtime_clamp_bit_for_bit() {
        for preset in [
            TypeScalePreset::XSmall,
            TypeScalePreset::Default,
            TypeScalePreset::Ax3,
            TypeScalePreset::Ax5,
        ] {
            let m = preset.multiplier();
            let got = TypeScale::for_preset(preset);
            assert_eq!(got.preset, preset);
            assert_eq!(
                got.verdict_px.to_bits(),
                (scale::VERDICT.size_px * m).clamp(36.0, 74.0).to_bits()
            );
            assert_eq!(
                got.page_title_px.to_bits(),
                (scale::PAGE_TITLE.size_px * m).clamp(24.0, 52.0).to_bits()
            );
            assert_eq!(
                got.figure_px.to_bits(),
                (scale::FIGURE.size_px * m).clamp(20.0, 44.0).to_bits()
            );
            assert_eq!(
                got.title_px.to_bits(),
                (scale::TITLE.size_px * m).clamp(14.0, 28.0).to_bits()
            );
            assert_eq!(
                got.body_lg_px.to_bits(),
                (scale::BODY_LG.size_px * m).clamp(13.0, 26.0).to_bits()
            );
            assert_eq!(
                got.body_px.to_bits(),
                (scale::BODY.size_px * m).clamp(12.0, 24.0).to_bits()
            );
            assert_eq!(
                got.label_px.to_bits(),
                (scale::LABEL.size_px * m).clamp(11.0, 22.0).to_bits()
            );
            assert_eq!(
                got.code_px.to_bits(),
                (scale::CODE.size_px * m).clamp(11.5, 22.0).to_bits()
            );
            assert_eq!(
                got.hash_px.to_bits(),
                (scale::HASH.size_px * m).clamp(11.0, 20.0).to_bits()
            );
            assert_eq!(
                got.axis_tick_px.to_bits(),
                (scale::AXIS_TICK.size_px * m).max(11.0).to_bits()
            );
        }
    }

    #[test]
    fn tabular_isolation_and_unicode_minus_match_reference_format() {
        let cases = [
            "",
            "-",
            "--1.00",
            "-0.00 USDC",
            "-12,450.92 USDC",
            "-1’234’567.89 CHF",
            "+4,810.00 USDC",
            "0.00 ETH",
            "••••",
            "−42.00",
        ];
        for raw in cases {
            let ref_norm = raw
                .strip_prefix('-')
                .map_or_else(|| raw.to_owned(), |rest| format!("{UNICODE_MINUS}{rest}"));
            let ref_iso = format!("{LRI}{ref_norm}{PDI}");
            assert_eq!(
                normalize_unicode_minus(raw),
                ref_norm,
                "normalize_unicode_minus mismatch for {raw:?}"
            );
            assert_eq!(
                format_tabular_isolated(raw),
                ref_iso,
                "format_tabular_isolated mismatch for {raw:?}"
            );
        }
    }
}
