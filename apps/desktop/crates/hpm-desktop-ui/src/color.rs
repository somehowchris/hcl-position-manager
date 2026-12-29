//! `iced::Color` & bundled offline Geist `iced::Font` adapters over `hpm-desktop-theme`.

use std::sync::{Arc, OnceLock};

use hpm_desktop_theme::{
    ColorToken, CvdPreference, DesktopTheme, FONT_FAMILY_BRAND_SERIF, FONT_FAMILY_DISPLAY,
    FONT_FAMILY_MONO, FONT_FAMILY_SANS, GlacierPalette, ThemeConfig, bundled_font_blobs,
};
use iced::advanced::graphics::text::cosmic_text;
use iced::font::{Family, Stretch, Style, Weight};
use iced::{Color, Font};

/// Convert a pre-verified [`ColorToken`] to an [`iced::Color`] using its exact sRGB `Rgba`.
#[must_use]
pub const fn to_iced(token: ColorToken) -> Color {
    Color {
        r: token.rgba.r,
        g: token.rgba.g,
        b: token.rgba.b,
        a: token.rgba.a,
    }
}

/// Convert a [`ColorToken`] to an [`iced::Color`] with an explicit Layer A opacity multiplier.
#[must_use]
pub const fn to_iced_alpha(token: ColorToken, alpha: f32) -> Color {
    Color {
        r: token.rgba.r,
        g: token.rgba.g,
        b: token.rgba.b,
        a: alpha,
    }
}

/// Brand Wordmark Serif (`Instrument Serif` Regular 400 — `Glacier` header wordmark only,
/// zero italics per `SPEC-16 §4.1`).
#[must_use]
pub const fn font_brand_serif() -> Font {
    Font {
        family: Family::Name(FONT_FAMILY_BRAND_SERIF),
        weight: Weight::Normal,
        stretch: Stretch::Normal,
        style: Style::Normal,
    }
}

/// Voice 1 — Display headline font (upright, Regular 400, zero italics per `SPEC-16 §4.1`).
#[must_use]
pub const fn font_display() -> Font {
    Font {
        family: Family::Name(FONT_FAMILY_DISPLAY),
        weight: Weight::Normal,
        stretch: Stretch::Normal,
        style: Style::Normal,
    }
}

/// Voice 2 — UI & Financial Sans Regular (`400`).
#[must_use]
pub const fn font_sans() -> Font {
    Font {
        family: Family::Name(FONT_FAMILY_SANS),
        weight: Weight::Normal,
        stretch: Stretch::Normal,
        style: Style::Normal,
    }
}

/// Voice 2 — UI & Financial Sans Medium (`500`, figures, headings, active labels).
#[must_use]
pub const fn font_sans_medium() -> Font {
    Font {
        family: Family::Name(FONT_FAMILY_SANS),
        weight: Weight::Medium,
        stretch: Stretch::Normal,
        style: Style::Normal,
    }
}

/// Voice 3 — Technical Monospace (`400`, HCL source, `0x` hashes, EIP-55 addresses, ticks).
#[must_use]
pub const fn font_mono() -> Font {
    Font {
        family: Family::Name(FONT_FAMILY_MONO),
        weight: Weight::Normal,
        stretch: Stretch::Normal,
        style: Style::Normal,
    }
}

/// Register all 4 embedded Glacier Ledger TTF blobs into `db` zero-copy (`Arc<&'static [u8]>`,
/// avoiding `Vec<u8>` heap copies) and pin generic family defaults to our bundled voices.
pub fn register_bundled_fonts_zero_copy(db: &mut cosmic_text::fontdb::Database) {
    for blob in bundled_font_blobs() {
        db.load_font_source(cosmic_text::fontdb::Source::Binary(Arc::new(blob)));
    }
    db.set_sans_serif_family(FONT_FAMILY_SANS);
    db.set_serif_family(FONT_FAMILY_BRAND_SERIF);
    db.set_monospace_family(FONT_FAMILY_MONO);
}

/// Build a zero-copy, bundled-only `fontdb::Database` (zero OS font scan).
///
/// Loads strictly the 4 embedded Glacier Ledger TTF blobs (`Instrument Serif`, `Geist`
/// Regular/Medium, `Geist Mono`) and pins generic sans/serif/monospace fallbacks to them.
#[must_use]
pub fn build_bundled_font_db() -> cosmic_text::fontdb::Database {
    let mut db = cosmic_text::fontdb::Database::new();
    register_bundled_fonts_zero_copy(&mut db);
    db
}

/// Build a standalone bundled-only [`cosmic_text::FontSystem`] via `new_with_locale_and_db`
/// without scanning host OS font directories.
#[must_use]
pub fn build_bundled_font_system() -> cosmic_text::FontSystem {
    cosmic_text::FontSystem::new_with_locale_and_db("en-US".to_owned(), build_bundled_font_db())
}

/// Build an explicit Glacier Ledger [`iced::widget::text_input::Style`] (opaque `raised` ground,
/// `line-control` border promoting to `signal-ink` on focus, high-contrast `ink` / `ink-3` text).
pub fn glacier_input_style(
    theme: &DesktopTheme,
) -> impl Fn(&iced::Theme, iced::widget::text_input::Status) -> iced::widget::text_input::Style + use<>
{
    let p = &theme.palette;
    let bg = to_iced(p.raised);
    let disabled_bg = to_iced(p.well);
    let border_rest = to_iced(p.line_control);
    let border_focus = to_iced(p.signal_ink);
    let placeholder = to_iced(p.ink_3);
    let value = to_iced(p.ink);
    let selection = to_iced(p.signal_wash);
    let rest_w = theme.materials.tokens.control_border_px;
    move |_t, status| {
        let is_focused = matches!(status, iced::widget::text_input::Status::Focused { .. });
        let is_disabled = matches!(status, iced::widget::text_input::Status::Disabled);
        iced::widget::text_input::Style {
            background: iced::Background::Color(if is_disabled { disabled_bg } else { bg }),
            border: iced::Border {
                color: if is_focused {
                    border_focus
                } else {
                    border_rest
                },
                width: if is_focused { 2.0 } else { rest_w },
                radius: hpm_desktop_theme::radius::INPUT.into(),
            },
            icon: placeholder,
            placeholder,
            value,
            selection,
        }
    }
}

struct CachedIcedTheme {
    bits: [[u32; 4]; 6],
    custom: Arc<iced::theme::Custom>,
}

static CACHED_ICED_THEMES: [OnceLock<CachedIcedTheme>; 8] = [const { OnceLock::new() }; 8];

#[inline]
const fn color_bits(c: Color) -> [u32; 4] {
    [c.r.to_bits(), c.g.to_bits(), c.b.to_bits(), c.a.to_bits()]
}

#[inline]
const fn palette_bits(p: iced::theme::Palette) -> [[u32; 4]; 6] {
    [
        color_bits(p.background),
        color_bits(p.text),
        color_bits(p.primary),
        color_bits(p.success),
        color_bits(p.warning),
        color_bits(p.danger),
    ]
}

#[inline]
const fn iced_palette_from_glacier(p: &GlacierPalette) -> iced::theme::Palette {
    iced::theme::Palette {
        background: to_iced(p.canvas),
        text: to_iced(p.ink),
        primary: to_iced(p.accent_system),
        success: to_iced(p.lagoon_ink),
        warning: to_iced(p.saffron_ink),
        // Generic error maps strictly to ember-ink — NEVER Garnet (`SPEC-16 §2.4.3`)!
        danger: to_iced(p.ember_ink),
    }
}

/// Build an [`iced::Theme`] mapped to the exact 66-token [`DesktopTheme`] palette.
///
/// Canonical Glacier Ledger theme combinations (`Light`/`Dark` × `Standard`/`High Contrast` ×
/// `CVD Off`/`CVD+`) reuse pre-computed process-global `Arc<iced::theme::Custom>` entries so
/// per-frame theme synchronization avoids re-running `Extended::generate` OKLCH/sRGB math.
#[must_use]
pub fn to_iced_theme(theme: &DesktopTheme) -> iced::Theme {
    let p = &theme.palette;
    let (slot_idx, name, canonical_cfg) =
        match (theme.is_dark(), p.is_high_contrast(), p.is_cvd_plus()) {
            (false, false, false) => (0usize, "Glacier Light", ThemeConfig::LIGHT),
            (true, false, false) => (1usize, "Glacier Dark", ThemeConfig::DARK),
            (false, true, false) => (
                2usize,
                "Glacier Light High Contrast",
                ThemeConfig::HIGH_CONTRAST_LIGHT,
            ),
            (true, true, false) => (
                3usize,
                "Glacier Dark High Contrast",
                ThemeConfig::HIGH_CONTRAST_DARK,
            ),
            (false, false, true) => (4usize, "Glacier Light CVD+", ThemeConfig::CVD_PLUS_LIGHT),
            (true, false, true) => (5usize, "Glacier Dark CVD+", ThemeConfig::CVD_PLUS_DARK),
            (false, true, true) => (
                6usize,
                "Glacier Light High Contrast",
                ThemeConfig {
                    cvd: CvdPreference::Plus,
                    ..ThemeConfig::HIGH_CONTRAST_LIGHT
                },
            ),
            (true, true, true) => (
                7usize,
                "Glacier Dark High Contrast",
                ThemeConfig {
                    cvd: CvdPreference::Plus,
                    ..ThemeConfig::HIGH_CONTRAST_DARK
                },
            ),
        };
    let palette = iced_palette_from_glacier(p);
    if let Some(slot) = CACHED_ICED_THEMES.get(slot_idx) {
        let cached = slot.get_or_init(|| {
            let canonical_palette =
                iced_palette_from_glacier(&GlacierPalette::resolve(canonical_cfg));
            CachedIcedTheme {
                bits: palette_bits(canonical_palette),
                custom: Arc::new(iced::theme::Custom::with_fn(
                    name,
                    canonical_palette,
                    iced::theme::palette::Extended::generate,
                )),
            }
        });
        if cached.bits == palette_bits(palette) {
            return iced::Theme::Custom(Arc::clone(&cached.custom));
        }
    }
    iced::Theme::custom(name, palette)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hpm_desktop_theme::{
        ContrastPreference, CvdPreference, DesktopPlatform, DesktopTheme, GlacierAppearance,
        MotionPolicy, ThemeConfig, TypeScalePreset,
    };

    use super::{color_bits, iced_palette_from_glacier, palette_bits, to_iced_theme};

    fn assert_pair_bits(a: iced::theme::palette::Pair, b: iced::theme::palette::Pair) {
        assert_eq!(color_bits(a.color), color_bits(b.color));
        assert_eq!(color_bits(a.text), color_bits(b.text));
    }

    fn assert_theme_bit_exact(actual: &iced::Theme, expected: &iced::Theme) {
        assert_eq!(actual, expected);
        assert_eq!(format!("{actual}"), format!("{expected}"));
        assert_eq!(
            palette_bits(actual.palette()),
            palette_bits(expected.palette())
        );
        let ae = actual.extended_palette();
        let ee = expected.extended_palette();
        assert_eq!(ae.is_dark, ee.is_dark);
        assert_pair_bits(ae.background.base, ee.background.base);
        assert_pair_bits(ae.background.weak, ee.background.weak);
        assert_pair_bits(ae.background.strong, ee.background.strong);
        assert_pair_bits(ae.primary.base, ee.primary.base);
        assert_pair_bits(ae.primary.weak, ee.primary.weak);
        assert_pair_bits(ae.primary.strong, ee.primary.strong);
        assert_pair_bits(ae.secondary.base, ee.secondary.base);
        assert_pair_bits(ae.secondary.weak, ee.secondary.weak);
        assert_pair_bits(ae.secondary.strong, ee.secondary.strong);
        assert_pair_bits(ae.success.base, ee.success.base);
        assert_pair_bits(ae.success.weak, ee.success.weak);
        assert_pair_bits(ae.success.strong, ee.success.strong);
        assert_pair_bits(ae.warning.base, ee.warning.base);
        assert_pair_bits(ae.warning.weak, ee.warning.weak);
        assert_pair_bits(ae.warning.strong, ee.warning.strong);
        assert_pair_bits(ae.danger.base, ee.danger.base);
        assert_pair_bits(ae.danger.weak, ee.danger.weak);
        assert_pair_bits(ae.danger.strong, ee.danger.strong);
    }

    #[test]
    fn to_iced_theme_matches_uncached_reference_and_reuses_arc_across_all_8_canonical_modes() {
        for appearance in [GlacierAppearance::Light, GlacierAppearance::Dark] {
            for contrast in [ContrastPreference::Standard, ContrastPreference::More] {
                for cvd in [CvdPreference::Off, CvdPreference::Plus] {
                    let cfg = ThemeConfig {
                        appearance,
                        contrast,
                        cvd,
                        ..ThemeConfig::LIGHT
                    };
                    let dt = DesktopTheme::resolve(
                        cfg,
                        DesktopPlatform::current(),
                        true,
                        TypeScalePreset::Default,
                        MotionPolicy::default(),
                    );
                    let expected_name = match (
                        dt.is_dark(),
                        dt.palette.is_high_contrast(),
                        dt.palette.is_cvd_plus(),
                    ) {
                        (false, false, false) => "Glacier Light",
                        (true, false, false) => "Glacier Dark",
                        (false, true, _) => "Glacier Light High Contrast",
                        (true, true, _) => "Glacier Dark High Contrast",
                        (false, false, true) => "Glacier Light CVD+",
                        (true, false, true) => "Glacier Dark CVD+",
                    };
                    let reference = iced::Theme::custom(
                        expected_name.to_owned(),
                        iced_palette_from_glacier(&dt.palette),
                    );

                    // Mutated palette BEFORE canonical call must neither fail nor poison the cache.
                    let mut mutated = dt;
                    mutated.palette.canvas.rgba.r = 0.125;
                    let mutated_ref = iced::Theme::custom(
                        expected_name.to_owned(),
                        iced_palette_from_glacier(&mutated.palette),
                    );
                    let mutated_actual = to_iced_theme(&mutated);
                    assert_theme_bit_exact(&mutated_actual, &mutated_ref);

                    // Canonical calls must match bit-exact AND share identical Arc pointer.
                    let t1 = to_iced_theme(&dt);
                    let t2 = to_iced_theme(&dt);
                    assert_theme_bit_exact(&t1, &reference);
                    assert_theme_bit_exact(&t2, &reference);
                    if let (iced::Theme::Custom(a1), iced::Theme::Custom(a2)) = (&t1, &t2) {
                        assert!(Arc::ptr_eq(a1, a2), "canonical theme must reuse cached Arc");
                    } else {
                        assert!(
                            matches!((&t1, &t2), (iced::Theme::Custom(_), iced::Theme::Custom(_))),
                            "expected Custom theme variant"
                        );
                    }
                }
            }
        }
    }
}
