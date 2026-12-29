//! `iced::Color` & bundled offline Geist `iced::Font` adapters over `hpm-desktop-theme`.

use std::sync::Arc;

use hpm_desktop_theme::{
    ColorToken, DesktopTheme, FONT_FAMILY_BRAND_SERIF, FONT_FAMILY_DISPLAY, FONT_FAMILY_MONO,
    FONT_FAMILY_SANS, bundled_font_blobs,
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

/// Build an [`iced::Theme`] mapped to the exact 66-token [`DesktopTheme`] palette.
#[must_use]
pub fn to_iced_theme(theme: &DesktopTheme) -> iced::Theme {
    let p = &theme.palette;
    let name = match (theme.is_dark(), p.is_high_contrast(), p.is_cvd_plus()) {
        (false, false, false) => "Glacier Light",
        (true, false, false) => "Glacier Dark",
        (false, true, _) => "Glacier Light High Contrast",
        (true, true, _) => "Glacier Dark High Contrast",
        (false, false, true) => "Glacier Light CVD+",
        (true, false, true) => "Glacier Dark CVD+",
    };
    iced::Theme::custom(
        name.to_owned(),
        iced::theme::Palette {
            background: to_iced(p.canvas),
            text: to_iced(p.ink),
            primary: to_iced(p.accent_system),
            success: to_iced(p.lagoon_ink),
            warning: to_iced(p.saffron_ink),
            // Generic error maps strictly to ember-ink — NEVER Garnet (`SPEC-16 §2.4.3`)!
            danger: to_iced(p.ember_ink),
        },
    )
}
