//! `StatusBadge` — IBM Carbon 3-of-4 status chip (`shape + color + label`, `SPEC-16 §5.1`).
//!
//! Automatically scales status glyph diameter to `20px` under `CVD+` and restricts Garnet washes
//! strictly to `BadgeTone::Critical` (Hazard Slab / Expired / active exploit threat).

use hpm_desktop_theme::{DesktopTheme, GlacierSymbol, radius};
use iced::widget::{container, row, text};
use iced::{Alignment, Background, Border, Element, Padding};

use crate::color::{font_sans_medium, to_iced};
use crate::glyph::status_glyph;

/// Semantic tone for [`StatusBadge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BadgeTone {
    /// Quiet neutral pill (`well` bg, `ink-2` fg).
    Neutral,
    /// Live signal pill (`signal-wash` bg, `signal-ink` fg).
    Signal,
    /// Verified / sealed / solid Ice (`lagoon-wash` bg, `lagoon-ink` fg).
    Lagoon,
    /// Caution / TTL `<= 20s` (`saffron-wash` bg, `saffron-ink` fg).
    Saffron,
    /// Fee / generic error (`ember-wash` bg, `ember-ink` fg — NOT Garnet!).
    Ember,
    /// Restricted strictly to `blocks_approval == true` Hazard Slab, Expired (`0s`), or critical threat!
    Critical,
    /// Incentive yield tag (`lilac-wash` bg, `lilac-ink` fg).
    Lilac,
}

/// Render a Glacier Ledger [`StatusBadge`] combining geometric [`GlacierSymbol`], semantic wash,
/// border rule, and concise sentence-case label.
#[must_use]
pub fn status_badge<'a, Message: 'a>(
    symbol: GlacierSymbol,
    label: impl Into<String>,
    tone: BadgeTone,
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    let p = &theme.palette;
    let (bg, fg, border_color) = match tone {
        BadgeTone::Neutral => (p.well, p.ink_2, p.line_hair),
        BadgeTone::Signal => (p.signal_wash, p.signal_ink, p.signal_ink),
        BadgeTone::Lagoon => (p.lagoon_wash, p.lagoon_ink, p.lagoon_ink),
        BadgeTone::Saffron => (p.saffron_wash, p.saffron_ink, p.caution_border),
        BadgeTone::Ember => (p.ember_wash, p.ember_ink, p.ember_ink),
        BadgeTone::Critical => (p.garnet_wash, p.garnet_ink, p.garnet_ink),
        BadgeTone::Lilac => (p.lilac_wash, p.lilac_ink, p.lilac_ink),
    };
    let glyph_px = if p.is_cvd_plus() {
        p.status_glyph_size_px()
    } else {
        15.0
    };
    let border_w = theme.materials.tokens.control_border_px;
    let text_px = theme.type_scale.label_px;
    let label_str = label.into();

    let bg_color = to_iced(bg);
    let fg_color = to_iced(fg);
    let stroke_color = to_iced(border_color);

    container(
        row![
            status_glyph(symbol, theme, glyph_px),
            text(label_str)
                .size(text_px)
                .font(font_sans_medium())
                .color(fg_color),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    )
    .padding(Padding {
        top: 4.0,
        right: 10.0,
        bottom: 4.0,
        left: 8.0,
    })
    .style(move |_t| container::Style {
        background: Some(Background::Color(bg_color)),
        border: Border {
            color: stroke_color,
            width: border_w,
            radius: radius::BADGE.into(),
        },
        text_color: Some(fg_color),
        ..container::Style::default()
    })
    .into()
}
