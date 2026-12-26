//! `TtlMeter` — `SimulationCertificate` countdown bar (`SPEC-16 §5.4`).
//!
//! Strict color-authority rules (integer seconds — zero monetary/TTL floats in domain logic):
//! - `remaining_secs > 20`: resting fill (`glacier`, or `ink` in `CVD+`)
//! - `1..=20`: **Saffron strictly at `<= 20s`** (`saffron-mark` with `saffron-ink` border, or `ink` in `CVD+`)
//! - `0`: **Garnet strictly on expiry** (`garnet-mark`, `"Expired — Do not sign"`).

use std::borrow::Cow;
use std::fmt::Write as _;

use hpm_desktop_theme::{
    ColorToken, DesktopTheme, GARNET_TTL_EXPIRED_S, GlacierSymbol, SAFFRON_TTL_WARNING_THRESHOLD_S,
    radius, spacing,
};
use iced::widget::{column, container, row, text};
use iced::{Alignment, Background, Border, Element, Length};

use crate::color::{font_mono, font_sans_medium, to_iced};
use crate::glyph::status_glyph;

/// Exact 3-band TTL visual classification derived solely from integer `remaining_secs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TtlVisualBand {
    /// Strictly `> 20` seconds remaining (`glacier` / `ink` in `CVD+`).
    Rest,
    /// Strictly `1..=20` seconds remaining (`saffron-mark` / `ink` in `CVD+`).
    SaffronWarn,
    /// Strictly `0` seconds remaining (`garnet-mark` — `"Expired — Do not sign"`).
    Expired,
}

/// Classify `remaining_secs` into the exact `SPEC-16 §5.4` [`TtlVisualBand`].
#[must_use]
pub const fn classify_ttl_band(remaining_secs: u64) -> TtlVisualBand {
    if remaining_secs == GARNET_TTL_EXPIRED_S {
        TtlVisualBand::Expired
    } else if remaining_secs <= SAFFRON_TTL_WARNING_THRESHOLD_S {
        TtlVisualBand::SaffronWarn
    } else {
        TtlVisualBand::Rest
    }
}

/// Return the exact [`ColorToken`] used for the TTL bar fill under `theme`.
#[must_use]
pub const fn ttl_fill_token(remaining_secs: u64, theme: &DesktopTheme) -> ColorToken {
    match classify_ttl_band(remaining_secs) {
        TtlVisualBand::Rest => theme.palette.ttl_fill_rest,
        TtlVisualBand::SaffronWarn => theme.palette.ttl_fill_warn,
        TtlVisualBand::Expired => theme.palette.ttl_fill_expired,
    }
}

const EXPIRED_TTL_LABEL: &str = "00:00 · Expired — Do not sign";
const EXPIRING_SOON_SUFFIX: &str = " · Expiring soon";

fn write_ttl_clock(out: &mut String, remaining_secs: u64) {
    let hours = remaining_secs / 3600;
    let mins = (remaining_secs % 3600) / 60;
    let secs = remaining_secs % 60;
    if hours > 0 {
        let _ = write!(out, "{hours:02}:{mins:02}:{secs:02}");
    } else {
        let _ = write!(out, "{mins:02}:{secs:02}");
    }
}

/// Format `remaining_secs` as fixed-width tabular `MM:SS` (or `HH:MM:SS` when `>= 1h`).
#[must_use]
pub fn format_ttl_clock(remaining_secs: u64) -> String {
    let mut out = String::with_capacity(8);
    write_ttl_clock(&mut out, remaining_secs);
    out
}

fn format_ttl_status_text(band: TtlVisualBand, remaining_secs: u64) -> Cow<'static, str> {
    match band {
        TtlVisualBand::Rest => Cow::Owned(format_ttl_clock(remaining_secs)),
        TtlVisualBand::SaffronWarn => {
            let mut out = String::with_capacity(8 + EXPIRING_SOON_SUFFIX.len());
            write_ttl_clock(&mut out, remaining_secs);
            out.push_str(EXPIRING_SOON_SUFFIX);
            Cow::Owned(out)
        }
        TtlVisualBand::Expired => Cow::Borrowed(EXPIRED_TTL_LABEL),
    }
}

/// Props for [`ttl_meter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TtlMeterProps {
    /// Remaining integer seconds on the pinned `SimulationCertificate`.
    pub remaining_secs: u64,
    /// Original total validity duration in seconds (clamped `>= 1`).
    pub total_secs: u64,
    /// Optional short label (defaults to `"Certificate TTL"`).
    pub label: String,
    /// Accessibility identifier (defaults to `"hpm.review.ttl-meter"`).
    pub a11y_id: String,
}

impl TtlMeterProps {
    /// Build canonical Review Desk TTL meter props.
    #[must_use]
    pub fn new(remaining_secs: u64, total_secs: u64) -> Self {
        Self {
            remaining_secs,
            total_secs: total_secs.max(1),
            label: "Certificate TTL".to_owned(),
            a11y_id: "hpm.review.ttl-meter".to_owned(),
        }
    }
}

/// Render the `SPEC-16 §5.4` recessed `well` TTL countdown bar.
#[must_use]
pub fn ttl_meter<'a, Message: 'a>(
    props: &TtlMeterProps,
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    let p = &theme.palette;
    let band = classify_ttl_band(props.remaining_secs);
    let fill_tok = ttl_fill_token(props.remaining_secs, theme);

    let status_text = format_ttl_status_text(band, props.remaining_secs);
    let (status_sym, clock_color) = match band {
        TtlVisualBand::Rest => (GlacierSymbol::Succeeded, to_iced(p.ink)),
        TtlVisualBand::SaffronWarn => (GlacierSymbol::Caution, to_iced(p.saffron_ink)),
        TtlVisualBand::Expired => (GlacierSymbol::Critical, to_iced(p.garnet_ink)),
    };

    // Integer thousandths (`0..=1000`) used for iced FillPortion layout (zero float division loss).
    let clamped = props.remaining_secs.min(props.total_secs);
    let fill_permille = if band == TtlVisualBand::Expired {
        1000_u16
    } else {
        let ratio = clamped.saturating_mul(1000) / props.total_secs.max(1);
        u16::try_from(ratio.clamp(1, 1000)).unwrap_or(1000)
    };
    let rem_permille = 1000_u16.saturating_sub(fill_permille);

    let track_bg = to_iced(p.well);
    let track_border = match band {
        TtlVisualBand::Rest => to_iced(p.line_hair),
        TtlVisualBand::SaffronWarn => to_iced(p.caution_border),
        TtlVisualBand::Expired => to_iced(p.garnet_ink),
    };
    let fill_color = to_iced(fill_tok);
    let track_h = spacing::TTL_TRACK_HEIGHT_PT;
    let border_w = theme.materials.tokens.control_border_px;

    let fill_bar = container(text(""))
        .width(Length::FillPortion(fill_permille.max(1)))
        .height(Length::Fill)
        .style(move |_t| container::Style {
            background: Some(Background::Color(fill_color)),
            border: Border {
                radius: radius::PILL.into(),
                ..Border::default()
            },
            ..container::Style::default()
        });

    let track_inner: Element<'a, Message> = if rem_permille == 0 {
        row![fill_bar].height(Length::Fill).into()
    } else {
        row![
            fill_bar,
            container(text(""))
                .width(Length::FillPortion(rem_permille))
                .height(Length::Fill),
        ]
        .height(Length::Fill)
        .into()
    };

    let track = container(track_inner)
        .width(Length::Fill)
        .height(Length::Fixed(track_h + 2.0))
        .padding(1)
        .style(move |_t| container::Style {
            background: Some(Background::Color(track_bg)),
            border: Border {
                color: track_border,
                width: border_w,
                radius: radius::PILL.into(),
            },
            ..container::Style::default()
        });

    let header = row![
        text(props.label.clone())
            .size(theme.type_scale.label_px)
            .font(font_sans_medium())
            .color(to_iced(p.ink_2)),
        container(text("")).width(Length::Fill),
        status_glyph(status_sym, theme, 14.0),
        text(status_text)
            .size(theme.type_scale.hash_px)
            .font(font_mono())
            .color(clock_color),
    ]
    .spacing(6)
    .align_y(Alignment::Center);

    column![header, track].spacing(6).width(Length::Fill).into()
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::{TtlVisualBand, classify_ttl_band, format_ttl_clock, format_ttl_status_text};

    #[test]
    fn format_ttl_status_text_matches_exact_band_copy_and_borrows_expired() {
        let expired = format_ttl_status_text(classify_ttl_band(0), 0);
        assert!(matches!(expired, Cow::Borrowed(_)));
        assert_eq!(expired.as_ref(), "00:00 · Expired — Do not sign");

        for secs in [1_u64, 9, 20] {
            let band = classify_ttl_band(secs);
            assert_eq!(band, TtlVisualBand::SaffronWarn);
            assert_eq!(
                format_ttl_status_text(band, secs).as_ref(),
                format!("{} · Expiring soon", format_ttl_clock(secs))
            );
        }

        assert_eq!(format_ttl_clock(21), "00:21");
        assert_eq!(format_ttl_clock(120), "02:00");
        assert_eq!(format_ttl_clock(3_661), "01:01:01");
        assert_eq!(
            format_ttl_status_text(classify_ttl_band(3_661), 3_661).as_ref(),
            "01:01:01"
        );
    }
}
