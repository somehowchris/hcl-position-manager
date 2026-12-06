//! `SignGateButton` — Single authoritative fail-closed signing CTA (`ADR-031 §2.2`, `SPEC-17 INV-NAT-05`).
//!
//! Consumes strictly [`hpm_app_core::SignGateState`] — NEVER recomputes signing eligibility!
//! In fixture/demo mode (`fixture_mode_locked == true`), shows an explicit zero-custody preview
//! lock note while allowing read-only inspection of the `HPM-LINK/1` handoff sheet via a separate
//! preview control when desired.

use hpm_app_core::{SignGateState, TtlBand};
use hpm_desktop_theme::{DesktopTheme, GlacierSymbol, GlowArbitrator, GlowClaimant, touch_targets};
use iced::widget::{button, column, row, text};
use iced::{Alignment, Background, Border, Element, Length, Shadow, Vector};

use crate::color::{font_sans, font_sans_medium, to_iced};
use crate::glyph::{status_glyph, status_glyph_colored};

/// Pure presentation descriptor derived strictly from [`SignGateState`] (testable without GUI).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignGatePresentation {
    /// True iff `matches!(gate, SignGateState::Ready { .. })` (and not fixture-locked).
    pub enabled: bool,
    /// True iff the button holds the sole viewport glow (`GlowArbitrator`).
    pub glowing: bool,
    /// Button text rendered inside the pill CTA.
    pub cta_label: String,
    /// Accessibility label (`hpm.review.export-cta`).
    pub a11y_label: String,
    /// Explicit consequence / disabled lock recovery sentence.
    pub recovery_sentence: String,
    /// Canonical geometric status glyph (`SPEC-16 §5.1`).
    pub symbol: GlacierSymbol,
    /// Visual tone tag (`"ready"`, `"caution"`, `"garnet"`, `"locked"`).
    pub tone_tag: &'static str,
}

/// Derive [`SignGatePresentation`] solely from the authoritative [`SignGateState`] predicate.
#[must_use]
pub fn present_sign_gate(
    gate: &SignGateState,
    action_verb: &str,
    fixture_locked: bool,
    glow: GlowArbitrator,
) -> SignGatePresentation {
    if fixture_locked {
        let base_hint = gate.recovery_hint().map_or_else(
            || {
                "Deterministic fixture preview active — signing export locked (zero custody)."
                    .to_owned()
            },
            ToOwned::to_owned,
        );
        let (symbol, tone_tag) = match gate {
            SignGateState::BlockedByHazard { .. } | SignGateState::Expired { .. } => {
                (GlacierSymbol::Critical, "garnet")
            }
            SignGateState::Ready {
                ttl_band: TtlBand::Caution,
                ..
            }
            | SignGateState::StaleBlockPin { .. } => (GlacierSymbol::Caution, "caution"),
            _ => (GlacierSymbol::AtomicBundle, "locked"),
        };
        return SignGatePresentation {
            enabled: false,
            glowing: false,
            cta_label: format!("{action_verb} (Locked · Demo)"),
            a11y_label: format!("{action_verb} — locked in deterministic fixture mode"),
            recovery_sentence: base_hint,
            symbol,
            tone_tag,
        };
    }

    match gate {
        SignGateState::Ready {
            approval_digest_short,
            ttl_band: TtlBand::Nominal,
            ..
        } => SignGatePresentation {
            enabled: true,
            glowing: glow.winner() == Some(GlowClaimant::ArmedSign),
            cta_label: format!("{action_verb} · …{approval_digest_short}"),
            a11y_label: format!("{action_verb} for certified digest {approval_digest_short}"),
            recovery_sentence:
                "Certified by local evm2 REVM. Exports unsigned payload only (zero custody)."
                    .to_owned(),
            symbol: GlacierSymbol::FinalSealed,
            tone_tag: "ready",
        },
        SignGateState::Ready {
            approval_digest_short,
            remaining_secs,
            ttl_band: TtlBand::Caution | TtlBand::Expired,
            ..
        } => SignGatePresentation {
            enabled: true,
            glowing: glow.winner() == Some(GlowClaimant::ArmedSign),
            cta_label: format!("{action_verb} · …{approval_digest_short} ({remaining_secs}s)"),
            a11y_label: format!(
                "{action_verb} — expiring soon ({remaining_secs} seconds remaining)"
            ),
            recovery_sentence:
                "Certificate expires within 20 seconds — confirm quickly or re-simulate.".to_owned(),
            symbol: GlacierSymbol::Caution,
            tone_tag: "caution",
        },
        SignGateState::BlockedByHazard { recovery_hint, .. } => SignGatePresentation {
            enabled: false,
            glowing: false,
            cta_label: "Blocked — Do not sign".to_owned(),
            a11y_label: "Signing blocked by critical hazard".to_owned(),
            recovery_sentence: recovery_hint.clone(),
            symbol: GlacierSymbol::Critical,
            tone_tag: "garnet",
        },
        SignGateState::Expired {
            label,
            recovery_hint,
            ..
        } => SignGatePresentation {
            enabled: false,
            glowing: false,
            cta_label: label.clone(),
            a11y_label: label.clone(),
            recovery_sentence: recovery_hint.clone(),
            symbol: GlacierSymbol::Critical,
            tone_tag: "garnet",
        },
        SignGateState::StaleBlockPin { recovery_hint, .. } => SignGatePresentation {
            enabled: false,
            glowing: false,
            cta_label: "Locked — Stale or offline".to_owned(),
            a11y_label: "Signing locked due to stale block pin or offline backend".to_owned(),
            recovery_sentence: recovery_hint.clone(),
            symbol: GlacierSymbol::Caution,
            tone_tag: "caution",
        },
        SignGateState::MissingCertificate { recovery_hint, .. } => SignGatePresentation {
            enabled: false,
            glowing: false,
            cta_label: "Locked — Simulate first".to_owned(),
            a11y_label: "Signing locked until simulation certificate is issued".to_owned(),
            recovery_sentence: recovery_hint.clone(),
            symbol: GlacierSymbol::Incomplete,
            tone_tag: "locked",
        },
        SignGateState::SimulationPending { status_label } => SignGatePresentation {
            enabled: false,
            glowing: false,
            cta_label: status_label.clone(),
            a11y_label: status_label.clone(),
            recovery_sentence: "Wait for local evm2 simulation to seal a fresh certificate."
                .to_owned(),
            symbol: GlacierSymbol::Live,
            tone_tag: "locked",
        },
    }
}

/// Render the authoritative primary pill CTA (`hpm.review.export-cta`, min height `>= 36px`).
#[must_use]
pub fn sign_gate_button<'a, Message: Clone + 'a>(
    gate: &SignGateState,
    action_verb: &str,
    fixture_locked: bool,
    glow: GlowArbitrator,
    theme: &DesktopTheme,
    on_press: Message,
) -> Element<'a, Message> {
    let p = &theme.palette;
    let pres = present_sign_gate(gate, action_verb, fixture_locked, glow);

    let (bg, fg, border_c) = if pres.enabled {
        // Fable 5.2 semantic CTA role: dark plum `#4a1d3e` in Light, crisp parchment `#f7f2eb` in Dark!
        (to_iced(p.action), to_iced(p.on_action), to_iced(p.action))
    } else if pres.tone_tag == "garnet" {
        (
            to_iced(p.garnet_wash),
            to_iced(p.garnet_ink),
            to_iced(p.garnet_ink),
        )
    } else if pres.tone_tag == "caution" {
        (
            to_iced(p.saffron_wash),
            to_iced(p.saffron_ink),
            to_iced(p.caution_border),
        )
    } else {
        (to_iced(p.well), to_iced(p.ink_3), to_iced(p.line_hair))
    };

    let glyph = if pres.enabled {
        status_glyph_colored(pres.symbol, theme, 16.0, fg)
    } else {
        status_glyph(pres.symbol, theme, 16.0)
    };

    // Per-scheme glow halo (`SPEC-16` / Fable 5.2):
    // - Light: crisp flat ice ring (`1.5px signal-ink` stroke + zero orange blur smudge)
    // - Dark: Cherenkov cerulean `signal-core` bloom (`0 4px 20px -4px`)
    let (halo, effective_border) = if pres.glowing {
        if theme.is_dark() {
            (
                Shadow {
                    color: to_iced(p.signal_core).scale_alpha(0.42),
                    offset: Vector::new(0.0, 4.0),
                    blur_radius: 20.0,
                },
                to_iced(p.signal_core),
            )
        } else {
            (
                Shadow {
                    color: to_iced(p.signal_wash),
                    offset: Vector::new(0.0, 0.0),
                    blur_radius: 3.0,
                },
                to_iced(p.signal_ink),
            )
        }
    } else {
        (Shadow::default(), border_c)
    };
    let bw = if pres.glowing || pres.tone_tag == "garnet" {
        1.5
    } else {
        theme.materials.tokens.control_border_px
    };

    let label_row = row![
        glyph,
        text(pres.cta_label)
            .size(theme.type_scale.body_px)
            .font(font_sans_medium())
            .color(fg),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let mut btn = button(label_row)
        .width(Length::Fill)
        .height(Length::Fixed(
            touch_targets::DESKTOP_PRIMARY_CTA_PX.max(40.0),
        ))
        .padding([8, 18])
        .style(move |_t, status| {
            let eff_bg = match status {
                button::Status::Hovered if pres.enabled => bg.scale_alpha(0.92),
                button::Status::Pressed if pres.enabled => bg.scale_alpha(0.85),
                _ => bg,
            };
            button::Style {
                background: Some(Background::Color(eff_bg)),
                text_color: fg,
                border: Border {
                    color: effective_border,
                    width: bw,
                    radius: 6.0.into(),
                },
                shadow: halo,
                snap: true,
            }
        });

    if pres.enabled {
        btn = btn.on_press(on_press);
    }

    let hint_color = if pres.tone_tag == "garnet" {
        to_iced(p.garnet_ink)
    } else if pres.tone_tag == "caution" {
        to_iced(p.saffron_ink)
    } else {
        to_iced(p.ink_3)
    };

    column![
        btn,
        text(pres.recovery_sentence)
            .size(theme.type_scale.axis_tick_px)
            .font(font_sans())
            .color(hint_color),
    ]
    .spacing(6)
    .width(Length::Fill)
    .into()
}
