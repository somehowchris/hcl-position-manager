//! `SignGateButton` — Single authoritative fail-closed signing CTA (`ADR-031 §2.2`, `SPEC-17 INV-NAT-05`).
//!
//! Consumes strictly [`hpm_app_core::SignGateState`] — NEVER recomputes signing eligibility!
//! Provides both the standard single-press [`sign_gate_button`] and the real `720 ms` press-and-hold
//! [`sign_gate_hold_button`] with Latch ring coupling, progressive 6-character fingerprint
//! illumination (`0..=6` chars), and reduced-motion two-step confirmation fallback.

use std::borrow::Cow;

use hpm_app_core::{ExportAuthorization, SignGateState, TtlBand};
use hpm_desktop_theme::{
    DesktopTheme, GlacierSymbol, GlowArbitrator, GlowClaimant, HOLD_TO_ARM_MS, touch_targets,
};
use iced::mouse;
use iced::widget::canvas::{self, Canvas, Frame, Geometry, Path};
use iced::widget::{button, column, container, mouse_area, row, stack, text};
use iced::{
    Alignment, Background, Border, Color, Element, Length, Point, Rectangle, Renderer, Shadow,
    Size, Theme, Vector,
};

use crate::color::{font_mono, font_sans, font_sans_medium, to_iced};
use crate::glyph::{status_glyph, status_glyph_colored};
use crate::horizon::latch_ring;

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

/// Configuration for [`sign_gate_hold_button`] (`720 ms` press-and-hold & reduced-motion fallback).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HoldToArmConfig {
    /// Single-glow viewport arbitrator (`<= 1` claimant).
    pub glow: GlowArbitrator,
    /// True while pointer or keyboard hold is actively advancing toward `720 ms`.
    pub active: bool,
    /// Linear integer hold progress in basis points (`0..=10_000`, `10_000` = `720 ms`).
    pub progress_bps: u16,
    /// True when reduced-motion two-step fallback is awaiting `"Confirm handoff"`.
    pub confirm_step: bool,
    /// True when motion is disabled (`HPM_TEST_DISABLE_MOTION=1` or OS Reduce Motion).
    pub reduced_motion: bool,
    /// True to reveal the 6-char `approval_digest` fingerprint progressively while holding.
    /// Set `false` on Caution verdicts so the expected 6-hex tail is never printed near the input.
    pub reveal_fingerprint: bool,
    /// Remaining certificate TTL fraction (`0.0..=1.0`) coupled to **The Latch** ring.
    pub ttl_fraction: f32,
}

/// Compute how many characters (`0..=6`) of the 6-char `approval_digest` fingerprint are
/// illuminated at linear integer `progress_bps` (`0..=10_000`).
#[must_use]
pub const fn illuminated_fingerprint_chars(progress_bps: u16) -> usize {
    if progress_bps >= 10_000 {
        6
    } else if progress_bps >= 8_334 {
        5
    } else if progress_bps >= 6_667 {
        4
    } else if progress_bps >= 5_000 {
        3
    } else if progress_bps >= 3_334 {
        2
    } else if progress_bps >= 1_667 {
        1
    } else {
        0
    }
}

/// Printable ASCII slice (`0x20..=0x7E`) used to borrow 1-character `'static` slices with zero
/// heap allocations in [`illuminated_fingerprint_row`].
const ASCII_PRINTABLE: &str = " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~";
const DIM_BULLET_GLYPH: &str = "•";
const ZERO_FALLBACK_GLYPH: &str = "0";
const ELLIPSIS_GLYPH: &str = "…";

#[inline]
fn ascii_printable_static(b: u8) -> Option<&'static str> {
    let idx = usize::from(b.checked_sub(b' ')?);
    ASCII_PRINTABLE.get(idx..idx.saturating_add(1))
}

#[inline]
fn char_to_glyph_slot(ch: char) -> Cow<'static, str> {
    if ch.is_ascii()
        && let Ok(b) = u8::try_from(u32::from(ch))
        && let Some(s) = ascii_printable_static(b)
    {
        return Cow::Borrowed(s);
    }
    Cow::Owned(ch.to_string())
}

/// Build the 6 progressive fingerprint glyph slots on the stack (`Cow::Borrowed` for all ASCII
/// hex/printable characters and unlit bullets — zero heap allocations on the 60 Hz hot path).
fn fingerprint_glyph_slots(digest_hex6: &str, lit_count: usize) -> [Cow<'static, str>; 6] {
    let mut slots: [Cow<'static, str>; 6] = [
        Cow::Borrowed(DIM_BULLET_GLYPH),
        Cow::Borrowed(DIM_BULLET_GLYPH),
        Cow::Borrowed(DIM_BULLET_GLYPH),
        Cow::Borrowed(DIM_BULLET_GLYPH),
        Cow::Borrowed(DIM_BULLET_GLYPH),
        Cow::Borrowed(DIM_BULLET_GLYPH),
    ];
    let lit = lit_count.min(6);
    if lit == 0 {
        return slots;
    }

    if digest_hex6.is_ascii() {
        let bytes = digest_hex6.as_bytes();
        for (idx, slot) in slots.iter_mut().take(lit).enumerate() {
            *slot = bytes
                .get(idx)
                .map_or(Cow::Borrowed(ZERO_FALLBACK_GLYPH), |&b| {
                    ascii_printable_static(b)
                        .map_or_else(|| Cow::Owned(char::from(b).to_string()), Cow::Borrowed)
                });
        }
    } else {
        let mut chars = digest_hex6.chars();
        for slot in slots.iter_mut().take(lit) {
            *slot = chars
                .next()
                .map_or(Cow::Borrowed(ZERO_FALLBACK_GLYPH), char_to_glyph_slot);
        }
    }
    slots
}

/// Render a progressive 6-character monospace fingerprint strip illuminating `0..=6` characters
/// as Hold-to-Arm advances across `720 ms` (`0..=10_000 bps`).
#[must_use]
pub fn illuminated_fingerprint_row<'a, Message: 'a>(
    digest_hex6: &str,
    progress_bps: u16,
    on_dark_field: bool,
    theme: &DesktopTheme,
) -> Element<'a, Message> {
    let p = &theme.palette;
    let lit_count = illuminated_fingerprint_chars(progress_bps);
    let prefix_color = if on_dark_field {
        to_iced(p.on_glacier_field).scale_alpha(0.64)
    } else {
        to_iced(p.ink_3)
    };
    let lit_fg = if on_dark_field {
        to_iced(p.on_glacier_field)
    } else {
        to_iced(p.signal_ink)
    };
    let lit_bg = if on_dark_field {
        to_iced(p.on_glacier_field).scale_alpha(0.18)
    } else {
        to_iced(p.signal_wash)
    };
    let lit_border = if on_dark_field {
        to_iced(p.on_glacier_field).scale_alpha(0.60)
    } else {
        to_iced(p.signal_ink)
    };
    let dim_fg = if on_dark_field {
        to_iced(p.on_glacier_field).scale_alpha(0.32)
    } else {
        to_iced(p.ink_3).scale_alpha(0.55)
    };
    let dim_bg = if on_dark_field {
        to_iced(p.on_glacier_field).scale_alpha(0.06)
    } else {
        to_iced(p.well)
    };
    let dim_border = if on_dark_field {
        to_iced(p.on_glacier_field).scale_alpha(0.18)
    } else {
        to_iced(p.line_hair)
    };

    let slots = fingerprint_glyph_slots(digest_hex6, lit_count);
    let mut strip = row![
        text(ELLIPSIS_GLYPH)
            .size(theme.type_scale.hash_px)
            .font(font_mono())
            .color(prefix_color),
    ]
    .spacing(3)
    .align_y(Alignment::Center);

    for (idx, glyph) in slots.into_iter().enumerate() {
        let is_lit = idx < lit_count;
        let bg = if is_lit { lit_bg } else { dim_bg };
        let fg = if is_lit { lit_fg } else { dim_fg };
        let border_c = if is_lit { lit_border } else { dim_border };
        strip = strip.push(
            container(
                text(glyph)
                    .size(theme.type_scale.hash_px)
                    .font(font_mono())
                    .color(fg),
            )
            .width(Length::Fixed(18.0))
            .height(Length::Fixed(22.0))
            .align_x(Alignment::Center)
            .align_y(Alignment::Center)
            .style(move |_t| container::Style {
                background: Some(Background::Color(bg)),
                border: Border {
                    color: border_c,
                    width: 1.0,
                    radius: 3.0.into(),
                },
                ..container::Style::default()
            }),
        );
    }

    strip.into()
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
                "Deterministic fixture preview active \u{2014} signing export locked (zero custody)."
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
            a11y_label: format!("{action_verb} \u{2014} locked in deterministic fixture mode"),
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
            cta_label: format!("{action_verb} · \u{2026}{approval_digest_short}"),
            a11y_label: format!("{action_verb} for certified digest {approval_digest_short}"),
            recovery_sentence:
                "Certified by local evm2 REVM. Exports unsigned payload only (zero custody)."
                    .to_owned(),
            symbol: GlacierSymbol::FinalSealed,
            tone_tag: "ready",
        },
        SignGateState::Ready {
            remaining_secs,
            ttl_band: TtlBand::Caution | TtlBand::Expired,
            ..
        } => SignGatePresentation {
            enabled: true,
            glowing: glow.winner() == Some(GlowClaimant::ArmedSign),
            // Omit the 6-hex tail on Caution so it is not copied verbatim from right below the input!
            cta_label: format!("{action_verb} ({remaining_secs}s)"),
            a11y_label: format!(
                "{action_verb} \u{2014} expiring soon ({remaining_secs} seconds remaining)"
            ),
            recovery_sentence:
                "Certificate expires within 20 seconds \u{2014} confirm quickly or re-simulate."
                    .to_owned(),
            symbol: GlacierSymbol::Caution,
            tone_tag: "caution",
        },
        SignGateState::BlockedByHazard { recovery_hint, .. } => SignGatePresentation {
            enabled: false,
            glowing: false,
            cta_label: "Blocked \u{2014} Do not sign".to_owned(),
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
            cta_label: "Locked \u{2014} Stale or offline".to_owned(),
            a11y_label: "Signing locked due to stale block pin or offline backend".to_owned(),
            recovery_sentence: recovery_hint.clone(),
            symbol: GlacierSymbol::Caution,
            tone_tag: "caution",
        },
        SignGateState::MissingCertificate { recovery_hint, .. } => SignGatePresentation {
            enabled: false,
            glowing: false,
            cta_label: "Locked \u{2014} Simulate first".to_owned(),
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

/// Derive [`SignGatePresentation`] honoring BOTH [`SignGateState`] AND the authoritative
/// [`ExportAuthorization`] decision (`P0-04`: caution confirmation, active intent lock, live mode).
#[must_use]
pub fn present_sign_gate_with_auth(
    gate: &SignGateState,
    auth: &ExportAuthorization,
    action_verb: &str,
    fixture_locked: bool,
    glow: GlowArbitrator,
) -> SignGatePresentation {
    let mut pres = present_sign_gate(gate, action_verb, fixture_locked, glow);
    if !auth.can_launch_wallet {
        pres.enabled = false;
        pres.glowing = false;
        if let Some(reason) = auth.lock_reason.as_deref()
            && !fixture_locked
        {
            reason.clone_into(&mut pres.recovery_sentence);
            if auth.requires_caution_confirmation && !auth.caution_confirmed && gate.is_ready() {
                "Confirm 6-char plan tail to unlock".clone_into(&mut pres.cta_label);
                "Export locked until exact 6-character plan tail is entered"
                    .clone_into(&mut pres.a11y_label);
                pres.symbol = GlacierSymbol::AwaitingApproval;
                pres.tone_tag = "caution";
            }
        }
    }
    pres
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
    let (bg, fg, halo, effective_border, bw) = resolve_gate_colors(&pres, theme);

    let glyph = if pres.enabled {
        status_glyph_colored(pres.symbol, theme, 16.0, fg)
    } else {
        status_glyph(pres.symbol, theme, 16.0)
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

    let hint_color = gate_hint_color(pres.tone_tag, p);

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

/// Render the fail-closed signing CTA powered by a **`720 ms` Hold-to-Arm** gesture,
/// governed strictly by [`SignGateState`] AND [`ExportAuthorization`] (`P0-04`, `P0-09`).
#[must_use]
#[expect(
    clippy::too_many_arguments,
    reason = "stateless fail-closed hold-to-arm button accepting gate, export authorization, config, theme, and press/release handlers"
)]
pub fn sign_gate_hold_button_with_auth<'a, Message: Clone + 'a>(
    gate: &SignGateState,
    auth: &ExportAuthorization,
    action_verb: &str,
    fixture_locked: bool,
    hold: HoldToArmConfig,
    theme: &DesktopTheme,
    on_press: Message,
    on_release: Message,
) -> Element<'a, Message> {
    let pres = present_sign_gate_with_auth(gate, auth, action_verb, fixture_locked, hold.glow);
    render_sign_gate_hold_button(gate, pres, action_verb, hold, theme, on_press, on_release)
}

/// Render the fail-closed signing CTA powered by a **`720 ms` Hold-to-Arm** gesture.
///
/// Includes `mouse_area` press/release/exit tracking, live progress fill overlay, Latch ring
/// coupling, optional progressive 6-char fingerprint reveal, and reduced-motion accessible
/// button activation (`"Arm export"` -> `"Confirm handoff"`).
#[must_use]
pub fn sign_gate_hold_button<'a, Message: Clone + 'a>(
    gate: &SignGateState,
    action_verb: &str,
    fixture_locked: bool,
    hold: HoldToArmConfig,
    theme: &DesktopTheme,
    on_press: Message,
    on_release: Message,
) -> Element<'a, Message> {
    let pres = present_sign_gate(gate, action_verb, fixture_locked, hold.glow);
    render_sign_gate_hold_button(gate, pres, action_verb, hold, theme, on_press, on_release)
}

fn render_sign_gate_hold_button<'a, Message: Clone + 'a>(
    gate: &SignGateState,
    pres: SignGatePresentation,
    action_verb: &str,
    hold: HoldToArmConfig,
    theme: &DesktopTheme,
    on_press: Message,
    on_release: Message,
) -> Element<'a, Message> {
    let p = &theme.palette;
    let (bg, fg, halo, effective_border, bw) = resolve_gate_colors(&pres, theme);
    let btn_h = touch_targets::DESKTOP_PRIMARY_CTA_PX
        .max(42.0)
        .max(theme.type_scale.body_px + 24.0);

    let clamped_bps = hold.progress_bps.min(10_000);
    let digest_short = match gate {
        SignGateState::Ready {
            approval_digest_short,
            ..
        } => Some(approval_digest_short.as_str()),
        _ => None,
    };
    let is_caution = matches!(
        gate,
        SignGateState::Ready {
            ttl_band: TtlBand::Caution | TtlBand::Expired,
            ..
        }
    );
    let remaining_secs = match gate {
        SignGateState::Ready { remaining_secs, .. } => Some(*remaining_secs),
        _ => None,
    };

    let display_label = if !pres.enabled {
        pres.cta_label
    } else if hold.reduced_motion {
        if hold.confirm_step {
            "Confirm handoff".to_owned()
        } else if let Some(secs) = remaining_secs
            && is_caution
        {
            format!("Arm export ({secs}s)")
        } else {
            "Arm export".to_owned()
        }
    } else if hold.active {
        let rem_bps = u32::from(10_000_u16.saturating_sub(clamped_bps));
        let rem_ms = rem_bps.saturating_mul(HOLD_TO_ARM_MS) / 10_000;
        format!("Hold to arm\u{2026} {rem_ms} ms")
    } else if let Some(secs) = remaining_secs
        && is_caution
    {
        format!("Hold {HOLD_TO_ARM_MS} ms · {action_verb} ({secs}s)")
    } else {
        format!("Hold {HOLD_TO_ARM_MS} ms · {action_verb}")
    };

    let leading: Element<'a, Message> = if pres.enabled && (hold.active || hold.confirm_step) {
        let seal_phase = f32::from(clamped_bps) / 10_000.0;
        latch_ring(
            seal_phase,
            hold.ttl_fraction,
            is_caution,
            false,
            !theme.is_dark(),
            theme,
            17.0,
        )
    } else if pres.enabled {
        status_glyph_colored(pres.symbol, theme, 16.0, fg)
    } else {
        status_glyph(pres.symbol, theme, 16.0)
    };

    let label_row = row![
        leading,
        text(display_label)
            .size(theme.type_scale.body_px)
            .font(font_sans_medium())
            .color(fg),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let active_border = if pres.enabled && (hold.active || hold.confirm_step) {
        to_iced(p.signal_core)
    } else {
        effective_border
    };
    let active_bw = if pres.enabled && (hold.active || hold.confirm_step) {
        1.5
    } else {
        bw
    };

    let bg_layer = container(text(""))
        .width(Length::Fill)
        .height(Length::Fixed(btn_h))
        .style(move |_t| container::Style {
            background: Some(Background::Color(bg)),
            border: Border {
                color: active_border,
                width: active_bw,
                radius: 6.0.into(),
            },
            shadow: halo,
            snap: true,
            ..container::Style::default()
        });

    let fill_color = if theme.is_dark() {
        to_iced(p.signal_core).scale_alpha(0.28)
    } else {
        to_iced(p.on_action).scale_alpha(0.20)
    };
    let bar_color = if theme.is_dark() {
        to_iced(p.signal_ink)
    } else {
        to_iced(p.signal_core)
    };

    let fg_layer = container(label_row)
        .width(Length::Fill)
        .height(Length::Fixed(btn_h))
        .padding([0, 18])
        .align_x(Alignment::Center)
        .align_y(Alignment::Center);

    let button_surface: Element<'a, Message> = if pres.enabled && clamped_bps > 0 {
        let progress_canvas = Canvas::new(HoldProgressBarProgram {
            progress_bps: clamped_bps,
            fill_color,
            bar_color,
        })
        .width(Length::Fill)
        .height(Length::Fill);
        container(stack![bg_layer, progress_canvas, fg_layer])
            .width(Length::Fill)
            .height(Length::Fixed(btn_h))
            .clip(true)
            .into()
    } else {
        container(stack![bg_layer, fg_layer])
            .width(Length::Fill)
            .height(Length::Fixed(btn_h))
            .into()
    };

    let interactive_surface: Element<'a, Message> = if pres.enabled && hold.reduced_motion {
        // Accessible native button under Reduced Motion (`P0-09`) — keyboard focusable & single-click/Enter activatable!
        button(button_surface)
            .on_press(on_press)
            .width(Length::Fill)
            .padding(0)
            .style(move |_t, _s| button::Style {
                background: None,
                text_color: fg,
                border: Border::default(),
                ..button::Style::default()
            })
            .into()
    } else if pres.enabled {
        mouse_area(button_surface)
            .on_press(on_press)
            .on_release(on_release.clone())
            .on_exit(on_release)
            .interaction(mouse::Interaction::Pointer)
            .into()
    } else {
        button_surface
    };

    let mut out = column![interactive_surface].spacing(6).width(Length::Fill);

    if pres.enabled
        && hold.reveal_fingerprint
        && (hold.active || hold.confirm_step || clamped_bps > 0)
        && let Some(hex6) = digest_short
    {
        let lit = illuminated_fingerprint_chars(clamped_bps);
        out = out.push(
            row![
                text(format!("Fingerprint {lit}/6"))
                    .size(theme.type_scale.axis_tick_px)
                    .font(font_sans_medium())
                    .color(to_iced(p.ink_2)),
                illuminated_fingerprint_row(hex6, clamped_bps, false, theme),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        );
    }

    let hint_text = if pres.enabled && hold.reduced_motion && hold.confirm_step {
        "Step 2 of 2 \u{2014} click again to open unsigned handoff (Esc cancels).".to_owned()
    } else if pres.enabled && hold.active {
        "Keep holding until all 6 steps seal \u{2014} releasing early resets safely.".to_owned()
    } else {
        pres.recovery_sentence
    };

    out = out.push(
        text(hint_text)
            .size(theme.type_scale.axis_tick_px)
            .font(font_sans())
            .color(gate_hint_color(pres.tone_tag, p)),
    );

    out.into()
}

fn resolve_gate_colors(
    pres: &SignGatePresentation,
    theme: &DesktopTheme,
) -> (Color, Color, Shadow, Color, f32) {
    let p = &theme.palette;
    let (bg, fg, border_c) = if pres.enabled {
        // Semantic CTA role: dark plum `#4a1d3e` in Light, crisp parchment `#f7f2eb` in Dark!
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

    (bg, fg, halo, effective_border, bw)
}

fn gate_hint_color(tone_tag: &str, p: &hpm_desktop_theme::GlacierPalette) -> Color {
    if tone_tag == "garnet" {
        to_iced(p.garnet_ink)
    } else if tone_tag == "caution" {
        to_iced(p.saffron_ink)
    } else {
        to_iced(p.ink_3)
    }
}

#[derive(Clone, Copy)]
struct HoldProgressBarProgram {
    progress_bps: u16,
    fill_color: Color,
    bar_color: Color,
}

impl<Message> canvas::Program<Message> for HoldProgressBarProgram {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let frac = f32::from(self.progress_bps.min(10_000)) / 10_000.0;
        let fill_w = (bounds.width * frac).clamp(0.0, bounds.width);
        if fill_w > 0.5 {
            let rect = Path::rounded_rectangle(
                Point::ORIGIN,
                Size::new(fill_w, bounds.height),
                6.0.into(),
            );
            frame.fill(&rect, self.fill_color);
            frame.fill_rectangle(
                Point::new(0.0, (bounds.height - 3.0).max(0.0)),
                Size::new(fill_w, 3.0),
                self.bar_color,
            );
        }
        vec![frame.into_geometry()]
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::{DIM_BULLET_GLYPH, fingerprint_glyph_slots, illuminated_fingerprint_chars};

    fn reference_slots(digest_hex6: &str, lit_count: usize) -> [String; 6] {
        let chars: Vec<char> = digest_hex6.chars().take(6).collect();
        core::array::from_fn(|idx| {
            if idx < lit_count {
                chars.get(idx).copied().unwrap_or('0').to_string()
            } else {
                DIM_BULLET_GLYPH.to_owned()
            }
        })
    }

    #[test]
    fn fingerprint_glyph_slots_match_reference_and_zero_alloc_on_ascii() {
        let accented = char::from_u32(0x00E9).unwrap_or('e');
        let greek = char::from_u32(0x03B1).unwrap_or('a');
        let utf8_input = format!("{accented}b{greek}d9f00");

        let inputs = [
            "bc8299",
            "ABCDEF",
            "0123456789",
            "a1",
            "",
            utf8_input.as_str(),
        ];

        for input in inputs {
            for bps in [0_u16, 1_666, 1_667, 3_334, 5_000, 6_667, 8_334, 10_000] {
                let lit = illuminated_fingerprint_chars(bps);
                let actual = fingerprint_glyph_slots(input, lit);
                let expected = reference_slots(input, lit);
                for (slot, exp) in actual.iter().zip(expected.iter()) {
                    assert_eq!(slot.as_ref(), exp.as_str());
                    if input.is_ascii() {
                        assert!(matches!(slot, Cow::Borrowed(_)));
                    }
                }
            }
        }
    }
}
