//! Route 1: **Review Desk** (`ui-v3/review-1440.png` parity + Fable 5.2 upgrades).
//!
//! Layout grammar:
//! - **Clean verdict:** Full-bleed dark `glacier-field` (`#211120` Light / `#381e31` Dark) →
//!   huge centered `"Ready to export."`, crisp subtitle, quiet mono provenance line, twin flat
//!   `6px`-radius CTAs seated astride the curved horizon crest (`action`/`on_action` — dark plum
//!   in Light, **crisp parchment `#f7f2eb` in Dark!**) → seamless stippled concentric monolith
//!   horizon artwork (`review-contour-field.png`) → quiet monochrome protocol provenance strip →
//!   **single centered seated `Unsigned export` focal card (`e1`)** flanked by delicate diagonal
//!   hairline connector rays + **The Latch** ring (NO ugly 6-hex text input box on Clean!).
//! - **Caution verdict:** Opaque `surface` band with `1pt` `saffron-ink`-stroked `saffron-mark`
//!   frame, 1–3 calm reasons, inline **Hold-to-Arm (`720ms` 6-char reveal)** (zero `WCAG` jargon!).
//! - **Hazard / Expired verdict:** Full-width top-level `2pt` `garnet-ink` **`HazardSlab`**
//!   replacing the panorama, diagonal `garnet-mark` strip, filled critical octagon, loss in
//!   currency before bps, single `"Open step in Score"` action.
//! - **Multi-Sig `CollectingSignatures`:** `●○` signer chips, shelf-life bar, copy `CoSignerBrief`,
//!   replace at same nonce.
//! - **Zero inline scenario pills!** (Switch scenarios via `View ▾`, `Ctrl+K`, `--scenario`, or env.)

use hpm_app_core::signing_journal::SigningIntentStatus;
use hpm_app_core::{SignGateState, VerdictKind, abbreviate_hex_id};
use hpm_desktop_theme::{DesktopTheme, GlacierSymbol, HOLD_TO_ARM_MS, radius};
use hpm_desktop_ui::{
    BadgeTone, DEFAULT_MANDATE_CAP_BPS, FirnIceProps, HazardAuthority, HazardSlabProps,
    TtlMeterProps, VerdictBandKind, VerdictBandProps, constellation_rays_canvas, firn_ice_bar,
    font_mono, font_sans, font_sans_medium, glacier_input_style, hazard_slab, latch_ring,
    map_status_tone, panoramic_clean_hero, protocol_provenance_strip, sign_gate_button,
    status_badge, status_glyph, to_iced, ttl_meter, verdict_band,
};
use iced::widget::{button, column, container, row, stack, text, text_input};
use iced::{Alignment, Background, Border, Element, Length, Padding};

use crate::store::{DesktopMessage, HpmDesktopApp};
use crate::views::{ghost_chip_button, hairline_kv_row, section_rule};

const FOCAL_CARD_WIDTH_PX: f32 = 384.0;

/// Render the Review Desk main canvas (full-bleed edge-to-edge editorial panorama).
#[must_use]
pub fn view<'a>(app: &'a HpmDesktopApp, theme: &DesktopTheme) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let rev = &app.snapshot.review;
    let sh = &app.snapshot.shell;
    let remaining_secs = app.review_remaining_secs();
    let ttl_fraction = f32::from(u16::try_from(remaining_secs.min(120)).unwrap_or(120)) / 120.0_f32;
    let short_plan = abbreviate_hex_id(&rev.plan_id);
    let gas_display = rev
        .friction
        .gas_cost
        .display
        .trim_start_matches(['-', '\u{2212}']);

    let ink_c = to_iced(p.ink);
    let ink2_c = to_iced(p.ink_2);
    let ink3_c = to_iced(p.ink_3);
    let surface = to_iced(p.surface);
    let well_c = to_iced(p.well);
    let rule_c = to_iced(p.line_hair);
    let bw = theme.materials.tokens.control_border_px;

    let mut page = column![].width(Length::Fill);

    match rev.verdict {
        VerdictKind::HazardSlab => {
            let reasons: Vec<String> = rev
                .hazards
                .iter()
                .filter(|h| h.blocks_approval)
                .map(|h| format!("{} — {}", h.title, h.detail))
                .collect();
            // Currency loss ALWAYS precedes bps (Fable 5.2). Never synthesize fake `exec(...)`
            // calldata or hardcode a source line number when the model does not supply one.
            let loss_display = format!("{}  ({})", rev.gap_amount.display, rev.gap_bps_display);
            let props = HazardSlabProps {
                authority: HazardAuthority::BlocksApproval,
                headline: "Blocked by hazard — Do not sign".to_owned(),
                summary: rev.verdict_detail.clone(),
                reasons,
                decoded_call: None,
                counterfactual_loss: loss_display,
                score_focus_line: None,
                action_label: Some("Inspect in Strategy Score".to_owned()),
                recovery_hint: rev
                    .sign_gate
                    .recovery_hint()
                    .unwrap_or("Resolve blocking hazard in Strategy Score and re-simulate.")
                    .to_owned(),
            };
            page = page.push(hazard_slab(
                &props,
                theme,
                Some(DesktopMessage::Navigate(hpm_app_core::Route::Score)),
            ));
        }
        VerdictKind::Expired => {
            let props = HazardSlabProps {
                authority: HazardAuthority::CertificateExpired,
                headline: "Expired — Do not sign".to_owned(),
                summary: rev.verdict_detail.clone(),
                reasons: Vec::new(),
                decoded_call: None,
                counterfactual_loss: "Unbounded drift (stale quote — re-simulate required)"
                    .to_owned(),
                score_focus_line: None,
                action_label: Some("Re-simulate".to_owned()),
                recovery_hint: rev
                    .sign_gate
                    .recovery_hint()
                    .unwrap_or("Run a fresh local evm2 simulation to re-seal.")
                    .to_owned(),
            };
            page = page.push(hazard_slab(
                &props,
                theme,
                Some(DesktopMessage::RequestSimulation),
            ));
        }
        VerdictKind::Clean => {
            let clean_subtitle = format!(
                "Net {} realizable after {gas_display} gas; {} exit spread (Solo unwind).",
                rev.ice_realizable.display, rev.gap_bps_display
            );
            let meta_line = format!(
                "Plan {short_plan}  ·  expires in {}  ·  Pinned {} {}",
                rev.ttl_clock_display, sh.block_pin.chain_label, sh.block_pin.block_display
            );
            let digest_hex6 = match &rev.sign_gate {
                SignGateState::Ready {
                    approval_digest_short,
                    ..
                } => Some(approval_digest_short.clone()),
                _ => None,
            };
            let props = VerdictBandProps {
                kind: VerdictBandKind::Clean,
                headline: "Ready to export.".to_owned(),
                subtitle: clean_subtitle,
                pin_summary: meta_line,
                caution_reasons: Vec::new(),
                net_exit_display: rev.ice_realizable.display.clone(),
                digest_hex6,
                seal_progress: 1.0,
                ttl_fraction,
            };
            // Size the concentric monolith horizon gracefully for both 1440x900 and 1280x800
            let horizon_h = if app.viewport_width_px >= 1_400.0 {
                352.0
            } else {
                296.0
            };
            let primary_msg = if app.arming_revealed || !sh.fixture_mode {
                Some(DesktopMessage::OpenHandoffSheet)
            } else {
                Some(DesktopMessage::TriggerHoldToArm)
            };
            let primary_label = if app.arming_revealed {
                format!("Armed ({HOLD_TO_ARM_MS}ms) · Export payload")
            } else {
                "Export unsigned payload".to_owned()
            };
            page = page.push(panoramic_clean_hero(
                &props,
                primary_label,
                primary_msg,
                "View certificate".to_owned(),
                DesktopMessage::OpenHandoffSheet,
                horizon_h,
                theme,
            ));

            // Quiet centered monochrome protocol provenance strip beneath dissolved horizon
            page = page.push(protocol_provenance_strip(theme));

            // Single centered seated `Unsigned export` focal card flanked by delicate diagonal rays
            let guard_label = if rev.guard_checks.is_empty() {
                "Solo unwind · guards —".to_owned()
            } else {
                let guard_count = rev.guard_checks.len();
                let passed_count = rev
                    .guard_checks
                    .iter()
                    .filter(|g| g.tone == hpm_app_core::StatusTone::Lagoon)
                    .count();
                format!("Solo unwind · {passed_count}/{guard_count} guards")
            };

            let emblem = container(status_glyph(GlacierSymbol::AlpinePeak, theme, 15.0))
                .width(Length::Fixed(28.0))
                .height(Length::Fixed(28.0))
                .align_x(Alignment::Center)
                .align_y(Alignment::Center)
                .style(move |_t| container::Style {
                    background: Some(Background::Color(well_c)),
                    border: Border {
                        radius: 6.0.into(),
                        ..Border::default()
                    },
                    ..container::Style::default()
                });

            let card_head = container(
                row![
                    emblem,
                    column![
                        text("Unsigned export")
                            .size(13.5)
                            .font(font_sans_medium())
                            .color(ink_c),
                        text(guard_label).size(11.0).font(font_sans()).color(ink2_c),
                    ]
                    .spacing(1)
                    .width(Length::Fill),
                    row![
                        latch_ring(1.0, ttl_fraction, false, false, false, theme, 15.0),
                        text("Certified")
                            .size(11.8)
                            .font(font_sans_medium())
                            .color(ink_c),
                    ]
                    .spacing(5)
                    .align_y(Alignment::Center),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([13, 16]);

            let mut card_body = column![
                text(format!(
                    "Plan {short_plan}  ·  {} {}",
                    sh.block_pin.chain_label, sh.block_pin.block_display
                ))
                .size(11.2)
                .font(font_mono())
                .color(ink3_c),
                column![
                    text("Realizable Exit")
                        .size(11.5)
                        .font(font_sans())
                        .color(ink2_c),
                    text(rev.ice_realizable.display.clone())
                        .size(24.0)
                        .font(font_sans_medium())
                        .color(ink_c),
                ]
                .spacing(2),
                row![
                    text("Exit spread")
                        .size(11.8)
                        .font(font_sans())
                        .color(ink2_c)
                        .width(Length::Fill),
                    text(format!(
                        "{}  ({})",
                        rev.gap_amount.display, rev.gap_bps_display
                    ))
                    .size(11.8)
                    .font(font_mono())
                    .color(ink_c),
                ]
                .align_y(Alignment::Center),
                ttl_meter(&TtlMeterProps::new(remaining_secs, 120), theme),
            ]
            .spacing(10);

            // Clean verdict NEVER shows a 6-hex text input by default; only revealed after Hold-to-Arm!
            if app.arming_revealed {
                card_body = card_body.push(build_hold_to_arm_panel(app, theme));
            } else {
                card_body = card_body.push(
                    row![
                        text(if sh.fixture_mode {
                            "Demo preview · zero custody"
                        } else {
                            "Hold 720ms or view QR handoff"
                        })
                        .size(11.0)
                        .font(font_sans())
                        .color(ink3_c)
                        .width(Length::Fill),
                        ghost_chip_button(
                            "Re-simulate",
                            false,
                            DesktopMessage::RequestSimulation,
                            theme,
                        ),
                        ghost_chip_button(
                            "Handoff QR",
                            false,
                            DesktopMessage::OpenHandoffSheet,
                            theme,
                        ),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                );
            }

            let focal_card = container(
                column![
                    card_head,
                    section_rule(theme),
                    container(card_body).padding([14, 16]),
                ]
                .width(Length::Fill),
            )
            .width(Length::Fixed(FOCAL_CARD_WIDTH_PX))
            .style(move |_t| container::Style {
                background: Some(Background::Color(surface)),
                border: Border {
                    color: rule_c,
                    width: bw,
                    radius: 10.0.into(),
                },
                ..container::Style::default()
            });

            let rays = constellation_rays_canvas(
                format!(
                    "Pinned {} {}",
                    sh.block_pin.chain_label, sh.block_pin.block_display
                ),
                format!("Gas & L1 · {gas_display}"),
                FOCAL_CARD_WIDTH_PX,
                theme,
            );
            // Focal card MUST be the base child of `stack!` so the stack adopts its full intrinsic
            // height (never clipping the TTL meter or action row!). `rays` paints strictly outside
            // `[left_card_x - 16, right_card_x + 16]` across `Length::Fill`.
            let seated_stage = stack![
                container(focal_card)
                    .width(Length::Fill)
                    .align_x(Alignment::Center)
                    .padding(Padding {
                        top: 6.0,
                        right: 24.0,
                        bottom: 12.0,
                        left: 24.0,
                    }),
                rays,
            ]
            .width(Length::Fill);

            page = page.push(container(seated_stage).padding(Padding {
                top: 14.0,
                right: 0.0,
                bottom: 24.0,
                left: 0.0,
            }));
        }
        _ => {
            let kind = match rev.verdict {
                VerdictKind::Caution | VerdictKind::Stale => VerdictBandKind::Caution,
                _ => VerdictBandKind::Pending,
            };
            let mut caution_reasons: Vec<String> = rev
                .hazards
                .iter()
                .map(|h| format!("{} — {}", h.title, h.detail))
                .collect();
            if let Some(hint) = rev.sign_gate.recovery_hint() {
                caution_reasons.push(hint.to_owned());
            }
            let props = VerdictBandProps {
                kind,
                headline: rev.verdict_headline.clone(),
                subtitle: rev.verdict_detail.clone(),
                pin_summary: format!(
                    "Plan {short_plan} · {} {} · {}",
                    sh.block_pin.chain_label,
                    sh.block_pin.block_display,
                    sh.block_pin.block_hash_short
                ),
                caution_reasons,
                net_exit_display: rev.ice_realizable.display.clone(),
                digest_hex6: match &rev.sign_gate {
                    SignGateState::Ready {
                        approval_digest_short,
                        ..
                    } => Some(approval_digest_short.clone()),
                    _ => None,
                },
                seal_progress: 1.0,
                ttl_fraction,
            };
            page = page.push(verdict_band(&props, theme));

            // Inline Hold-to-Arm (720ms 6-char reveal) card on Caution/Stale
            let caution_rail = container(
                column![
                    row![
                        column![
                            text(rev.plan_title.clone())
                                .size(theme.type_scale.title_px)
                                .font(font_sans_medium())
                                .color(ink_c),
                            text(format!("Plan {short_plan} · Zero custody"))
                                .size(theme.type_scale.axis_tick_px)
                                .font(font_mono())
                                .color(ink3_c),
                        ]
                        .spacing(2)
                        .width(Length::Fill),
                        ghost_chip_button(
                            "Re-simulate (evm2)",
                            false,
                            DesktopMessage::RequestSimulation,
                            theme,
                        ),
                        ghost_chip_button(
                            "Handoff QR",
                            false,
                            DesktopMessage::OpenHandoffSheet,
                            theme,
                        ),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                    ttl_meter(&TtlMeterProps::new(remaining_secs, 120), theme),
                    build_hold_to_arm_panel(app, theme),
                    sign_gate_button(
                        &rev.sign_gate,
                        "Export unsigned payload",
                        sh.fixture_mode,
                        app.glow_arbitrator(),
                        theme,
                        DesktopMessage::OpenHandoffSheet,
                    ),
                ]
                .spacing(12),
            )
            .max_width(1_060.0)
            .width(Length::Fill)
            .padding([18, 22])
            .style(move |_t| container::Style {
                background: Some(Background::Color(surface)),
                border: Border {
                    color: rule_c,
                    width: bw,
                    radius: radius::CARD.into(),
                },
                ..container::Style::default()
            });
            page = page.push(
                container(caution_rail)
                    .width(Length::Fill)
                    .align_x(Alignment::Center)
                    .padding([20, 40]),
            );
        }
    }

    // Open editorial below-the-fold sections (constrained cleanly to 1060px reading measure)
    let mut below = column![].spacing(18).max_width(1_060.0).width(Length::Fill);

    // Multi-Sig `CollectingSignatures` state card (shown when collecting k-of-n signatures)
    if let Some(multisig_el) = build_multisig_collecting_band(app, theme) {
        below = below.push(multisig_el);
    }

    // Shared Firn & Ice Comparator + Log Exit-Gap Ruler (`1bp | 10bp | 1% | 10% | 100%`)
    let firn_ice = firn_ice_bar(
        &FirnIceProps {
            title: "Solo Valuation · Firn vs Ice".to_owned(),
            firn_mark_display: rev.firn_mark.display.clone(),
            ice_realizable_display: rev.ice_realizable.display.clone(),
            gap_delta_display: rev.gap_amount.display.clone(),
            gap_bps: rev.gap_bps,
            mandate_cap_bps: DEFAULT_MANDATE_CAP_BPS,
            exit_available: !rev.ice_realizable.display.contains("Unpriced"),
            unavailable_reason: None,
        },
        theme,
    );
    below = below.push(firn_ice);

    // Proceeds & Friction Bridge (`e0` open hairline rows)
    let mut bridge = column![
        container(
            text("Proceeds & Friction Bridge")
                .size(theme.type_scale.title_px)
                .font(font_sans_medium())
                .color(ink_c),
        )
        .padding([10, 0]),
        section_rule(theme),
        hairline_kv_row(
            "Gross accounting mark (Firn)",
            rev.firn_mark.display.clone(),
            true,
            theme,
        ),
        hairline_kv_row(
            "Execution + L1 DA gas",
            rev.friction.gas_cost.display.clone(),
            true,
            theme,
        ),
        hairline_kv_row(
            "Protocol exit fees",
            rev.friction.protocol_exit_fees.display.clone(),
            true,
            theme,
        ),
        hairline_kv_row(
            "AMM / route slippage",
            rev.friction.slippage.display.clone(),
            true,
            theme,
        ),
        hairline_kv_row(
            "Unexplained value leak",
            rev.friction.unexplained_leak.display.clone(),
            true,
            theme,
        ),
        hairline_kv_row(
            "Solo realizable exit (Ice)",
            rev.ice_realizable.display.clone(),
            true,
            theme,
        ),
    ]
    .width(Length::Fill);

    if let Some(joint) = &rev.joint_realizable {
        bridge = bridge.push(hairline_kv_row(
            "Joint realizable exit",
            joint.display.clone(),
            true,
            theme,
        ));
    }
    below = below.push(bridge);

    // HpmPostConditionGuardV2 verification receipts (`e0` hairline rows)
    let mut guards = column![
        container(
            text("GuardV2 Pre/Post-Condition Checks")
                .size(theme.type_scale.title_px)
                .font(font_sans_medium())
                .color(ink_c),
        )
        .padding([10, 0]),
        section_rule(theme),
    ]
    .spacing(6)
    .width(Length::Fill);

    for g in &rev.guard_checks {
        guards = guards.push(
            column![
                row![
                    status_badge(
                        HpmDesktopApp::symbol_for_tone(g.tone),
                        g.status.clone(),
                        map_status_tone(g.tone),
                        theme,
                    ),
                    column![
                        text(g.label.clone())
                            .size(theme.type_scale.body_px)
                            .font(font_sans_medium())
                            .color(ink_c),
                        text(format!(
                            "{} · {} codehash pins · {} min-out · {} HF checks",
                            g.guard_address,
                            g.codehash_pin_count,
                            g.min_output_check_count,
                            g.health_check_count
                        ))
                        .size(theme.type_scale.axis_tick_px)
                        .font(font_mono())
                        .color(ink3_c),
                    ]
                    .spacing(2)
                    .width(Length::Fill),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
                section_rule(theme),
            ]
            .spacing(8),
        );
    }
    below = below.push(guards);

    page = page.push(
        container(below)
            .width(Length::Fill)
            .align_x(Alignment::Center)
            .padding(Padding {
                top: 8.0,
                right: 40.0,
                bottom: 40.0,
                left: 40.0,
            }),
    );

    page.into()
}

/// Inline **Hold-to-Arm (`720ms` 6-char reveal)** confirmation panel (shown on Caution verdicts
/// or when operator explicitly arms a Clean export — zero `WCAG` jargon in copy!).
fn build_hold_to_arm_panel<'a>(
    app: &'a HpmDesktopApp,
    theme: &DesktopTheme,
) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let expected_tail = match &app.snapshot.review.sign_gate {
        SignGateState::Ready {
            approval_digest_short,
            ..
        } => Some(approval_digest_short.as_str()),
        _ => None,
    };
    let digest_matched =
        expected_tail.is_some_and(|exp| app.digest_confirm_input.eq_ignore_ascii_case(exp));
    let tail_hint = expected_tail.unwrap_or("------");

    let status_label = if digest_matched {
        "Matched"
    } else if app.digest_confirm_input.is_empty() {
        "Paste or type"
    } else if expected_tail
        .is_some_and(|t| t.starts_with(&app.digest_confirm_input.to_ascii_lowercase()))
    {
        "Matching…"
    } else {
        "Mismatch"
    };

    column![
        row![
            text(format!(
                "Hold-to-Arm ({HOLD_TO_ARM_MS}ms) · plan tail …{tail_hint}"
            ))
            .size(11.5)
            .font(font_sans_medium())
            .color(to_iced(p.ink_2))
            .width(Length::Fill),
            if app.arming_revealed {
                ghost_chip_button("Hide", false, DesktopMessage::CancelHoldToArm, theme)
            } else {
                container(text("")).width(Length::Fixed(0.0)).into()
            },
        ]
        .align_y(Alignment::Center),
        row![
            text_input(
                "Enter or paste 6-character plan tail…",
                &app.digest_confirm_input,
            )
            .on_input(DesktopMessage::UpdateDigestInput)
            .padding([7, 10])
            .size(12.0)
            .font(font_mono())
            .style(glacier_input_style(theme))
            .width(Length::Fill),
            status_badge(
                if digest_matched {
                    GlacierSymbol::Succeeded
                } else {
                    GlacierSymbol::AwaitingApproval
                },
                status_label,
                if digest_matched {
                    BadgeTone::Lagoon
                } else {
                    BadgeTone::Neutral
                },
                theme,
            ),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    ]
    .spacing(6)
    .width(Length::Fill)
    .into()
}

/// Multi-Sig `CollectingSignatures` coordination band (`●○` signer chips, shelf-life bar,
/// copy `CoSignerBrief`, replace at same nonce).
fn build_multisig_collecting_band<'a>(
    app: &'a HpmDesktopApp,
    theme: &DesktopTheme,
) -> Option<Element<'a, DesktopMessage>> {
    let ho = &app.snapshot.signing_handoff;
    let (signed_count, threshold, shelf_life_ms) = match &ho.status {
        Some(SigningIntentStatus::CollectingSignatures {
            signed_count,
            threshold,
            shelf_life_unix_ms,
        }) => (*signed_count, *threshold, Some(*shelf_life_unix_ms)),
        Some(
            SigningIntentStatus::SignatureObserved {
                signed_count,
                threshold,
            }
            | SigningIntentStatus::ThresholdMet {
                signed_count,
                threshold,
            },
        ) => (*signed_count, *threshold, None),
        _ => {
            if let Some(brief) = &ho.co_signer_brief {
                let sc = u8::try_from(ho.signer_chips.len().min(255)).unwrap_or(1);
                (sc, sc.max(2), Some(brief.shelf_life_unix_ms))
            } else {
                return None;
            }
        }
    };

    let p = &theme.palette;
    let ink_c = to_iced(p.ink);
    let ink2_c = to_iced(p.ink_2);
    let sig_ink = to_iced(p.signal_ink);
    let sig_wash = to_iced(p.signal_wash);
    let surface = to_iced(p.surface);
    let well = to_iced(p.well);
    let rule = to_iced(p.line_hair);

    let now_ms = app.snapshot.shell.now_unix_ms;
    let shelf_rem_secs = shelf_life_ms.map_or(3_600, |dl| dl.saturating_sub(now_ms) / 1_000);
    let shelf_frac = u16::try_from((shelf_rem_secs.min(14_400) * 1_000) / 14_400)
        .unwrap_or(500)
        .clamp(1, 1_000);
    let shelf_rem_part = 1_000_u16.saturating_sub(shelf_frac);

    let mut chips_row = row![].spacing(8).align_y(Alignment::Center);
    for idx in 0..threshold {
        let chip_opt = ho.signer_chips.get(usize::from(idx));
        let signed = idx < signed_count;
        let label = chip_opt.map_or_else(
            || {
                if signed {
                    format!("● Signer {}", idx + 1)
                } else {
                    format!("○ Awaiting signer {}", idx + 1)
                }
            },
            |c| format!("● {} ({})", c.label, c.signer_short),
        );
        let c_bg = if signed { to_iced(p.lagoon_wash) } else { well };
        let c_fg = if signed {
            to_iced(p.lagoon_ink)
        } else {
            ink2_c
        };
        chips_row = chips_row.push(
            container(text(label).size(11.5).font(font_mono()).color(c_fg))
                .padding([4, 9])
                .style(move |_t| container::Style {
                    background: Some(Background::Color(c_bg)),
                    border: Border {
                        color: if signed { c_fg } else { rule },
                        width: 1.0,
                        radius: 4.0.into(),
                    },
                    ..container::Style::default()
                }),
        );
    }

    let shelf_bar: Element<'a, DesktopMessage> = if shelf_rem_part == 0 {
        container(text(""))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(move |_t| container::Style {
                background: Some(Background::Color(sig_ink)),
                ..container::Style::default()
            })
            .into()
    } else {
        row![
            container(text(""))
                .width(Length::FillPortion(shelf_frac))
                .height(Length::Fill)
                .style(move |_t| container::Style {
                    background: Some(Background::Color(sig_ink)),
                    ..container::Style::default()
                }),
            container(text(""))
                .width(Length::FillPortion(shelf_rem_part))
                .height(Length::Fill),
        ]
        .height(Length::Fill)
        .into()
    };

    let nonce_label = ho.co_signer_brief.as_ref().map_or_else(
        || "Safe nonce —".to_owned(),
        |b| format!("Safe nonce #{}", b.fixed_nonce),
    );
    let summary = ho.co_signer_brief.as_ref().map_or_else(
        || "Safe multi-sig awaiting remaining co-signers.".to_owned(),
        |b| b.plain_summary.clone(),
    );

    Some(
        container(
            column![
                row![
                    status_badge(
                        GlacierSymbol::AwaitingApproval,
                        format!("Collecting signatures · {signed_count} of {threshold}"),
                        BadgeTone::Signal,
                        theme,
                    ),
                    container(text("")).width(Length::Fill),
                    text(format!(
                        "{nonce_label} · shelf life {}m",
                        shelf_rem_secs / 60
                    ))
                    .size(11.5)
                    .font(font_mono())
                    .color(ink2_c),
                ]
                .align_y(Alignment::Center),
                text(summary).size(13.0).font(font_sans()).color(ink_c),
                chips_row,
                container(shelf_bar)
                    .width(Length::Fill)
                    .height(Length::Fixed(6.0))
                    .style(move |_t| container::Style {
                        background: Some(Background::Color(sig_wash)),
                        border: Border {
                            color: rule,
                            width: 1.0,
                            radius: 3.0.into(),
                        },
                        ..container::Style::default()
                    }),
                row![
                    ghost_chip_button(
                        if app.co_signer_copied {
                            "Co-signer brief copied"
                        } else {
                            "Copy CoSignerBrief"
                        },
                        app.co_signer_copied,
                        DesktopMessage::CopyCoSignerBrief,
                        theme,
                    ),
                    if let Some(nonce) = ho.co_signer_brief.as_ref().map(|b| b.fixed_nonce) {
                        ghost_chip_button(
                            format!("Replace at nonce #{nonce}"),
                            false,
                            DesktopMessage::ReplaceMultisigAtNonce(nonce),
                            theme,
                        )
                    } else {
                        container(text("")).into()
                    },
                    container(text("")).width(Length::Fill),
                    button(
                        text("View Safe details")
                            .size(12.0)
                            .font(font_sans_medium())
                            .color(sig_ink),
                    )
                    .on_press(DesktopMessage::OpenHandoffSheet)
                    .padding([4, 8])
                    .style(move |_t, _s| button::Style {
                        background: None,
                        text_color: sig_ink,
                        border: Border::default(),
                        ..button::Style::default()
                    }),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ]
            .spacing(10),
        )
        .width(Length::Fill)
        .padding([14, 18])
        .style(move |_t| container::Style {
            background: Some(Background::Color(surface)),
            border: Border {
                color: sig_ink,
                width: 1.0,
                radius: 8.0.into(),
            },
            ..container::Style::default()
        })
        .into(),
    )
}
