//! Route 8: **Cross-Chain Bridge Saga Tracker** (`NAT-006`, `SPEC-07`, `SPEC-17 §2.4`).
//!
//! Displays:
//! - In-transit & awaiting Wave-1 balances (`in_transit_usdc_display`, `awaiting_wave1_usdc_display`)
//! - `PearlChain` progress timeline (`Wave 0 -> Transit -> Finality -> Wave 1 Gate -> Settled`)
//! - Long-horizon `<7h30m` `LiveActivityHorizon` parking classification (`classify_live_activity_horizon`)
//! - OP Stack 3-step withdrawal phase badge (`Initiate -> Prove -> Finalize`) when present
//! - RPC-only `ArrivalVerifier` depth (`k/N`), destination reorg rollback, and mandatory Wave-1 gate.

use hpm_app_core::{
    AmountFormatSpec, BridgeSagaRecord, BridgeSagaState, LiveActivityHorizon,
    OP_STACK_CHALLENGE_WINDOW_SECS, OpStackWithdrawalPhase, OperatingMode, Route, SignDisplay,
    TruncateMode, abbreviate_hex_id, classify_live_activity_horizon, format_amount_i128,
    format_grouped_u128,
};
use hpm_desktop_theme::{DesktopTheme, GlacierSymbol, radius};
use hpm_desktop_ui::{
    BadgeTone, PearlStage, font_mono, font_sans, font_sans_medium, pearl_chain_canvas,
    status_badge, to_iced,
};
use iced::widget::{column, container, row, text};
use iced::{Alignment, Background, Border, Element, Length};

use crate::store::{DesktopMessage, HpmDesktopApp};
use crate::views::{
    dark_sub_bar, ghost_chip_button, ghost_chip_button_opt, hairline_kv_row, operate_hero_band,
    page_body, primary_action_button,
};

/// Render the Cross-Chain Saga tracker route.
#[must_use]
pub fn view<'a>(app: &'a HpmDesktopApp, theme: &DesktopTheme) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let sg = &app.snapshot.saga;
    let now_ms = app.snapshot.shell.now_unix_ms;
    let locale = app.snapshot.shell.locale;
    let fg_field = to_iced(p.on_glacier_field);
    let ink_c = to_iced(p.ink);
    let ink2_c = to_iced(p.ink_2);
    let ink3_c = to_iced(p.ink_3);
    let surface = to_iced(p.surface);
    let rule = to_iced(p.line_hair);
    let bw = theme.materials.tokens.control_border_px;

    let sub_bar = dark_sub_bar(
        &[
            (
                "Sentinel Shield",
                false,
                DesktopMessage::Navigate(Route::Sentinel),
            ),
            ("Bridge Sagas", true, DesktopMessage::Navigate(Route::Sagas)),
        ],
        theme,
    );

    let in_transit = if sg.in_transit_usdc_display.is_empty() {
        "0.00 USDC".to_owned()
    } else {
        sg.in_transit_usdc_display.clone()
    };
    let awaiting_w1 = if sg.awaiting_wave1_usdc_display.is_empty() {
        "0.00 USDC".to_owned()
    } else {
        sg.awaiting_wave1_usdc_display.clone()
    };

    let trailing = row![
        column![
            text("In transit (bridging)")
                .size(11.0)
                .font(font_sans())
                .color(fg_field.scale_alpha(0.74)),
            text(in_transit)
                .size(22.0)
                .font(font_mono())
                .color(to_iced(p.signal_core)),
        ]
        .spacing(2),
        column![
            text("Awaiting Wave 1")
                .size(11.0)
                .font(font_sans())
                .color(fg_field.scale_alpha(0.74)),
            text(awaiting_w1)
                .size(16.0)
                .font(font_mono())
                .color(fg_field),
        ]
        .spacing(2),
    ]
    .spacing(22)
    .align_y(Alignment::End);

    let header = operate_hero_band(
        "Cross-Chain Sagas",
        format!(
            "{} active · {} awaiting Wave-1 re-simulation & approval · local RPC verification",
            sg.active_count, sg.awaiting_wave1_count
        ),
        Some(trailing.into()),
        theme,
    );

    let mut cards = column![].spacing(16);
    if sg.sagas.is_empty() {
        cards = cards.push(
            container(
                row![
                    status_badge(
                        GlacierSymbol::FinalSealed,
                        "All settled",
                        BadgeTone::Lagoon,
                        theme,
                    ),
                    text("No active cross-chain transfers or withdrawals.")
                        .size(14.5)
                        .font(font_sans_medium())
                        .color(ink_c),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([20, 24])
            .style(move |_t| container::Style {
                background: Some(Background::Color(surface)),
                border: Border {
                    color: rule,
                    width: bw,
                    radius: radius::CARD.into(),
                },
                ..container::Style::default()
            }),
        );
    }
    for saga in &sg.sagas {
        let phase = saga.state.phase_index();
        let reorged =
            saga.reorg_rollback_count > 0 && matches!(saga.state, BridgeSagaState::SourceConfirmed);
        let stage_state = |idx: u8| -> u8 {
            if saga.state == BridgeSagaState::Completed || idx < phase {
                2
            } else if idx == phase {
                if reorged && idx == 1 { 3 } else { 1 }
            } else {
                0
            }
        };
        let stages = vec![
            PearlStage {
                label: "Wave 0".to_owned(),
                state: stage_state(0),
                is_diamond: false,
            },
            PearlStage {
                label: "Transit".to_owned(),
                state: stage_state(1),
                is_diamond: true,
            },
            PearlStage {
                label: "Finality".to_owned(),
                state: stage_state(2),
                is_diamond: false,
            },
            PearlStage {
                label: "Wave 1 Gate".to_owned(),
                state: stage_state(3),
                is_diamond: false,
            },
            PearlStage {
                label: "Settled".to_owned(),
                state: stage_state(4),
                is_diamond: false,
            },
        ];

        let (sym, tone) = match saga.state {
            BridgeSagaState::Completed => (GlacierSymbol::FinalSealed, BadgeTone::Lagoon),
            BridgeSagaState::Wave1ResimRequired => (GlacierSymbol::Caution, BadgeTone::Saffron),
            BridgeSagaState::DestObservedUnfinalized | BridgeSagaState::SourceConfirmed => {
                if reorged {
                    (GlacierSymbol::Caution, BadgeTone::Saffron)
                } else {
                    (GlacierSymbol::BridgeAttested, BadgeTone::Signal)
                }
            }
            BridgeSagaState::RecoverableCustodyHold => {
                (GlacierSymbol::AwaitingApproval, BadgeTone::Saffron)
            }
            _ => (GlacierSymbol::BridgePending, BadgeTone::Neutral),
        };

        let horizon_start_ms = if saga.started_at_unix_ms > 0 {
            saga.started_at_unix_ms
        } else {
            saga.updated_at_unix_ms
        };
        let horizon_label = format_horizon_label(&classify_live_activity_horizon(
            horizon_start_ms,
            now_ms,
            saga.eta_p95_secs,
        ));

        let mut badges = row![
            status_badge(
                GlacierSymbol::Queued,
                horizon_label,
                BadgeTone::Neutral,
                theme
            ),
            status_badge(sym, saga.state.label(), tone, theme),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        if let Some(op) = saga.op_stack_phase {
            let is_completed = saga.state == BridgeSagaState::Completed;
            let (op_sym, op_lbl, op_tone) = match op {
                OpStackWithdrawalPhase::Initiate => (
                    GlacierSymbol::AtomicBundle,
                    "OP 1/3 Initiate",
                    BadgeTone::Signal,
                ),
                OpStackWithdrawalPhase::Prove => (
                    GlacierSymbol::AtomicBundle,
                    "OP 2/3 Prove",
                    BadgeTone::Signal,
                ),
                OpStackWithdrawalPhase::Finalize => {
                    if is_completed {
                        (
                            GlacierSymbol::FinalSealed,
                            "OP 3/3 Finalized",
                            BadgeTone::Lagoon,
                        )
                    } else {
                        (
                            GlacierSymbol::Live,
                            "OP 3/3 Ready to finalize",
                            BadgeTone::Signal,
                        )
                    }
                }
                OpStackWithdrawalPhase::ProofInvalidated => (
                    GlacierSymbol::Critical,
                    "Proof invalidated",
                    BadgeTone::Critical,
                ),
            };
            badges = badges.push(status_badge(op_sym, op_lbl, op_tone, theme));
        }

        let is_demo = app.snapshot.shell.operating_mode == OperatingMode::DemoLocked;
        let is_selected = sg.selected_saga_id.as_deref() == Some(saga.saga_id.as_str());
        let elig = saga.wave1_approval_eligibility(now_ms);
        let mut controls = row![].spacing(8).align_y(Alignment::Center);
        match saga.state {
            BridgeSagaState::Wave0Pending if is_demo => {
                controls = controls.push(ghost_chip_button(
                    "Demo: Confirm source",
                    false,
                    DesktopMessage::SagaConfirmSource(saga.saga_id.clone()),
                    theme,
                ));
            }
            BridgeSagaState::SourceConfirmed if is_demo && saga.op_stack_phase.is_none() => {
                controls = controls.push(ghost_chip_button(
                    "Demo: Observe destination fill",
                    false,
                    DesktopMessage::SagaObserveFill(saga.saga_id.clone()),
                    theme,
                ));
            }
            BridgeSagaState::DestObservedUnfinalized if is_demo => {
                controls = controls
                    .push(ghost_chip_button(
                        "Demo: Finalize confirmations",
                        true,
                        DesktopMessage::SagaFinalizeDest(saga.saga_id.clone()),
                        theme,
                    ))
                    .push(ghost_chip_button(
                        if app.saga_show_reorg_drill {
                            "Hide test drill"
                        } else {
                            "Show test drill"
                        },
                        app.saga_show_reorg_drill,
                        DesktopMessage::ToggleSagaReorgDrill,
                        theme,
                    ));
                if app.saga_show_reorg_drill {
                    controls = controls.push(ghost_chip_button(
                        "Simulate reorg rollback",
                        false,
                        DesktopMessage::SagaSimulateReorg(saga.saga_id.clone()),
                        theme,
                    ));
                }
            }
            BridgeSagaState::SettledReserved | BridgeSagaState::Wave1ResimRequired => {
                controls = controls.push(ghost_chip_button_opt(
                    "Re-simulate Wave 1",
                    !elig.eligible,
                    elig.can_request_resim
                        .then_some(DesktopMessage::ResimulateSagaWave1(saga.saga_id.clone())),
                    theme,
                ));
                if elig.eligible {
                    controls = controls.push(primary_action_button(
                        "Review Wave 1",
                        DesktopMessage::PrepareSagaWave1Review(saga.saga_id.clone()),
                        theme,
                    ));
                    if is_demo {
                        controls = controls.push(ghost_chip_button(
                            "Demo: Mark Wave 1 approved",
                            false,
                            DesktopMessage::SagaApproveWave1(saga.saga_id.clone()),
                            theme,
                        ));
                    }
                } else {
                    controls = controls.push(ghost_chip_button_opt(
                        "Review Wave 1 (re-sim required)",
                        false,
                        None,
                        theme,
                    ));
                }
            }
            _ => {}
        }
        controls = controls
            .push(container(text("")).width(Length::Fill))
            .push(ghost_chip_button(
                if is_selected { "Selected" } else { "Inspect" },
                is_selected,
                DesktopMessage::SelectSaga(Some(saga.saga_id.clone())),
                theme,
            ));

        let delivered_str = saga.actual_delivered_amount_raw.map_or_else(
            || "Awaiting arrival".to_owned(),
            |v| {
                let signed = i128::try_from(v).unwrap_or(i128::MAX);
                format_amount_i128(
                    signed,
                    AmountFormatSpec {
                        raw_decimals: saga.asset_decimals,
                        display_decimals: 2,
                        locale,
                        sign: SignDisplay::Standard,
                        privacy: app.snapshot.shell.privacy,
                        rounding: TruncateMode::TowardZero,
                        unit: &saga.asset_symbol,
                    },
                )
                .display
            },
        );

        let short_tx = abbreviate_hex_id(&saga.src_tx_hash);
        let short_saga_ref = if saga.saga_id_short.trim().is_empty() {
            abbreviate_hex_id(&saga.saga_id)
        } else {
            format!("#{}", saga.saga_id_short.trim())
        };
        let status_note_txt = if saga.status_note.trim().is_empty() {
            saga.state.label().to_owned()
        } else {
            saga.status_note.clone()
        };

        let mut card_col = column![
            row![
                column![
                    text(format!(
                        "{} · {} \u{2192} {} · {}",
                        saga.bridge_protocol,
                        saga.src_chain_label,
                        saga.dst_chain_label,
                        saga.asset_symbol
                    ))
                    .size(theme.type_scale.title_px)
                    .font(font_sans_medium())
                    .color(ink_c),
                    text(format!("Saga {short_saga_ref} · tx {short_tx}"))
                        .size(11.2)
                        .font(font_mono())
                        .color(ink3_c),
                ]
                .spacing(2)
                .width(Length::Fill),
                badges,
            ]
            .spacing(12)
            .align_y(Alignment::Center),
            pearl_chain_canvas(&stages, theme),
        ]
        .spacing(8);

        if let Some(op_phase) = saga.op_stack_phase {
            card_col = card_col.push(op_stack_withdrawal_tracker(
                saga, op_phase, now_ms, is_demo, theme,
            ));
        }

        if let Some(reason) = elig.block_reason.as_deref()
            && matches!(
                saga.state,
                BridgeSagaState::SettledReserved | BridgeSagaState::Wave1ResimRequired
            )
        {
            card_col = card_col.push(
                text(format!("Wave-1 gate: {reason}"))
                    .size(11.6)
                    .font(font_sans_medium())
                    .color(to_iced(p.saffron_ink)),
            );
        }

        card_col = card_col
            .push(
                text(status_note_txt)
                    .size(theme.type_scale.body_px)
                    .font(font_sans())
                    .color(if reorged {
                        to_iced(p.saffron_ink)
                    } else {
                        ink2_c
                    }),
            )
            .push(hairline_kv_row(
                "Finality depth",
                format!(
                    "{} / {} confirmations (reorg rollbacks: {})",
                    format_grouped_u128(u128::from(saga.current_confirmations), locale),
                    format_grouped_u128(u128::from(saga.target_confirmations), locale),
                    format_grouped_u128(u128::from(saga.reorg_rollback_count), locale),
                ),
                true,
                theme,
            ))
            .push(hairline_kv_row(
                "ETA bounds (p50 / p95)",
                format!(
                    "{} / {}",
                    format_duration_human(saga.eta_p50_secs),
                    format_duration_human(saga.eta_p95_secs),
                ),
                true,
                theme,
            ))
            .push(hairline_kv_row(
                "Actual delivered amount",
                delivered_str,
                true,
                theme,
            ))
            .push(controls);

        let card_border = if is_selected {
            to_iced(p.signal_ink)
        } else {
            rule
        };
        let card = container(card_col)
            .width(Length::Fill)
            .padding([16, 20])
            .style(move |_t| container::Style {
                background: Some(Background::Color(surface)),
                border: Border {
                    color: card_border,
                    width: if is_selected { 1.5 } else { bw },
                    radius: radius::CARD.into(),
                },
                ..container::Style::default()
            });

        cards = cards.push(card);
    }

    column![
        sub_bar,
        header,
        page_body(
            container(cards.max_width(1_240.0).width(Length::Fill))
                .width(Length::Fill)
                .align_x(Alignment::Center)
                .into(),
        ),
    ]
    .width(Length::Fill)
    .into()
}

const fn format_horizon_label(horizon: &LiveActivityHorizon) -> &'static str {
    match horizon {
        LiveActivityHorizon::ActiveIsland => "Live tracking (auto-parks after 7h 30m)",
        LiveActivityHorizon::ParkBeforeCutoff { .. } => "Auto-parked at 7h 30m (widget tracking)",
        LiveActivityHorizon::MultiDayWidget { .. } => "Multi-day tracking (widget reminder)",
    }
}

fn format_duration_human(secs: u64) -> String {
    if secs < 120 {
        format!("{secs}s")
    } else if secs < 7_200 {
        let mins = secs / 60;
        let rem = secs % 60;
        if rem == 0 {
            format!("{mins}m")
        } else {
            format!("{mins}m {rem}s")
        }
    } else if secs < 172_800 {
        let hours = secs / 3_600;
        let mins = (secs % 3_600) / 60;
        if mins == 0 {
            format!("{hours}h")
        } else {
            format!("{hours}h {mins}m")
        }
    } else {
        let days = secs / 86_400;
        let hours = (secs % 86_400) / 3_600;
        if hours == 0 {
            format!("{days}d")
        } else {
            format!("{days}d {hours}h")
        }
    }
}

fn op_stack_withdrawal_tracker<'a>(
    saga: &BridgeSagaRecord,
    phase: OpStackWithdrawalPhase,
    now_ms: u64,
    is_demo: bool,
    theme: &DesktopTheme,
) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let is_invalidated = matches!(phase, OpStackWithdrawalPhase::ProofInvalidated);
    let is_completed = saga.state == BridgeSagaState::Completed;
    let bg = if is_invalidated {
        to_iced(p.garnet_wash)
    } else {
        to_iced(p.well)
    };
    let border_c = if is_invalidated {
        to_iced(p.garnet_ink)
    } else {
        to_iced(p.line_hair)
    };
    let arrow_c = to_iced(p.ink_3);

    let challenge_window_ms = OP_STACK_CHALLENGE_WINDOW_SECS.saturating_mul(1_000);
    let challenge_remaining_secs = saga.op_stack_proven_at_unix_ms.map(|proven_ms| {
        let elapsed_ms = now_ms.saturating_sub(proven_ms);
        challenge_window_ms.saturating_sub(elapsed_ms) / 1_000
    });
    let challenge_elapsed = challenge_remaining_secs.is_some_and(|rem| rem == 0);

    let (s1_sym, s1_tone) = match phase {
        OpStackWithdrawalPhase::Initiate => (GlacierSymbol::Live, BadgeTone::Signal),
        OpStackWithdrawalPhase::Prove
        | OpStackWithdrawalPhase::Finalize
        | OpStackWithdrawalPhase::ProofInvalidated => (GlacierSymbol::Succeeded, BadgeTone::Lagoon),
    };
    let (s2_sym, s2_lbl, s2_tone) = match phase {
        OpStackWithdrawalPhase::Initiate => {
            (GlacierSymbol::Queued, "2. Prove (L1)", BadgeTone::Neutral)
        }
        OpStackWithdrawalPhase::Prove => (GlacierSymbol::Live, "2. Prove (L1)", BadgeTone::Signal),
        OpStackWithdrawalPhase::Finalize => {
            (GlacierSymbol::Succeeded, "2. Prove (L1)", BadgeTone::Lagoon)
        }
        OpStackWithdrawalPhase::ProofInvalidated => (
            GlacierSymbol::Critical,
            "2. Re-prove (L1)",
            BadgeTone::Critical,
        ),
    };
    let (s3_sym, s3_tone) = match phase {
        OpStackWithdrawalPhase::Finalize if is_completed => {
            (GlacierSymbol::FinalSealed, BadgeTone::Lagoon)
        }
        OpStackWithdrawalPhase::Finalize => (GlacierSymbol::Live, BadgeTone::Signal),
        OpStackWithdrawalPhase::Initiate
        | OpStackWithdrawalPhase::Prove
        | OpStackWithdrawalPhase::ProofInvalidated => (GlacierSymbol::Queued, BadgeTone::Neutral),
    };

    let countdown_txt = match (phase, challenge_remaining_secs) {
        (OpStackWithdrawalPhase::Prove, Some(rem)) if rem > 0 => {
            format!(
                "Challenge window: {} remaining of 7d",
                format_duration_human(rem)
            )
        }
        (OpStackWithdrawalPhase::Prove, Some(0)) => {
            "7-day challenge window elapsed — eligible for Step 3 (Finalize)".to_owned()
        }
        (OpStackWithdrawalPhase::Finalize, _) if is_completed => {
            "Withdrawal finalized on Ethereum L1".to_owned()
        }
        _ => phase.label().to_owned(),
    };

    let mut op_actions = row![].spacing(8).align_y(Alignment::Center);
    match phase {
        OpStackWithdrawalPhase::Initiate => {
            op_actions = op_actions.push(ghost_chip_button(
                "Submit Step 2: Prove (L1)",
                true,
                DesktopMessage::TransitionOpStackPhase {
                    saga_id: saga.saga_id.clone(),
                    next_phase: OpStackWithdrawalPhase::Prove,
                    tx_hash: is_demo.then(|| saga.src_tx_hash.clone()),
                    evidence_block: saga.src_confirmed_block,
                },
                theme,
            ));
        }
        OpStackWithdrawalPhase::Prove => {
            op_actions = op_actions.push(ghost_chip_button_opt(
                if challenge_elapsed {
                    "Submit Step 3: Finalize (L1)"
                } else {
                    "Finalize locked (7d challenge active)"
                },
                challenge_elapsed,
                challenge_elapsed.then_some(DesktopMessage::TransitionOpStackPhase {
                    saga_id: saga.saga_id.clone(),
                    next_phase: OpStackWithdrawalPhase::Finalize,
                    tx_hash: is_demo.then(|| saga.src_tx_hash.clone()),
                    evidence_block: saga.src_confirmed_block,
                }),
                theme,
            ));
            if is_demo {
                op_actions = op_actions.push(ghost_chip_button(
                    "Demo: Simulate proof invalidation",
                    false,
                    DesktopMessage::TransitionOpStackPhase {
                        saga_id: saga.saga_id.clone(),
                        next_phase: OpStackWithdrawalPhase::ProofInvalidated,
                        tx_hash: None,
                        evidence_block: saga.src_confirmed_block,
                    },
                    theme,
                ));
            }
        }
        OpStackWithdrawalPhase::ProofInvalidated => {
            op_actions = op_actions.push(ghost_chip_button(
                "Re-prove withdrawal on L1",
                true,
                DesktopMessage::TransitionOpStackPhase {
                    saga_id: saga.saga_id.clone(),
                    next_phase: OpStackWithdrawalPhase::Prove,
                    tx_hash: is_demo.then(|| saga.src_tx_hash.clone()),
                    evidence_block: saga.src_confirmed_block,
                },
                theme,
            ));
        }
        OpStackWithdrawalPhase::Finalize => {}
    }

    let mut tracker_col = column![
        row![
            text("OP Stack withdrawal (3 signatures)")
                .size(11.8)
                .font(font_sans_medium())
                .color(if is_invalidated {
                    to_iced(p.garnet_ink)
                } else {
                    to_iced(p.ink)
                }),
            container(text("")).width(Length::Fill),
            text(countdown_txt)
                .size(11.2)
                .font(font_mono())
                .color(if is_invalidated {
                    to_iced(p.garnet_ink)
                } else {
                    to_iced(p.ink_2)
                }),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
        row![
            status_badge(s1_sym, "1. Initiate (L2)", s1_tone, theme),
            text("\u{2192}").size(12.0).font(font_mono()).color(arrow_c),
            status_badge(s2_sym, s2_lbl, s2_tone, theme),
            text("\u{2192}").size(12.0).font(font_mono()).color(arrow_c),
            status_badge(s3_sym, "3. Finalize (L1)", s3_tone, theme),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
        op_actions,
    ]
    .spacing(8);

    if is_invalidated {
        tracker_col = tracker_col.push(
            text("Proof invalidated: a fault-dispute game invalidated the proven output root. Re-submit Step 2 (Prove) on Ethereum L1 before finalizing.")
                .size(11.6)
                .font(font_sans_medium())
                .color(to_iced(p.garnet_ink)),
        );
    }

    container(tracker_col)
        .width(Length::Fill)
        .padding([10, 14])
        .style(move |_t| container::Style {
            background: Some(Background::Color(bg)),
            border: Border {
                color: border_c,
                width: if is_invalidated { 1.5 } else { 1.0 },
                radius: radius::INPUT.into(),
            },
            ..container::Style::default()
        })
        .into()
}

#[cfg(test)]
mod tests {
    use hpm_app_core::{LiveActivityHorizon, abbreviate_hex_id};

    use super::{format_duration_human, format_horizon_label};

    #[test]
    fn truncates_64_hex_hash_and_uses_plain_horizon_copy() {
        let full = "0xaaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000";
        assert_eq!(abbreviate_hex_id(full), "0xaaaa\u{2026}0000");
        assert_eq!(
            format_horizon_label(&LiveActivityHorizon::ActiveIsland),
            "Live tracking (auto-parks after 7h 30m)"
        );
        assert_eq!(format_duration_human(45), "45s");
        assert_eq!(format_duration_human(604_800), "7d");
    }
}
