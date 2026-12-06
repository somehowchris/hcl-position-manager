//! Route 8: **Cross-Chain Bridge Saga Tracker** (`NAT-006`, `SPEC-07`, `SPEC-17 §2.4`).
//!
//! Displays:
//! - In-transit & awaiting Wave-1 balances (`in_transit_usdc_display`, `awaiting_wave1_usdc_display`)
//! - `PearlChain` progress timeline (`Wave 0 -> Transit -> Finality -> Wave 1 Gate -> Settled`)
//! - Long-horizon `<7h30m` `LiveActivityHorizon` parking classification (`classify_live_activity_horizon`)
//! - OP Stack 3-step withdrawal phase badge (`Initiate -> Prove -> Finalize`) when present
//! - RPC-only `ArrivalVerifier` depth (`k/N`), destination reorg rollback, and mandatory Wave-1 gate.

use hpm_app_core::{
    AmountFormatSpec, BridgeSagaState, LiveActivityHorizon, OpStackWithdrawalPhase, Route,
    SignDisplay, TruncateMode, classify_live_activity_horizon, format_amount_i128,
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
    dark_sub_bar, ghost_chip_button, hairline_kv_row, operate_hero_band, page_body,
};

/// Render the Cross-Chain Saga tracker route.
#[must_use]
pub fn view<'a>(app: &'a HpmDesktopApp, theme: &DesktopTheme) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let sg = &app.snapshot.saga;
    let now_ms = app.snapshot.shell.now_unix_ms;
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
            "{} active · {} awaiting Wave-1 re-simulation & approval (RPC-only ArrivalVerifier)",
            sg.active_count, sg.awaiting_wave1_count
        ),
        Some(trailing.into()),
        theme,
    );

    let mut cards = column![].spacing(16);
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

        let horizon_label = match classify_live_activity_horizon(
            saga.updated_at_unix_ms,
            now_ms,
            saga.eta_p95_secs,
        ) {
            LiveActivityHorizon::ActiveIsland => "Active (<7h30m)".to_owned(),
            LiveActivityHorizon::ParkBeforeCutoff { .. } => "Parks at 7h30m".to_owned(),
            LiveActivityHorizon::MultiDayWidget { .. } => "Multi-day widget".to_owned(),
        };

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
            let (op_lbl, op_tone) = match op {
                OpStackWithdrawalPhase::Initiate => ("OP 1/3 Initiate", BadgeTone::Signal),
                OpStackWithdrawalPhase::Prove => ("OP 2/3 Prove", BadgeTone::Signal),
                OpStackWithdrawalPhase::Finalize => ("OP 3/3 Finalize", BadgeTone::Lagoon),
                OpStackWithdrawalPhase::ProofInvalidated => {
                    ("OP Proof invalidated", BadgeTone::Saffron)
                }
            };
            badges = badges.push(status_badge(
                GlacierSymbol::AtomicBundle,
                op_lbl,
                op_tone,
                theme,
            ));
        }

        let mut controls = row![].spacing(8).align_y(Alignment::Center);
        match saga.state {
            BridgeSagaState::Wave0Pending => {
                controls = controls.push(ghost_chip_button(
                    "Confirm source",
                    false,
                    DesktopMessage::SagaConfirmSource(saga.saga_id.clone()),
                    theme,
                ));
            }
            BridgeSagaState::SourceConfirmed => {
                controls = controls.push(ghost_chip_button(
                    "Observe dest fill",
                    false,
                    DesktopMessage::SagaObserveFill(saga.saga_id.clone()),
                    theme,
                ));
            }
            BridgeSagaState::DestObservedUnfinalized => {
                controls = controls
                    .push(ghost_chip_button(
                        "Simulate reorg rollback",
                        false,
                        DesktopMessage::SagaSimulateReorg(saga.saga_id.clone()),
                        theme,
                    ))
                    .push(ghost_chip_button(
                        "Finalize confirmations",
                        true,
                        DesktopMessage::SagaFinalizeDest(saga.saga_id.clone()),
                        theme,
                    ));
            }
            BridgeSagaState::SettledReserved => {
                controls = controls.push(ghost_chip_button(
                    "Run fresh Wave-1 re-sim (evm2)",
                    true,
                    DesktopMessage::SagaRecordWave1Resim(saga.saga_id.clone()),
                    theme,
                ));
            }
            BridgeSagaState::Wave1ResimRequired => {
                controls = controls.push(ghost_chip_button(
                    "Approve Wave 1 (bound to delivered amt)",
                    true,
                    DesktopMessage::SagaApproveWave1(saga.saga_id.clone()),
                    theme,
                ));
            }
            _ => {}
        }

        let delivered_str = saga.actual_delivered_amount_raw.map_or_else(
            || "Awaiting arrival".to_owned(),
            |v| {
                let signed = i128::try_from(v).unwrap_or(i128::MAX);
                format_amount_i128(
                    signed,
                    AmountFormatSpec {
                        raw_decimals: saga.asset_decimals,
                        display_decimals: 2,
                        locale: app.snapshot.shell.locale,
                        sign: SignDisplay::Standard,
                        privacy: app.snapshot.shell.privacy,
                        rounding: TruncateMode::TowardZero,
                        unit: &saga.asset_symbol,
                    },
                )
                .display
            },
        );

        let card = container(
            column![
                row![
                    column![
                        text(format!(
                            "{} · {} -> {} · {}",
                            saga.bridge_protocol,
                            saga.src_chain_label,
                            saga.dst_chain_label,
                            saga.asset_symbol
                        ))
                        .size(theme.type_scale.title_px)
                        .font(font_sans_medium())
                        .color(ink_c),
                        text(format!("Saga {} · tx {}", saga.saga_id, saga.src_tx_hash))
                            .size(11.2)
                            .font(font_mono())
                            .color(ink3_c),
                    ]
                    .spacing(2)
                    .width(Length::Fill),
                    badges,
                ]
                .align_y(Alignment::Center),
                pearl_chain_canvas(&stages, theme),
                text(saga.status_note.clone())
                    .size(theme.type_scale.body_px)
                    .font(font_sans())
                    .color(if reorged {
                        to_iced(p.saffron_ink)
                    } else {
                        ink2_c
                    }),
                hairline_kv_row(
                    "ArrivalVerifier depth",
                    format!(
                        "{} / {} confirmations (reorg rollbacks: {})",
                        saga.current_confirmations,
                        saga.target_confirmations,
                        saga.reorg_rollback_count
                    ),
                    true,
                    theme,
                ),
                hairline_kv_row(
                    "ETA bounds (p50 / p95)",
                    format!("{}s / {}s", saga.eta_p50_secs, saga.eta_p95_secs),
                    true,
                    theme,
                ),
                hairline_kv_row("Actual delivered amount", delivered_str, true, theme),
                controls,
            ]
            .spacing(8),
        )
        .width(Length::Fill)
        .padding([16, 20])
        .style(move |_t| container::Style {
            background: Some(Background::Color(surface)),
            border: Border {
                color: rule,
                width: bw,
                radius: radius::CARD.into(),
            },
            ..container::Style::default()
        });

        cards = cards.push(card);
    }

    column![sub_bar, header, page_body(cards.into())]
        .width(Length::Fill)
        .into()
}
