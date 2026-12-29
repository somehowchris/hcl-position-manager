//! Route 8: **Cross-Chain Bridge Saga Tracker** (`NAT-006`, `SPEC-07`, `SPEC-17 §2.4`).
//!
//! Displays:
//! - In-transit & awaiting Wave-1 balances (`in_transit_usdc_display`, `awaiting_wave1_usdc_display`)
//! - `PearlChain` progress timeline (`Wave 0 -> Transit -> Finality -> Wave 1 Gate -> Settled`)
//! - Long-horizon `<7h30m` `LiveActivityHorizon` parking classification (`classify_live_activity_horizon`)
//! - OP Stack 3-step withdrawal phase badge (`Initiate -> Prove -> Finalize`) when present
//! - RPC-only `ArrivalVerifier` depth (`k/N`), destination reorg rollback, and mandatory Wave-1 gate.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::{Arc, OnceLock};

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
use iced::widget::{button, column, container, row, text};
use iced::{Alignment, Background, Border, Element, Length};
use parking_lot::Mutex;

use crate::store::{DesktopMessage, HpmDesktopApp};
use crate::views::{
    dark_sub_bar, ghost_chip_button, ghost_chip_button_opt, hairline_kv_row, operate_hero_band,
    page_body, primary_action_button,
};

/// Maximum saga cards rendered per frame before viewport windowing activates (`120 Hz` budget).
/// All demo fixtures hold `<= 2` sagas and render identically without a pager bar.
const SAGA_WINDOW_SIZE: usize = 10;

/// Maximum per-instance entries retained in the process-local window table.
const MAX_TRACKED_APP_WINDOWS: usize = 64;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SagaSelectionCache {
    valid: bool,
    saga_rev: u64,
    sagas_ptr: usize,
    sagas_len: usize,
    first_saga_id: String,
    last_saga_id: String,
    selected_id: String,
    selected_idx: Option<usize>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SagaWindowState {
    window_start: usize,
    last_selected_id: Option<String>,
    selection_cache: SagaSelectionCache,
}

/// Resolve the index of `selected_id` inside `sagas` in `O(1)` steady-state using a self-validated
/// cache inside `SagaWindowState`, falling back to linear scan on any structural/revision change.
fn resolve_selected_saga_idx(
    cache: &mut SagaSelectionCache,
    sagas: &[BridgeSagaRecord],
    saga_rev: u64,
    selected_id: Option<&str>,
) -> Option<usize> {
    let id = selected_id?;
    let sagas_ptr = sagas.as_ptr().addr();
    let sagas_len = sagas.len();
    let first_id = sagas.first().map_or("", |s| s.saga_id.as_str());
    let last_id = sagas.last().map_or("", |s| s.saga_id.as_str());

    let hit = cache.valid
        && cache.saga_rev == saga_rev
        && cache.sagas_ptr == sagas_ptr
        && cache.sagas_len == sagas_len
        && cache.selected_id == id
        && cache.first_saga_id == first_id
        && cache.last_saga_id == last_id
        && cache
            .selected_idx
            .is_none_or(|idx| sagas.get(idx).is_some_and(|s| s.saga_id == id));

    if hit {
        return cache.selected_idx;
    }

    let found = sagas.iter().position(|s| s.saga_id == id);
    cache.saga_rev = saga_rev;
    cache.sagas_ptr = sagas_ptr;
    cache.sagas_len = sagas_len;
    first_id.clone_into(&mut cache.first_saga_id);
    last_id.clone_into(&mut cache.last_saga_id);
    id.clone_into(&mut cache.selected_id);
    cache.selected_idx = found;
    cache.valid = true;
    found
}

static SAGA_WINDOWS: OnceLock<Mutex<HashMap<usize, SagaWindowState>>> = OnceLock::new();

fn saga_window_store() -> &'static Mutex<HashMap<usize, SagaWindowState>> {
    SAGA_WINDOWS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn app_window_key(app: &HpmDesktopApp) -> usize {
    Arc::as_ptr(&app.core).addr()
}

/// Compute the active `[start, end)` page window for `total` sagas, snapping to the page holding
/// `selected_idx` whenever the selected saga changes (e.g. via keyboard `Up`/`Down` stepping)
/// while honoring explicit manual paging when selection has not changed.
fn resolve_saga_window(
    state: &mut SagaWindowState,
    total: usize,
    selected_idx: Option<usize>,
    selected_id: Option<&str>,
    window_size: usize,
) -> (usize, usize) {
    let page = window_size.max(1);
    if total <= page {
        state.window_start = 0;
        if state.last_selected_id.as_deref() != selected_id {
            state.last_selected_id = selected_id.map(str::to_owned);
        }
        return (0, total);
    }

    let max_start = (total.saturating_sub(1) / page).saturating_mul(page);
    if state.last_selected_id.as_deref() != selected_id {
        state.last_selected_id = selected_id.map(str::to_owned);
        if let Some(idx) = selected_idx {
            let win_end = state.window_start.saturating_add(page);
            if idx < state.window_start || idx >= win_end {
                state.window_start = (idx / page).saturating_mul(page);
            }
        }
    }

    state.window_start = state.window_start.min(max_start);
    let start = state.window_start;
    let end = start.saturating_add(page).min(total);
    (start, end)
}

fn set_saga_window_start(app_key: usize, new_start: usize, total: usize) {
    let page = SAGA_WINDOW_SIZE.max(1);
    let max_start = if total == 0 {
        0
    } else {
        (total.saturating_sub(1) / page).saturating_mul(page)
    };
    let clamped = new_start.min(max_start);
    let mut map = saga_window_store().lock();
    if map.len() >= MAX_TRACKED_APP_WINDOWS && !map.contains_key(&app_key) {
        map.clear();
    }
    map.entry(app_key).or_default().window_start = clamped;
}

fn pager_chip_button<'a>(
    label: impl Into<String>,
    active: bool,
    on_press: Option<impl Fn() -> DesktopMessage + 'a>,
    theme: &DesktopTheme,
) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let enabled = on_press.is_some();
    let bg = if !enabled {
        to_iced(p.well).scale_alpha(0.55)
    } else if active {
        to_iced(p.signal_wash)
    } else {
        to_iced(p.well)
    };
    let fg = if !enabled {
        to_iced(p.ink_3)
    } else if active {
        to_iced(p.ink)
    } else {
        to_iced(p.ink_2)
    };
    let hover_bg = to_iced(p.surface);
    let border_c = if active && enabled {
        to_iced(p.signal_ink)
    } else {
        iced::Color::TRANSPARENT
    };
    let bw = if active && enabled { 1.0 } else { 0.0 };

    let btn = button(
        text(label.into())
            .size(12.0)
            .font(if active && enabled {
                font_sans_medium()
            } else {
                font_sans()
            })
            .color(fg),
    )
    .padding([5, 10])
    .style(move |_t, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if hovered && !active && enabled {
                hover_bg
            } else {
                bg
            })),
            text_color: fg,
            border: Border {
                color: border_c,
                width: bw,
                radius: 4.0.into(),
            },
            ..button::Style::default()
        }
    });

    if let Some(handler) = on_press {
        btn.on_press_with(handler).into()
    } else {
        btn.into()
    }
}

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

    if app.bridge_unavailable {
        return column![
            sub_bar,
            operate_hero_band(
                "Cross-Chain Sagas",
                crate::store::BRIDGE_UNAVAILABLE,
                None,
                theme
            )
        ]
        .width(Length::Fill)
        .into();
    }
    let in_transit: Cow<'_, str> = if sg.in_transit_usdc_display.is_empty() {
        Cow::Borrowed("0.00 USDC")
    } else {
        Cow::Borrowed(sg.in_transit_usdc_display.as_str())
    };
    let awaiting_w1: Cow<'_, str> = if sg.awaiting_wave1_usdc_display.is_empty() {
        Cow::Borrowed("0.00 USDC")
    } else {
        Cow::Borrowed(sg.awaiting_wave1_usdc_display.as_str())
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
    let total_sagas = sg.sagas.len();
    let windowed = total_sagas > SAGA_WINDOW_SIZE;
    let app_key = if windowed { app_window_key(app) } else { 0 };
    let (selected_idx, win_start, win_end) = if windowed {
        let saga_rev = app.snapshot.slice_revs.saga_rev;
        let selected_id = sg.selected_saga_id.as_deref();
        let mut map = saga_window_store().lock();
        if map.len() >= MAX_TRACKED_APP_WINDOWS && !map.contains_key(&app_key) {
            map.clear();
        }
        let state = map.entry(app_key).or_default();
        let sel_idx =
            resolve_selected_saga_idx(&mut state.selection_cache, &sg.sagas, saga_rev, selected_id);
        let (start, end) =
            resolve_saga_window(state, total_sagas, sel_idx, selected_id, SAGA_WINDOW_SIZE);
        (sel_idx, start, end)
    } else {
        (None, 0, total_sagas)
    };
    let visible_sagas = sg.sagas.get(win_start..win_end).unwrap_or(&[]);

    for saga in visible_sagas {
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
        let stages = [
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
        let saga_meta_line = if saga.saga_id_short.trim().is_empty() {
            format!("Saga {} · tx {short_tx}", abbreviate_hex_id(&saga.saga_id))
        } else {
            format!("Saga #{} · tx {short_tx}", saga.saga_id_short.trim())
        };
        let status_note_txt: Cow<'_, str> = if saga.status_note.trim().is_empty() {
            Cow::Borrowed(saga.state.label())
        } else {
            Cow::Borrowed(saga.status_note.as_str())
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
                    text(saga_meta_line)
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
                format_eta_bounds(saga.eta_p50_secs, saga.eta_p95_secs),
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

    if windowed {
        let page_num = win_start / SAGA_WINDOW_SIZE + 1;
        let total_pages = total_sagas.div_ceil(SAGA_WINDOW_SIZE);
        let max_start = total_pages
            .saturating_sub(1)
            .saturating_mul(SAGA_WINDOW_SIZE);
        let can_prev = win_start > 0;
        let can_next = win_end < total_sagas;
        let prev_start = win_start.saturating_sub(SAGA_WINDOW_SIZE);
        let next_start = win_start.saturating_add(SAGA_WINDOW_SIZE).min(max_start);

        let mut pager = row![
            text(format!(
                "Showing sagas {}\u{2013}{} of {} \u{00b7} page {}/{}",
                format_grouped_u128(
                    u128::try_from(win_start.saturating_add(1)).unwrap_or(1),
                    locale
                ),
                format_grouped_u128(u128::try_from(win_end).unwrap_or(0), locale),
                format_grouped_u128(u128::try_from(total_sagas).unwrap_or(0), locale),
                page_num,
                total_pages,
            ))
            .size(11.4)
            .font(font_mono())
            .color(ink3_c),
            container(text("")).width(Length::Fill),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        if let Some(sel_idx) = selected_idx
            && (sel_idx < win_start || sel_idx >= win_end)
        {
            let sel_page_start = (sel_idx / SAGA_WINDOW_SIZE).saturating_mul(SAGA_WINDOW_SIZE);
            pager = pager.push(pager_chip_button(
                format!("Jump to selected (#{})", sel_idx.saturating_add(1)),
                true,
                Some(move || {
                    set_saga_window_start(app_key, sel_page_start, total_sagas);
                    DesktopMessage::Noop
                }),
                theme,
            ));
        }

        pager = pager
            .push(pager_chip_button(
                "First",
                false,
                can_prev.then_some(move || {
                    set_saga_window_start(app_key, 0, total_sagas);
                    DesktopMessage::Noop
                }),
                theme,
            ))
            .push(pager_chip_button(
                "Prev",
                false,
                can_prev.then_some(move || {
                    set_saga_window_start(app_key, prev_start, total_sagas);
                    DesktopMessage::Noop
                }),
                theme,
            ))
            .push(pager_chip_button(
                "Next",
                false,
                can_next.then_some(move || {
                    set_saga_window_start(app_key, next_start, total_sagas);
                    DesktopMessage::Noop
                }),
                theme,
            ))
            .push(pager_chip_button(
                "Last",
                false,
                can_next.then_some(move || {
                    set_saga_window_start(app_key, max_start, total_sagas);
                    DesktopMessage::Noop
                }),
                theme,
            ));

        cards = cards.push(
            container(pager)
                .width(Length::Fill)
                .padding([10, 14])
                .style(move |_t| container::Style {
                    background: Some(Background::Color(surface)),
                    border: Border {
                        color: rule,
                        width: bw,
                        radius: radius::INPUT.into(),
                    },
                    ..container::Style::default()
                }),
        );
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

fn write_duration_human(out: &mut String, secs: u64) {
    if secs < 120 {
        let _ = write!(out, "{secs}s");
    } else if secs < 7_200 {
        let mins = secs / 60;
        let rem = secs % 60;
        if rem == 0 {
            let _ = write!(out, "{mins}m");
        } else {
            let _ = write!(out, "{mins}m {rem}s");
        }
    } else if secs < 172_800 {
        let hours = secs / 3_600;
        let mins = (secs % 3_600) / 60;
        if mins == 0 {
            let _ = write!(out, "{hours}h");
        } else {
            let _ = write!(out, "{hours}h {mins}m");
        }
    } else {
        let days = secs / 86_400;
        let hours = (secs % 86_400) / 3_600;
        if hours == 0 {
            let _ = write!(out, "{days}d");
        } else {
            let _ = write!(out, "{days}d {hours}h");
        }
    }
}

fn format_eta_bounds(p50_secs: u64, p95_secs: u64) -> String {
    let mut out = String::with_capacity(24);
    write_duration_human(&mut out, p50_secs);
    out.push_str(" / ");
    write_duration_human(&mut out, p95_secs);
    out
}

fn format_duration_human(secs: u64) -> String {
    let mut out = String::with_capacity(12);
    write_duration_human(&mut out, secs);
    out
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

    use super::{
        SAGA_WINDOW_SIZE, SagaWindowState, format_duration_human, format_horizon_label,
        resolve_saga_window,
    };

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

    #[test]
    fn saga_window_preserves_small_lists_and_follows_selection_changes() {
        let mut st = SagaWindowState::default();

        // Small list (<= SAGA_WINDOW_SIZE): always full slice starting at 0.
        assert_eq!(
            resolve_saga_window(&mut st, 1, Some(0), Some("saga_0"), SAGA_WINDOW_SIZE),
            (0, 1)
        );
        assert_eq!(
            resolve_saga_window(
                &mut st,
                SAGA_WINDOW_SIZE,
                Some(0),
                Some("saga_0"),
                SAGA_WINDOW_SIZE
            ),
            (0, SAGA_WINDOW_SIZE)
        );

        // Large list (500 sagas): starts at page 0.
        assert_eq!(
            resolve_saga_window(&mut st, 500, Some(0), Some("saga_0"), SAGA_WINDOW_SIZE),
            (0, 10)
        );

        // Manual paging while selection stays unchanged is preserved (not snapped back).
        st.window_start = 40;
        assert_eq!(
            resolve_saga_window(&mut st, 500, Some(0), Some("saga_0"), SAGA_WINDOW_SIZE),
            (40, 50)
        );

        // Keyboard stepping to saga #347 snaps window directly to page containing #347.
        assert_eq!(
            resolve_saga_window(&mut st, 500, Some(347), Some("saga_347"), SAGA_WINDOW_SIZE),
            (340, 350)
        );

        // Wrapping to the last saga (#499) snaps to the final page (490..500).
        assert_eq!(
            resolve_saga_window(&mut st, 500, Some(499), Some("saga_499"), SAGA_WINDOW_SIZE),
            (490, 500)
        );

        // Shrinking total list clamps window cleanly without panic or empty slice.
        assert_eq!(
            resolve_saga_window(&mut st, 23, None, None, SAGA_WINDOW_SIZE),
            (20, 23)
        );
    }

    #[test]
    fn saga_selection_cache_matches_linear_position_across_rotations_swaps_and_missing_ids() {
        use hpm_app_core::{AppCore, TestHarnessConfig};

        use super::{SagaSelectionCache, format_eta_bounds, resolve_selected_saga_idx};

        let cfg = TestHarnessConfig {
            fixture_mode: true,
            ..TestHarnessConfig::default()
        };
        let core = AppCore::with_fixture_demo(cfg);
        let template = core.snapshot().saga.sagas.first().cloned();
        assert!(template.is_some());
        if let Some(s0) = template {
            let mut sagas = Vec::with_capacity(200);
            for i in 0..200_usize {
                let mut s = s0.clone();
                s.saga_id = format!("saga_{i}");
                sagas.push(s);
            }
            let mut cache = SagaSelectionCache::default();
            let mut rev = 1_u64;

            // Cold + warm hit for tail element
            assert_eq!(
                resolve_selected_saga_idx(&mut cache, &sagas, rev, Some("saga_199")),
                Some(199)
            );
            assert_eq!(
                resolve_selected_saga_idx(&mut cache, &sagas, rev, Some("saga_199")),
                Some(199)
            );

            // Missing ID returns None on both cold and warm hits
            assert_eq!(
                resolve_selected_saga_idx(&mut cache, &sagas, rev, Some("saga_missing")),
                None
            );
            assert_eq!(
                resolve_selected_saga_idx(&mut cache, &sagas, rev, Some("saga_missing")),
                None
            );

            // None selection returns None cleanly
            assert_eq!(
                resolve_selected_saga_idx(&mut cache, &sagas, rev, None),
                None
            );

            // Direct in-place rotate_right(1) WITHOUT bumping saga_rev (matches headless.rs!)
            assert_eq!(
                resolve_selected_saga_idx(&mut cache, &sagas, rev, Some("saga_50")),
                Some(50)
            );
            sagas.rotate_right(1);
            assert_eq!(
                resolve_selected_saga_idx(&mut cache, &sagas, rev, Some("saga_50")),
                Some(51)
            );

            // Direct swap of interior elements WITHOUT bumping saga_rev still self-validates!
            sagas.swap(51, 12);
            assert_eq!(
                resolve_selected_saga_idx(&mut cache, &sagas, rev, Some("saga_50")),
                Some(12)
            );

            // Shrinking + rev bump
            sagas.truncate(10);
            rev += 1;
            assert_eq!(
                resolve_selected_saga_idx(&mut cache, &sagas, rev, Some("saga_50")),
                None
            );
        }

        // ETA bounds single-buffer formatter matches two-call format_duration_human parity
        for &(a, b) in &[
            (0_u64, 45_u64),
            (119, 120),
            (180, 185),
            (7_199, 7_200),
            (10_800, 11_400),
            (172_800, 604_800),
            (608_400, 700_000),
        ] {
            assert_eq!(
                format_eta_bounds(a, b),
                format!(
                    "{} / {}",
                    format_duration_human(a),
                    format_duration_human(b)
                )
            );
        }
    }
}
