//! Route 7: **`ExEx` Sentinel Shield Console — 3:14 AM Triage** (`SPEC-14`, `SPEC-17 §5.2`, Fable 5.2).
//!
//! Above the fold stays strictly calm (`<= 4` visual chunks!):
//! 1. Unambiguous `WhoMustAct` badge (`Guardian protected` / `Guardian rescue in flight` /
//!    `Your action needed` / `Needs 2 of 3 signers`)
//! 2. ONE plain-English verdict sentence (`alert.plain_verdict`)
//! 3. Currency value at risk (`alert.at_risk_display` BEFORE bps or hex!)
//! 4. Focused action row (primary action when user must act; secondary `Pause` strictly scoped
//!    to `1 position · 1h auto-resume` explicitly noting `"Does not cancel sent transactions"`).
//!
//! Technical `ExEx` feed liveness, ONNX Tier B `top_frame_indices`, `GuardV2` selector, rolling
//! 24h griefing budget, and full policy pause list sit calmly below the primary triage fold.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use hpm_app_core::{
    HeartbeatStatus, Locale, PolicyPauseState, Route, SentinelSeverity, WhoMustAct,
    format_grouped_u128,
};
use hpm_desktop_theme::{DesktopTheme, GlacierSymbol, radius};
use hpm_desktop_ui::{
    BadgeTone, font_mono, font_sans, font_sans_medium, map_status_tone, status_badge, to_iced,
};
use iced::widget::{button, column, container, row, text};
use iced::{Alignment, Background, Border, Element, Length};
use parking_lot::Mutex;

use crate::store::{DesktopMessage, HpmDesktopApp};
use crate::views::{
    dark_sub_bar, ghost_chip_button, ghost_chip_button_opt, operate_hero_band, page_body,
    primary_action_button, section_rule,
};

/// Maximum secondary Sentinel alerts rendered per frame before windowing activates (`120 Hz` budget).
/// All demo fixtures hold `<= 2` alerts and render identically without a pager bar.
const SENTINEL_ALERTS_WINDOW_SIZE: usize = 12;

/// Maximum automation policy rows rendered per frame before windowing activates (`120 Hz` budget).
/// All demo fixtures hold `<= 2` policies and render identically without a pager bar.
const SENTINEL_POLICIES_WINDOW_SIZE: usize = 12;

/// Maximum per-instance entries retained in the process-local window table.
const MAX_TRACKED_APP_WINDOWS: usize = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SentinelWindowState {
    alerts_start: usize,
    policies_start: usize,
}

static SENTINEL_WINDOWS: OnceLock<Mutex<HashMap<usize, SentinelWindowState>>> = OnceLock::new();

fn sentinel_window_store() -> &'static Mutex<HashMap<usize, SentinelWindowState>> {
    SENTINEL_WINDOWS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn app_window_key(app: &HpmDesktopApp) -> usize {
    Arc::as_ptr(&app.core).addr()
}

/// Clamp and resolve `[start, end)` page bounds for a list of `total` items with `window_size`.
const fn resolve_paged_window(start: usize, total: usize, window_size: usize) -> (usize, usize) {
    let page = if window_size == 0 { 1 } else { window_size };
    if total <= page {
        return (0, total);
    }
    let max_start = (total.saturating_sub(1) / page).saturating_mul(page);
    let clamped = if start > max_start { max_start } else { start };
    let end_raw = clamped.saturating_add(page);
    let end = if end_raw > total { total } else { end_raw };
    (clamped, end)
}

fn set_alerts_window_start(app_key: usize, new_start: usize, total: usize) {
    let (clamped, _) = resolve_paged_window(new_start, total, SENTINEL_ALERTS_WINDOW_SIZE);
    let mut map = sentinel_window_store().lock();
    if map.len() >= MAX_TRACKED_APP_WINDOWS && !map.contains_key(&app_key) {
        map.clear();
    }
    map.entry(app_key).or_default().alerts_start = clamped;
}

fn set_policies_window_start(app_key: usize, new_start: usize, total: usize) {
    let (clamped, _) = resolve_paged_window(new_start, total, SENTINEL_POLICIES_WINDOW_SIZE);
    let mut map = sentinel_window_store().lock();
    if map.len() >= MAX_TRACKED_APP_WINDOWS && !map.contains_key(&app_key) {
        map.clear();
    }
    map.entry(app_key).or_default().policies_start = clamped;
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

fn who_must_act_badge_props(
    who: WhoMustAct,
    custom_label: &str,
) -> (GlacierSymbol, String, BadgeTone) {
    let label = if custom_label.trim().is_empty() {
        match who {
            WhoMustAct::GuardianHandled => "Guardian protected".to_owned(),
            WhoMustAct::GuardianInFlight => "Guardian rescue in flight".to_owned(),
            WhoMustAct::UserActionRequired => "Your action needed".to_owned(),
            WhoMustAct::MultiSigCoSignNeeded => "Needs 2 of 3 signers".to_owned(),
        }
    } else if custom_label.contains('_') {
        humanize_snake_title(custom_label)
    } else {
        custom_label.to_owned()
    };
    match who {
        WhoMustAct::GuardianHandled => (GlacierSymbol::FinalSealed, label, BadgeTone::Lagoon),
        WhoMustAct::GuardianInFlight => (GlacierSymbol::Live, label, BadgeTone::Signal),
        WhoMustAct::UserActionRequired => (GlacierSymbol::Critical, label, BadgeTone::Critical),
        WhoMustAct::MultiSigCoSignNeeded => {
            (GlacierSymbol::AwaitingApproval, label, BadgeTone::Saffron)
        }
    }
}

/// Render the Sentinel Shield 3:14 AM triage console.
#[must_use]
pub fn view<'a>(app: &'a HpmDesktopApp, theme: &DesktopTheme) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let se = &app.snapshot.sentinel;
    let locale = app.snapshot.shell.locale;
    let ink_c = to_iced(p.ink);
    let ink2_c = to_iced(p.ink_2);
    let ink3_c = to_iced(p.ink_3);
    let surface = to_iced(p.surface);
    let well = to_iced(p.well);
    let rule = to_iced(p.line_hair);
    let bw = theme.materials.tokens.control_border_px;

    let sub_bar = dark_sub_bar(
        &[
            (
                "Sentinel Shield",
                true,
                DesktopMessage::Navigate(Route::Sentinel),
            ),
            (
                "Bridge Sagas",
                false,
                DesktopMessage::Navigate(Route::Sagas),
            ),
        ],
        theme,
    );

    let now_ms = app.snapshot.shell.now_unix_ms;
    // P0-07: Never show nominal green while unresolved_count > 0!
    let effective_severity =
        if se.unresolved_count > 0 && se.overall_severity == SentinelSeverity::Nominal {
            SentinelSeverity::Caution
        } else {
            se.overall_severity
        };
    let overall_sym = match effective_severity {
        SentinelSeverity::Nominal => GlacierSymbol::FinalSealed,
        SentinelSeverity::Caution => GlacierSymbol::Caution,
        SentinelSeverity::High | SentinelSeverity::Critical => GlacierSymbol::Critical,
    };
    let hero_badge_label = if se.unresolved_count > 0 {
        format!(
            "{} unresolved · {} unack",
            se.unresolved_count, se.unacknowledged_count
        )
    } else if se.unacknowledged_count > 0 {
        format!("{} unacknowledged", se.unacknowledged_count)
    } else {
        "All resolved".to_owned()
    };
    let header = operate_hero_band(
        "Sentinel Shield",
        se.summary.clone(),
        Some(status_badge(
            overall_sym,
            hero_badge_label,
            map_status_tone(effective_severity.tone()),
            theme,
        )),
        theme,
    );

    // P0-07 / P1-17: Alert-pipeline heartbeat banner — silence never masquerades as safety!
    let heartbeat_banner: Option<Element<'a, DesktopMessage>> = match &se.heartbeat_status {
        Some(
            HeartbeatStatus::EmitAlert {
                label,
                silence_secs,
                ..
            }
            | HeartbeatStatus::SilentUnwatched {
                label,
                silence_secs,
                ..
            },
        ) => {
            let warn_bg = to_iced(p.garnet_wash);
            let warn_ink = to_iced(p.garnet_ink);
            Some(
                container(
                    row![
                        status_badge(
                            GlacierSymbol::Critical,
                            label.clone(),
                            BadgeTone::Critical,
                            theme,
                        ),
                        text(format!(
                            "Sentinel alert pipeline has been silent for {}s. Positions are not actively monitored until heartbeat recovers.",
                            format_grouped_u128(u128::from(*silence_secs), locale)
                        ))
                        .size(12.2)
                        .font(font_sans_medium())
                        .color(warn_ink)
                        .width(Length::Fill),
                    ]
                    .spacing(12)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding([12, 16])
                .style(move |_t| container::Style {
                    background: Some(Background::Color(warn_bg)),
                    border: Border {
                        color: warn_ink,
                        width: 1.5,
                        radius: radius::CARD.into(),
                    },
                    ..container::Style::default()
                })
                .into(),
            )
        }
        _ => None,
    };

    // Calm overnight morning summary + wake preference toggle
    let overnight_row: Option<Element<'a, DesktopMessage>> =
        se.overnight_summary.as_ref().map(|ov| {
            container(
                row![
                    status_badge(
                        GlacierSymbol::Succeeded,
                        format!("{} handled overnight", ov.handled_count),
                        BadgeTone::Lagoon,
                        theme,
                    ),
                    text(ov.headline.clone())
                        .size(12.5)
                        .font(font_sans())
                        .color(ink2_c)
                        .width(Length::Fill),
                    ghost_chip_button(
                        if se.wake_on_handled_guardian {
                            "Wake on Guardian saves: On"
                        } else {
                            "Wake on Guardian saves: Off"
                        },
                        se.wake_on_handled_guardian,
                        DesktopMessage::ToggleWakeOnHandledGuardian,
                        theme,
                    ),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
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
            })
            .into()
        });

    // 1. Primary 3:14 AM Triage Lead (`<= 4` calm chunks above the fold!)
    let lead_card: Element<'a, DesktopMessage> = if let Some(lead) = se.alerts.first() {
        let (who_sym, who_label, who_tone) =
            who_must_act_badge_props(lead.who_must_act, &lead.outcome_label);
        let is_crit = matches!(lead.severity, SentinelSeverity::Critical)
            && matches!(lead.who_must_act, WhoMustAct::UserActionRequired);
        let verdict_text = if lead.plain_verdict.trim().is_empty() {
            lead.summary.clone()
        } else {
            lead.plain_verdict.clone()
        };
        let at_risk = if lead.at_risk_display.trim().is_empty() {
            format!(
                "Est. {} avoided vs {} exit cost",
                format_grouped_bps(lead.avoided_loss_bps, locale),
                format_grouped_bps(lead.exit_cost_bps, locale),
            )
        } else {
            lead.at_risk_display.clone()
        };
        let lead_expanded = app.expanded_sentinel_details.contains(&lead.event_id);
        let lead_block = format_grouped_block(lead.block_number, locale);
        let lead_trigger = humanize_if_snake(&lead.trigger_kind);
        let card_bg = if is_crit {
            to_iced(p.garnet_wash)
        } else {
            surface
        };
        let card_border = if is_crit { to_iced(p.garnet_ink) } else { rule };
        // Bind pause strictly to the lead alert's owning policy — never fall back to an unrelated policy!
        let matching_pol = se
            .policies
            .iter()
            .find(|pol| pol.policy_id == lead.policy_id);

        let mut action_row = row![].spacing(10).align_y(Alignment::Center);
        if !lead.resolved
            && matches!(
                lead.who_must_act,
                WhoMustAct::UserActionRequired | WhoMustAct::MultiSigCoSignNeeded
            )
        {
            action_row = action_row.push(primary_action_button(
                "Prepare emergency exit",
                DesktopMessage::PrepareSentinelExit(lead.event_id.clone()),
                theme,
            ));
        }
        let can_snooze_lead = lead.resolved || !matches!(lead.severity, SentinelSeverity::Critical);
        action_row = action_row
            .push(ghost_chip_button(
                if lead.acknowledged {
                    "Acknowledged"
                } else {
                    "Acknowledge"
                },
                lead.acknowledged,
                DesktopMessage::AckSentinelAlert(lead.event_id.clone()),
                theme,
            ))
            .push(ghost_chip_button_opt(
                if lead.resolved {
                    "Resolved"
                } else {
                    "Mark resolved"
                },
                lead.resolved,
                (!lead.resolved)
                    .then_some(DesktopMessage::ResolveSentinelAlert(lead.event_id.clone())),
                theme,
            ))
            .push(ghost_chip_button_opt(
                if !can_snooze_lead {
                    "Critical (no snooze)"
                } else if lead.silenced_until_unix_ms.is_some() {
                    "Snoozed 1h"
                } else {
                    "Snooze 1h"
                },
                lead.silenced_until_unix_ms.is_some(),
                can_snooze_lead
                    .then_some(DesktopMessage::SilenceSentinelAlert(lead.event_id.clone())),
                theme,
            ))
            .push(ghost_chip_button(
                if lead_expanded {
                    "Hide details"
                } else {
                    "Details"
                },
                lead_expanded,
                DesktopMessage::ToggleSentinelDetails(lead.event_id.clone()),
                theme,
            ));
        if let Some(pol) = matching_pol {
            let (pause_lbl, pause_active, pause_enabled) = policy_pause_button_state(pol, now_ms);
            action_row = action_row
                .push(container(text("")).width(Length::Fill))
                .push(ghost_chip_button_opt(
                    pause_lbl,
                    pause_active,
                    pause_enabled.then_some(DesktopMessage::PausePolicy {
                        policy_id: pol.policy_id.clone(),
                        position_id: pol.position_id.clone(),
                    }),
                    theme,
                ));
        }

        let mut lead_col = column![
            // Chunk 1: Who must act badge + chain/time
            row![
                status_badge(who_sym, who_label, who_tone, theme),
                text(format!(
                    "{} · {lead_trigger} · Block {lead_block}",
                    lead.chain_label
                ))
                .size(12.0)
                .font(font_mono())
                .color(ink2_c),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
            // Chunk 2: ONE plain-English verdict sentence
            text(verdict_text)
                .size(21.0)
                .font(font_sans_medium())
                .color(if is_crit {
                    to_iced(p.garnet_ink)
                } else {
                    ink_c
                }),
            // Chunk 3: Currency at risk BEFORE bps
            row![
                column![
                    text("Value at risk")
                        .size(11.5)
                        .font(font_sans())
                        .color(ink2_c),
                    text(at_risk)
                        .size(28.0)
                        .font(font_sans_medium())
                        .color(ink_c),
                ]
                .spacing(2),
                container(text("")).width(Length::Fixed(24.0)),
                column![
                    text("Counterfactual edge")
                        .size(11.5)
                        .font(font_sans())
                        .color(ink2_c),
                    text(format!(
                        "Saves {} vs {} exit cost",
                        format_grouped_bps(lead.avoided_loss_bps, locale),
                        format_grouped_bps(lead.exit_cost_bps, locale),
                    ))
                    .size(13.5)
                    .font(font_mono())
                    .color(ink2_c),
                ]
                .spacing(4),
            ]
            .align_y(Alignment::End),
            // Chunk 4: Focused action row + honest non-cancellation note
            action_row,
            text("Pause stops future automated triggers for 1 position and auto-resumes after 1h. Does not cancel sent transactions.")
                .size(11.2)
                .font(font_sans())
                .color(ink3_c),
        ]
        .spacing(14);

        if lead_expanded {
            let frames_str = format_frame_indices(&lead.top_frame_indices);
            lead_col = lead_col.push(
                container(
                    text(format!(
                        "Policy {}  ·  Block {lead_block}  ·  GuardV2 {}  ·  ONNX Tier B frames {frames_str}  ·  ΔL {} vs C_total {}",
                        humanize_policy_id(&lead.policy_id),
                        lead.guard_selector,
                        format_grouped_bps(lead.avoided_loss_bps, locale),
                        format_grouped_bps(lead.exit_cost_bps, locale),
                    ))
                    .size(11.2)
                    .font(font_mono())
                    .color(ink2_c),
                )
                .width(Length::Fill)
                .padding([8, 12])
                .style(move |_t| container::Style {
                    background: Some(Background::Color(well)),
                    border: Border {
                        color: rule,
                        width: 1.0,
                        radius: radius::INPUT.into(),
                    },
                    ..container::Style::default()
                }),
            );
        }

        container(lead_col)
            .width(Length::Fill)
            .padding([22, 26])
            .style(move |_t| container::Style {
                background: Some(Background::Color(card_bg)),
                border: Border {
                    color: card_border,
                    width: if is_crit { 2.0 } else { 1.0 },
                    radius: radius::CARD.into(),
                },
                ..container::Style::default()
            })
            .into()
    } else {
        container(
            row![
                status_badge(
                    GlacierSymbol::FinalSealed,
                    "Guardian protected",
                    BadgeTone::Lagoon,
                    theme,
                ),
                text("All watched positions are within limits. Zero alerts require action.")
                    .size(16.0)
                    .font(font_sans_medium())
                    .color(ink_c),
            ]
            .spacing(14)
            .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .padding([22, 26])
        .style(move |_t| container::Style {
            background: Some(Background::Color(surface)),
            border: Border {
                color: rule,
                width: bw,
                radius: radius::CARD.into(),
            },
            ..container::Style::default()
        })
        .into()
    };

    let lead_alert_id = se.alerts.first().map(|a| a.event_id.as_str());
    let tail_alerts = se.alerts.get(1..).unwrap_or(&[]);
    let has_dup_lead = lead_alert_id
        .is_some_and(|lead_id| tail_alerts.iter().any(|a| a.event_id.as_str() == lead_id));
    let other_alerts_total = if has_dup_lead {
        tail_alerts
            .iter()
            .filter(|a| Some(a.event_id.as_str()) != lead_alert_id)
            .count()
    } else {
        tail_alerts.len()
    };
    let alerts_windowed = other_alerts_total > SENTINEL_ALERTS_WINDOW_SIZE;
    let policies_windowed = se.policies.len() > SENTINEL_POLICIES_WINDOW_SIZE;
    let app_key = if alerts_windowed || policies_windowed {
        app_window_key(app)
    } else {
        0
    };
    let (alert_start, alert_end, pol_start, pol_end) = if alerts_windowed || policies_windowed {
        let mut map = sentinel_window_store().lock();
        if map.len() >= MAX_TRACKED_APP_WINDOWS && !map.contains_key(&app_key) {
            map.clear();
        }
        let st = map.entry(app_key).or_default();
        let (a_start, a_end) = resolve_paged_window(
            st.alerts_start,
            other_alerts_total,
            SENTINEL_ALERTS_WINDOW_SIZE,
        );
        let (p_start, p_end) = resolve_paged_window(
            st.policies_start,
            se.policies.len(),
            SENTINEL_POLICIES_WINDOW_SIZE,
        );
        st.alerts_start = a_start;
        st.policies_start = p_start;
        (a_start, a_end, p_start, p_end)
    } else {
        (0, other_alerts_total, 0, se.policies.len())
    };

    // Additional open alerts & handled events (excludes lead alert above so nothing duplicates!)
    let mut alerts_list = column![
        text("Other Incidents & Handled Activity")
            .size(16.5)
            .font(font_sans_medium())
            .color(ink_c),
        section_rule(theme),
    ]
    .spacing(8);

    let visible_alerts_slice = if has_dup_lead {
        &[]
    } else {
        tail_alerts.get(alert_start..alert_end).unwrap_or(&[])
    };
    let visible_alerts_iter = if has_dup_lead {
        tail_alerts.iter().take(0)
    } else {
        visible_alerts_slice
            .iter()
            .take(SENTINEL_ALERTS_WINDOW_SIZE.max(other_alerts_total))
    };
    let fallback_alerts_iter = if has_dup_lead {
        Some(
            tail_alerts
                .iter()
                .filter(|a| Some(a.event_id.as_str()) != lead_alert_id)
                .skip(alert_start)
                .take(alert_end.saturating_sub(alert_start)),
        )
    } else {
        None
    };

    for alert in visible_alerts_iter.chain(fallback_alerts_iter.into_iter().flatten()) {
        let (ws, wl, wt) = who_must_act_badge_props(alert.who_must_act, &alert.outcome_label);
        let expanded = app.expanded_sentinel_details.contains(&alert.event_id);
        let plain = if alert.plain_verdict.trim().is_empty() {
            alert.summary.clone()
        } else {
            alert.plain_verdict.clone()
        };
        let block_txt = format_grouped_block(alert.block_number, locale);
        let policy_label = humanize_policy_id(&alert.policy_id);
        let trigger_label = humanize_if_snake(&alert.trigger_kind);

        let mut summary_col = column![
            row![
                status_badge(ws, wl, wt, theme),
                text(format!("{} · {trigger_label}", alert.chain_label))
                    .size(13.0)
                    .font(font_sans_medium())
                    .color(ink_c),
                text(format!("· {policy_label} · Block {block_txt}"))
                    .size(11.4)
                    .font(font_mono())
                    .color(ink3_c),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            text(plain).size(12.8).font(font_sans()).color(ink2_c),
        ]
        .spacing(4)
        .width(Length::Fill);

        if expanded {
            let frames_str = format_frame_indices(&alert.top_frame_indices);
            summary_col = summary_col.push(
                container(
                    text(format!(
                        "GuardV2 {}  ·  ONNX Tier B frames {frames_str}  ·  ΔL {} vs C_total {}  ·  policy {}",
                        alert.guard_selector,
                        format_grouped_bps(alert.avoided_loss_bps, locale),
                        format_grouped_bps(alert.exit_cost_bps, locale),
                        alert.policy_id,
                    ))
                    .size(11.0)
                    .font(font_mono())
                    .color(ink3_c),
                )
                .width(Length::Fill)
                .padding([6, 10])
                .style(move |_t| container::Style {
                    background: Some(Background::Color(well)),
                    border: Border {
                        color: rule,
                        width: 1.0,
                        radius: radius::INPUT.into(),
                    },
                    ..container::Style::default()
                }),
            );
        }

        let can_snooze = alert.resolved || !matches!(alert.severity, SentinelSeverity::Critical);
        let mut alert_btns = row![
            ghost_chip_button(
                if expanded { "Hide details" } else { "Details" },
                expanded,
                DesktopMessage::ToggleSentinelDetails(alert.event_id.clone()),
                theme,
            ),
            ghost_chip_button(
                if alert.acknowledged { "Ack'd" } else { "Ack" },
                alert.acknowledged,
                DesktopMessage::AckSentinelAlert(alert.event_id.clone()),
                theme,
            ),
            ghost_chip_button_opt(
                if alert.resolved {
                    "Resolved"
                } else {
                    "Resolve"
                },
                alert.resolved,
                (!alert.resolved)
                    .then_some(DesktopMessage::ResolveSentinelAlert(alert.event_id.clone(),)),
                theme,
            ),
            ghost_chip_button_opt(
                if !can_snooze {
                    "No snooze"
                } else if alert.silenced_until_unix_ms.is_some() {
                    "Snoozed"
                } else {
                    "Snooze 1h"
                },
                alert.silenced_until_unix_ms.is_some(),
                can_snooze.then_some(DesktopMessage::SilenceSentinelAlert(alert.event_id.clone())),
                theme,
            ),
        ]
        .spacing(6);
        if !alert.resolved
            && matches!(
                alert.who_must_act,
                WhoMustAct::UserActionRequired | WhoMustAct::MultiSigCoSignNeeded
            )
        {
            alert_btns = alert_btns.push(ghost_chip_button(
                "Prepare exit",
                true,
                DesktopMessage::PrepareSentinelExit(alert.event_id.clone()),
                theme,
            ));
        }

        alerts_list = alerts_list
            .push(
                row![
                    summary_col,
                    column![
                        text(if alert.at_risk_display.is_empty() {
                            format_grouped_bps(alert.avoided_loss_bps, locale)
                        } else {
                            alert.at_risk_display.clone()
                        })
                        .size(13.5)
                        .font(font_mono())
                        .color(ink_c),
                        alert_btns,
                    ]
                    .spacing(6)
                    .align_x(Alignment::End),
                ]
                .spacing(16)
                .align_y(Alignment::Center),
            )
            .push(section_rule(theme));
    }

    if alerts_windowed {
        let page_num = alert_start / SENTINEL_ALERTS_WINDOW_SIZE + 1;
        let total_pages = other_alerts_total.div_ceil(SENTINEL_ALERTS_WINDOW_SIZE);
        let max_start = total_pages
            .saturating_sub(1)
            .saturating_mul(SENTINEL_ALERTS_WINDOW_SIZE);
        let can_prev = alert_start > 0;
        let can_next = alert_end < other_alerts_total;
        let prev_start = alert_start.saturating_sub(SENTINEL_ALERTS_WINDOW_SIZE);
        let next_start = alert_start
            .saturating_add(SENTINEL_ALERTS_WINDOW_SIZE)
            .min(max_start);

        let expanded_off_page_idx = if app.expanded_sentinel_details.is_empty() {
            None
        } else {
            tail_alerts
                .iter()
                .filter(|a| Some(a.event_id.as_str()) != lead_alert_id)
                .enumerate()
                .find_map(|(idx, a)| {
                    ((idx < alert_start || idx >= alert_end)
                        && app.expanded_sentinel_details.contains(&a.event_id))
                    .then_some(idx)
                })
        };

        let mut alert_pager = row![
            text(format!(
                "Showing alerts {}\u{2013}{} of {} \u{00b7} page {}/{}",
                format_grouped_u128(
                    u128::try_from(alert_start.saturating_add(1)).unwrap_or(1),
                    locale
                ),
                format_grouped_u128(u128::try_from(alert_end).unwrap_or(0), locale),
                format_grouped_u128(u128::try_from(other_alerts_total).unwrap_or(0), locale),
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

        if let Some(exp_idx) = expanded_off_page_idx {
            let target_start =
                (exp_idx / SENTINEL_ALERTS_WINDOW_SIZE).saturating_mul(SENTINEL_ALERTS_WINDOW_SIZE);
            alert_pager = alert_pager.push(pager_chip_button(
                format!("Jump to expanded (#{})", exp_idx.saturating_add(1)),
                true,
                Some(move || {
                    set_alerts_window_start(app_key, target_start, other_alerts_total);
                    DesktopMessage::Noop
                }),
                theme,
            ));
        }

        alert_pager = alert_pager
            .push(pager_chip_button(
                "First",
                false,
                can_prev.then_some(move || {
                    set_alerts_window_start(app_key, 0, other_alerts_total);
                    DesktopMessage::Noop
                }),
                theme,
            ))
            .push(pager_chip_button(
                "Prev",
                false,
                can_prev.then_some(move || {
                    set_alerts_window_start(app_key, prev_start, other_alerts_total);
                    DesktopMessage::Noop
                }),
                theme,
            ))
            .push(pager_chip_button(
                "Next",
                false,
                can_next.then_some(move || {
                    set_alerts_window_start(app_key, next_start, other_alerts_total);
                    DesktopMessage::Noop
                }),
                theme,
            ))
            .push(pager_chip_button(
                "Last",
                false,
                can_next.then_some(move || {
                    set_alerts_window_start(app_key, max_start, other_alerts_total);
                    DesktopMessage::Noop
                }),
                theme,
            ));

        alerts_list = alerts_list.push(container(alert_pager).width(Length::Fill).padding([4, 0]));
    }

    // 4-chain ExEx feed liveness strip (open hairline cells below fold)
    let mut feeds_row = row![].spacing(18).width(Length::Fill);
    for feed in &se.feeds {
        feeds_row = feeds_row.push(
            column![
                section_rule(theme),
                row![
                    text(feed.chain_label.clone())
                        .size(12.2)
                        .font(font_sans_medium())
                        .color(ink_c)
                        .width(Length::Fill),
                    text(feed.cadence_label.clone())
                        .size(11.0)
                        .font(font_mono())
                        .color(ink3_c),
                ]
                .padding([6, 0]),
                text(format_grouped_block(feed.head_block, locale))
                    .size(13.5)
                    .font(font_mono())
                    .color(ink_c),
                text(format!(
                    "{} ms lag",
                    format_grouped_u128(u128::from(feed.lag_ms), locale)
                ))
                .size(11.2)
                .font(font_mono())
                .color(to_iced(match feed.tone {
                    hpm_app_core::StatusTone::Lagoon => p.lagoon_ink,
                    hpm_app_core::StatusTone::Saffron => p.saffron_ink,
                    hpm_app_core::StatusTone::Garnet => p.garnet_ink,
                    _ => p.ink_2,
                })),
            ]
            .spacing(3)
            .width(Length::FillPortion(1)),
        );
    }

    // Rolling 24h griefing budget gauge
    let cap = se.griefing_budget_cap_bps.max(1);
    let permille =
        u64::from(se.griefing_budget_used_bps.min(cap)).saturating_mul(1_000) / u64::from(cap);
    let used_part = u16::try_from(permille.clamp(1, 1_000)).unwrap_or(1);
    let free_part = 1_000_u16.saturating_sub(used_part);
    let bar_fill = to_iced(p.signal_ink);
    let budget_bar: Element<'a, DesktopMessage> = if free_part == 0 {
        container(text(""))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(move |_t| container::Style {
                background: Some(Background::Color(bar_fill)),
                ..container::Style::default()
            })
            .into()
    } else {
        row![
            container(text(""))
                .width(Length::FillPortion(used_part))
                .height(Length::Fill)
                .style(move |_t| container::Style {
                    background: Some(Background::Color(bar_fill)),
                    ..container::Style::default()
                }),
            container(text(""))
                .width(Length::FillPortion(free_part))
                .height(Length::Fill),
        ]
        .height(Length::Fill)
        .into()
    };

    let budget_section = column![
        row![
            text("Rolling 24h protection budget")
                .size(12.2)
                .font(font_sans_medium())
                .color(ink2_c),
            container(text("")).width(Length::Fill),
            text(format!(
                "{} / {} spent",
                format_grouped_u128(u128::from(se.griefing_budget_used_bps), locale),
                format_grouped_bps(se.griefing_budget_cap_bps, locale),
            ))
            .size(11.8)
            .font(font_mono())
            .color(ink_c),
        ],
        container(budget_bar)
            .width(Length::Fill)
            .height(Length::Fixed(6.0))
            .style(move |_t| container::Style {
                background: Some(Background::Color(well)),
                border: Border {
                    color: rule,
                    width: 1.0,
                    radius: 3.0.into(),
                },
                ..container::Style::default()
            }),
    ]
    .spacing(6);

    // Non-custodial disarm-only policy pause table (`1 position · 1h auto-resume`)
    let mut pol_col = column![
        text("Watched Automation Policies")
            .size(16.5)
            .font(font_sans_medium())
            .color(ink_c),
        text("Disarm-only pause is scoped to 1 position · 1h auto-resume. Does not cancel sent transactions.")
            .size(11.5)
            .font(font_sans())
            .color(ink3_c),
        section_rule(theme),
    ]
    .spacing(6);

    let visible_policies = se.policies.get(pol_start..pol_end).unwrap_or(&[]);
    for pol in visible_policies {
        let scope_txt = pol
            .position_id
            .as_deref()
            .map_or_else(|| "1 position".to_owned(), humanize_position_id);
        let policy_title = humanize_policy_id(&pol.policy_id);
        let policy_kind = humanize_policy_kind(&pol.kind);
        let (pol_sym, pol_badge_lbl, pol_tone, pol_sub) = match &pol.pause_state {
            PolicyPauseState::Active => (
                GlacierSymbol::Succeeded,
                "Armed".to_owned(),
                BadgeTone::Lagoon,
                format!("Scope: {scope_txt} · 1h auto-resume"),
            ),
            PolicyPauseState::PendingConfirmation => (
                GlacierSymbol::Live,
                "Pause pending…".to_owned(),
                BadgeTone::Signal,
                format!("Scope: {scope_txt} · awaiting guardian confirmation"),
            ),
            PolicyPauseState::PausedConfirmed => {
                let rem_min = pol
                    .paused_until_unix_ms
                    .map_or(60, |u| u.saturating_sub(now_ms) / 60_000);
                (
                    GlacierSymbol::AwaitingApproval,
                    format!("Paused · {rem_min}m left"),
                    BadgeTone::Saffron,
                    format!("Scope: {scope_txt} · confirmed paused ({rem_min}m until auto-resume)"),
                )
            }
            PolicyPauseState::Failed { reason } => (
                GlacierSymbol::Critical,
                "Pause failed".to_owned(),
                BadgeTone::Critical,
                format!("Scope: {scope_txt} · {reason}"),
            ),
        };
        let (btn_lbl, btn_active, btn_enabled) = policy_pause_button_state(pol, now_ms);
        let sub_color = if matches!(pol.pause_state, PolicyPauseState::Failed { .. }) {
            to_iced(p.garnet_ink)
        } else {
            ink3_c
        };
        pol_col = pol_col
            .push(
                row![
                    status_badge(pol_sym, pol_badge_lbl, pol_tone, theme),
                    column![
                        text(format!("{policy_title} · {policy_kind}"))
                            .size(13.0)
                            .font(font_sans_medium())
                            .color(ink_c),
                        text(pol_sub).size(11.2).font(font_sans()).color(sub_color),
                    ]
                    .spacing(1)
                    .width(Length::Fill),
                    ghost_chip_button_opt(
                        btn_lbl,
                        btn_active,
                        btn_enabled.then_some(DesktopMessage::PausePolicy {
                            policy_id: pol.policy_id.clone(),
                            position_id: pol.position_id.clone(),
                        }),
                        theme,
                    ),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .push(section_rule(theme));
    }

    if policies_windowed {
        let total_policies = se.policies.len();
        let page_num = pol_start / SENTINEL_POLICIES_WINDOW_SIZE + 1;
        let total_pages = total_policies.div_ceil(SENTINEL_POLICIES_WINDOW_SIZE);
        let max_start = total_pages
            .saturating_sub(1)
            .saturating_mul(SENTINEL_POLICIES_WINDOW_SIZE);
        let can_prev = pol_start > 0;
        let can_next = pol_end < total_policies;
        let prev_start = pol_start.saturating_sub(SENTINEL_POLICIES_WINDOW_SIZE);
        let next_start = pol_start
            .saturating_add(SENTINEL_POLICIES_WINDOW_SIZE)
            .min(max_start);

        let pol_pager = row![
            text(format!(
                "Showing policies {}\u{2013}{} of {} \u{00b7} page {}/{}",
                format_grouped_u128(
                    u128::try_from(pol_start.saturating_add(1)).unwrap_or(1),
                    locale
                ),
                format_grouped_u128(u128::try_from(pol_end).unwrap_or(0), locale),
                format_grouped_u128(u128::try_from(total_policies).unwrap_or(0), locale),
                page_num,
                total_pages,
            ))
            .size(11.4)
            .font(font_mono())
            .color(ink3_c),
            container(text("")).width(Length::Fill),
            pager_chip_button(
                "First",
                false,
                can_prev.then_some(move || {
                    set_policies_window_start(app_key, 0, total_policies);
                    DesktopMessage::Noop
                }),
                theme,
            ),
            pager_chip_button(
                "Prev",
                false,
                can_prev.then_some(move || {
                    set_policies_window_start(app_key, prev_start, total_policies);
                    DesktopMessage::Noop
                }),
                theme,
            ),
            pager_chip_button(
                "Next",
                false,
                can_next.then_some(move || {
                    set_policies_window_start(app_key, next_start, total_policies);
                    DesktopMessage::Noop
                }),
                theme,
            ),
            pager_chip_button(
                "Last",
                false,
                can_next.then_some(move || {
                    set_policies_window_start(app_key, max_start, total_policies);
                    DesktopMessage::Noop
                }),
                theme,
            ),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        pol_col = pol_col.push(container(pol_pager).width(Length::Fill).padding([4, 0]));
    }

    let mut page_col = column![].spacing(22).max_width(1_240.0).width(Length::Fill);
    if let Some(hb) = heartbeat_banner {
        page_col = page_col.push(hb);
    }
    if let Some(ov) = overnight_row {
        page_col = page_col.push(ov);
    }
    page_col = page_col
        .push(lead_card)
        .push(alerts_list)
        .push(feeds_row)
        .push(budget_section)
        .push(pol_col);

    let body = page_body(
        container(page_col)
            .width(Length::Fill)
            .align_x(Alignment::Center)
            .into(),
    );

    column![sub_bar, header, body].width(Length::Fill).into()
}

fn policy_pause_button_state(
    pol: &hpm_app_core::PolicyStatusView,
    now_ms: u64,
) -> (String, bool, bool) {
    match &pol.pause_state {
        PolicyPauseState::Active => ("Pause · 1 pos · 1h".to_owned(), false, true),
        PolicyPauseState::PendingConfirmation => ("Confirming pause…".to_owned(), true, false),
        PolicyPauseState::PausedConfirmed => {
            let rem_min = pol
                .paused_until_unix_ms
                .map_or(60, |u| u.saturating_sub(now_ms) / 60_000);
            (format!("Paused ({rem_min}m)"), true, false)
        }
        PolicyPauseState::Failed { .. } => ("Retry pause · 1h".to_owned(), false, true),
    }
}

fn format_grouped_block(block_number: u64, locale: Locale) -> String {
    format!("#{}", format_grouped_u128(u128::from(block_number), locale))
}

fn format_grouped_bps(bps: u32, locale: Locale) -> String {
    format!("{} bps", format_grouped_u128(u128::from(bps), locale))
}

fn format_frame_indices(indices: &[u16]) -> String {
    if indices.is_empty() {
        return "none".to_owned();
    }
    let joined = indices
        .iter()
        .map(|idx| format!("#{idx}"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[{joined}]")
}

fn humanize_position_id(raw: &str) -> String {
    match raw.trim() {
        "pos_base_pendle_pt" => "Pendle v4 PT-Beefy CLM (Base)".to_owned(),
        "pos_op_velodrome" => "Velodrome Stable Vault (Optimism)".to_owned(),
        "pos_base_aero_cl" => "Aerodrome Slipstream WETH/USDC (Base)".to_owned(),
        "pos_eth_aave_v3" => "Aave v3 wstETH / USDC Carry (Ethereum)".to_owned(),
        "pos_arb_morpho" => "Morpho Blue cbBTC Vault (Arbitrum)".to_owned(),
        other => {
            let trimmed = other.strip_prefix("pos_").unwrap_or(other);
            humanize_snake_title(trimmed)
        }
    }
}

fn humanize_policy_id(raw: &str) -> String {
    match raw.trim() {
        "base_clmm_shield" => "Base CLMM Shield".to_owned(),
        "op_stable_compound" => "Optimism Stable Compound".to_owned(),
        other => humanize_snake_title(other),
    }
}

fn humanize_policy_kind(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "protect" => "Protection".to_owned(),
        "compound" => "Auto-compound".to_owned(),
        "rebalance" => "Rebalance".to_owned(),
        _ => humanize_snake_title(raw),
    }
}

fn humanize_if_snake(raw: &str) -> String {
    if raw.contains('_') {
        humanize_snake_title(raw)
    } else {
        raw.to_owned()
    }
}

fn humanize_snake_title(raw: &str) -> String {
    let mut out = String::new();
    for (idx, word) in raw.split(['_', '-']).filter(|w| !w.is_empty()).enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let lower = word.to_ascii_lowercase();
        let mapped = match lower.as_str() {
            "clmm" => Some("CLMM"),
            "clm" => Some("CLM"),
            "usdc" => Some("USDC"),
            "weth" => Some("WETH"),
            "eth" => Some("Ethereum"),
            "op" => Some("Optimism"),
            "arb" => Some("Arbitrum"),
            "pt" => Some("PT"),
            "sy" => Some("SY"),
            "lp" => Some("LP"),
            "rpc" => Some("RPC"),
            "amm" => Some("AMM"),
            "dex" => Some("DEX"),
            "nft" => Some("NFT"),
            "btc" => Some("BTC"),
            "tvl" => Some("TVL"),
            _ => None,
        };
        if let Some(acronym) = mapped {
            out.push_str(acronym);
        } else {
            let mut chars = lower.chars();
            if let Some(first) = chars.next() {
                out.extend(first.to_uppercase());
                out.push_str(chars.as_str());
            }
        }
    }
    if out.is_empty() { raw.to_owned() } else { out }
}

#[cfg(test)]
mod tests {
    use hpm_app_core::Locale;

    use super::{
        SENTINEL_ALERTS_WINDOW_SIZE, SENTINEL_POLICIES_WINDOW_SIZE, format_grouped_block,
        format_grouped_bps, humanize_policy_id, humanize_position_id, resolve_paged_window,
    };

    #[test]
    fn formats_blocks_and_bps_with_locale_grouping() {
        assert_eq!(
            format_grouped_block(54_218_400, Locale::EnUs),
            "#54,218,400"
        );
        assert_eq!(
            format_grouped_block(54_218_400, Locale::DeCh),
            "#54\u{2019}218\u{2019}400"
        );
        assert_eq!(format_grouped_bps(1_420, Locale::EnUs), "1,420 bps");
        assert_eq!(format_grouped_bps(1_420, Locale::DeCh), "1\u{2019}420 bps");
    }

    #[test]
    fn humanizes_known_and_fallback_policy_and_position_ids() {
        assert_eq!(
            humanize_position_id("pos_base_pendle_pt"),
            "Pendle v4 PT-Beefy CLM (Base)"
        );
        assert_eq!(
            humanize_position_id("pos_op_velodrome"),
            "Velodrome Stable Vault (Optimism)"
        );
        assert_eq!(
            humanize_position_id("pos_arb_curve_lp"),
            "Arbitrum Curve LP"
        );
        assert_eq!(humanize_policy_id("base_clmm_shield"), "Base CLMM Shield");
        assert_eq!(
            humanize_policy_id("op_stable_compound"),
            "Optimism Stable Compound"
        );
    }

    #[test]
    fn sentinel_window_bounds_cover_small_and_large_lists_without_drift() {
        // Small demo fixtures stay unwindowed from 0..len.
        assert_eq!(
            resolve_paged_window(0, 1, SENTINEL_ALERTS_WINDOW_SIZE),
            (0, 1)
        );
        assert_eq!(
            resolve_paged_window(0, 2, SENTINEL_POLICIES_WINDOW_SIZE),
            (0, 2)
        );
        assert_eq!(resolve_paged_window(32, 2, 12), (0, 2));

        // 499 secondary alerts page cleanly across 42 pages reaching the final partial page.
        assert_eq!(resolve_paged_window(0, 499, 12), (0, 12));
        assert_eq!(resolve_paged_window(12, 499, 12), (12, 24));
        assert_eq!(resolve_paged_window(492, 499, 12), (492, 499));
        // Overshoot clamps cleanly to the last page start.
        assert_eq!(resolve_paged_window(999, 499, 12), (492, 499));

        // 100 policies page cleanly across 9 pages (final partial page 96..100).
        assert_eq!(resolve_paged_window(0, 100, 12), (0, 12));
        assert_eq!(resolve_paged_window(96, 100, 12), (96, 100));
        assert_eq!(resolve_paged_window(200, 100, 12), (96, 100));
    }
}
