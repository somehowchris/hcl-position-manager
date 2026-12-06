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

use hpm_app_core::{Route, SentinelSeverity, WhoMustAct};
use hpm_desktop_theme::{DesktopTheme, GlacierSymbol, radius};
use hpm_desktop_ui::{
    BadgeTone, font_mono, font_sans, font_sans_medium, map_status_tone, status_badge, to_iced,
};
use iced::widget::{column, container, row, text};
use iced::{Alignment, Background, Border, Element, Length};

use crate::store::{DesktopMessage, HpmDesktopApp};
use crate::views::{
    dark_sub_bar, ghost_chip_button, operate_hero_band, page_body, primary_action_button,
    section_rule,
};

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

    let overall_sym = match se.overall_severity {
        SentinelSeverity::Nominal => GlacierSymbol::FinalSealed,
        SentinelSeverity::Caution => GlacierSymbol::Caution,
        SentinelSeverity::High | SentinelSeverity::Critical => GlacierSymbol::Critical,
    };
    let header = operate_hero_band(
        "Sentinel Shield",
        se.summary.clone(),
        Some(status_badge(
            overall_sym,
            format!("{} unacknowledged", se.unacknowledged_count),
            map_status_tone(se.overall_severity.tone()),
            theme,
        )),
        theme,
    );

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
                "Est. {} bps avoided vs {} bps exit cost",
                lead.avoided_loss_bps, lead.exit_cost_bps
            )
        } else {
            lead.at_risk_display.clone()
        };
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
        if matches!(
            lead.who_must_act,
            WhoMustAct::UserActionRequired | WhoMustAct::MultiSigCoSignNeeded
        ) {
            action_row = action_row.push(primary_action_button(
                "Review exit in Review Desk",
                DesktopMessage::Navigate(Route::Review),
                theme,
            ));
        }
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
            .push(ghost_chip_button(
                if lead.silenced_until_unix_ms.is_some() {
                    "Snoozed 1h"
                } else {
                    "Snooze 1h"
                },
                lead.silenced_until_unix_ms.is_some(),
                DesktopMessage::SilenceSentinelAlert(lead.event_id.clone()),
                theme,
            ));
        if let Some(pol) = matching_pol {
            action_row = action_row
                .push(container(text("")).width(Length::Fill))
                .push(ghost_chip_button(
                    if pol.paused {
                        "Paused · 1h auto-resume"
                    } else {
                        "Pause · 1 position · 1h auto-resume"
                    },
                    pol.paused,
                    DesktopMessage::PausePolicy(pol.policy_id.clone()),
                    theme,
                ));
        }

        container(
            column![
                // Chunk 1: Who must act badge + chain/time
                row![
                    status_badge(who_sym, who_label, who_tone, theme),
                    text(format!("{} · {} · Block #{}", lead.chain_label, lead.trigger_kind, lead.block_number))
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
                    .color(if is_crit { to_iced(p.garnet_ink) } else { ink_c }),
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
                            "Saves {} bps vs {} bps exit cost",
                            lead.avoided_loss_bps, lead.exit_cost_bps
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
            .spacing(14),
        )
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
    // Additional open alerts & handled events (excludes lead alert above so nothing duplicates!)
    let mut alerts_list = column![
        text("Other Incidents & Handled Activity")
            .size(16.5)
            .font(font_sans_medium())
            .color(ink_c),
        section_rule(theme),
    ]
    .spacing(8);

    for alert in se
        .alerts
        .iter()
        .filter(|a| Some(a.event_id.as_str()) != lead_alert_id)
    {
        let (ws, wl, wt) = who_must_act_badge_props(alert.who_must_act, &alert.outcome_label);
        let frames_str = alert
            .top_frame_indices
            .iter()
            .map(|idx| format!("#{idx}"))
            .collect::<Vec<_>>()
            .join(", ");
        let plain = if alert.plain_verdict.trim().is_empty() {
            alert.summary.clone()
        } else {
            alert.plain_verdict.clone()
        };
        alerts_list = alerts_list
            .push(
                row![
                    column![
                        row![
                            status_badge(ws, wl, wt, theme),
                            text(format!("{} · {}", alert.chain_label, alert.trigger_kind))
                                .size(13.0)
                                .font(font_sans_medium())
                                .color(ink_c),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                        text(plain).size(12.8).font(font_sans()).color(ink2_c),
                        text(format!(
                            "GuardV2 {}  ·  ONNX Tier B frames [{}]  ·  ΔL {} bps vs C_total {} bps  ·  policy {}",
                            alert.guard_selector,
                            frames_str,
                            alert.avoided_loss_bps,
                            alert.exit_cost_bps,
                            alert.policy_id
                        ))
                        .size(11.2)
                        .font(font_mono())
                        .color(ink3_c),
                    ]
                    .spacing(4)
                    .width(Length::Fill),
                    column![
                        text(if alert.at_risk_display.is_empty() {
                            format!("{} bps", alert.avoided_loss_bps)
                        } else {
                            alert.at_risk_display.clone()
                        })
                        .size(13.5)
                        .font(font_mono())
                        .color(ink_c),
                        row![
                            ghost_chip_button(
                                if alert.acknowledged { "Ack'd" } else { "Ack" },
                                alert.acknowledged,
                                DesktopMessage::AckSentinelAlert(alert.event_id.clone()),
                                theme,
                            ),
                            ghost_chip_button(
                                if alert.silenced_until_unix_ms.is_some() {
                                    "Snoozed"
                                } else {
                                    "Snooze 1h"
                                },
                                alert.silenced_until_unix_ms.is_some(),
                                DesktopMessage::SilenceSentinelAlert(alert.event_id.clone()),
                                theme,
                            ),
                        ]
                        .spacing(6),
                    ]
                    .spacing(6)
                    .align_x(Alignment::End),
                ]
                .spacing(16)
                .align_y(Alignment::Center),
            )
            .push(section_rule(theme));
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
                text(format!("#{}", feed.head_block))
                    .size(13.5)
                    .font(font_mono())
                    .color(ink_c),
                text(format!("{} ms lag", feed.lag_ms))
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
                "{} / {} bps spent",
                se.griefing_budget_used_bps, se.griefing_budget_cap_bps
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

    for pol in &se.policies {
        let scope_txt = pol
            .position_id
            .as_deref()
            .map_or_else(|| "1 position".to_owned(), |id| format!("position {id}"));
        pol_col = pol_col
            .push(
                row![
                    status_badge(
                        if pol.paused {
                            GlacierSymbol::AwaitingApproval
                        } else {
                            GlacierSymbol::Succeeded
                        },
                        if pol.paused { "Paused" } else { "Armed" },
                        if pol.paused {
                            BadgeTone::Saffron
                        } else {
                            BadgeTone::Lagoon
                        },
                        theme,
                    ),
                    column![
                        text(format!("{} ({})", pol.policy_id, pol.kind))
                            .size(12.5)
                            .font(font_mono())
                            .color(ink_c),
                        text(format!("Scope: {scope_txt} · 1h auto-resume"))
                            .size(11.0)
                            .font(font_sans())
                            .color(ink3_c),
                    ]
                    .spacing(1)
                    .width(Length::Fill),
                    ghost_chip_button(
                        if pol.paused {
                            "Paused · 1h auto-resume"
                        } else {
                            "Pause · 1 pos · 1h"
                        },
                        pol.paused,
                        DesktopMessage::PausePolicy(pol.policy_id.clone()),
                        theme,
                    ),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .push(section_rule(theme));
    }

    let body = page_body(
        container(
            column![lead_card, alerts_list, feeds_row, budget_section, pol_col]
                .spacing(22)
                .max_width(1_240.0)
                .width(Length::Fill),
        )
        .width(Length::Fill)
        .align_x(Alignment::Center)
        .into(),
    );

    column![sub_bar, header, body].width(Length::Fill).into()
}
