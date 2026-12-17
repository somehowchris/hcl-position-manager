//! `<60s` First-Run Calm Onboarding View (`SPEC-17`, Fable 5.2).
//!
//! Offers 4 zero-custody entry paths mapped directly to [`hpm_app_core::OnboardingStage`]:
//! 1. **Demo portfolio** — offline fixture exploration in 1 click (zero setup, zero custody)
//! 2. **Watch-only address** — inspect any public EVM `0x…` address via local RPC (`ADR-010`)
//! 3. **Auto-discover local `hpm-api`** — scans loopback `127.0.0.1:8080` / LAN mDNS (RPC-only)
//! 4. **Pair mobile via `HPM-LINK/1` QR** — native scannable QR + 6-char BLAKE3 visual SAS.

use hpm_app_core::{HistoryQueryStatus, OnboardingStage};
use hpm_desktop_theme::{DesktopTheme, GlacierSymbol};
use hpm_desktop_ui::{
    BadgeTone, alpine_peak_on_field, contour_horizon_band, font_brand_serif, font_display,
    font_mono, font_sans, font_sans_medium, glacier_input_style, status_badge, status_glyph,
    to_iced,
};
use iced::widget::{button, column, container, qr_code, row, text, text_input};
use iced::{Alignment, Background, Border, Element, Length, Padding};

use crate::store::{BackendProbeStatus, DesktopMessage, HpmDesktopApp};
use crate::views::{ghost_chip_button, primary_action_button, section_rule};

/// Render the calm `<60s` First-Run Onboarding screen.
#[must_use]
pub fn view<'a>(app: &'a HpmDesktopApp, theme: &DesktopTheme) -> Element<'a, DesktopMessage> {
    let p = &theme.palette;
    let stage = app.snapshot.shell.onboarding_stage;
    let field_bg = to_iced(p.glacier_field);
    let fg_field = to_iced(p.on_glacier_field);
    let ink = to_iced(p.ink);
    let ink2 = to_iced(p.ink_2);
    let ink3 = to_iced(p.ink_3);
    let surface = to_iced(p.surface);
    let raised = to_iced(p.raised);
    let rule = to_iced(p.line_hair);
    let sig_ink = to_iced(p.signal_ink);
    let sig_wash = to_iced(p.signal_wash);
    let bw = theme.materials.tokens.control_border_px;
    let has_pairing = !app.link_sas_code.trim().is_empty() && app.link_qr_data.is_some();
    let sas_display = if has_pairing {
        format_sas_hyphenated(&app.link_sas_code)
    } else {
        "Not paired".to_owned()
    };

    let hero = container(
        column![
            row![
                alpine_peak_on_field(theme, 26.0),
                text("Glacier")
                    .size(30.0)
                    .font(font_brand_serif())
                    .color(fg_field),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            text("Know what you can exit with.")
                .size((theme.type_scale.verdict_px * 0.86).clamp(34.0, 52.0))
                .font(font_display())
                .color(fg_field)
                .align_x(Alignment::Center),
            text("Zero private keys. Local RPC-only verification. Ready in under a minute.")
                .size(14.5)
                .font(font_sans())
                .color(fg_field.scale_alpha(0.80))
                .align_x(Alignment::Center),
        ]
        .spacing(12)
        .align_x(Alignment::Center),
    )
    .width(Length::Fill)
    .align_x(Alignment::Center)
    .padding(Padding {
        top: 38.0,
        right: 32.0,
        bottom: 22.0,
        left: 32.0,
    })
    .style(move |_t| container::Style {
        background: Some(Background::Color(field_bg)),
        ..container::Style::default()
    });

    let horizon = contour_horizon_band(theme, 188.0);

    let card_option = |title: &'static str,
                       desc: &'static str,
                       meta: String,
                       sym: GlacierSymbol,
                       active: bool,
                       target: OnboardingStage|
     -> Element<'a, DesktopMessage> {
        let bg_c = if active { sig_wash } else { surface };
        let border_c = if active { sig_ink } else { rule };
        button(
            column![
                row![
                    status_glyph(sym, theme, 16.0),
                    text(title)
                        .size(14.5)
                        .font(font_sans_medium())
                        .color(ink)
                        .width(Length::Fill),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                text(desc).size(12.5).font(font_sans()).color(ink2),
                container(text("")).height(Length::Fill),
                text(meta).size(11.2).font(font_mono()).color(ink3),
            ]
            .spacing(6)
            .height(Length::Fill),
        )
        .on_press(DesktopMessage::SetOnboardingStage(target))
        .width(Length::FillPortion(1))
        .height(Length::Fixed(128.0))
        .padding([16, 18])
        .style(move |_t, status| {
            let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
            button::Style {
                background: Some(Background::Color(if hovered && !active {
                    raised
                } else {
                    bg_c
                })),
                text_color: ink,
                border: Border {
                    color: if hovered && !active {
                        sig_ink
                    } else {
                        border_c
                    },
                    width: if active { 1.5 } else { bw },
                    radius: 8.0.into(),
                },
                ..button::Style::default()
            }
        })
        .into()
    };

    let options_grid = row![
        card_option(
            "1. Demo portfolio",
            "Preview a certified multi-chain exit, fleet view, and shield alerts.",
            "Instant · No setup".to_owned(),
            GlacierSymbol::FinalSealed,
            stage == OnboardingStage::DemoPortfolio || stage == OnboardingStage::Welcome,
            OnboardingStage::DemoPortfolio,
        ),
        card_option(
            "2. Watch-only address",
            "Inspect any public 0x… wallet or Safe using read-only RPC lookups.",
            "Read-only · Any wallet".to_owned(),
            GlacierSymbol::Simulated,
            stage == OnboardingStage::WatchOnlyAddress,
            OnboardingStage::WatchOnlyAddress,
        ),
        card_option(
            "3. Local node",
            "Connect to your self-hosted hpm-api or eRPC node on loopback or LAN.",
            app.onboarding_api_url.clone(),
            GlacierSymbol::Live,
            stage == OnboardingStage::DiscoveringLocalNode,
            OnboardingStage::DiscoveringLocalNode,
        ),
        card_option(
            "4. Pair mobile (QR)",
            "Link Glacier on iOS or Android for encrypted unsigned handoff.",
            if has_pairing {
                format!("SAS {sas_display}")
            } else {
                "Not paired yet".to_owned()
            },
            GlacierSymbol::AtomicBundle,
            stage == OnboardingStage::PairedReady,
            OnboardingStage::PairedReady,
        ),
    ]
    .spacing(14)
    .width(Length::Fill);

    // Contextual single seated detail panel matching active stage
    let detail_panel: Element<'a, DesktopMessage> = match stage {
        OnboardingStage::WatchOnlyAddress => {
            let mut watch_col = column![
                text("Watch any public EVM address")
                    .size(16.0)
                    .font(font_sans_medium())
                    .color(ink),
                text("No seed phrase or wallet signature is requested. State is read directly through your configured local hpm serve RPC endpoint.")
                    .size(13.0)
                    .font(font_sans())
                    .color(ink2),
                row![
                    text_input("0x… public EVM address or Safe", &app.onboarding_watch_address)
                        .on_input(DesktopMessage::OnboardingAddressChanged)
                        .on_submit(DesktopMessage::SubmitOnboardingWatchAddress)
                        .padding([9, 12])
                        .size(12.5)
                        .font(font_mono())
                        .style(glacier_input_style(theme))
                        .width(Length::Fill),
                    primary_action_button(
                        "Inspect history",
                        DesktopMessage::SubmitOnboardingWatchAddress,
                        theme,
                    ),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            ]
            .spacing(10);
            if let HistoryQueryStatus::Error { detail } = &app.snapshot.history.query_status {
                watch_col = watch_col.push(
                    text(detail.clone())
                        .size(12.0)
                        .font(font_sans_medium())
                        .color(to_iced(p.garnet_ink)),
                );
            }
            container(watch_col)
                .width(Length::Fill)
                .padding([18, 22])
                .style(move |_t| container::Style {
                    background: Some(Background::Color(surface)),
                    border: Border {
                        color: rule,
                        width: bw,
                        radius: 10.0.into(),
                    },
                    ..container::Style::default()
                })
                .into()
        }
        OnboardingStage::DiscoveringLocalNode => {
            let (probe_sym, probe_lbl, probe_tone) = match &app.backend_probe_status {
                BackendProbeStatus::Idle => (
                    GlacierSymbol::Queued,
                    "Not probed yet".to_owned(),
                    BadgeTone::Neutral,
                ),
                BackendProbeStatus::Probing => (
                    GlacierSymbol::Live,
                    "Probing /healthz…".to_owned(),
                    BadgeTone::Signal,
                ),
                BackendProbeStatus::Healthy(info) => (
                    GlacierSymbol::Succeeded,
                    format!("Healthy ({})", info.schema_version),
                    BadgeTone::Lagoon,
                ),
                BackendProbeStatus::Unreachable(_) => (
                    GlacierSymbol::Critical,
                    "Unreachable".to_owned(),
                    BadgeTone::Critical,
                ),
            };
            let mut local_col = column![
                row![
                    text("Connect to local hpm serve RPC node")
                        .size(16.0)
                        .font(font_sans_medium())
                        .color(ink)
                        .width(Length::Fill),
                    status_badge(probe_sym, probe_lbl, probe_tone, theme),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
                text("Zero third-party indexers (ADR-001). Start locally with: hpm serve --rpc-config infra/erpc/erpc.yaml")
                    .size(12.5)
                    .font(font_sans())
                    .color(ink2),
                row![
                    text_input("http://127.0.0.1:8787", &app.onboarding_api_url)
                        .on_input(DesktopMessage::OnboardingApiUrlChanged)
                        .on_submit(DesktopMessage::ConnectLiveBackend)
                        .padding([9, 12])
                        .size(12.5)
                        .font(font_mono())
                        .style(glacier_input_style(theme))
                        .width(Length::Fill),
                    ghost_chip_button("Probe node", false, DesktopMessage::ProbeLocalBackend, theme),
                    primary_action_button(
                        "Connect Live Node",
                        DesktopMessage::ConnectLiveBackend,
                        theme,
                    ),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            ]
            .spacing(10);
            if let BackendProbeStatus::Unreachable(err) = &app.backend_probe_status {
                local_col = local_col.push(
                    text(err.clone())
                        .size(11.8)
                        .font(font_mono())
                        .color(to_iced(p.garnet_ink)),
                );
            }
            container(local_col)
                .width(Length::Fill)
                .padding([18, 22])
                .style(move |_t| container::Style {
                    background: Some(Background::Color(surface)),
                    border: Border {
                        color: rule,
                        width: bw,
                        radius: 10.0.into(),
                    },
                    ..container::Style::default()
                })
                .into()
        }
        OnboardingStage::PairedReady => {
            let qr_box: Element<'a, DesktopMessage> = if let Some(data) = &app.link_qr_data {
                container(
                    qr_code(data)
                        .total_size(124.0)
                        .style(move |_t| qr_code::Style {
                            cell: ink,
                            background: raised,
                        }),
                )
                .padding(8)
                .style(move |_t| container::Style {
                    background: Some(Background::Color(raised)),
                    border: Border {
                        color: rule,
                        width: 1.0,
                        radius: 6.0.into(),
                    },
                    ..container::Style::default()
                })
                .into()
            } else {
                container(
                    text("No active pairing")
                        .size(11.5)
                        .font(font_mono())
                        .color(ink3),
                )
                .width(Length::Fixed(140.0))
                .height(Length::Fixed(140.0))
                .align_x(Alignment::Center)
                .align_y(Alignment::Center)
                .style(move |_t| container::Style {
                    background: Some(Background::Color(raised)),
                    border: Border {
                        color: rule,
                        width: 1.0,
                        radius: 6.0.into(),
                    },
                    ..container::Style::default()
                })
                .into()
            };
            container(
                row![
                    qr_box,
                    column![
                        text("Pair mobile companion via HPM-LINK/1")
                            .size(16.0)
                            .font(font_sans_medium())
                            .color(ink),
                        text(if has_pairing {
                            "Scan this code in Glacier on iOS or Android, then confirm the 6-character verification code matches on both screens."
                        } else {
                            "Connect a local hpm serve node first, then initiate an HPM-LINK/1 session to generate a cryptographic pairing QR and 6-char SAS."
                        })
                            .size(13.0)
                            .font(font_sans())
                            .color(ink2),
                        text(format!("Visual SAS:  {sas_display}"))
                            .size(18.0)
                            .font(font_mono())
                            .color(if has_pairing { ink } else { ink3 }),
                        row![
                            primary_action_button(
                                "Connect Live Node",
                                DesktopMessage::SetOnboardingStage(
                                    OnboardingStage::DiscoveringLocalNode
                                ),
                                theme,
                            ),
                            ghost_chip_button(
                                "Inspect handoff preflight",
                                false,
                                DesktopMessage::OpenCertificateInspect,
                                theme,
                            ),
                        ]
                        .spacing(8),
                    ]
                    .spacing(8)
                    .width(Length::Fill),
                ]
                .spacing(20)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([16, 22])
            .style(move |_t| container::Style {
                background: Some(Background::Color(surface)),
                border: Border {
                    color: rule,
                    width: bw,
                    radius: 10.0.into(),
                },
                ..container::Style::default()
            })
            .into()
        }
        OnboardingStage::Welcome | OnboardingStage::DemoPortfolio => {
            let mut row_content = row![
                column![
                    text("Explore offline demo portfolio")
                        .size(16.0)
                        .font(font_sans_medium())
                        .color(ink),
                    text("Explicit opt-in preview with synthetic multi-chain positions, Sentinel alerts, and Bridge Sagas. Signing and unsigned export remain permanently locked.")
                        .size(13.0)
                        .font(font_sans())
                        .color(ink2),
                    row![
                        primary_action_button(
                            "Explore Demo Portfolio",
                            DesktopMessage::EnterDemoMode,
                            theme,
                        ),
                        ghost_chip_button(
                            "Connect Live Node",
                            false,
                            DesktopMessage::SetOnboardingStage(
                                OnboardingStage::DiscoveringLocalNode
                            ),
                            theme,
                        ),
                        text("Signing stays locked in demo mode.")
                            .size(12.0)
                            .font(font_sans())
                            .color(ink3),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                ]
                .spacing(10)
                .width(Length::Fill),
            ]
            .spacing(20)
            .align_y(Alignment::Center);

            if has_pairing && let Some(data) = &app.link_qr_data {
                let qr_thumb =
                    container(
                        qr_code(data)
                            .total_size(96.0)
                            .style(move |_t| qr_code::Style {
                                cell: ink,
                                background: raised,
                            }),
                    )
                    .padding(6)
                    .style(move |_t| container::Style {
                        background: Some(Background::Color(raised)),
                        border: Border {
                            color: rule,
                            width: 1.0,
                            radius: 6.0.into(),
                        },
                        ..container::Style::default()
                    });
                row_content = row_content.push(
                    column![
                        qr_thumb,
                        text(format!("SAS {sas_display}"))
                            .size(11.0)
                            .font(font_mono())
                            .color(ink3),
                    ]
                    .spacing(4)
                    .align_x(Alignment::Center),
                );
            }

            container(row_content)
                .width(Length::Fill)
                .padding([16, 22])
                .style(move |_t| container::Style {
                    background: Some(Background::Color(surface)),
                    border: Border {
                        color: rule,
                        width: bw,
                        radius: 10.0.into(),
                    },
                    ..container::Style::default()
                })
                .into()
        }
    };

    let body = container(
        column![
            options_grid,
            detail_panel,
            section_rule(theme),
            row![
                text("Zero custody · Private keys never enter this app")
                    .size(11.5)
                    .font(font_sans())
                    .color(ink3),
                container(text("")).width(Length::Fill),
                text("Local RPC-only verification · Zero third-party indexers")
                    .size(11.5)
                    .font(font_sans())
                    .color(ink3),
            ],
        ]
        .spacing(16)
        .max_width(1_240.0)
        .width(Length::Fill),
    )
    .width(Length::Fill)
    .align_x(Alignment::Center)
    .padding(Padding {
        top: 12.0,
        right: 40.0,
        bottom: 32.0,
        left: 40.0,
    });

    column![hero, horizon, body].width(Length::Fill).into()
}

fn format_sas_hyphenated(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() == 6
        && let (Some(head), Some(tail)) = (trimmed.get(..3), trimmed.get(3..))
    {
        format!("{head}-{tail}")
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::format_sas_hyphenated;

    #[test]
    fn formats_six_char_visual_sas_with_hyphen() {
        assert_eq!(format_sas_hyphenated("23B886"), "23B-886");
        assert_eq!(format_sas_hyphenated("23B-886"), "23B-886");
    }
}
