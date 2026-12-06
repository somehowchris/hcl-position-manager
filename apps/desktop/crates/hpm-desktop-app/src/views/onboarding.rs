//! `<60s` First-Run Calm Onboarding View (`SPEC-17`, Fable 5.2).
//!
//! Offers 4 zero-custody entry paths mapped directly to [`hpm_app_core::OnboardingStage`]:
//! 1. **Demo portfolio** — offline fixture exploration in 1 click (zero setup, zero custody)
//! 2. **Watch-only address** — inspect any public EVM `0x…` address via local RPC (`ADR-010`)
//! 3. **Auto-discover local `hpm-api`** — scans loopback `127.0.0.1:8080` / LAN mDNS (RPC-only)
//! 4. **Pair mobile via `HPM-LINK/1` QR** — native scannable QR + 6-char BLAKE3 visual SAS.

use hpm_app_core::OnboardingStage;
use hpm_desktop_theme::{DesktopTheme, GlacierSymbol};
use hpm_desktop_ui::{
    BadgeTone, alpine_peak_on_field, contour_horizon_band, font_brand_serif, font_display,
    font_mono, font_sans, font_sans_medium, glacier_input_style, status_badge, status_glyph,
    to_iced,
};
use iced::widget::{button, column, container, qr_code, row, text, text_input};
use iced::{Alignment, Background, Border, Element, Length, Padding};

use crate::store::{DesktopMessage, HpmDesktopApp};
use crate::views::{
    ghost_chip_button, primary_action_button, primary_on_dark_field_button, section_rule,
};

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
            text("Zero private keys. Strictly RPC-only local state verification. Under sixty seconds to begin.")
                .size(14.5)
                .font(font_sans())
                .color(fg_field.scale_alpha(0.80))
                .align_x(Alignment::Center),
            row![
                primary_on_dark_field_button(
                    "Explore demo portfolio",
                    DesktopMessage::SetOnboardingStage(OnboardingStage::DemoPortfolio),
                    theme,
                ),
                button(
                    text("Skip to Review Desk")
                        .size(13.0)
                        .font(font_sans_medium())
                        .color(fg_field),
                )
                .on_press(DesktopMessage::SetOnboardingVisible(false))
                .padding([8, 16])
                .style(move |_t, _s| button::Style {
                    background: None,
                    text_color: fg_field,
                    border: Border {
                        color: fg_field.scale_alpha(0.36),
                        width: 1.0,
                        radius: 6.0.into(),
                    },
                    ..button::Style::default()
                }),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
        ]
        .spacing(12)
        .align_x(Alignment::Center),
    )
    .width(Length::Fill)
    .align_x(Alignment::Center)
    .padding(Padding {
        top: 34.0,
        right: 32.0,
        bottom: 18.0,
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
                text(meta).size(11.2).font(font_mono()).color(ink3),
            ]
            .spacing(6),
        )
        .on_press(DesktopMessage::SetOnboardingStage(target))
        .width(Length::FillPortion(1))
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
            "Realistic offline multi-chain review, fleet, strata, and Sentinel alerts.",
            "Instant · 0 RPC config".to_owned(),
            GlacierSymbol::FinalSealed,
            stage == OnboardingStage::DemoPortfolio || stage == OnboardingStage::Welcome,
            OnboardingStage::DemoPortfolio,
        ),
        card_option(
            "2. Watch-only address",
            "Inspect any public 0x… wallet or Safe via read-only RPC reconstruction.",
            "ADR-010 · Arbitrary wallet".to_owned(),
            GlacierSymbol::Simulated,
            stage == OnboardingStage::WatchOnlyAddress,
            OnboardingStage::WatchOnlyAddress,
        ),
        card_option(
            "3. Local hpm-api",
            "Auto-discover a self-hosted hpm-api / erpc node on loopback or LAN.",
            app.api_base_url.clone(),
            GlacierSymbol::Live,
            stage == OnboardingStage::DiscoveringLocalNode,
            OnboardingStage::DiscoveringLocalNode,
        ),
        card_option(
            "4. Pair mobile (QR)",
            "Connect Glacier iOS or Android over E2EE HPM-LINK/1 for unsigned handoff.",
            format!("SAS {}", app.link_sas_code),
            GlacierSymbol::AtomicBundle,
            stage == OnboardingStage::PairedReady,
            OnboardingStage::PairedReady,
        ),
    ]
    .spacing(14)
    .width(Length::Fill);

    // Contextual single seated detail panel matching active stage
    let detail_panel: Element<'a, DesktopMessage> = match stage {
        OnboardingStage::WatchOnlyAddress => container(
            column![
                text("Watch any public EVM address")
                    .size(16.0)
                    .font(font_sans_medium())
                    .color(ink),
                text("No seed phrase or wallet signature is requested. State is read directly through your configured RPC endpoint.")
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
            .spacing(10),
        )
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
        .into(),
        OnboardingStage::DiscoveringLocalNode => container(
            row![
                column![
                    text("Auto-discovering local RPC node")
                        .size(16.0)
                        .font(font_sans_medium())
                        .color(ink),
                    text(format!(
                        "Probing {} and mDNS service _hpm-link._tcp.local (zero third-party indexers).",
                        app.api_base_url
                    ))
                    .size(13.0)
                    .font(font_sans())
                    .color(ink2),
                    text("Start locally with:  hpm serve --rpc-config infra/erpc/erpc.yaml")
                        .size(12.0)
                        .font(font_mono())
                        .color(ink3),
                ]
                .spacing(6)
                .width(Length::Fill),
                status_badge(
                    GlacierSymbol::Live,
                    "127.0.0.1:8080 ready",
                    BadgeTone::Signal,
                    theme,
                ),
                primary_action_button(
                    "Open Review Desk",
                    DesktopMessage::SetOnboardingVisible(false),
                    theme,
                ),
            ]
            .spacing(14)
            .align_y(Alignment::Center),
        )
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
        .into(),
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
                container(text("QR unavailable").size(11.5).font(font_mono()).color(ink3))
                    .width(Length::Fixed(140.0))
                    .height(Length::Fixed(140.0))
                    .align_x(Alignment::Center)
                    .align_y(Alignment::Center)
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
                        text("Scan this code in Glacier iOS or Android, then confirm the 6-character BLAKE3 visual SAS matches on both screens.")
                            .size(13.0)
                            .font(font_sans())
                            .color(ink2),
                        text(format!("Visual SAS:  {}", app.link_sas_code))
                            .size(18.0)
                            .font(font_mono())
                            .color(ink),
                        row![
                            primary_action_button(
                                "Continue to Review Desk",
                                DesktopMessage::SetOnboardingVisible(false),
                                theme,
                            ),
                            ghost_chip_button(
                                "Open full handoff sheet",
                                false,
                                DesktopMessage::OpenHandoffSheet,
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
            let qr_thumb: Element<'a, DesktopMessage> = if let Some(data) = &app.link_qr_data {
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
                })
                .into()
            } else {
                container(text("")).width(Length::Fixed(0.0)).into()
            };
            container(
                row![
                    column![
                        text("Ready in deterministic demo mode")
                            .size(16.0)
                            .font(font_sans_medium())
                            .color(ink),
                        text("Inspect a realistic certified unwind (42,630.50 USDC net exit, 41 bps spread), log exit-gap rulers, 3-segment Strata microbars, and Sentinel 3:14 AM triage. Signing stays strictly locked.")
                            .size(13.0)
                            .font(font_sans())
                            .color(ink2),
                        row![
                            primary_action_button(
                                "Enter Review Desk",
                                DesktopMessage::SetOnboardingVisible(false),
                                theme,
                            ),
                            ghost_chip_button(
                                "Watch an address",
                                false,
                                DesktopMessage::SetOnboardingStage(OnboardingStage::WatchOnlyAddress),
                                theme,
                            ),
                            ghost_chip_button(
                                "Discover local node",
                                false,
                                DesktopMessage::SetOnboardingStage(OnboardingStage::DiscoveringLocalNode),
                                theme,
                            ),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    ]
                    .spacing(8)
                    .width(Length::Fill),
                    column![
                        qr_thumb,
                        text(format!("HPM-LINK/1 · {}", app.link_sas_code))
                            .size(11.0)
                            .font(font_mono())
                            .color(ink3),
                    ]
                    .spacing(4)
                    .align_x(Alignment::Center),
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
    };

    let body = container(
        column![
            options_grid,
            detail_panel,
            section_rule(theme),
            row![
                text("Zero custody · Private keys never enter this app (INV-CLI-06)")
                    .size(11.5)
                    .font(font_sans())
                    .color(ink3),
                container(text("")).width(Length::Fill),
                text("RPC-only data plane · ADR-001")
                    .size(11.5)
                    .font(font_mono())
                    .color(ink3),
            ],
        ]
        .spacing(16)
        .max_width(1_080.0)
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
