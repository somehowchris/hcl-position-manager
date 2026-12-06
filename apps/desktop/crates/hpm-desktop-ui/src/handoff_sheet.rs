//! `HpmLinkHandoffSheet` — `HPM-LINK/1` Desktop-to-Mobile zero-custody signing handoff
//! (`SPEC-17 §2.3 & §4.2`).
//!
//! Displays:
//! - Deterministic 6-character BLAKE3 Short Authentication String (`SAS`) for mutual visual check
//! - Scannable QR code rendered natively via `iced::widget::qr_code` (zero `WebView` / JS!)
//! - Pre-flight clear-signing tuple: Chain, EIP-55 `From`/`To`, Nonce, 6-hex `approval_digest`
//! - Recessed certificate TTL countdown meter (`saffron <= 20s`, `garnet` expired)
//! - Durable journal & reconciliation state (zero double-broadcast guard)
//! - Explicit zero-custody guarantee (`INV-CLI-06`).

use hpm_app_core::signing_journal::{CoSignerBrief, SignerSignatureChip, WalletVerificationView};
use hpm_desktop_theme::{DesktopTheme, GlacierSymbol, radius};
use iced::widget::{button, column, container, qr_code, row, text};
use iced::{Alignment, Background, Border, Element, Length, Shadow, Vector};

use crate::color::{font_display, font_mono, font_sans, font_sans_medium, to_iced};
use crate::glyph::status_glyph;
use crate::status_badge::{BadgeTone, status_badge};
use crate::ttl_meter::{TtlMeterProps, ttl_meter};

/// Immutable view props for [`handoff_sheet`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoffSheetProps {
    /// Short session / intent identifier (`"intent_8a12"`).
    pub intent_id_short: String,
    /// 6-character uppercase BLAKE3 visual SAS (`"A7F3-9C"` or `"A7F39C"`).
    pub sas_code: String,
    /// Full `HPM-LINK/1` URI / envelope payload encoded into the QR code.
    pub qr_payload: String,
    /// 6-hex anti-phishing `approval_digest` fingerprint (e.g. `"39b4f2"`).
    pub approval_digest_hex6: String,
    /// Target mobile wallet / transport label (`"HPM-LINK/1 LAN -> Safe Mobile"`).
    pub transport_label: String,
    /// Target chain label (`"Base"`).
    pub chain_label: String,
    /// Paired device label (`"Operator iPhone (LAN mDNS)"`).
    pub paired_device: String,
    /// Synthetic or EIP-55 `From` address (zero held-out addresses!).
    pub from_address: String,
    /// Target contract `To` address.
    pub to_address: String,
    /// Leased nonce displayed verbatim.
    pub nonce: u64,
    /// Current durable journal state label (`"Handed off · Awaiting external sign"`).
    pub journal_status: String,
    /// Remaining integer seconds before certificate / handoff lease expires.
    pub remaining_secs: u64,
    /// Total lease seconds.
    pub total_secs: u64,
    /// True only when the authoritative `SignGateState` permits initiating handoff.
    pub can_dispatch: bool,
    /// Optional explicit lock / tamper diagnostic (e.g. `E8100` envelope tamper or `LockedDemoMode`).
    pub lock_notice: Option<String>,
    /// Authentic wallet-visible fields (`Safe` / `Eoa` / `Eip712` / `Passkey`). External wallets
    /// never display HPM's internal BLAKE3 `approval_digest` (`plan_id`).
    pub wallet_verification: Option<WalletVerificationView>,
    /// Optional Safe multi-sig co-signer brief when collecting `k`-of-`n` signatures.
    pub co_signer_brief: Option<CoSignerBrief>,
    /// Collected Safe owner signature chips (`●○` pips).
    pub signer_chips: Vec<SignerSignatureChip>,
    /// Optional multi-sig signature progress `(signed_count, threshold)`.
    pub multisig_progress: Option<(u8, u8)>,
    /// Optional shelf-life remaining clock label for `CollectingSignatures`.
    pub shelf_life_label: Option<String>,
}

/// Render the `HPM-LINK/1` Desktop-to-Mobile Signing Handoff modal sheet
/// (`hpm.signing.handoff-sheet`).
#[must_use]
pub fn handoff_sheet<'a, Message: Clone + 'a>(
    props: &HandoffSheetProps,
    qr_data: Option<&'a qr_code::Data>,
    theme: &DesktopTheme,
    on_close: Message,
    on_reconcile: Message,
    on_cancel: Message,
) -> Element<'a, Message> {
    let p = &theme.palette;
    let surface = to_iced(p.surface);
    let well = to_iced(p.well);
    let raised = to_iced(p.raised);
    let rule = to_iced(p.line_hair);
    let border_c = to_iced(p.line_control);
    let ink = to_iced(p.ink);
    let ink2 = to_iced(p.ink_2);
    let ink3 = to_iced(p.ink_3);
    let bw = theme.materials.tokens.control_border_px;

    let close_btn = button(
        text("Close")
            .size(theme.type_scale.label_px)
            .font(font_sans_medium())
            .color(ink2),
    )
    .on_press(on_close)
    .padding([6, 12])
    .style(move |_t, _s| button::Style {
        background: Some(Background::Color(well)),
        text_color: ink2,
        border: Border {
            color: rule,
            width: 1.0,
            radius: radius::PILL.into(),
        },
        ..button::Style::default()
    });

    let qr_widget: Element<'a, Message> = if let Some(data) = qr_data {
        let cell_bg = to_iced(p.raised);
        let cell_fg = to_iced(p.ink);
        container(
            qr_code(data)
                .total_size(188.0)
                .style(move |_t| qr_code::Style {
                    cell: cell_fg,
                    background: cell_bg,
                }),
        )
        .width(Length::Fixed(216.0))
        .height(Length::Fixed(216.0))
        .align_x(Alignment::Center)
        .align_y(Alignment::Center)
        .padding(12)
        .style(move |_t| container::Style {
            background: Some(Background::Color(raised)),
            border: Border {
                color: border_c,
                width: bw,
                radius: radius::INPUT.into(),
            },
            ..container::Style::default()
        })
        .into()
    } else {
        container(
            text("QR payload unavailable")
                .size(theme.type_scale.label_px)
                .font(font_mono())
                .color(ink3),
        )
        .width(Length::Fixed(164.0))
        .height(Length::Fixed(164.0))
        .align_x(Alignment::Center)
        .align_y(Alignment::Center)
        .style(move |_t| container::Style {
            background: Some(Background::Color(well)),
            border: Border {
                color: border_c,
                width: bw,
                radius: radius::INPUT.into(),
            },
            ..container::Style::default()
        })
        .into()
    };

    let sas_box = container(
        column![
            text("HPM-LINK/1 Visual SAS (BLAKE3)")
                .size(theme.type_scale.axis_tick_px)
                .font(font_sans_medium())
                .color(ink2),
            text(props.sas_code.clone())
                .size(26.0)
                .font(font_mono())
                .color(ink),
            text("Match this 6-character code on your phone before confirming.")
                .size(theme.type_scale.axis_tick_px)
                .font(font_sans())
                .color(ink3),
        ]
        .spacing(4)
        .align_x(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([10, 12])
    .style(move |_t| container::Style {
        background: Some(Background::Color(well)),
        border: Border {
            color: border_c,
            width: bw,
            radius: radius::INPUT.into(),
        },
        ..container::Style::default()
    });

    let kv = |k: &'static str, v: String| -> Element<'a, Message> {
        row![
            text(k)
                .size(theme.type_scale.label_px)
                .font(font_sans_medium())
                .color(ink2)
                .width(Length::Fixed(128.0)),
            text(v)
                .size(theme.type_scale.hash_px)
                .font(font_mono())
                .color(ink),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .into()
    };

    let sig_wash = to_iced(p.signal_wash);
    let sig_ink = to_iced(p.signal_ink);
    let digest_pill = container(
        row![
            status_glyph(GlacierSymbol::AwaitingApproval, theme, 16.0),
            text("Approval digest")
                .size(theme.type_scale.label_px)
                .font(font_sans_medium())
                .color(sig_ink),
            container(text("")).width(Length::Fill),
            text(format!("…{}", props.approval_digest_hex6))
                .size(18.0)
                .font(font_mono())
                .color(ink),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([8, 12])
    .style(move |_t| container::Style {
        background: Some(Background::Color(sig_wash)),
        border: Border {
            color: sig_ink,
            width: bw,
            radius: radius::INPUT.into(),
        },
        ..container::Style::default()
    });

    let ttl_props = TtlMeterProps {
        remaining_secs: props.remaining_secs,
        total_secs: props.total_secs.max(1),
        label: "External handoff TTL".to_owned(),
        a11y_id: "hpm.signing.ttl-meter".to_owned(),
    };

    let mut wallet_rows = column![
        text("What your wallet will show")
            .size(theme.type_scale.label_px)
            .font(font_sans_medium())
            .color(ink),
    ]
    .spacing(4);

    match &props.wallet_verification {
        Some(WalletVerificationView::Safe {
            safe_tx_hash,
            to_short,
            nonce,
            operation_label,
        }) => {
            wallet_rows = wallet_rows
                .push(kv("safeTxHash", safe_tx_hash.clone()))
                .push(kv(
                    "To / Operation",
                    format!("{to_short} · {operation_label}"),
                ))
                .push(kv(
                    "Safe nonce",
                    format!("{} · #{nonce}", props.chain_label),
                ));
        }
        Some(WalletVerificationView::Eoa {
            to_short,
            nonce,
            value_display,
            method_label,
        }) => {
            wallet_rows = wallet_rows
                .push(kv("To (target)", to_short.clone()))
                .push(kv("Method", method_label.clone()))
                .push(kv("Value", value_display.clone()))
                .push(kv(
                    "Chain / Nonce",
                    format!("{} · #{nonce}", props.chain_label),
                ));
        }
        Some(WalletVerificationView::Eip712 {
            domain_hash,
            message_hash,
        }) => {
            wallet_rows = wallet_rows
                .push(kv("Domain hash", domain_hash.clone()))
                .push(kv("Message hash", message_hash.clone()));
        }
        Some(WalletVerificationView::Passkey {
            rp_id,
            challenge_short,
        }) => {
            wallet_rows = wallet_rows
                .push(kv("Passkey RP", rp_id.clone()))
                .push(kv("Challenge", challenge_short.clone()));
        }
        None => {
            wallet_rows = wallet_rows
                .push(kv(
                    "Chain / Nonce",
                    format!("{} · #{}", props.chain_label, props.nonce),
                ))
                .push(kv("To (target)", props.to_address.clone()))
                .push(kv("From (account)", props.from_address.clone()))
                .push(kv("Value", "0 ETH (unsigned calldata)".to_owned()));
        }
    }
    wallet_rows = wallet_rows
        .push(kv("HPM plan_id", format!("…{} (internal reference)", props.approval_digest_hex6)))
        .push(
            text("External wallets verify the native fields above — they do not display HPM's internal BLAKE3 plan_id.")
                .size(theme.type_scale.axis_tick_px)
                .font(font_sans())
                .color(ink3),
        );

    let wallet_card = container(wallet_rows)
        .width(Length::Fill)
        .padding([8, 12])
        .style(move |_t| container::Style {
            background: Some(Background::Color(well)),
            border: Border {
                color: border_c,
                width: 1.0,
                radius: radius::INPUT.into(),
            },
            ..container::Style::default()
        });

    let mut details = column![
        digest_pill,
        wallet_card,
        kv("Intent", props.intent_id_short.clone()),
        kv("Transport", props.transport_label.clone()),
        kv("Device", props.paired_device.clone()),
        kv("Journal", props.journal_status.clone()),
    ]
    .spacing(7)
    .width(Length::Fill);

    if let Some((signed, threshold)) = props.multisig_progress {
        let mut pips = String::new();
        for i in 0..threshold {
            pips.push(if i < signed { '●' } else { '○' });
        }
        let shelf = props
            .shelf_life_label
            .clone()
            .unwrap_or_else(|| "Safe shelf-life active".to_owned());
        let brief_line = props.co_signer_brief.as_ref().map_or_else(
            || "Share Safe transaction URL with remaining owners.".to_owned(),
            |b| format!("{} · nonce #{}", b.plain_summary, b.fixed_nonce),
        );
        details = details.push(
            container(
                column![
                    row![
                        text(format!(
                            "{pips}  Collecting signatures ({signed} of {threshold})"
                        ))
                        .size(theme.type_scale.label_px)
                        .font(font_sans_medium())
                        .color(sig_ink)
                        .width(Length::Fill),
                        text(shelf)
                            .size(theme.type_scale.axis_tick_px)
                            .font(font_mono())
                            .color(ink2),
                    ]
                    .align_y(Alignment::Center),
                    text(brief_line)
                        .size(theme.type_scale.axis_tick_px)
                        .font(font_sans())
                        .color(ink2),
                ]
                .spacing(3),
            )
            .width(Length::Fill)
            .padding([8, 10])
            .style(move |_t| container::Style {
                background: Some(Background::Color(sig_wash)),
                border: Border {
                    color: sig_ink,
                    width: 1.0,
                    radius: radius::INPUT.into(),
                },
                ..container::Style::default()
            }),
        );
    }

    details = details
        .push(ttl_meter(&ttl_props, theme))
        .push(
            text("Note: TTL expiry locks HPM export but does not automatically void a request already queued inside your external wallet — reject or reconcile before retrying.")
                .size(theme.type_scale.axis_tick_px)
                .font(font_sans())
                .color(ink3),
        );

    let mut content = column![
        row![
            column![
                text("External Signing Handoff")
                    .size(theme.type_scale.page_title_px)
                    .font(font_display())
                    .color(ink),
                text("HPM-LINK/1 E2EE unsigned payload · zero key custody (INV-CLI-06)")
                    .size(theme.type_scale.label_px)
                    .font(font_sans())
                    .color(ink2),
            ]
            .spacing(2)
            .width(Length::Fill),
            status_badge(
                GlacierSymbol::AtomicBundle,
                "Zero custody",
                BadgeTone::Lagoon,
                theme,
            ),
            close_btn,
        ]
        .spacing(10)
        .align_y(Alignment::Center),
        row![
            column![qr_widget, sas_box]
                .spacing(10)
                .width(Length::Fixed(236.0))
                .align_x(Alignment::Center),
            details,
        ]
        .spacing(20)
        .align_y(Alignment::Start),
    ]
    .spacing(14);

    if let Some(notice) = &props.lock_notice {
        let notice_bg = to_iced(p.saffron_wash);
        let notice_border = to_iced(p.caution_border);
        let notice_fg = to_iced(p.saffron_ink);
        content = content.push(
            container(
                row![
                    status_glyph(GlacierSymbol::Caution, theme, 16.0),
                    text(notice.clone())
                        .size(theme.type_scale.label_px)
                        .font(font_sans_medium())
                        .color(notice_fg),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([8, 12])
            .style(move |_t| container::Style {
                background: Some(Background::Color(notice_bg)),
                border: Border {
                    color: notice_border,
                    width: bw,
                    radius: radius::INPUT.into(),
                },
                ..container::Style::default()
            }),
        );
    }

    let payload_preview = if props.qr_payload.len() > 86 {
        format!("{}…", props.qr_payload.get(..86).unwrap_or(""))
    } else {
        props.qr_payload.clone()
    };

    let reconcile_btn = button(
        text("Reconcile nonce via eRPC")
            .size(theme.type_scale.label_px)
            .font(font_sans_medium())
            .color(ink),
    )
    .on_press(on_reconcile)
    .padding([8, 14])
    .style(move |_t, _s| button::Style {
        background: Some(Background::Color(well)),
        text_color: ink,
        border: Border {
            color: border_c,
            width: 1.0,
            radius: radius::PILL.into(),
        },
        ..button::Style::default()
    });

    let ember_ink = to_iced(p.ember_ink);
    let ember_wash = to_iced(p.ember_wash);
    let cancel_btn = button(
        text("Abort handoff")
            .size(theme.type_scale.label_px)
            .font(font_sans_medium())
            .color(ember_ink),
    )
    .on_press(on_cancel)
    .padding([8, 14])
    .style(move |_t, _s| button::Style {
        background: Some(Background::Color(ember_wash)),
        text_color: ember_ink,
        border: Border {
            color: ember_ink,
            width: 1.0,
            radius: radius::PILL.into(),
        },
        ..button::Style::default()
    });

    content = content.push(
        row![
            text(format!("Payload: {payload_preview}"))
                .size(theme.type_scale.axis_tick_px)
                .font(font_mono())
                .color(ink3)
                .width(Length::Fill),
            reconcile_btn,
            cancel_btn,
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    );

    let card = container(content)
        .width(Length::Fixed(790.0))
        .padding(22)
        .style(move |_t| container::Style {
            background: Some(Background::Color(surface)),
            border: Border {
                color: border_c,
                width: bw,
                radius: radius::PANEL.into(),
            },
            shadow: Shadow {
                color: ink.scale_alpha(0.24),
                offset: Vector::new(0.0, 16.0),
                blur_radius: 32.0,
            },
            ..container::Style::default()
        });

    container(card)
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(Alignment::Center)
        .align_y(Alignment::Center)
        .padding(24)
        .style(move |_t| container::Style {
            background: Some(Background::Color(ink.scale_alpha(0.38))),
            ..container::Style::default()
        })
        .into()
}
