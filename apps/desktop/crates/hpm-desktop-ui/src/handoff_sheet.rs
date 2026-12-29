//! `HpmLinkHandoffSheet` — `HPM-LINK/1` Desktop-to-Mobile zero-custody signing handoff
//! (`SPEC-17 §2.3 & §4.2`, `P0-04`, `P0-05`, `P0-06`, `P1-18`).
//!
//! Strictly separates read-only certificate/preflight inspection from confirmed signing export:
//! - Opening the sheet NEVER auto-dispatches `InitiateSigningHandoff`.
//! - Displays authentic wallet-visible fields strictly from `VerifiedUnsignedExecution` /
//!   `WalletVerificationView` (zero fabricated fallback addresses, nonces, or calldata hashes).
//! - Keeps `plan_id` distinct from `approval_digest`.
//! - Gates QR signing reveal, Copy unsigned JSON, and wallet handoff strictly on
//!   [`hpm_app_core::ExportAuthorization`].
//! - Constrains viewport responsively (`max_width(790.0)`) with a sticky header, scrollable
//!   body, and sticky footer so controls never clip at `960x620` or `AX3`/`AX5`.

use std::borrow::Cow;

use hpm_app_core::PairingSessionState;
use hpm_app_core::signing_journal::{
    CoSignerBrief, SignerSignatureChip, SigningIntentStatus, WalletVerificationView,
};
use hpm_desktop_theme::{DesktopTheme, GlacierSymbol, radius};
use iced::widget::{button, column, container, mouse_area, qr_code, row, scrollable, stack, text};
use iced::{Alignment, Background, Border, Element, Length, Shadow, Vector};

use crate::color::{font_display, font_mono, font_sans, font_sans_medium, to_iced};
use crate::glyph::status_glyph;
use crate::status_badge::{BadgeTone, status_badge};
use crate::tray::redact_monetary_tokens;
use crate::ttl_meter::{TtlMeterProps, ttl_meter};

/// Format a 6-character BLAKE3 visual SAS into canonical uppercase hyphenated form (`23B-886`).
#[must_use]
pub fn format_visual_sas(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if clean.len() == 6 {
        format!(
            "{}-{}",
            clean.get(..3).unwrap_or(""),
            clean.get(3..).unwrap_or("")
        )
    } else {
        raw.trim().to_ascii_uppercase()
    }
}

/// Humanize a raw `HPM-LINK/1` platform slug (`"ios"` -> `"iOS"`).
#[must_use]
pub fn humanize_platform(raw: &str) -> &str {
    match raw.trim() {
        "ios" | "iOS" | "IOS" => "iOS",
        "android" | "Android" | "ANDROID" => "Android",
        "macos" | "macOS" | "darwin" => "macOS",
        "linux" | "Linux" => "Linux",
        "windows" | "Windows" => "Windows",
        other => other,
    }
}

/// Humanize a [`PairingSessionState`] enum variant into calm UI copy.
#[must_use]
pub const fn humanize_pairing_state(state: PairingSessionState) -> &'static str {
    match state {
        PairingSessionState::Idle => "Not paired",
        PairingSessionState::AwaitingPeerScan => "Awaiting QR scan",
        PairingSessionState::AwaitingSasConfirm => "Awaiting SAS match",
        PairingSessionState::Paired => "Paired",
        PairingSessionState::Revoked => "Revoked",
    }
}

/// Humanize a [`SigningIntentStatus`] enum variant into plain-English operator copy.
#[must_use]
pub fn humanize_signing_status(status: SigningIntentStatus) -> String {
    status.plain_english_label()
}

/// Humanize a raw signing intent identifier (e.g. `"preview_unsigned"` -> `"Unsigned preview"`).
#[must_use]
pub fn humanize_intent_id(raw: &str) -> String {
    if raw.trim() == "preview_unsigned" {
        "Unsigned preview".to_owned()
    } else {
        raw.to_owned()
    }
}

fn humanize_device_text(raw: &str) -> Cow<'_, str> {
    const REPLACEMENTS: [(&str, &str); 7] = [
        ("ios · ", "iOS · "),
        ("android · ", "Android · "),
        ("macos · ", "macOS · "),
        ("linux · ", "Linux · "),
        ("windows · ", "Windows · "),
        ("AwaitingPeerScan", "Awaiting QR scan"),
        ("AwaitingSasConfirm", "Awaiting SAS match"),
    ];

    let mut out: Cow<'_, str> = Cow::Borrowed(raw);
    for (needle, replacement) in REPLACEMENTS {
        if out.contains(needle) {
            out = Cow::Owned(out.replace(needle, replacement));
        }
    }
    out
}

/// Immutable view props for [`handoff_sheet`].
///
/// The desktop app borrows both payloads as `&str` from its current snapshot and QR store.
/// The default keeps callers that supply owned strings independent of the view lifetime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoffSheetProps<Payload = String> {
    /// Short session / intent identifier (`"Unsigned preview"` or `"intent_0001_bc8299"`).
    pub intent_id_short: String,
    /// 6-character uppercase hyphenated BLAKE3 visual SAS (`"23B-886"`), or empty if unpaired.
    pub sas_code: String,
    /// Full `HPM-LINK/1` URI / envelope payload encoded into the QR code (never unsigned tx JSON when locked).
    pub qr_payload: Payload,
    /// Abbreviated `PlanId` (strictly distinct from `approval_digest_hex6`, `P0-05`).
    pub plan_id_display: String,
    /// 6-hex internal BLAKE3 `approval_digest` fingerprint (e.g. `"bc8299"`).
    pub approval_digest_hex6: String,
    /// Target mobile wallet / transport label (`"HPM-LINK/1 Continuity"`).
    pub transport_label: String,
    /// Target chain label (`"Base"`).
    pub chain_label: String,
    /// Humanized paired device label (`"Not paired — scan pairing QR"` or paired device name).
    pub paired_device: String,
    /// Verified submitter / `From` address from `VerifiedUnsignedExecution`, if present.
    pub from_address: Option<String>,
    /// Verified target contract `To` address from `VerifiedUnsignedExecution`, if present.
    pub to_address: Option<String>,
    /// Verified leased nonce from `VerifiedUnsignedExecution`, if present.
    pub nonce: Option<u64>,
    /// Humanized durable journal state label (`"Waiting for wallet confirmation"`).
    pub journal_status: String,
    /// Remaining integer seconds before certificate / handoff lease expires.
    pub remaining_secs: u64,
    /// Total lease seconds.
    pub total_secs: u64,
    /// True iff `ExportAuthorization::can_launch_wallet` permits explicit handoff confirmation.
    pub can_dispatch: bool,
    /// True iff `ExportAuthorization::can_export_unsigned_json` permits copying/exporting unsigned JSON.
    pub can_export_unsigned_json: bool,
    /// True iff `ExportAuthorization::can_display_qr` permits revealing signing QR (post-journal commit).
    pub can_display_qr: bool,
    /// True when showing non-custodial `HPM-LINK/1` pairing QR (strictly transport auth, zero tx payload).
    pub show_pairing_qr: bool,
    /// True iff a real persisted or active `SigningIntentRecord` exists.
    pub has_active_intent: bool,
    /// True iff `SigningHandoffSlice::can_dismiss` allows closing/cancelling the sheet.
    pub can_dismiss: bool,
    /// Optional authoritative retry/dismiss block explanation from `AppCore`.
    pub retry_block_reason: Option<String>,
    /// Optional explicit lock / tamper diagnostic (e.g. `DemoLocked`, stale pin, hazard).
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
    /// Whether the raw serialized payload drawer is expanded (`false` default).
    pub show_raw_payload: bool,
    /// Verified executable unsigned transaction JSON (present ONLY when `can_export_unsigned_json`).
    pub unsigned_payload_json: Option<Payload>,
    /// True when `PrivacyMode::Redacted` is active (masks monetary values inside the sheet).
    pub privacy_redacted: bool,
    /// True when `unsigned_payload_json` was just copied to clipboard.
    pub unsigned_json_copied: bool,
}

/// Callback actions wired into [`handoff_sheet`].
#[derive(Clone, Debug)]
pub struct HandoffSheetActions<Message> {
    /// Dismiss modal (disabled when `!props.can_dismiss`).
    pub on_close: Message,
    /// Confirm and initiate durable signing handoff (ONLY active when `!has_active_intent && can_dispatch`).
    pub on_confirm_handoff: Message,
    /// Query real on-chain status (`RequestSigningReconciliation`, ONLY active when `has_active_intent`).
    pub on_reconcile: Message,
    /// Copy verified unsigned transaction JSON (ONLY active when `can_export_unsigned_json`).
    pub on_copy_unsigned_json: Message,
    /// Cancel/clear signing handoff (disabled when `!props.can_dismiss`).
    pub on_cancel: Message,
    /// Toggle raw payload inspection drawer.
    pub on_toggle_raw_payload: Message,
    /// Absorb pointer clicks on the dialog body so clicks never leak to background widgets.
    pub on_absorb: Message,
}

/// Render the `HPM-LINK/1` Desktop-to-Mobile Signing Handoff modal sheet
/// (`hpm.signing.handoff-sheet`).
#[must_use]
pub fn handoff_sheet<'a, Message: Clone + 'a>(
    props: &HandoffSheetProps<impl AsRef<str> + Clone + Into<Cow<'a, str>>>,
    qr_data: Option<&'a qr_code::Data>,
    theme: &DesktopTheme,
    actions: HandoffSheetActions<Message>,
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
    let sig_wash = to_iced(p.signal_wash);
    let sig_ink = to_iced(p.signal_ink);
    let act_bg = to_iced(p.action);
    let act_fg = to_iced(p.on_action);
    let bw = theme.materials.tokens.control_border_px;

    let sas_formatted: Cow<'static, str> = if props.sas_code.trim().is_empty() {
        Cow::Borrowed("—")
    } else {
        Cow::Owned(format_visual_sas(&props.sas_code))
    };
    let intent_label: Cow<'_, str> = if props.intent_id_short.trim() == "preview_unsigned" {
        Cow::Borrowed("Unsigned preview")
    } else {
        Cow::Borrowed(props.intent_id_short.as_str())
    };
    let device_label = humanize_device_text(&props.paired_device);
    let can_dismiss = props.can_dismiss;

    let mut close_btn = button(
        text(if can_dismiss { "Close" } else { "Locked" })
            .size(theme.type_scale.label_px)
            .font(font_sans_medium())
            .color(if can_dismiss { ink2 } else { ink3 }),
    )
    .padding([6, 12])
    .style(move |_t, status| {
        let hov =
            can_dismiss && matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if hov { surface } else { well })),
            text_color: if hov {
                ink
            } else if can_dismiss {
                ink2
            } else {
                ink3
            },
            border: Border {
                color: rule,
                width: 1.0,
                radius: radius::PILL.into(),
            },
            ..button::Style::default()
        }
    });
    if can_dismiss {
        close_btn = close_btn.on_press(actions.on_close.clone());
    }

    let allow_qr_render = (props.can_display_qr || props.show_pairing_qr) && qr_data.is_some();
    let qr_widget: Element<'a, Message> = if allow_qr_render && let Some(data) = qr_data {
        let cell_bg = to_iced(p.raised);
        let cell_fg = to_iced(p.ink);
        container(
            qr_code(data)
                .total_size(176.0)
                .style(move |_t| qr_code::Style {
                    cell: cell_fg,
                    background: cell_bg,
                }),
        )
        .width(Length::Fixed(204.0))
        .height(Length::Fixed(204.0))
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
        let locked_qr_msg = if props.has_active_intent && !props.can_display_qr {
            "Awaiting durable journal commit before showing QR"
        } else {
            "Signing QR locked until confirmed handoff"
        };
        container(
            column![
                status_glyph(GlacierSymbol::AtomicBundle, theme, 20.0),
                text(locked_qr_msg)
                    .size(theme.type_scale.axis_tick_px)
                    .font(font_sans())
                    .color(ink3)
                    .align_x(Alignment::Center),
            ]
            .spacing(8)
            .align_x(Alignment::Center),
        )
        .width(Length::Fixed(204.0))
        .height(Length::Fixed(164.0))
        .padding(12)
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
            text(sas_formatted).size(24.0).font(font_mono()).color(ink),
            text(if props.sas_code.trim().is_empty() {
                "Start mobile pairing to establish an authenticated SAS."
            } else {
                "Match this 6-character code on your phone before confirming."
            })
            .size(theme.type_scale.axis_tick_px)
            .font(font_sans())
            .color(ink3)
            .align_x(Alignment::Center),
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

    let kv = |k: &'static str, v: String, mono: bool| -> Element<'a, Message> {
        row![
            text(k)
                .size(theme.type_scale.label_px)
                .font(font_sans_medium())
                .color(ink2)
                .width(Length::Fixed(122.0)),
            text(v)
                .size(if mono {
                    theme.type_scale.hash_px
                } else {
                    theme.type_scale.label_px
                })
                .font(if mono { font_mono() } else { font_sans() })
                .color(ink),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .into()
    };

    // Primary elevated card: strictly authentic native fields derived from VerifiedUnsignedExecution!
    let mut wallet_rows = column![
        row![
            status_glyph(GlacierSymbol::AwaitingApproval, theme, 15.0),
            text("What your wallet will show")
                .size(theme.type_scale.label_px)
                .font(font_sans_medium())
                .color(sig_ink),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    ]
    .spacing(5);

    match &props.wallet_verification {
        Some(WalletVerificationView::Safe {
            safe_tx_hash,
            to_short,
            nonce,
            operation_label,
        }) => {
            wallet_rows = wallet_rows
                .push(kv(
                    "Chain / Nonce",
                    format!("{} · #{nonce}", props.chain_label),
                    true,
                ))
                .push(kv("safeTxHash", safe_tx_hash.clone(), true))
                .push(kv(
                    "To / Operation",
                    format!("{to_short} · {operation_label}"),
                    true,
                ));
            if let Some(from) = &props.from_address {
                wallet_rows = wallet_rows.push(kv("Safe account", from.clone(), true));
            }
        }
        Some(WalletVerificationView::Eoa {
            to_short,
            nonce,
            value_display,
            method_label,
        }) => {
            let val_shown = if props.privacy_redacted {
                "••••".to_owned()
            } else {
                value_display.clone()
            };
            wallet_rows = wallet_rows
                .push(kv(
                    "Chain / Nonce",
                    format!("{} · #{nonce}", props.chain_label),
                    true,
                ))
                .push(kv("To (target)", to_short.clone(), true))
                .push(kv("Method", method_label.clone(), true))
                .push(kv("Value", val_shown, true));
            if let Some(from) = &props.from_address {
                wallet_rows = wallet_rows.push(kv("From (account)", from.clone(), true));
            }
        }
        Some(WalletVerificationView::Eip712 {
            domain_hash,
            message_hash,
        }) => {
            wallet_rows = wallet_rows
                .push(kv("Domain hash", domain_hash.clone(), true))
                .push(kv("Message hash", message_hash.clone(), true));
        }
        Some(WalletVerificationView::Passkey {
            rp_id,
            challenge_short,
        }) => {
            wallet_rows = wallet_rows
                .push(kv("Passkey RP", rp_id.clone(), true))
                .push(kv("Challenge", challenge_short.clone(), true));
        }
        None => {
            wallet_rows = wallet_rows.push(
                text("Wallet verification fields are unavailable — run a fresh live simulation via hpm serve to obtain a verified unsigned transaction.")
                    .size(theme.type_scale.label_px)
                    .font(font_sans())
                    .color(ink2),
            );
        }
    }
    if props.wallet_verification.is_some() {
        wallet_rows = wallet_rows.push(
            text("Match these exact native fields inside MetaMask, Safe, or your hardware wallet prompt.")
                .size(theme.type_scale.axis_tick_px)
                .font(font_sans())
                .color(ink2),
        );
    }

    let wallet_card = container(wallet_rows)
        .width(Length::Fill)
        .padding([10, 12])
        .style(move |_t| container::Style {
            background: Some(Background::Color(sig_wash)),
            border: Border {
                color: sig_ink,
                width: bw.max(1.0),
                radius: radius::INPUT.into(),
            },
            ..container::Style::default()
        });

    // Keep internal `plan_id` visually distinct from `approval_digest` (`P0-05`).
    let internal_digest_pill = container(
        column![
            row![
                text("Internal Plan ID")
                    .size(theme.type_scale.axis_tick_px)
                    .font(font_sans_medium())
                    .color(ink3)
                    .width(Length::Fill),
                text(props.plan_id_display.clone())
                    .size(theme.type_scale.hash_px)
                    .font(font_mono())
                    .color(ink2),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            row![
                text("Approval digest tail (BLAKE3)")
                    .size(theme.type_scale.axis_tick_px)
                    .font(font_sans_medium())
                    .color(ink3)
                    .width(Length::Fill),
                text(format!("\u{2026}{}", props.approval_digest_hex6))
                    .size(theme.type_scale.hash_px)
                    .font(font_mono())
                    .color(ink2),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            text("For HPM audit receipts only \u{2014} external wallets display the native fields above, never BLAKE3 digests.")
                .size(theme.type_scale.axis_tick_px)
                .font(font_sans())
                .color(ink3),
        ]
        .spacing(3),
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
    });

    let ttl_props = TtlMeterProps {
        remaining_secs: props.remaining_secs,
        total_secs: props.total_secs.max(1),
        label: "External handoff TTL".to_owned(),
        a11y_id: "hpm.signing.ttl-meter".to_owned(),
    };

    let mut details = column![
        wallet_card,
        kv("Intent", intent_label.into_owned(), false),
        kv("Transport", props.transport_label.clone(), false),
        kv("Device", device_label.into_owned(), false),
        kv("Journal", props.journal_status.clone(), false),
        internal_digest_pill,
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
        let raw_brief_line = props.co_signer_brief.as_ref().map_or_else(
            || "Share Safe transaction URL with remaining owners.".to_owned(),
            |b| format!("{} · nonce #{}", b.plain_summary, b.fixed_nonce),
        );
        let brief_line = if props.privacy_redacted {
            redact_monetary_tokens(&raw_brief_line)
        } else {
            raw_brief_line
        };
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

    details = details.push(ttl_meter(&ttl_props, theme)).push(
        text("Note: TTL expiry locks HPM export but does not automatically void a request already queued inside your external wallet \u{2014} reject or check status on-chain before retrying.")
            .size(theme.type_scale.axis_tick_px)
            .font(font_sans())
            .color(ink3),
    );

    let mut body_col = column![
        row![
            column![qr_widget, sas_box]
                .spacing(10)
                .width(Length::Fixed(224.0))
                .align_x(Alignment::Center),
            details,
        ]
        .spacing(18)
        .align_y(Alignment::Start),
    ]
    .spacing(12);

    if let Some(reason) = &props.retry_block_reason {
        let block_bg = to_iced(p.garnet_wash);
        let block_border = to_iced(p.garnet_ink);
        let block_fg = to_iced(p.garnet_ink);
        body_col = body_col.push(
            container(
                row![
                    status_glyph(GlacierSymbol::Critical, theme, 16.0),
                    text(reason.clone())
                        .size(theme.type_scale.label_px)
                        .font(font_sans_medium())
                        .color(block_fg),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([8, 12])
            .style(move |_t| container::Style {
                background: Some(Background::Color(block_bg)),
                border: Border {
                    color: block_border,
                    width: bw,
                    radius: radius::INPUT.into(),
                },
                ..container::Style::default()
            }),
        );
    }

    if let Some(notice) = &props.lock_notice {
        let notice_bg = to_iced(p.saffron_wash);
        let notice_border = to_iced(p.caution_border);
        let notice_fg = to_iced(p.saffron_ink);
        body_col = body_col.push(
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

    if props.show_raw_payload {
        // The element outlives the temporary props. Cloning a borrowed payload copies only the slice.
        let raw_payload_text: Cow<'a, str> = if props.can_export_unsigned_json
            && let Some(unsigned) = &props.unsigned_payload_json
        {
            unsigned.clone().into()
        } else if props.show_pairing_qr && !props.qr_payload.as_ref().trim().is_empty() {
            props.qr_payload.clone().into()
        } else {
            Cow::Borrowed(
                "Unsigned transaction JSON is locked until a fresh live simulation passes all checks.",
            )
        };
        body_col = body_col.push(
            container(
                scrollable(
                    text(raw_payload_text)
                        .size(theme.type_scale.axis_tick_px)
                        .font(font_mono())
                        .color(ink2)
                        .wrapping(text::Wrapping::Glyph),
                )
                .height(Length::Fixed(72.0)),
            )
            .width(Length::Fill)
            .padding([8, 10])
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

    let raw_toggle_btn = button(
        text(if props.show_raw_payload {
            "Hide raw payload"
        } else {
            "Show raw payload"
        })
        .size(theme.type_scale.axis_tick_px)
        .font(font_sans_medium())
        .color(ink2),
    )
    .on_press(actions.on_toggle_raw_payload)
    .padding([7, 12])
    .style(move |_t, status| {
        let hov = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: if hov {
                Some(Background::Color(well))
            } else {
                None
            },
            text_color: if hov { ink } else { ink2 },
            border: Border {
                color: rule,
                width: 1.0,
                radius: radius::PILL.into(),
            },
            ..button::Style::default()
        }
    });

    let mut footer_row = row![raw_toggle_btn].spacing(8).align_y(Alignment::Center);

    if props.can_export_unsigned_json && props.unsigned_payload_json.is_some() {
        let copy_btn = button(
            text(if props.unsigned_json_copied {
                "Unsigned JSON copied"
            } else {
                "Copy unsigned JSON"
            })
            .size(theme.type_scale.axis_tick_px)
            .font(font_sans_medium())
            .color(ink),
        )
        .on_press(actions.on_copy_unsigned_json)
        .padding([7, 12])
        .style(move |_t, status| {
            let hov = matches!(status, button::Status::Hovered | button::Status::Pressed);
            button::Style {
                background: Some(Background::Color(if hov { surface } else { well })),
                text_color: ink,
                border: Border {
                    color: border_c,
                    width: 1.0,
                    radius: radius::PILL.into(),
                },
                ..button::Style::default()
            }
        });
        footer_row = footer_row.push(copy_btn);
    }

    footer_row = footer_row.push(container(text("")).width(Length::Fill));

    if props.has_active_intent {
        // Honest on-chain reconciliation trigger (`P0-06`) — never fabricates WalletFeedback!
        let status_btn = button(
            text("Check transaction status")
                .size(theme.type_scale.label_px)
                .font(font_sans_medium())
                .color(ink),
        )
        .on_press(actions.on_reconcile)
        .padding([8, 14])
        .style(move |_t, status| {
            let hov = matches!(status, button::Status::Hovered | button::Status::Pressed);
            button::Style {
                background: Some(Background::Color(if hov { surface } else { well })),
                text_color: ink,
                border: Border {
                    color: border_c,
                    width: 1.0,
                    radius: radius::PILL.into(),
                },
                ..button::Style::default()
            }
        });
        footer_row = footer_row.push(status_btn);
    } else if props.can_dispatch {
        // Explicit confirmation step separating read-only inspect from durable signing export (`P0-04`)!
        let confirm_btn = button(
            text("Confirm & send to wallet")
                .size(theme.type_scale.label_px)
                .font(font_sans_medium())
                .color(act_fg),
        )
        .on_press(actions.on_confirm_handoff)
        .padding([8, 16])
        .style(move |_t, status| {
            let hov = matches!(status, button::Status::Hovered | button::Status::Pressed);
            button::Style {
                background: Some(Background::Color(if hov {
                    act_bg.scale_alpha(0.90)
                } else {
                    act_bg
                })),
                text_color: act_fg,
                border: Border {
                    color: act_bg,
                    width: 1.0,
                    radius: radius::PILL.into(),
                },
                ..button::Style::default()
            }
        });
        footer_row = footer_row.push(confirm_btn);
    }

    // Cancelling an unsigned export is gated strictly on `can_dismiss` (`P0-06`).
    let mut cancel_btn = button(
        text(if props.has_active_intent {
            "Cancel handoff"
        } else {
            "Dismiss"
        })
        .size(theme.type_scale.label_px)
        .font(font_sans_medium())
        .color(if can_dismiss { ink2 } else { ink3 }),
    )
    .padding([8, 14])
    .style(move |_t, status| {
        let hov =
            can_dismiss && matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: if hov {
                Some(Background::Color(well))
            } else {
                None
            },
            text_color: if hov {
                ink
            } else if can_dismiss {
                ink2
            } else {
                ink3
            },
            border: Border {
                color: if can_dismiss { border_c } else { rule },
                width: 1.0,
                radius: radius::PILL.into(),
            },
            ..button::Style::default()
        }
    });
    if can_dismiss {
        cancel_btn = cancel_btn.on_press(actions.on_cancel);
    }
    footer_row = footer_row.push(cancel_btn);

    let sticky_header = row![
        column![
            text(if props.has_active_intent {
                "External Signing Handoff"
            } else {
                "Certificate & Signing Preflight"
            })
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
    .align_y(Alignment::Center);

    let scroll_body = scrollable(body_col)
        .height(Length::Shrink)
        .width(Length::Fill);

    let content = column![
        sticky_header,
        container(text(""))
            .width(Length::Fill)
            .height(Length::Fixed(1.0))
            .style(move |_t| container::Style {
                background: Some(Background::Color(rule)),
                ..container::Style::default()
            }),
        container(scroll_body).width(Length::Fill).max_height(430.0),
        container(text(""))
            .width(Length::Fill)
            .height(Length::Fixed(1.0))
            .style(move |_t| container::Style {
                background: Some(Background::Color(rule)),
                ..container::Style::default()
            }),
        footer_row,
    ]
    .spacing(12);

    let card = container(content)
        .max_width(790.0)
        .width(Length::Fill)
        .padding(20)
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

    let backdrop_click = if can_dismiss {
        actions.on_close
    } else {
        actions.on_absorb.clone()
    };
    let backdrop = mouse_area(
        container(text(""))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(move |_t| container::Style {
                background: Some(Background::Color(ink.scale_alpha(0.38))),
                ..container::Style::default()
            }),
    )
    .on_press(backdrop_click);

    let foreground = container(mouse_area(card).on_press(actions.on_absorb))
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(Alignment::Center)
        .align_y(Alignment::Center)
        .padding(20);

    stack![backdrop, foreground]
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::humanize_device_text;

    fn reference_humanize_device_text(raw: &str) -> String {
        raw.replace("ios · ", "iOS · ")
            .replace("android · ", "Android · ")
            .replace("macos · ", "macOS · ")
            .replace("linux · ", "Linux · ")
            .replace("windows · ", "Windows · ")
            .replace("AwaitingPeerScan", "Awaiting QR scan")
            .replace("AwaitingSasConfirm", "Awaiting SAS match")
    }

    #[test]
    fn humanize_device_text_borrows_clean_and_matches_reference_on_slugs() {
        let clean_cases = [
            "",
            "Not paired — scan pairing QR",
            "iPhone 16 Pro · iOS · Paired",
            "Pixel 9 · Android · Paired",
            "MacBook Pro · macOS · Paired",
        ];
        for raw in clean_cases {
            let actual = humanize_device_text(raw);
            assert!(matches!(actual, Cow::Borrowed(_)));
            assert_eq!(actual.as_ref(), reference_humanize_device_text(raw));
        }

        let slug_cases = [
            "ios · Paired",
            "android · Paired",
            "macos · Paired",
            "linux · Paired",
            "windows · Paired",
            "ios · AwaitingPeerScan",
            "android · AwaitingSasConfirm",
            "ios · android · macos · linux · windows · AwaitingPeerScan · AwaitingSasConfirm",
        ];
        for raw in slug_cases {
            let actual = humanize_device_text(raw);
            assert!(matches!(actual, Cow::Owned(_)));
            assert_eq!(actual.as_ref(), reference_humanize_device_text(raw));
        }
    }
}
