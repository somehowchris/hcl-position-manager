//! System Tray state controller (`SPEC-16 §5.2.5`, `SPEC-17 §1.3`).
//!
//! Models the Linux `StatusNotifierItem` (D-Bus) / Windows `Shell_NotifyIcon` icon severity badge
//! and `340px` popover summary anchored to the `hpm.brand.alpine-peak` template icon.
//! Strictly zero custody: exposes only read-only status + safe navigation actions ("Open Review
//! Desk", "Hand Off to Phone", "Toggle Privacy Redaction").

use serde::{Deserialize, Serialize};

/// Template icon badge severity anchored to `hpm.brand.alpine-peak`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrayIconSeverity {
    /// Neutral monochrome peak icon at rest (all feeds nominal, zero hazards).
    #[default]
    Nominal,
    /// `saffron` caution dot (TTL `<= 20s`, stale pin, Wave 1 awaiting re-sim, or caution alert).
    Caution,
    /// `garnet` regular-octagon badge (active `blocks_approval` hazard, expired handoff, or critical Sentinel threat).
    Critical,
    /// Muted outline icon when `hpm-api` / `erpc` is offline (read-only cache mode).
    Offline,
}

impl TrayIconSeverity {
    /// Canonical glyph asset identifier from `SPEC-16 §5.1`.
    #[must_use]
    pub const fn status_glyph_id(self) -> &'static str {
        match self {
            Self::Nominal => "hpm.status.succeeded",
            Self::Caution => "hpm.status.caution",
            Self::Critical => "hpm.status.critical",
            Self::Offline => "hpm.status.incomplete",
        }
    }

    /// Plain-language status headline (zero Unicode pictographs/emojis).
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Nominal => "Shield OK",
            Self::Caution => "Attention Needed",
            Self::Critical => "Critical Alert",
            Self::Offline => "Offline Cache",
        }
    }
}

/// Safe non-custodial action surfaced inside the `340px` System Tray popover.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TrayAction {
    /// Raise the main window and navigate to Review Desk.
    OpenReviewDesk,
    /// Raise the main window and open Sentinel Shield console.
    OpenSentinel,
    /// Raise the main window and open Active Sagas tracker.
    OpenSagas,
    /// Open the `HPM-LINK/1` Desktop-to-Mobile signing handoff sheet (strictly zero custody).
    OpenPhoneHandoff,
    /// Toggle `PrivacyMode` monetary redaction (`••••`) instantaneously.
    TogglePrivacyRedaction,
}

/// Immutable state snapshot powering the desktop System Tray icon and popover.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayStatusModel {
    /// Template icon badge state (`hpm.brand.alpine-peak` + optional dot/octagon).
    pub icon_severity: TrayIconSeverity,
    /// Concise OS tray tooltip string.
    pub tooltip: String,
    /// Live Sentinel shield status text (e.g. `"4 feeds nominal"` or `"Base · Reserve Drain"`).
    pub sentinel_summary: String,
    /// Active cross-chain Saga ETA summary (e.g. `"Across v3 · ETH -> Base · 4/6"`).
    pub active_saga_summary: String,
    /// Pre-formatted Net Realizable Exit (`tnum` `ink` or `"••••"` when `privacy_redacted`).
    pub net_realizable_display: String,
    /// True when monetary values are redacted at projection time.
    pub privacy_redacted: bool,
    /// Active external signing handoff digest tail + countdown if any (e.g. `"39b4f2 · 01:42"`).
    pub active_signing_summary: Option<String>,
    /// True when the phone handoff button may be triggered (reflects authoritative `SignGateState`).
    pub can_handoff_to_phone: bool,
    /// Pinned block freshness line (`"#24,891,104 · Base · 12s"`).
    pub snapshot_pin_line: String,
}

impl TrayStatusModel {
    /// Accessibility identifier for the tray popover (`SPEC-16 §7.2`).
    pub const POPOVER_A11Y_ID: &'static str = "hpm.shell.menubar-popover";

    /// Standard popover width in logical pixels (`SPEC-17 §1.3`).
    pub const POPOVER_WIDTH_PX: f32 = 340.0;

    /// Construct a deterministic tooltip and validate redaction invariants.
    #[expect(
        clippy::too_many_arguments,
        reason = "direct immutable field projection constructor for system tray state"
    )]
    #[must_use]
    pub fn build(
        icon_severity: TrayIconSeverity,
        sentinel_summary: impl Into<String>,
        active_saga_summary: impl Into<String>,
        net_realizable_display: impl Into<String>,
        privacy_redacted: bool,
        active_signing_summary: Option<String>,
        can_handoff_to_phone: bool,
        snapshot_pin_line: impl Into<String>,
    ) -> Self {
        let raw_sentinel = sentinel_summary.into();
        let raw_saga = active_saga_summary.into();
        let sentinel_summary = if privacy_redacted {
            redact_monetary_tokens(&raw_sentinel)
        } else {
            raw_sentinel
        };
        let active_saga_summary = if privacy_redacted {
            redact_monetary_tokens(&raw_saga)
        } else {
            raw_saga
        };
        let net_realizable_display = if privacy_redacted {
            "••••".to_owned()
        } else {
            net_realizable_display.into()
        };
        let snapshot_pin_line = snapshot_pin_line.into();
        let tooltip = format!(
            "Glacier Ledger — {} · {}",
            icon_severity.label(),
            sentinel_summary
        );
        Self {
            icon_severity,
            tooltip,
            sentinel_summary,
            active_saga_summary,
            net_realizable_display,
            privacy_redacted,
            active_signing_summary,
            can_handoff_to_phone,
            snapshot_pin_line,
        }
    }
}

/// Redacts currency/token quantities (e.g. `$42,630.50`, `6,078.17 USDC`, `12.5 ETH`) in
/// prose summaries when [`hpm_app_core::PrivacyMode::Redacted`] is active (`P1-12`).
#[must_use]
pub fn redact_monetary_tokens(raw: &str) -> String {
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    let mut out: Vec<String> = Vec::with_capacity(tokens.len());
    let mut idx = 0_usize;
    while let Some(&tok) = tokens.get(idx) {
        let next_is_unit = tokens.get(idx + 1).is_some_and(|n| {
            let trimmed = n.trim_matches(|c: char| !c.is_ascii_alphanumeric());
            matches!(
                trimmed,
                "USDC" | "USDT" | "DAI" | "ETH" | "WETH" | "cbBTC" | "WBTC" | "USD"
            )
        });
        let looks_like_currency = tok.starts_with('$')
            || tok.starts_with("-$")
            || tok.starts_with("\u{2212}$")
            || (next_is_unit && tok.chars().any(|c| c.is_ascii_digit()));
        if looks_like_currency {
            out.push("••••".to_owned());
        } else {
            out.push(tok.to_owned());
        }
        idx += 1;
    }
    out.join(" ")
}
