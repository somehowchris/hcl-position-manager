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

#[inline]
fn is_currency_unit(token: &str) -> bool {
    let trimmed = token.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    matches!(
        trimmed,
        "USDC" | "USDT" | "DAI" | "ETH" | "WETH" | "cbBTC" | "WBTC" | "USD"
    )
}

/// Redacts currency/token quantities (e.g. `$42,630.50`, `6,078.17 USDC`, `12.5 ETH`) in
/// prose summaries when [`hpm_app_core::PrivacyMode::Redacted`] is active (`P1-12`).
#[must_use]
pub fn redact_monetary_tokens(raw: &str) -> String {
    let mut iter = raw.split_whitespace().peekable();
    if iter.peek().is_none() {
        return String::new();
    }
    let mut out = String::with_capacity(raw.len().saturating_add(24));
    let mut first = true;
    while let Some(tok) = iter.next() {
        if !first {
            out.push(' ');
        }
        first = false;
        let looks_like_currency = tok.starts_with('$')
            || tok.starts_with("-$")
            || tok.starts_with("\u{2212}$")
            || (tok.bytes().any(|b| b.is_ascii_digit())
                && iter.peek().is_some_and(|next| is_currency_unit(next)));
        if looks_like_currency {
            out.push_str("••••");
        } else {
            out.push_str(tok);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{TrayIconSeverity, TrayStatusModel, redact_monetary_tokens};

    #[test]
    fn redact_monetary_tokens_covers_all_currency_and_unit_forms() {
        assert_eq!(redact_monetary_tokens(""), "");
        assert_eq!(redact_monetary_tokens("   \t\n  "), "");
        assert_eq!(redact_monetary_tokens("4 feeds nominal"), "4 feeds nominal");
        assert_eq!(
            redact_monetary_tokens("Ready to export · 42,630.50 USDC · 41 bps"),
            "Ready to export · •••• USDC · 41 bps"
        );
        assert_eq!(
            redact_monetary_tokens("-$18,400.00 and \u{2212}$410.00 and $5"),
            "•••• and •••• and ••••"
        );
        assert_eq!(
            redact_monetary_tokens("Swap 12.5 ETH -> (6,078.17 USDC,) via 0.25 cbBTC."),
            "Swap •••• ETH -> •••• USDC,) via •••• cbBTC."
        );
        assert_eq!(
            redact_monetary_tokens("Swap 12.5 ETH -> 6,078.17 USDC, via 0.25 WBTC!"),
            "Swap •••• ETH -> •••• USDC, via •••• WBTC!"
        );
        // Non-digit word before a currency unit is preserved.
        assert_eq!(redact_monetary_tokens("Hold USDC"), "Hold USDC");

        let model = TrayStatusModel::build(
            TrayIconSeverity::Caution,
            "Drain $42,630.50 in 12.5 ETH",
            "Across 6,078.17 USDC · 4/6",
            "$42,630.50",
            true,
            None,
            false,
            "#24,891,104 · Base",
        );
        assert_eq!(model.sentinel_summary, "Drain •••• in •••• ETH");
        assert_eq!(model.active_saga_summary, "Across •••• USDC · 4/6");
        assert_eq!(model.net_realizable_display, "••••");
    }
}
