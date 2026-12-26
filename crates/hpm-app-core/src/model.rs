//! Canonical view-model data types, all 10 coarse immutable slices, `SliceRevisions`, and the
//! single authoritative fail-closed 6-state [`SignGateState`] predicate (`ADR-031`, `SPEC-17`).
//!
//! Strictly zero `f32`/`f64`, zero `unsafe`, zero `dyn`, and zero private-key fields.

use serde::{Deserialize, Serialize};

use crate::format::{
    FormattedAmount, canonical_approval_digest_tail, format_ttl_clock, is_valid_canonical_b256_hex,
};
use crate::intel::HclAnalysis;
use crate::link::PairingSessionState;
use crate::notify::{HeartbeatStatus, OvernightSummary};
use crate::saga::{BridgeSagaRecord, OpStackWithdrawalPhase};
use crate::signing_journal::{
    CoSignerBrief, SignerSignatureChip, SigningIntentRecord, SigningIntentStatus,
    VerifiedUnsignedExecution, WalletVerificationView,
};

/// Threshold in seconds at or below which an active certificate TTL enters the Saffron warning
/// band (`SPEC-17` `NAT-005`). Strictly `<= 20 s`.
pub const SAFFRON_TTL_WARNING_SECS: u64 = 20;

/// Threshold in milliseconds matching [`SAFFRON_TTL_WARNING_SECS`].
pub const SAFFRON_TTL_WARNING_MS: u64 = SAFFRON_TTL_WARNING_SECS * 1_000;

/// Default maximum allowed block-pin age in seconds before signing locks fail-closed (`SPEC-13 §3.3`).
pub const MAX_GATE_PIN_AGE_SECS: u64 = 120;

/// Exact Garnet expiry headline mandated by `SPEC-17` `NAT-005`.
pub const EXPIRED_SIGN_LABEL: &str = "Expired \u{2014} Do not sign";

// ============================================================================
// Shell, Appearance & Navigation Enums
// ============================================================================

/// Action latency & runtime boundary class (replaces colliding "Tier 1..4" latency label,
/// `SPEC-17 §2`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 4-class action latency & lifecycle taxonomy"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LatencyClass {
    /// `< 16 ms` synchronous pure reducer (target `<= 8.33 ms`, `120 Hz`, zero spinners).
    #[default]
    InstantSync,
    /// `100 ms – 3 s` cancellable async RPC / local `evm2` REVM simulation.
    BoundedShortAsync,
    /// `5 s – 5 m` (up to `24 h` Safe multi-sig) external wallet / air-gap signing handoff.
    ExternalSigningAsync,
    /// `1 m – 7 d` durable cross-chain bridge saga, timelock, or OP Stack withdrawal.
    LongRunningCrossChainAsync,
}

/// Operator confirmation strength required before an action executes (distinct from
/// [`LatencyClass`], [`crate::notify::AlertLevel`], and [`CustodyMode`]).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 4-level confirmation gate taxonomy"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfirmationGate {
    /// Instant single tap / click for read, navigation, and safe preference changes.
    #[default]
    SingleTap,
    /// `720 ms` continuous press illuminating the 6 verification characters (`120 ms` each;
    /// standard button with accessible readout when assistive technology is active).
    HoldToArm,
    /// Zero-custody handoff requiring explicit signature inside an external wallet app or device.
    ExternalWalletSignature,
    /// Multi-sig `k`-of-`n` Safe co-signing via `CollectingSignatures` & `CoSignerBrief`.
    MultiSigThreshold,
}

/// Protection & execution custody mode (distinct from [`LatencyClass`],
/// [`crate::notify::AlertLevel`], and [`ConfirmationGate`]; `INV-CLI-06`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 3-mode custody architecture taxonomy"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustodyMode {
    /// Default: 100% manual external wallet signing; HPM holds zero keys.
    #[default]
    ManualExternalOnly,
    /// Bounded on-chain session / vault unwind (e.g. Makina scoped redemption).
    ScopedSessionVault,
    /// Separate isolated `hpm-exec` Guardian daemon process over authenticated UDS.
    IsolatedGuardianDaemon,
}

/// Authoritative operational provenance mode owned exclusively by `AppCore` (`P0-01`).
///
/// Only [`OperatingMode::Live`] can ever unlock outbound signing, unsigned transaction export,
/// QR signing, or external wallet launch. Demo, Watch-Only, and Unconfigured modes fail closed.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 4-mode operational provenance taxonomy (P0-01)"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatingMode {
    /// Connected to a verified self-hosted `hpm-api` / `erpc` backend (`ADR-001`).
    Live,
    /// Clean initial startup before backend discovery, pairing, or demo opt-in.
    #[default]
    OfflineUnconfigured,
    /// Read-only arbitrary public EVM wallet inspection (`ADR-010`, signing locked).
    WatchOnly,
    /// Deterministic offline Glacier Ledger fixture dataset (signing permanently locked).
    DemoLocked,
}

impl OperatingMode {
    /// Returns `true` iff outbound signing and unsigned transaction export are permitted.
    #[must_use]
    pub const fn allows_live_signing(self) -> bool {
        matches!(self, Self::Live)
    }

    /// Plain-English lock explanation when `self != OperatingMode::Live`.
    #[must_use]
    pub const fn lock_reason(self) -> Option<&'static str> {
        match self {
            Self::Live => None,
            Self::OfflineUnconfigured => {
                Some("No live hpm serve backend connected — signing and export are locked.")
            }
            Self::WatchOnly => Some("Watch-only address mode — read-only; signing is locked."),
            Self::DemoLocked => {
                Some("Offline demo mode — signing and transaction export are permanently locked.")
            }
        }
    }
}

/// Calm `< 60 s` first-run onboarding stage (eliminates cold `HPM-API-OFFLINE` dead ends,
/// `SPEC-17 §5.6`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 5-stage first-run onboarding flow"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnboardingStage {
    /// Initial calm welcome offering Demo, Watch-Only, Local Node discovery, or QR pairing.
    #[default]
    Welcome,
    /// Browsing realistic offline Glacier Ledger demo portfolio (`0` custody, `0` setup).
    DemoPortfolio,
    /// Inspecting an arbitrary user-entered public EVM address (`ADR-010`, read-only).
    WatchOnlyAddress,
    /// Auto-discovering local `hpm-api` / `erpc` on loopback or LAN mDNS / Bonjour / NSD.
    DiscoveringLocalNode,
    /// Connected to operator node or paired companion device via `HPM-LINK/1` QR.
    PairedReady,
}

/// Unambiguous 3:14 AM Sentinel responsibility badge answering *"Did Guardian handle it, or must
/// YOU act?"* (`SPEC-17 §5.2`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 4-variant 3:14 AM Sentinel responsibility taxonomy"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WhoMustAct {
    /// Isolated Guardian daemon already protected the position — zero action required.
    GuardianHandled,
    /// Isolated Guardian daemon broadcast a rescue tx awaiting confirmation.
    GuardianInFlight,
    /// Operator must review and sign an exit in an external wallet.
    #[default]
    UserActionRequired,
    /// Safe multi-sig requires additional co-signers to meet threshold.
    MultiSigCoSignNeeded,
}

impl WhoMustAct {
    /// Calm short pill label shown above the fold on 3:14 AM triage cards.
    #[must_use]
    pub const fn default_outcome_label(self) -> &'static str {
        match self {
            Self::GuardianHandled => "Guardian protected",
            Self::GuardianInFlight => "Guardian rescue in flight",
            Self::UserActionRequired => "Your action needed",
            Self::MultiSigCoSignNeeded => "Co-signers needed",
        }
    }
}

/// Canonical Glacier Ledger top-level navigation routes across desktop, tablet, and mobile shells.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 8-route native application navigation taxonomy"
)]
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    /// Review Desk (Verdict Band, Dual Valuation, `SignRail`).
    #[default]
    Review,
    /// Lonser Rail Map multi-wave execution DAG.
    RailMap,
    /// Strata 4-layer nested claim-graph explorer.
    Strata,
    /// Fleet virtualized Ledger Wall & Exit Friction Gap Map.
    Fleet,
    /// Historical arbitrary-wallet analytics (`ADR-010`).
    History,
    /// Strategy Score live offline HCL IDE (`intel`).
    Score,
    /// `ExEx` Sentinel Shield live threat console (`SPEC-14`).
    Sentinel,
    /// Cross-chain Bridge Saga `PearlChain` tracker (`SPEC-07`).
    Sagas,
}

impl Route {
    /// Returns the canonical `SPEC-16 §7.2` surface slug for accessibility IDs.
    #[must_use]
    pub const fn a11y_surface(self) -> &'static str {
        match self {
            Self::Review => "review",
            Self::RailMap => "railmap",
            Self::Strata => "strata",
            Self::Fleet => "fleet",
            Self::History => "history",
            Self::Score => "score",
            Self::Sentinel => "sentinel",
            Self::Sagas => "saga",
        }
    }

    /// Returns the human-readable navigation title.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Review => "Review Desk",
            Self::RailMap => "Rail Map",
            Self::Strata => "Strata",
            Self::Fleet => "Fleet",
            Self::History => "History",
            Self::Score => "Strategy Score",
            Self::Sentinel => "Sentinel Shield",
            Self::Sagas => "Bridge Sagas",
        }
    }
}

/// Appearance theme mode (`HPM_TEST_THEME`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 3-variant appearance theme mode"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    /// Follow host operating system light/dark setting.
    #[default]
    System,
    /// Firn & Ice daylight palette.
    Light,
    /// Nocturnal glacier palette.
    Dark,
}

/// Color-vision-deficiency mode (`HPM_TEST_CVD=off|plus`, matches `SPEC-16 §7.1`).
#[expect(clippy::exhaustive_enums, reason = "closed binary CVD palette mode")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CvdMode {
    /// Standard Firn & Ice palette.
    #[default]
    Off,
    /// High-distinction `CVD+` Okabe-Ito-checked semantic shifts and redundant icons/patterns.
    Plus,
}

/// Display contrast preference (`HPM_TEST_CONTRAST=standard|more`).
#[expect(clippy::exhaustive_enums, reason = "closed binary contrast mode")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContrastMode {
    /// Standard translucent Layer A glass chrome over opaque Layer B cards.
    #[default]
    Standard,
    /// Increased contrast collapsing translucent glass to opaque `surface` + `1.5pt` borders.
    More,
}

/// Accessibility dynamic type scaling steps (`HPM_TEST_DYNAMIC_TYPE`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed cross-platform Dynamic Type scale"
)]
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DynamicTypeSize {
    /// Extra small (`0.82x`).
    XSmall,
    /// Small (`0.88x`).
    Small,
    /// Medium (`0.94x`).
    Medium,
    /// Default body scale (`1.00x`).
    #[default]
    Default,
    /// Extra large (`1.12x`).
    XLarge,
    /// Extra-extra large (`1.24x`).
    XXLarge,
    /// Accessibility 1 (`1.36x`).
    Ax1,
    /// Accessibility 2 (`1.52x`).
    Ax2,
    /// Accessibility 3 (`1.70x`; switches editorial serif to New York on Apple).
    Ax3,
    /// Accessibility 4 (`1.90x`).
    Ax4,
    /// Accessibility 5 (`2.15x`).
    Ax5,
}

impl DynamicTypeSize {
    /// Integer scale percentage in basis points (`10_000` = `1.00x`), strictly zero floats.
    #[must_use]
    pub const fn scale_bps(self) -> u32 {
        match self {
            Self::XSmall => 8_200,
            Self::Small => 8_800,
            Self::Medium => 9_400,
            Self::Default => 10_000,
            Self::XLarge => 11_200,
            Self::XXLarge => 12_400,
            Self::Ax1 => 13_600,
            Self::Ax2 => 15_200,
            Self::Ax3 => 17_000,
            Self::Ax4 => 19_000,
            Self::Ax5 => 21_500,
        }
    }
}

/// Privacy redaction mode (`Cmd/Ctrl+Shift+P`, Widgets, Dynamic Island, Watch).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed binary privacy redaction mode"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyMode {
    /// Render full tabular monetary figures.
    #[default]
    Visible,
    /// Redact monetary figures to `••••` at view-model projection time.
    Redacted,
}

/// Supported display locales (`HPM_TEST_LOCALE=en-US|de-CH|pseudo`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed supported display locale set"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Locale {
    /// United States English (`,` grouping).
    #[default]
    #[serde(rename = "en-US")]
    EnUs,
    /// Swiss German (`’` `U+2019` grouping).
    #[serde(rename = "de-CH")]
    DeCh,
    /// Bracketed pseudo-locale for truncation and layout CI verification.
    #[serde(rename = "pseudo")]
    Pseudo,
}

/// Preferred base valuation currency for portfolio views and widgets.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed base valuation currency set"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum BaseCurrency {
    /// USD Coin (`6` decimals).
    #[default]
    Usdc,
    /// Ether (`18` decimals).
    Eth,
    /// Coinbase Wrapped BTC (`8` decimals).
    #[serde(rename = "cbBTC")]
    CbBtc,
}

impl BaseCurrency {
    /// Canonical display ticker string.
    #[must_use]
    pub const fn ticker(self) -> &'static str {
        match self {
            Self::Usdc => "USDC",
            Self::Eth => "ETH",
            Self::CbBtc => "cbBTC",
        }
    }
}

/// Connectivity status of the self-hosted `hpm-api` / `erpc` data plane (`ADR-001`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 3-state backend connectivity model"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectivityState {
    /// Connected to healthy pinned RPC / `hpm-api`.
    #[default]
    Online,
    /// Elevated RPC latency or missed SSE heartbeat; read views remain stale-while-revalidate.
    Degraded,
    /// Offline (`HTTP 503` / `HPM-API-OFFLINE`); signing is unconditionally locked fail-closed.
    #[serde(alias = "offline_503")]
    Offline503,
}

/// Semantic visual tone mapped 1:1 to `SPEC-16` Glacier palette tokens.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 5-tone Glacier semantic palette"
)]
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum StatusTone {
    /// Neutral glacier / ink.
    #[default]
    Neutral,
    /// Active signal (in-flight async / selected).
    Active,
    /// Lagoon sealed / verified clean.
    Lagoon,
    /// Saffron caution (strictly `<= 20s` TTL or non-blocking warning).
    Saffron,
    /// Garnet hazard (strictly `blocks_approval == true`, expired cert, or critical threat).
    Garnet,
}

/// TTL countdown band for an active `SimulationCertificate`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 3-band TTL visual classification"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TtlBand {
    /// Strictly `> 20 s` remaining (`glacier` / `ink`).
    Nominal,
    /// Strictly `1..=20 s` remaining (`saffron` warning rule).
    Caution,
    /// Strictly `0 s` remaining (`garnet` — `"Expired — Do not sign"`).
    Expired,
}

/// Supported zero-custody Tier-3 external signer transports (`SPEC-17 §2.3.1`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed zero-custody external signer transports"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalSignerTransport {
    /// `WalletConnect` v2 encrypted JSON-RPC with relay mailbox buffering.
    #[default]
    WalletConnectV2,
    /// Localhost EIP-6963 browser extension bridge / Frame IPC.
    DesktopEip6963Bridge,
    /// ERC-4527 animated fountain-code BC-UR air-gap QR (Keystone / `AirGap` Vault).
    Erc4527AirGapQr,
    /// External hardware companion bridge (Ledger Live / Trezor Suite / local HSM UDS).
    ExternalHardwareBridge,
    /// OS Secure Enclave / `StrongBox` P-256 WebAuthn as 1-of-M Safe contract co-signer.
    PasskeySafeCosigner,
    /// Cross-ecosystem `HPM-LINK/1` LAN / self-hosted relay desktop-to-mobile handoff.
    CrossDeviceHpmLink,
}

impl ExternalSignerTransport {
    /// Human-readable transport label.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::WalletConnectV2 => "WalletConnect v2",
            Self::DesktopEip6963Bridge => "Desktop Browser Bridge",
            Self::Erc4527AirGapQr => "ERC-4527 Air-Gap QR",
            Self::ExternalHardwareBridge => "Hardware Companion",
            Self::PasskeySafeCosigner => "Passkey Safe Co-Signer",
            Self::CrossDeviceHpmLink => "HPM-LINK/1 Continuity",
        }
    }
}

/// Built-in deterministic demo scenarios selectable in fixture mode.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed deterministic demo scenario selector"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DemoScenario {
    /// Tier-1 clean review (`Ready`, nominal TTL, 41 bps Firn-vs-Ice gap).
    #[default]
    CleanReview,
    /// Critical guard anomaly displaying the Garnet `HazardSlab` (`blocks_approval == true`).
    GarnetHazard,
    /// Clean review with exactly `18 s` remaining (`Saffron` TTL warning band `<= 20s`).
    SaffronTtlWarning,
    /// Expired `SimulationCertificate` (`0 s`, `"Expired — Do not sign"`).
    ExpiredCertificate,
    /// Stale block pin exceeding `MAX_GATE_PIN_AGE_SECS` (`120 s`).
    StaleBlockPin,
    /// Backend offline (`HTTP 503`) read-only cached view.
    OfflineReadOnly,
}

/// Visibility state of a modal/overlay panel (avoids `bool` parameters).
#[expect(clippy::exhaustive_enums, reason = "closed binary overlay visibility")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PanelVisibility {
    /// Hidden / collapsed.
    #[default]
    Closed,
    /// Visible / expanded.
    Open,
}

/// Current status of the simulation request lifecycle.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed simulation execution status"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimulationStatus {
    /// No active simulation request in flight.
    #[default]
    Idle,
    /// A Tier-2 local `evm2` REVM simulation is currently running.
    Pending,
    /// A simulation succeeded and produced a certificate.
    Certified,
    /// The latest simulation failed fail-closed without a certificate.
    Failed,
}

/// Fleet sort column selector.
#[expect(clippy::exhaustive_enums, reason = "closed ledger wall sort columns")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetSortBy {
    /// Highest realizable exit value first.
    #[default]
    RealizableDesc,
    /// Largest Firn-vs-Ice exit gap (bps) first.
    ExitGapDesc,
    /// Lowest health factor first (risk-first ordering).
    HealthFactorAsc,
    /// Alphabetical by position label.
    LabelAsc,
}

/// Sentinel severity tier (`0`..=`3`, mirrored to `WatchSnapshotV1`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 4-level Sentinel threat severity"
)]
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SentinelSeverity {
    /// All watched protocols nominal.
    #[default]
    Nominal,
    /// Non-urgent caution signal or shadow alert.
    Caution,
    /// High-priority active anomaly requiring attention.
    High,
    /// Critical active exploit or catastrophic loss threat.
    Critical,
}

impl SentinelSeverity {
    /// Numeric wire encoding matching `WatchSnapshotV1::sentinel_severity`.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Nominal => 0,
            Self::Caution => 1,
            Self::High => 2,
            Self::Critical => 3,
        }
    }

    /// Semantic Glacier palette tone for this severity.
    #[must_use]
    pub const fn tone(self) -> StatusTone {
        match self {
            Self::Nominal => StatusTone::Lagoon,
            Self::Caution => StatusTone::Saffron,
            Self::High | Self::Critical => StatusTone::Garnet,
        }
    }
}

/// Verdict hero band classification derived deterministically from [`SignGateState`] and valuation.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Review Desk verdict band variants"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictKind {
    /// Clean verified plan ready for export / external signing (`glacierField` / `lagoon`).
    Clean,
    /// Ready with caution (e.g., TTL `<= 20 s` or advisory non-blocking warning).
    Caution,
    /// Garnet 4-sided Hazard Slab replacing the verdict band (`blocks_approval == true`).
    HazardSlab,
    /// Garnet expired state (`"Expired — Do not sign"`).
    Expired,
    /// Stale block pin or offline read-only cache.
    Stale,
    /// Awaiting fresh local `evm2` REVM simulation.
    #[default]
    PendingSimulation,
    /// Missing certified simulation receipt.
    MissingCertificate,
}

// ============================================================================
// Authoritative 6-State Fail-Closed SignGateState
// ============================================================================

/// Single hazard finding returned by simulation guards or risk mandates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HazardItem {
    /// Stable diagnostic code string (e.g., `"E5010"`).
    pub diag_code: String,
    /// Concise hazard headline.
    pub title: String,
    /// Detailed explanation including bps loss or violating target.
    pub detail: String,
    /// `true` forces a Garnet `HazardSlab` and unconditionally blocks approval/signing.
    pub blocks_approval: bool,
}

/// Server-clock-anchored simulation certificate metadata checked by [`evaluate_sign_gate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationCertificateMeta {
    /// Canonical `0x...` `ExecutionId` binding exact lowered calldata.
    pub execution_id: String,
    /// Canonical `0x...` `PlanApproval` / approval digest.
    pub approval_digest: String,
    /// Server-clock-anchored expiration timestamp in Unix milliseconds.
    pub expires_at_unix_ms: u64,
    /// Pinned chain ID.
    pub chain_id: u64,
    /// Pinned block number.
    pub block_number: u64,
    /// Pinned block hash (`0x...`).
    pub block_hash: String,
    /// Timestamp (Unix ms) when the pinned block was observed.
    pub block_observed_at_unix_ms: u64,
    /// Whether `HpmPostConditionGuardV2` verification passed on-chain/locally.
    pub guard_verified: bool,
    /// Optional BLAKE3 hex digest of the exact Strategy Score HCL buffer that produced this cert.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_blake3_hex: Option<String>,
    /// Optional verified immutable unsigned execution artifact bound to this certificate (`P0-03`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsigned_execution: Option<VerifiedUnsignedExecution>,
}

/// Pure input bundle passed to [`evaluate_sign_gate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignGateInput<'a> {
    /// Current deterministic clock in Unix milliseconds.
    pub now_unix_ms: u64,
    /// Authoritative core-owned operational provenance (`Live` required for `Ready`).
    pub operating_mode: OperatingMode,
    /// Current backend connectivity state (`Offline503` fails closed).
    pub connectivity: ConnectivityState,
    /// Current simulation request lifecycle status.
    pub simulation_status: SimulationStatus,
    /// Optional simulation certificate metadata.
    pub certificate: Option<&'a SimulationCertificateMeta>,
    /// All guard/mandate hazards emitted for the active plan.
    pub hazards: &'a [HazardItem],
    /// Maximum tolerated pinned-block age in seconds (typically [`MAX_GATE_PIN_AGE_SECS`] = `120`).
    pub max_pin_age_secs: u64,
    /// Optional current Strategy Score HCL source BLAKE3 digest for synchronous edit invalidation.
    pub current_source_blake3_hex: Option<&'a str>,
}

/// Typed origin proving which workflow owns the active Review Desk plan (`P0-06`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 4-origin Review Desk binding taxonomy preventing unrelated-plan signing"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "origin", rename_all = "snake_case")]
pub enum ReviewOrigin {
    /// Standard Strategy Score HCL plan.
    Strategy {
        /// Logical HCL source file path.
        file_path: String,
        /// BLAKE3 digest of the bound HCL source.
        source_blake3_hex: String,
    },
    /// Emergency unwind bound to a specific Sentinel threat incident.
    SentinelExit {
        /// Threat incident identifier.
        event_id: String,
        /// Protected policy identifier.
        policy_id: String,
        /// Target chain ID.
        chain_id: u64,
    },
    /// Destination Wave-1 execution bound to a finalized cross-chain Bridge Saga arrival.
    SagaWave1 {
        /// Bridge saga identifier.
        saga_id: String,
        /// Destination chain ID.
        dst_chain_id: u64,
        /// Finalized destination block hash.
        dst_block_hash: String,
        /// Exact arrived destination amount (decimal smallest units).
        actual_delivered_amount_raw: String,
    },
    /// OP Stack L2 -> L1 withdrawal step (`Initiate`, `Prove`, or `Finalize`).
    OpStackStep {
        /// Bridge saga / withdrawal identifier.
        saga_id: String,
        /// Target OP Stack signature phase.
        phase: OpStackWithdrawalPhase,
        /// Execution chain ID (L2 for `Initiate`, L1 for `Prove`/`Finalize`).
        chain_id: u64,
    },
}

impl Default for ReviewOrigin {
    fn default() -> Self {
        Self::Strategy {
            file_path: String::from("strategy.hcl"),
            source_blake3_hex: String::new(),
        }
    }
}

/// Single authoritative export/signing authorization decision consumed identically by Copy, QR,
/// Download, Wallet Handoff, Menu, and Keyboard controls (`P0-02`, `P1-05`).
#[expect(
    clippy::struct_excessive_bools,
    reason = "JSON wire DTO projecting explicit boolean capability flags across Swift, Kotlin, and Rust shells"
)]
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportAuthorization {
    /// Whether copying or downloading the verified unsigned transaction JSON is permitted.
    pub can_export_unsigned_json: bool,
    /// Whether launching an external wallet handoff is permitted.
    pub can_launch_wallet: bool,
    /// Whether revealing an ERC-4527 air-gap signing QR is permitted (post-journal commit only).
    pub can_display_qr: bool,
    /// Whether non-blocking advisory caution requires exact 6-hex digest confirmation.
    pub requires_caution_confirmation: bool,
    /// Whether the operator has supplied an exact matching 6-hex confirmation for this execution.
    pub caution_confirmed: bool,
    /// Explicit plain-English lock reason whenever export/signing is denied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_reason: Option<String>,
}

/// Exact **6-state fail-closed** signing eligibility predicate (`ADR-031`, `SPEC-17` `NAT-002`).
///
/// Every native shell (macOS, iOS, iPadOS, Linux/Windows GPUI, Android) reads this single enum to
/// govern Export, Copy, Download, and External Wallet Handoff. Shells MUST NEVER recompute signing
/// eligibility locally.
#[expect(
    clippy::exhaustive_enums,
    reason = "exact 6-state fail-closed SignGateState contract across all native shells"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SignGateState {
    /// Certified, hazard-free, fresh block pin, and unexpired certificate (`remaining_secs > 0`).
    /// Shifts to `TtlBand::Caution` (Saffron) strictly when `remaining_secs <= 20`.
    Ready {
        /// Canonical `ExecutionId` bound to this approval.
        execution_id: String,
        /// Full `0x...` `approval_digest`.
        approval_digest: String,
        /// Lowercase 6-hex tail for Dynamic Island / Android status-bar anti-phishing.
        approval_digest_short: String,
        /// Certificate expiration timestamp (Unix ms).
        expires_at_unix_ms: u64,
        /// Whole seconds remaining (`>= 1`; `0` transitions to [`SignGateState::Expired`]).
        remaining_secs: u64,
        /// `Nominal` (`> 20s`) or `Caution` (`<= 20s`, Saffron Clock Rule).
        ttl_band: TtlBand,
    },
    /// Blocked by one or more hazards with `blocks_approval == true` (Garnet `HazardSlab`).
    BlockedByHazard {
        /// Human-readable blocking hazard titles.
        reasons: Vec<String>,
        /// Associated stable diagnostic codes (e.g., `["E5010"]`).
        diag_codes: Vec<String>,
        /// Explicit operator recovery sentence.
        recovery_hint: String,
    },
    /// Certificate TTL reached `0 s` (Garnet — `"Expired — Do not sign"`).
    Expired {
        /// Timestamp when the certificate expired (Unix ms).
        expired_at_unix_ms: u64,
        /// Exact mandated Garnet banner string (`"Expired — Do not sign"`).
        label: String,
        /// Explicit operator recovery sentence.
        recovery_hint: String,
    },
    /// Block pin exceeded freshness ceiling (`> 120 s`) or backend is offline (`HTTP 503`).
    StaleBlockPin {
        /// Observed age of the pinned block in seconds.
        pin_age_secs: u64,
        /// Configured freshness ceiling in seconds.
        max_age_secs: u64,
        /// Explicit operator recovery sentence.
        recovery_hint: String,
    },
    /// No valid `SimulationCertificate` or invalid/missing `approval_digest`.
    MissingCertificate {
        /// Reason the certificate is unavailable.
        reason: String,
        /// Explicit operator recovery sentence.
        recovery_hint: String,
    },
    /// A fresh Tier-2 local `evm2` REVM simulation is currently running.
    SimulationPending {
        /// Concise status message.
        status_label: String,
    },
}

impl SignGateState {
    /// Returns `true` if and only if the gate is strictly [`SignGateState::Ready`].
    #[must_use]
    pub const fn is_ready(&self) -> bool {
        matches!(self, Self::Ready { .. })
    }

    /// Returns the authoritative semantic Glacier palette tone for this gate state.
    #[must_use]
    pub const fn tone(&self) -> StatusTone {
        match self {
            Self::Ready {
                ttl_band: TtlBand::Nominal,
                ..
            } => StatusTone::Lagoon,
            Self::Ready {
                ttl_band: TtlBand::Caution | TtlBand::Expired,
                ..
            }
            | Self::StaleBlockPin { .. } => StatusTone::Saffron,
            Self::BlockedByHazard { .. } | Self::Expired { .. } => StatusTone::Garnet,
            Self::MissingCertificate { .. } => StatusTone::Neutral,
            Self::SimulationPending { .. } => StatusTone::Active,
        }
    }

    /// Returns the active [`TtlBand`] (`Expired` for `Expired`, `Caution`/`Nominal` for `Ready`).
    #[must_use]
    pub const fn ttl_band(&self) -> Option<TtlBand> {
        match self {
            Self::Ready { ttl_band, .. } => Some(*ttl_band),
            Self::Expired { .. } => Some(TtlBand::Expired),
            Self::BlockedByHazard { .. }
            | Self::StaleBlockPin { .. }
            | Self::MissingCertificate { .. }
            | Self::SimulationPending { .. } => None,
        }
    }

    /// Returns the primary display label rendered on the `SignRail` / button.
    #[must_use]
    pub fn primary_label(&self) -> String {
        match self {
            Self::Ready {
                remaining_secs,
                ttl_band: TtlBand::Caution,
                ..
            } => format!(
                "Expiring soon \u{00b7} {}",
                format_ttl_clock(*remaining_secs)
            ),
            Self::Ready { .. } => String::from("Ready to export."),
            Self::BlockedByHazard { .. } => String::from("Blocked by hazard \u{2014} Do not sign"),
            Self::Expired { label, .. } => String::from(label.as_str()),
            Self::StaleBlockPin { .. } => String::from("Stale block pin"),
            Self::MissingCertificate { .. } => String::from("Simulation certificate required"),
            Self::SimulationPending { status_label } => String::from(status_label.as_str()),
        }
    }

    /// Returns the recovery sentence for disabled signing controls, or `None` when `Ready`.
    #[must_use]
    pub const fn recovery_hint(&self) -> Option<&str> {
        match self {
            Self::Ready { .. } => None,
            Self::BlockedByHazard { recovery_hint, .. }
            | Self::Expired { recovery_hint, .. }
            | Self::StaleBlockPin { recovery_hint, .. }
            | Self::MissingCertificate { recovery_hint, .. } => Some(recovery_hint.as_str()),
            Self::SimulationPending { .. } => {
                Some("Wait for local evm2 simulation to seal a fresh certificate.")
            }
        }
    }
}

/// Single authoritative, pure, fail-closed predicate computing [`SignGateState`].
///
/// Evaluation priority (strictly fail-closed, highest safety priority first):
/// 1. Any hazard with `blocks_approval == true`, OR `certificate.guard_verified == false` ->
///    [`SignGateState::BlockedByHazard`] (Garnet)
/// 2. `SimulationStatus::Pending` -> [`SignGateState::SimulationPending`]
/// 3. `ConnectivityState::Offline503` -> [`SignGateState::StaleBlockPin`] (offline recovery hint)
/// 4. Failed simulation, missing certificate, malformed non-64-hex `execution_id`/`approval_digest`,
///    HCL source-digest mismatch, or incomplete `unsigned_execution` ->
///    [`SignGateState::MissingCertificate`]
/// 5. `now_unix_ms >= cert.expires_at_unix_ms` (0 s left) -> [`SignGateState::Expired`]
///    (`"Expired — Do not sign"`, Garnet)
/// 6. Block pin age strictly exceeds `max_pin_age_secs` -> [`SignGateState::StaleBlockPin`]
/// 7. `operating_mode != OperatingMode::Live` (`DemoLocked`, `WatchOnly`, `OfflineUnconfigured`) ->
///    [`SignGateState::MissingCertificate`] with immutable provenance lock reason (`P0-01`)
/// 8. Otherwise -> [`SignGateState::Ready`] with `TtlBand::Caution` (Saffron) strictly when
///    `remaining_ms <= 20_000` (`<= 20 s`) and `TtlBand::Nominal` otherwise.
#[expect(
    clippy::too_many_lines,
    reason = "single authoritative 8-step fail-closed SignGateState decision tree"
)]
#[must_use]
pub fn evaluate_sign_gate(input: &SignGateInput<'_>) -> SignGateState {
    // 1. Garnet Hazard Slab always dominates (including failed on-chain/local guard verification!).
    let mut blocking_reasons = Vec::new();
    let mut blocking_codes = Vec::new();
    for hazard in input.hazards {
        if hazard.blocks_approval {
            blocking_reasons.push(String::from(hazard.title.as_str()));
            if !hazard.diag_code.is_empty() {
                blocking_codes.push(String::from(hazard.diag_code.as_str()));
            }
        }
    }
    if let Some(cert) = input.certificate
        && !cert.guard_verified
    {
        blocking_reasons.push(String::from(
            "HpmPostConditionGuardV2 verification did not pass",
        ));
        blocking_codes.push(String::from("E5002"));
    }
    if !blocking_reasons.is_empty() {
        return SignGateState::BlockedByHazard {
            reasons: blocking_reasons,
            diag_codes: blocking_codes,
            recovery_hint: String::from(
                "Resolve every blocking HpmPostConditionGuard hazard and re-simulate before signing.",
            ),
        };
    }

    // 2. Active Tier-2 local simulation always locks signing until sealed.
    if input.simulation_status == SimulationStatus::Pending {
        return SignGateState::SimulationPending {
            status_label: String::from("Simulating locally on evm2\u{2026}"),
        };
    }

    // 3. Offline backend fails closed immediately.
    if input.connectivity == ConnectivityState::Offline503 {
        let pin_age_secs = input.certificate.map_or_else(
            || input.max_pin_age_secs.saturating_add(1),
            |c| {
                input
                    .now_unix_ms
                    .saturating_sub(c.block_observed_at_unix_ms)
                    / 1_000
            },
        );
        return SignGateState::StaleBlockPin {
            pin_age_secs,
            max_age_secs: input.max_pin_age_secs,
            recovery_hint: String::from(
                "Backend offline \u{2014} nothing to sign. Start hpm serve or check eRPC.",
            ),
        };
    }

    // 4. Failed simulation or missing/malformed/stale-source certificate.
    if input.simulation_status == SimulationStatus::Failed {
        return SignGateState::MissingCertificate {
            reason: String::from("Latest simulation failed without issuing a certificate."),
            recovery_hint: String::from(
                "Inspect diagnostics, adjust strategy parameters, and run a fresh simulation.",
            ),
        };
    }

    let Some(cert) = input.certificate else {
        return SignGateState::MissingCertificate {
            reason: String::from("No verified SimulationCertificate is bound to this plan."),
            recovery_hint: String::from(
                "Run local evm2 simulation to certify this execution plan.",
            ),
        };
    };

    if !is_valid_canonical_b256_hex(&cert.execution_id) {
        return SignGateState::MissingCertificate {
            reason: String::from(
                "SimulationCertificate execution_id is missing or not a canonical 32-byte hex digest.",
            ),
            recovery_hint: String::from(
                "Re-run plan and simulation to generate a canonical ExecutionId.",
            ),
        };
    }

    let Some(short_tail) = canonical_approval_digest_tail(&cert.approval_digest) else {
        return SignGateState::MissingCertificate {
            reason: String::from(
                "SimulationCertificate approval_digest is missing or not a canonical 32-byte hex digest.",
            ),
            recovery_hint: String::from("Re-simulate to bind a valid 64-hex approval_digest."),
        };
    };

    if let (Some(bound_src), Some(current_src)) = (
        cert.source_blake3_hex.as_deref(),
        input.current_source_blake3_hex,
    ) && !bound_src.is_empty()
        && !current_src.is_empty()
        && !bound_src.eq_ignore_ascii_case(current_src)
    {
        return SignGateState::MissingCertificate {
            reason: String::from(
                "Strategy HCL source was edited after this certificate was sealed.",
            ),
            recovery_hint: String::from(
                "Run a fresh local evm2 simulation to certify the updated strategy.",
            ),
        };
    }

    if let Some(exec) = cert.unsigned_execution.as_ref()
        && (!exec.is_complete_and_valid()
            || !exec.execution_id.eq_ignore_ascii_case(&cert.execution_id)
            || !exec
                .approval_digest
                .eq_ignore_ascii_case(&cert.approval_digest)
            || exec.chain_id != cert.chain_id)
    {
        return SignGateState::MissingCertificate {
            reason: String::from(
                "Unsigned execution artifact is incomplete or mismatched against the simulation certificate.",
            ),
            recovery_hint: String::from(
                "Re-simulate to regenerate a verified unsigned transaction payload.",
            ),
        };
    }

    // 5. Server-clock-anchored expiry (Garnet strictly at 0s remaining).
    if input.now_unix_ms >= cert.expires_at_unix_ms {
        return SignGateState::Expired {
            expired_at_unix_ms: cert.expires_at_unix_ms,
            label: String::from(EXPIRED_SIGN_LABEL),
            recovery_hint: String::from(
                "Certificate expired \u{2014} run a fresh simulation before signing.",
            ),
        };
    }

    // 6. Block-pin freshness guard (`MAX_GATE_PIN_AGE_SECS = 120s`).
    let pin_age_secs = input
        .now_unix_ms
        .saturating_sub(cert.block_observed_at_unix_ms)
        / 1_000;
    if pin_age_secs > input.max_pin_age_secs {
        return SignGateState::StaleBlockPin {
            pin_age_secs,
            max_age_secs: input.max_pin_age_secs,
            recovery_hint: String::from(
                "Pinned block age exceeded freshness limit \u{2014} refresh snapshot and re-simulate.",
            ),
        };
    }

    // 7. Operational provenance guard (`P0-01`): non-Live modes NEVER arm for outbound signing.
    if !input.operating_mode.allows_live_signing() {
        let reason = input
            .operating_mode
            .lock_reason()
            .unwrap_or("Signing is locked outside Live mode.");
        return SignGateState::MissingCertificate {
            reason: String::from(reason),
            recovery_hint: String::from(
                "Connect a live local hpm serve backend to certify and export real transactions.",
            ),
        };
    }

    // 8. Armed / Ready (Saffron strictly at <= 20s remaining).
    let remaining_ms = cert.expires_at_unix_ms.saturating_sub(input.now_unix_ms);
    let remaining_secs = remaining_ms.div_ceil(1_000);
    let ttl_band = if remaining_ms <= SAFFRON_TTL_WARNING_MS {
        TtlBand::Caution
    } else {
        TtlBand::Nominal
    };

    SignGateState::Ready {
        execution_id: String::from(cert.execution_id.as_str()),
        approval_digest: String::from(cert.approval_digest.as_str()),
        approval_digest_short: short_tail,
        expires_at_unix_ms: cert.expires_at_unix_ms,
        remaining_secs,
        ttl_band,
    }
}

/// Pure input bundle passed to [`evaluate_export_authorization`].
#[expect(
    clippy::struct_excessive_bools,
    reason = "pure predicate input combining three independent authorization safety checks"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportAuthInput<'a> {
    /// Evaluated 6-state fail-closed [`SignGateState`].
    pub gate: &'a SignGateState,
    /// Core-owned [`OperatingMode`].
    pub operating_mode: OperatingMode,
    /// Active hazards on the Review Desk.
    pub hazards: &'a [HazardItem],
    /// Operator's current 6-hex caution confirmation text.
    pub caution_digest_input: &'a str,
    /// Whether a complete verified unsigned execution artifact is bound.
    pub has_verified_unsigned_execution: bool,
    /// Whether any unresolved active or recovered signing intent blocks the nonce.
    pub has_blocking_active_intent: bool,
    /// Whether durable journal persistence has been acknowledged for QR reveal.
    pub journal_committed_for_qr: bool,
}

/// Evaluates the unified [`ExportAuthorization`] predicate governing Copy, Download, QR, Wallet
/// Handoff, Menu, and Keyboard controls (`P0-02`, `P1-05`, `P1-06`).
#[must_use]
pub fn evaluate_export_authorization(input: &ExportAuthInput<'_>) -> ExportAuthorization {
    let requires_caution = input.hazards.iter().any(|h| !h.blocks_approval);
    let caution_confirmed = match input.gate {
        SignGateState::Ready {
            approval_digest_short,
            ..
        } if requires_caution => {
            let trimmed = input.caution_digest_input.trim();
            trimmed.len() == 6
                && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
                && trimmed.eq_ignore_ascii_case(approval_digest_short)
        }
        _ => !requires_caution,
    };

    if !input.operating_mode.allows_live_signing() {
        return ExportAuthorization {
            can_export_unsigned_json: false,
            can_launch_wallet: false,
            can_display_qr: false,
            requires_caution_confirmation: requires_caution,
            caution_confirmed: false,
            lock_reason: input.operating_mode.lock_reason().map(String::from),
        };
    }

    if !input.gate.is_ready() {
        return ExportAuthorization {
            can_export_unsigned_json: false,
            can_launch_wallet: false,
            can_display_qr: false,
            requires_caution_confirmation: requires_caution,
            caution_confirmed: false,
            lock_reason: input
                .gate
                .recovery_hint()
                .map(String::from)
                .or_else(|| Some(input.gate.primary_label())),
        };
    }

    if !input.has_verified_unsigned_execution {
        return ExportAuthorization {
            can_export_unsigned_json: false,
            can_launch_wallet: false,
            can_display_qr: false,
            requires_caution_confirmation: requires_caution,
            caution_confirmed,
            lock_reason: Some(String::from(
                "Verified unsigned transaction artifact is unavailable — re-simulate via hpm serve.",
            )),
        };
    }

    if requires_caution && !caution_confirmed {
        return ExportAuthorization {
            can_export_unsigned_json: false,
            can_launch_wallet: false,
            can_display_qr: false,
            requires_caution_confirmation: true,
            caution_confirmed: false,
            lock_reason: Some(String::from(
                "Enter the exact 6-character certificate confirmation tail to acknowledge advisory warnings.",
            )),
        };
    }

    if input.has_blocking_active_intent {
        return ExportAuthorization {
            can_export_unsigned_json: false,
            can_launch_wallet: false,
            can_display_qr: input.journal_committed_for_qr,
            requires_caution_confirmation: requires_caution,
            caution_confirmed,
            lock_reason: Some(String::from(
                "An unresolved signing intent already locks this nonce — check wallet status on-chain before retrying.",
            )),
        };
    }

    ExportAuthorization {
        can_export_unsigned_json: true,
        can_launch_wallet: true,
        can_display_qr: input.journal_committed_for_qr,
        requires_caution_confirmation: requires_caution,
        caution_confirmed,
        lock_reason: None,
    }
}

/// Derives the canonical [`VerdictKind`] directly from [`SignGateState`] and advisory hazards.
///
/// Strictly separates advisory caution (`!hazards.is_empty()`) from the Saffron TTL countdown band
/// (`TtlBand::Caution` changes only the timer presentation, not the verdict or confirmation tier,
/// per `P1-06`!).
#[must_use]
pub const fn derive_verdict(gate: &SignGateState, hazards: &[HazardItem]) -> VerdictKind {
    match gate {
        SignGateState::BlockedByHazard { .. } => VerdictKind::HazardSlab,
        SignGateState::Expired { .. } => VerdictKind::Expired,
        SignGateState::StaleBlockPin { .. } => VerdictKind::Stale,
        SignGateState::SimulationPending { .. } => VerdictKind::PendingSimulation,
        SignGateState::MissingCertificate { .. } => VerdictKind::MissingCertificate,
        SignGateState::Ready { .. } => {
            if hazards.is_empty() {
                VerdictKind::Clean
            } else {
                VerdictKind::Caution
            }
        }
    }
}

/// Derives [`VerdictKind`] with read-only preview rendering for [`OperatingMode::DemoLocked`].
///
/// Allows `DemoLocked` previews to display `Clean` / `Caution` cards even though
/// [`SignGateState`] and [`ExportAuthorization`] remain permanently locked fail-closed (`P0-01`).
#[must_use]
pub fn derive_verdict_for_mode(
    gate: &SignGateState,
    hazards: &[HazardItem],
    operating_mode: OperatingMode,
    certificate: Option<&SimulationCertificateMeta>,
    now_unix_ms: u64,
) -> VerdictKind {
    if operating_mode == OperatingMode::DemoLocked
        && matches!(gate, SignGateState::MissingCertificate { .. })
        && let Some(cert) = certificate
        && cert.guard_verified
        && now_unix_ms < cert.expires_at_unix_ms
    {
        return if hazards.is_empty() {
            VerdictKind::Clean
        } else {
            VerdictKind::Caution
        };
    }
    derive_verdict(gate, hazards)
}

// ============================================================================
// Slice Revisions & Global ViewModelSnapshot (10 Coarse Slices)
// ============================================================================

/// Per-slice monotonic `u64` dirty counters enabling `120 Hz` targeted recomposition (`ADR-031 §4`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SliceRevisions {
    /// Dirty counter for [`ViewModelSnapshot::review`].
    pub review_rev: u64,
    /// Dirty counter for [`ViewModelSnapshot::rail_map`].
    pub rail_map_rev: u64,
    /// Dirty counter for [`ViewModelSnapshot::strata`].
    pub strata_rev: u64,
    /// Dirty counter for [`ViewModelSnapshot::fleet`].
    pub fleet_rev: u64,
    /// Dirty counter for [`ViewModelSnapshot::history`].
    pub history_rev: u64,
    /// Dirty counter for [`ViewModelSnapshot::score`].
    pub score_rev: u64,
    /// Dirty counter for [`ViewModelSnapshot::sentinel`].
    pub sentinel_rev: u64,
    /// Dirty counter for [`ViewModelSnapshot::saga`].
    pub saga_rev: u64,
    /// Dirty counter for [`ViewModelSnapshot::signing_handoff`].
    pub handoff_rev: u64,
    /// Dirty counter for [`ViewModelSnapshot::shell`].
    pub shell_rev: u64,
}

/// Complete immutable snapshot projected by [`crate::engine::AppCore`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewModelSnapshot {
    /// Global monotonic state revision incremented on every state-mutating dispatch.
    pub revision: u64,
    /// Per-slice monotonic dirty counters (`10` coarse slices).
    pub slice_revs: SliceRevisions,
    /// Review Desk slice (Verdict Band, Dual Valuation, `SignGateState`, Guard checks).
    pub review: ReviewSlice,
    /// Lonser Rail Map DAG slice.
    pub rail_map: RailMapSlice,
    /// Strata 4-layer nested position tree slice.
    pub strata: StrataSlice,
    /// Fleet virtualized Ledger Wall slice.
    pub fleet: FleetSlice,
    /// Historical arbitrary-wallet analytics slice.
    pub history: HistorySlice,
    /// Strategy Score live offline HCL IDE slice.
    pub score: ScoreSlice,
    /// `ExEx` Sentinel Shield live protection console slice.
    pub sentinel: SentinelSlice,
    /// Cross-chain Bridge Saga tracker slice.
    pub saga: SagaSlice,
    /// Tier-3 External-Wallet Signing Handoff & `HPM-LINK/1` continuity slice.
    pub signing_handoff: SigningHandoffSlice,
    /// Global Shell chrome, appearance, connectivity, and badge counters slice.
    pub shell: ShellSlice,
}

// --- 1. ReviewSlice ---

/// Friction waterfall components separating Firn (Accounting Mark) from Ice (Realizable Exit).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrictionBreakdownView {
    /// Estimated execution + L1 data gas cost.
    pub gas_cost: FormattedAmount,
    /// Protocol redemption / exit fees.
    pub protocol_exit_fees: FormattedAmount,
    /// AMM / routing slippage cost.
    pub slippage: FormattedAmount,
    /// Unexplained value leak (`> 0` triggers scam/drain guard).
    pub unexplained_leak: FormattedAmount,
}

/// Single `HpmPostConditionGuardV2` verification row on the Review Desk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardCheckView {
    /// Guard contract address (`0x...`, synthetic in fixtures).
    pub guard_address: String,
    /// Short human label (e.g., `"HpmPostConditionGuardV2"`).
    pub label: String,
    /// Status text (`"enforced_verified"` or `"failed_revert"`).
    pub status: String,
    /// Number of runtime codehash pins verified.
    pub codehash_pin_count: u32,
    /// Number of minimum-output checks verified.
    pub min_output_check_count: u32,
    /// Number of health-factor checks verified.
    pub health_check_count: u32,
    /// Semantic tone (`Lagoon` when verified, `Garnet` on failure).
    pub tone: StatusTone,
}

/// Reconciled Joint portfolio-exit comparison valuation (`P1-11`), strictly separated from
/// Solo single-plan execution figures so Joint never inherits Solo's gap or friction bridge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JointValuationView {
    /// Explicit provenance label (e.g., `"Joint exit estimate (aggregate)"`).
    pub label: String,
    /// Realizable joint exit valuation (`Ice` joint).
    pub realizable: FormattedAmount,
    /// Absolute gap (`Firn - Joint Ice`).
    pub gap_amount: FormattedAmount,
    /// Integer joint exit gap in basis points.
    pub gap_bps: u32,
    /// Pre-formatted basis-point gap string (e.g., `"27 bps"`).
    pub gap_bps_display: String,
    /// Aggregate joint friction estimate (honestly labeled aggregate when unitemized).
    pub aggregate_friction_cost: FormattedAmount,
}

/// Review Desk coarse slice (`review_rev`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewSlice {
    /// Active strategy / plan headline.
    pub plan_title: String,
    /// Canonical `PlanId` hex digest.
    pub plan_id: String,
    /// Typed workflow origin bound to this review (`Strategy`, `SentinelExit`, `SagaWave1`, `OpStackStep`).
    #[serde(default)]
    pub review_origin: ReviewOrigin,
    /// Verdict band classification derived from `sign_gate` + `hazards`.
    pub verdict: VerdictKind,
    /// Verdict band headline copy.
    pub verdict_headline: String,
    /// Verdict band detail sentence.
    pub verdict_detail: String,
    /// Single authoritative 6-state fail-closed signing gate.
    pub sign_gate: SignGateState,
    /// Single authoritative export/signing authorization governing Copy, Download, QR, and Wallet Launch.
    #[serde(default)]
    pub export_authorization: ExportAuthorization,
    /// Operator's current 6-hex advisory caution confirmation input (`AppCommand::UpdateDigestInput`).
    #[serde(default)]
    pub caution_digest_input: String,
    /// `true` iff a certificate countdown is applicable (`Ready` or `Expired`; `false` when missing/pending/blocked/stale, `P2-08`).
    #[serde(default)]
    pub has_active_ttl: bool,
    /// `true` when Strategy Score HCL was edited since the last certified simulation (`P1-04`).
    #[serde(default)]
    pub source_stale: bool,
    /// Formatted TTL display clock (`"01:56"`, `"00:18"`, or `"00:00"`).
    pub ttl_clock_display: String,
    /// Certificate TTL progress in basis points (`0..=10_000`, `10_000` = full TTL).
    pub ttl_progress_bps: u16,
    /// Accounting Mark (`Firn` stippled dual valuation).
    pub firn_mark: FormattedAmount,
    /// Realizable Exit (`Ice` solid dual valuation).
    pub ice_realizable: FormattedAmount,
    /// Optional joint-exit realizable valuation (legacy field kept synced with `joint_valuation`).
    pub joint_realizable: Option<FormattedAmount>,
    /// Reconciled Joint exit valuation with its own gap and basis points (`P1-11`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub joint_valuation: Option<JointValuationView>,
    /// Absolute gap (`Firn - Ice`).
    pub gap_amount: FormattedAmount,
    /// Integer inefficiency / exit gap in basis points.
    pub gap_bps: u32,
    /// Pre-formatted basis-point gap string (e.g., `"41 bps"`).
    pub gap_bps_display: String,
    /// Detailed friction breakdown waterfall.
    pub friction: FrictionBreakdownView,
    /// Guard verification receipts.
    pub guard_checks: Vec<GuardCheckView>,
    /// Active hazards (blocking entries trigger the Garnet `HazardSlab`).
    pub hazards: Vec<HazardItem>,
    /// Active server-clock-anchored certificate metadata, if issued.
    pub certificate: Option<SimulationCertificateMeta>,
    /// Verified immutable unsigned execution artifact bound to `certificate`, if available (`P0-03`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsigned_execution: Option<VerifiedUnsignedExecution>,
    /// Active simulation lifecycle status.
    pub simulation_status: SimulationStatus,
    /// Active demo scenario tag (in fixture mode).
    pub active_scenario: DemoScenario,
}

// --- 2. RailMapSlice ---

/// Single node inside the Lonser Rail Map multi-wave execution DAG.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RailNodeView {
    /// Stable node identifier (`hpm.railmap.node.<id>`).
    pub id: String,
    /// Display label.
    pub label: String,
    /// Chain slug (`"ethereum"`, `"base"`, `"optimism"`, `"arbitrum"`).
    pub chain: String,
    /// Wave index (`0`, `1`, ...).
    pub wave: u16,
    /// Node category (`"position"`, `"swap"`, `"bridge"`, `"guard"`, `"call"`).
    pub kind: String,
    /// Protocol tag (e.g., `"aave-v3"`, `"across-v3"`, `"aerodrome"`).
    pub protocol: String,
    /// Enclosing atomic bundle ID, if any.
    pub bundle_id: Option<String>,
    /// Human-readable status badge (`"ready"`, `"settled"`, `"pending"`, `"blocked"`).
    pub status: String,
    /// Lowered ABI call preview shown in the Inspector pane.
    pub abi_summary: String,
    /// Whether this node is an `AsyncBoundary` diamond.
    pub is_async_boundary: bool,
    /// Semantic visual tone.
    pub tone: StatusTone,
}

/// Directed edge between two [`RailNodeView`] entries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RailEdgeView {
    /// Stable edge identifier.
    pub id: String,
    /// Source node ID.
    pub from_id: String,
    /// Target node ID.
    pub to_id: String,
    /// Asset / flow label (e.g., `"USDC"`).
    pub label: String,
    /// Formatted flow amount (respecting `PrivacyMode`).
    pub amount_display: String,
}

/// Atomic bundle bracket grouping multiple co-executed nodes (`⟦ ATOMIC · WEIROLL ⟧`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RailBundleView {
    /// Stable bundle ID.
    pub id: String,
    /// Display label (e.g., `"ATOMIC \u{00b7} WEIROLL"`).
    pub label: String,
    /// Target chain slug.
    pub chain: String,
    /// Wave index.
    pub wave: u16,
    /// Ordered member node IDs.
    pub node_ids: Vec<String>,
}

/// Lonser Rail Map coarse slice (`rail_map_rev`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RailMapSlice {
    /// Content-addressed BLAKE3 layout hash (`0px` shift on status tick).
    pub layout_hash: String,
    /// Active async execution strategy (`"parallel_pre_async"` or `"sequential_source_first"`).
    pub async_strategy: String,
    /// Ordered swimlane chain slugs.
    pub chains: Vec<String>,
    /// DAG nodes.
    pub nodes: Vec<RailNodeView>,
    /// Directed asset/dependency edges.
    pub edges: Vec<RailEdgeView>,
    /// Atomic execution brackets.
    pub bundles: Vec<RailBundleView>,
    /// Currently selected node ID for the Inspector pane.
    pub selected_node_id: Option<String>,
}

// --- 3. StrataSlice ---

/// Single node inside the recursive 4-layer Strata claim graph.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrataNodeView {
    /// Stable position node ID (`hpm.strata.row.<id>`).
    pub id: String,
    /// Optional parent node ID (`None` for root held positions).
    pub parent_id: Option<String>,
    /// Nesting depth (`0..=3`).
    pub depth: u8,
    /// Human-readable position label.
    pub label: String,
    /// Protocol name (e.g., `"Pendle v4"`, `"Beefy CLM"`, `"Aerodrome"`, `"WETH"`).
    pub protocol: String,
    /// Chain slug.
    pub chain: String,
    /// Layer kind (`"underlying"`, `"receipt"`, `"vault"`, `"yield_token"`).
    pub layer_kind: String,
    /// Integer share of parent composition in basis points (`0..=10_000`).
    pub share_bps: u16,
    /// `true` marks look-through exposure excluded from owned `∑` deduplication (`FC-09`).
    pub is_look_through_only: bool,
    /// Accounting Mark (`Firn`).
    pub firn_mark: FormattedAmount,
    /// Realizable Exit (`Ice`).
    pub ice_realizable: FormattedAmount,
    /// Exit friction gap in integer bps.
    pub exit_gap_bps: u32,
    /// Native annualized earned yield / realized fees in integer bps (for shared-basis Strata microbar).
    #[serde(default)]
    pub earned_yield_bps: u32,
    /// Protocol incentive emissions in integer bps (for shared-basis Strata microbar).
    #[serde(default)]
    pub incentive_bps: u32,
    /// Whether child nodes are currently expanded in the tree view.
    pub expanded: bool,
}

/// Strata Explorer coarse slice (`strata_rev`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrataSlice {
    /// Flattened pre-order node rows with explicit `depth` & `parent_id`.
    pub nodes: Vec<StrataNodeView>,
    /// Owned-only deduplicated total mark (`∑`, excluding `is_look_through_only`).
    pub owned_total_mark: FormattedAmount,
    /// Owned-only deduplicated total realizable (`∑`, excluding `is_look_through_only`).
    pub owned_total_realizable: FormattedAmount,
    /// Aggregate look-through exposure mark (`is_look_through_only == true`), strictly separate from owned totals (`P1-12`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub look_through_total_mark: Option<FormattedAmount>,
    /// `true` iff any owned position was unpriced/unavailable (never conflated with deduplicated look-through rows, `P1-12`).
    #[serde(default)]
    pub is_partial_total: bool,
    /// Count of look-through exposure rows excluded from owned `∑`.
    pub excluded_look_through_count: u32,
    /// Currently selected node ID.
    pub selected_node_id: Option<String>,
}

// --- 4. FleetSlice ---

/// Single row inside the virtualized Ledger Wall (`520–1,000+` rows at `120 Hz`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetRowView {
    /// Stable position ID (`hpm.fleet.row.<id>`).
    pub id: String,
    /// Position display label.
    pub label: String,
    /// Protocol name.
    pub protocol: String,
    /// Chain slug.
    pub chain: String,
    /// Accounting Mark (`Firn`).
    pub firn_mark: FormattedAmount,
    /// Realizable Exit (`Ice`).
    pub ice_realizable: FormattedAmount,
    /// Raw realizable smallest units for deterministic integer sorting.
    pub realizable_raw: i128,
    /// 24h delta formatted with explicit `+` / Unicode `−`.
    pub delta_24h_display: String,
    /// Integer exit friction gap (`bps`).
    pub exit_gap_bps: u32,
    /// Optional lending health factor in integer bps (`21_400` = `2.14`).
    pub health_factor_bps: Option<u32>,
    /// Pre-formatted health factor string (`"2.14"` or `"\u{2014}"`).
    pub health_factor_display: String,
    /// `true` surfaces this row in the `"Needs You"` exception queue.
    pub needs_attention: bool,
    /// Short exception reason when `needs_attention == true`.
    pub attention_reason: Option<String>,
    /// Semantic status tone.
    pub tone: StatusTone,
}

/// Fleet Ledger Wall coarse slice (`fleet_rev`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetSlice {
    /// Active case-insensitive search substring.
    pub search_query: String,
    /// Optional chain filter slug (`None` = all chains).
    pub chain_filter: Option<String>,
    /// Active sort column.
    pub sort_by: FleetSortBy,
    /// Total count of unfiltered positions.
    pub total_count: usize,
    /// Count of positions currently flagged `"Needs You"`.
    pub needs_attention_count: usize,
    /// Fleet-wide Accounting Mark (`Firn`).
    pub total_firn_mark: FormattedAmount,
    /// Fleet-wide Realizable Exit (`Ice`).
    pub total_ice_realizable: FormattedAmount,
    /// Fleet-wide 24h delta display string (with explicit `+` / Unicode `−`).
    pub delta_24h_display: String,
    /// Fleet-wide aggregate exit friction gap in bps.
    pub aggregate_exit_gap_bps: u32,
    /// Minimum health factor across lending positions in bps (`None` if no debt).
    pub min_health_factor_bps: Option<u32>,
    /// Active USDC value currently mid-bridge (Wave 0 / Transit / Unfinalized) so Net Realizable
    /// never appears to drop during an active bridge (`SPEC-17 §2.4`).
    #[serde(default)]
    pub in_transit_usdc_display: String,
    /// Settled bridged USDC awaiting Wave-1 re-simulation / approval (or held in custody hold).
    #[serde(default)]
    pub awaiting_wave1_usdc_display: String,
    /// Operator-pinned position IDs kept above standard rows (`ToggleFleetPin`).
    #[serde(default)]
    pub pinned_ids: Vec<String>,
    /// Filtered and sorted rows ready for virtualized rendering.
    pub rows: Vec<FleetRowView>,
}

// --- 5. HistorySlice ---

/// Single checkpoint inside the historical dual-valuation time series (`Unpriced` yields `None`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryPointView {
    /// Checkpoint timestamp (Unix ms).
    pub timestamp_unix_ms: u64,
    /// Short UTC date label (e.g., `"2026-11-28"`).
    pub date_label: String,
    /// Accounting Mark (`Firn`) raw base units, or `None` for honest `Unpriced` gap break.
    pub mark_raw: Option<i128>,
    /// Realizable Exit (`Ice`) raw base units, or `None` for honest `Unpriced` gap break.
    pub realizable_raw: Option<i128>,
    /// Formatted Mark display string (`"Unpriced"` on gap break, `••••` when redacted).
    pub mark_display: String,
    /// Formatted Realizable display string.
    pub realizable_display: String,
    /// Aligned exit-gap strip value in integer bps (`None` when unpriced).
    pub exit_gap_bps: Option<u32>,
}

/// Historical query execution status separating requested vs completed address (`P1-10`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 4-state arbitrary-wallet History query status"
)]
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HistoryQueryStatus {
    /// No query submitted yet.
    #[default]
    Idle,
    /// Backfill query in flight for `queried_address`; stale points cleared/held separate.
    Loading,
    /// Query completed and bound to `completed_address`.
    Loaded,
    /// Query failed or address rejected.
    Error {
        /// Human-readable diagnostic message.
        detail: String,
    },
}

/// Historical Analytics coarse slice (`history_rev`, arbitrary-address `ADR-010`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistorySlice {
    /// Most recently submitted arbitrary EVM address (`0x...`, synthetic in fixture mode).
    pub queried_address: String,
    /// Exact EVM address that the displayed `points` and returns actually belong to (`P1-10`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_address: Option<String>,
    /// Current query lifecycle status.
    #[serde(default)]
    pub query_status: HistoryQueryStatus,
    /// `true` iff the displayed series is offline fixture demo data (never live RPC data).
    #[serde(default)]
    pub is_fixture_data: bool,
    /// Requested lookback window in days (e.g., `90`).
    pub window_days: u16,
    /// Determinate backfill checkpoints completed.
    pub backfill_completed: u32,
    /// Total backfill checkpoints requested.
    pub backfill_total: u32,
    /// Time-weighted return in integer bps (signed).
    pub twr_bps: i64,
    /// Pre-formatted TWR display string (explicit `+` / Unicode `−`).
    pub twr_display: String,
    /// Money-weighted return in integer bps (signed).
    pub mwr_bps: i64,
    /// Pre-formatted MWR display string (explicit `+` / Unicode `−`).
    pub mwr_display: String,
    /// Pinned snapshot summary (`"base#54218400"`).
    pub snapshot_pin_label: String,
    /// Chronological dual-valuation points (with explicit `None` gap breaks for unpriced intervals).
    pub points: Vec<HistoryPointView>,
    /// Currently selected/scrubbed checkpoint index (`SelectHistoryPoint`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_point_index: Option<usize>,
    /// Whether deterministic RFC 4180 CSV/JSON export is unlocked (complete backfill bound to `completed_address`).
    pub export_ready: bool,
}

// --- 6. ScoreSlice ---

/// Strategy Score live offline HCL IDE coarse slice (`score_rev`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoreSlice {
    /// Active logical file path (e.g., `"positions/rebalance.hcl"`).
    pub file_path: String,
    /// Monotonic document edit version.
    pub document_version: u64,
    /// Full UTF-8 HCL editor buffer text.
    pub buffer: String,
    /// Current caret offset in UTF-16 code units.
    pub cursor_utf16: usize,
    /// Latest synchronous `< 5 ms` offline analysis output from [`crate::intel`].
    pub analysis: HclAnalysis,
    /// Number of SHA-256 verified ADR-025 protocol modules available.
    pub catalog_module_count: u32,
    /// Number of verified contract ABI pins.
    pub catalog_contract_count: u32,
}

// --- 7. SentinelSlice ---

/// Per-chain `ExEx` live feed health status (`SPEC-14`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainFeedHealthView {
    /// Chain ID (`1`, `8453`, `10`, `42161`).
    pub chain_id: u64,
    /// Human chain label (`"Ethereum L1"`, `"Base Denim"`, `"OP Flashblocks"`, `"Arbitrum Nitro"`).
    pub chain_label: String,
    /// Nominal cadence label (`"12s"`, `"200ms"`, `"125ms"`).
    pub cadence_label: String,
    /// Latest pinned canonical/preconf block height.
    pub head_block: u64,
    /// Observed feed lag in milliseconds.
    pub lag_ms: u64,
    /// Semantic tone (`Lagoon` healthy, `Saffron` lagged, `Garnet` stalled).
    pub tone: StatusTone,
}

/// Active `ExEx` Sentinel threat alert (`SPEC-14`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentinelAlertView {
    /// Unique alert/event identifier.
    pub event_id: String,
    /// Chain ID where the threat was observed.
    pub chain_id: u64,
    /// Human chain label (`"Base"`).
    pub chain_label: String,
    /// Pinned block height.
    pub block_number: u64,
    /// Policy name (`"base_clmm_shield"` — zero raw addresses).
    pub policy_id: String,
    /// Trigger kind headline (e.g., `"Pool Reserve Drain"`).
    pub trigger_kind: String,
    /// Detailed explanation.
    pub summary: String,
    /// Threat severity.
    pub severity: SentinelSeverity,
    /// Counterfactual avoided loss `ΔL` in integer bps.
    pub avoided_loss_bps: u32,
    /// Estimated exit cost `C_total` in integer bps.
    pub exit_cost_bps: u32,
    /// Top suspicious call-frame indices from ONNX Tier B inspector.
    pub top_frame_indices: Vec<u16>,
    /// `HpmPostConditionGuardV2` precondition selector hex (e.g., `"0xa439a450"`).
    pub guard_selector: String,
    /// Observed timestamp (Unix ms).
    pub observed_at_unix_ms: u64,
    /// `true` once acknowledged by the operator (silences wrist repeat haptic, NEVER clears risk!).
    pub acknowledged: bool,
    /// `true` ONLY once on-chain exit or verified Guardian resolution ended the threat (`P1-16`).
    #[serde(default)]
    pub resolved: bool,
    /// Optional local silence expiration timestamp (Unix ms).
    pub silenced_until_unix_ms: Option<u64>,
    /// Single plain-English 3:14 AM verdict sentence shown before bps or hashes.
    #[serde(default)]
    pub plain_verdict: String,
    /// Estimated currency value at risk (formatted respecting locale & `PrivacyMode`, shown before bps).
    #[serde(default)]
    pub at_risk_display: String,
    /// Unambiguous responsibility indicator (`GuardianHandled`, `GuardianInFlight`,
    /// `UserActionRequired`, `MultiSigCoSignNeeded`).
    #[serde(default)]
    pub who_must_act: WhoMustAct,
    /// Calm short status pill label (e.g., `"Your action needed"` / `"Guardian protected"`).
    #[serde(default)]
    pub outcome_label: String,
}

/// Alias matching concise `SentinelAlert` terminology in UI/FFI documentation.
pub type SentinelAlert = SentinelAlertView;

/// Confirmed remote pause delivery state preventing optimistic pause lies (`P0-08`, `P1-18`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 4-state remote policy pause lifecycle"
)]
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PolicyPauseState {
    /// Automation policy is active.
    #[default]
    Active,
    /// Pause request dispatched to guardian daemon; awaiting confirmed acknowledgment.
    PendingConfirmation,
    /// Pause confirmed by guardian daemon until `paused_until_unix_ms`.
    PausedConfirmed,
    /// Pause request failed or was rejected by the companion/guardian daemon.
    Failed {
        /// Plain-English failure reason.
        reason: String,
    },
}

/// Policy automation pause state tracked by the Sentinel Shield console.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyStatusView {
    /// Unique policy identifier (e.g., `"base_clmm_shield"`).
    pub policy_id: String,
    /// Single bound position identifier when scoped to one position (`1 position × 1h`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position_id: Option<String>,
    /// Policy kind (`"protect"` or `"compound"`).
    pub kind: String,
    /// `true` ONLY when pause is confirmed active (`pause_state == PausedConfirmed` and unexpired).
    pub paused: bool,
    /// Explicit confirmation lifecycle state (`Active`, `PendingConfirmation`, `PausedConfirmed`, `Failed`).
    #[serde(default)]
    pub pause_state: PolicyPauseState,
    /// Optional pause expiry timestamp (Unix ms).
    pub paused_until_unix_ms: Option<u64>,
}

/// `ExEx` Sentinel Shield coarse slice (`sentinel_rev`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentinelSlice {
    /// Highest active **unresolved** severity across watched chains (`P1-16`).
    pub overall_severity: SentinelSeverity,
    /// Short summary sentence (`<= 64` chars, mirrored to Watch & Menu Bar).
    pub summary: String,
    /// Per-chain feed liveness entries.
    pub feeds: Vec<ChainFeedHealthView>,
    /// Active alerts ordered most severe / newest first.
    pub alerts: Vec<SentinelAlertView>,
    /// Watched automation policies and pause states.
    pub policies: Vec<PolicyStatusView>,
    /// Rolling 24-hour protection griefing budget spent in integer bps.
    pub griefing_budget_used_bps: u32,
    /// Rolling 24-hour protection griefing budget cap in integer bps.
    pub griefing_budget_cap_bps: u32,
    /// Count of active unacknowledged alerts.
    pub unacknowledged_count: u32,
    /// Count of active unresolved action-required alerts (acknowledging NEVER decrements this, `P1-16`).
    #[serde(default)]
    pub unresolved_count: u32,
    /// Last observed alert-pipeline heartbeat timestamp (Unix ms, `P1-17`).
    #[serde(default)]
    pub last_heartbeat_unix_ms: u64,
    /// Authoritative evaluated pipeline heartbeat status (`599s`/`600s`/`86,400s`, `P1-17`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_status: Option<HeartbeatStatus>,
    /// Batched calm morning summary of Guardian-handled overnight events (`P1-17`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overnight_summary: Option<OvernightSummary>,
    /// Operator preference: wake on Guardian-handled saves (`ToggleWakeOnHandledGuardian`).
    #[serde(default)]
    pub wake_on_handled_guardian: bool,
    /// Cumulative anti-nagging suppressed/folded event count (`P1-17`).
    #[serde(default)]
    pub suppressed_over_cap_count: u32,
}

// --- 8. SagaSlice ---

/// Cross-chain Bridge Saga tracker coarse slice (`saga_rev`, `NAT-006`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SagaSlice {
    /// All tracked active and completed bridge sagas.
    pub sagas: Vec<BridgeSagaRecord>,
    /// Currently focused saga ID in the `PearlChain` inspector.
    pub selected_saga_id: Option<String>,
    /// Count of non-terminal sagas.
    pub active_count: u32,
    /// Count of sagas paused waiting for Wave-1 fresh re-sim & explicit re-approval.
    pub awaiting_wave1_count: u32,
    /// Active USDC currently mid-bridge (Wave 0 / Transit / Unfinalized), respecting privacy mode.
    #[serde(default)]
    pub in_transit_usdc_display: String,
    /// Settled bridged USDC awaiting Wave-1 approval or held in `RecoverableCustodyHold`.
    #[serde(default)]
    pub awaiting_wave1_usdc_display: String,
}

// --- 9. SigningHandoffSlice ---

/// Paired companion device summary for `HPM-LINK/1` continuity (`NAT-009`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedDeviceView {
    /// Opaque device ID (zero PII / zero EVM keys).
    pub device_id: String,
    /// Operator-assigned device label (e.g., `"iPhone 17 Pro"`, `"Pixel 10"`).
    pub label: String,
    /// Platform tag (`"ios"`, `"android"`, `"linux"`, `"windows"`, `"macos"`).
    pub platform: String,
    /// Current `HPM-LINK/1` pairing state.
    pub state: PairingSessionState,
    /// Verified 6-char BLAKE3 Short Authentication String (SAS).
    pub sas_code: Option<String>,
}

/// Tier-3 External-Wallet Signing Handoff & continuity coarse slice (`handoff_rev`).
#[expect(
    clippy::struct_excessive_bools,
    reason = "JSON wire slice projecting explicit retry/replace/dismiss/journal-commit capability flags across native shells"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningHandoffSlice {
    /// Active unsigned signing intent being orchestrated, if any.
    pub active_intent: Option<SigningIntentRecord>,
    /// Currently selected external zero-custody signer transport.
    pub preferred_transport: ExternalSignerTransport,
    /// Short 6-hex internal `plan_id` (`approval_digest`) tail used inside HPM.
    /// Note: external wallets do NOT compute BLAKE3 digests — show [`Self::wallet_verification`]!
    pub active_digest_short: Option<String>,
    /// Full internal HPM `PlanId` (strictly distinct from `approval_digest` and external wallet hashes, `P3-05`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_id: Option<String>,
    /// Full internal HPM `approval_digest` (64-hex BLAKE3 certificate binding, distinct from `plan_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_digest: Option<String>,
    /// Authentic wallet-visible fields (`safeTxHash` / EOA `to`+`nonce`+`value`+`method` / EIP-712 / Passkey).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet_verification: Option<WalletVerificationView>,
    /// Shareable Safe co-signer brief when in `CollectingSignatures` (`k < n`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub co_signer_brief: Option<CoSignerBrief>,
    /// Collected Safe owner signature chips (`●○` pips).
    #[serde(default)]
    pub signer_chips: Vec<SignerSignatureChip>,
    /// Formatted TTL countdown clock while in external wallet.
    pub ttl_clock_display: String,
    /// Current semantic tone (`Active`, `Saffron` `<= 20s`, `Garnet` expired/error, `Lagoon` confirmed).
    pub tone: StatusTone,
    /// Status banner message rendered inside `hpm.signing.handoff-sheet`.
    pub status_message: String,
    /// Current intent lifecycle status when `active_intent` is `Some`.
    pub status: Option<SigningIntentStatus>,
    /// Authoritative retry permission (`true` iff no active intent or `AbandonedSafeToRetry`, `P1-08`).
    #[serde(default)]
    pub can_retry: bool,
    /// Authoritative same-nonce replacement permission (`P1-08`).
    #[serde(default)]
    pub can_replace: bool,
    /// Authoritative sheet-dismissal permission (`false` while any unresolved intent blocks nonce, `P1-08`).
    #[serde(default = "default_true")]
    pub can_dismiss: bool,
    /// Explicit plain-English reason why retry/dismiss is blocked (`P1-08`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_block_reason: Option<String>,
    /// `true` ONLY after durable write-ahead journal persistence was acknowledged (`P0-05`).
    #[serde(default)]
    pub journal_committed: bool,
    /// Count of unresolved intents restored from durable journal on boot (`P0-05`).
    #[serde(default)]
    pub pending_recovery_count: usize,
    /// Whether the handoff sheet is currently open.
    pub sheet_visibility: PanelVisibility,
    /// Last `HPM-LINK/1` pairing session / paired companion device state.
    pub link_session: Option<PairedDeviceView>,
    /// Count of recorded historical/resolved intents in memory.
    pub history_count: usize,
}

const fn default_true() -> bool {
    true
}

// --- 10. ShellSlice ---

/// Pinned chain block reference displayed in the global toolbar freshness pill.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockPinView {
    /// Chain ID.
    pub chain_id: u64,
    /// Short chain label (e.g., `"Base"`).
    pub chain_label: String,
    /// Pinned block height.
    pub block_number: u64,
    /// Pre-formatted grouped block height (`"#54,218,400"` or `"#54’218’400"`).
    pub block_display: String,
    /// Abbreviated block hash (`"0x8f4c…57e3"`).
    pub block_hash_short: String,
    /// Observed timestamp (Unix ms).
    pub observed_at_unix_ms: u64,
    /// Computed age in seconds at `now_unix_ms`.
    pub age_secs: u64,
    /// Freshness tone (`Neutral` `< 120s`, `Saffron` `>= 120s`, `Garnet` offline).
    pub tone: StatusTone,
}

/// Global Shell chrome, preferences, connectivity, and badge counters slice (`shell_rev`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellSlice {
    /// Active navigation route.
    pub route: Route,
    /// Current deterministic clock (Unix ms).
    pub now_unix_ms: u64,
    /// Backend data-plane connectivity status.
    pub connectivity: ConnectivityState,
    /// Active appearance theme.
    pub theme: ThemeMode,
    /// Active color-vision-deficiency mode (`Off` / `Plus`).
    pub cvd: CvdMode,
    /// Active display contrast mode (`Standard` / `More`).
    pub contrast: ContrastMode,
    /// Active dynamic type scaling step.
    pub dynamic_type: DynamicTypeSize,
    /// Active display locale (`en-US` / `de-CH` / `pseudo`).
    pub locale: Locale,
    /// Active privacy redaction mode (`Visible` / `Redacted`).
    pub privacy: PrivacyMode,
    /// Active base valuation currency.
    pub base_currency: BaseCurrency,
    /// Global `Cmd/Ctrl+K` command palette visibility.
    pub command_palette: PanelVisibility,
    /// Current command palette fuzzy search input.
    pub command_palette_query: String,
    /// Collapsible right forensic inspector pane visibility.
    pub inspector: PanelVisibility,
    /// Active toolbar block-pin freshness summary.
    pub block_pin: BlockPinView,
    /// Whether animations are disabled (`HPM_TEST_DISABLE_MOTION=1`).
    pub motion_disabled: bool,
    /// Optional deterministic motion phase override (`0..=10_000` bps).
    pub motion_phase_bps: Option<u16>,
    /// `true` when running in deterministic offline fixture mode (`HPM_TEST_FIXTURE_MODE=1`).
    pub fixture_mode: bool,
    /// Immutable core-owned operational provenance mode (`Live`, `OfflineUnconfigured`, `WatchOnly`, `DemoLocked`).
    #[serde(default)]
    pub operating_mode: OperatingMode,
    /// Configured self-hosted `hpm-api` base URL when in [`OperatingMode::Live`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
    /// Server-synchronized Unix ms time anchor (`P0-07`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_anchor_server_ms: Option<u64>,
    /// Monotonic clock reading (ms) corresponding to `clock_anchor_server_ms` (`P0-07`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_anchor_monotonic_ms: Option<u64>,
    /// Canonical single-glow arbitration target ID (at most 1 armed element globally).
    pub active_glow_target: Option<String>,
    /// Unread notification badge count.
    pub unread_notifications: u32,
    /// Last resumable SSE cursor (`Last-Event-ID`).
    pub last_event_id: Option<String>,
    /// Optional non-blocking inline status/toast message.
    pub status_banner: Option<String>,
    /// Current `< 60 s` first-run onboarding stage (avoids cold `HPM-API-OFFLINE` dead ends).
    #[serde(default)]
    pub onboarding_stage: OnboardingStage,
}
