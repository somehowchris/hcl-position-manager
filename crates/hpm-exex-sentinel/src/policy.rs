//! Declarative HCL `policy "protect"` parser and `RiskMandate` / `MandateV2` subsumption validator
//! (`SPEC-14 §3.1`, `E9100..=E9102`).
//!
//! Keeps `hpm-hcl`'s schema `2.0.0` reservation (`E1212`) completely intact while providing full
//! Phase-7 parsing and fail-closed static validation of `policy "protect"` declarations using
//! `hcl-edit` with strictly integer arithmetic (zero floats, zero `as` casts, zero panics).

use alloy_primitives::{Address, B256, U256};
use hcl_edit::Span as HclSpan;
use hcl_edit::expr::{Expression, TraversalOperator, UnaryOperator};
use hcl_edit::structure::{Block, BlockLabel, Structure};
use hpm_domain::{CanonicalWriter, MandateV2, RiskMandate, parse_eip55_address};
use hpm_exex_core::GuardianCustodyTier;
use hpm_kernel::{
    BPS_DENOMINATOR, CatastrophicOverride, ConfirmationTier, TIER0_DEFAULT_SAFETY_MULT_BPS,
    TIER1_DEFAULT_SAFETY_MULT_BPS, TIER2_DEFAULT_SAFETY_MULT_BPS,
};
use smallvec::SmallVec;

use crate::error::SentinelError;

/// Canonical domain separator for [`ProtectPolicySpec::policy_id`].
const PROTECT_POLICY_DIGEST_DOMAIN: &str = "hpm.dev/v2.1/protect-policy";

/// Maximum valid hysteresis re-entry safety margin (`50.00%` = `5_000` bps).
pub const MAX_HYSTERESIS_MARGIN_BPS: u16 = 5_000;

/// Minimum required shadow-mode live blocks before `policy_gated` ONNX graduation (`SPEC-14 §4.3`).
pub const MIN_ONNX_SHADOW_BLOCKS: u64 = 50_000;

/// Minimum required shadow-mode calendar days before `policy_gated` ONNX graduation (`SPEC-14 §4.3`).
pub const MIN_ONNX_SHADOW_DAYS: u64 = 7;

/// Closed 7-class deterministic protection trigger ontology (`SPEC-14 §3.1 & §3.2`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed seven-trigger SPEC-14 §3.2 protection ontology"
)]
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TriggerClass {
    /// Instant AMM pool reserve drop exceeding `max_reserve_drain_bps`.
    PoolReserveDrain = 0,
    /// Spot-vs-TWAP price divergence exceeding `max_depeg_bps`.
    PriceDepegBps = 1,
    /// Concentrated-liquidity range cliff or single-sided inventory skew breach.
    LpRangeCliff = 2,
    /// Lending health factor dropping below `trigger_hf_bps` / `critical_hf_bps`.
    LendingHealthFactor = 3,
    /// ERC-4626 / vault share-price drop exceeding `max_share_drop_bps`.
    VaultSharePriceDrop = 4,
    /// Oracle price jump, stale heartbeat, or L2 sequencer downtime.
    OracleShock = 5,
    /// Proxy/beacon/diamond mutation, protocol pause, timelock queue, `SELFDESTRUCT`, or EIP-7702.
    ProxyOrAdminMutation = 6,
}

impl TriggerClass {
    /// Canonical stable `snake_case` identifier for diagnostics and canonical hashing.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PoolReserveDrain => "pool_reserve_drain",
            Self::PriceDepegBps => "price_depeg_bps",
            Self::LpRangeCliff => "lp_range_cliff",
            Self::LendingHealthFactor => "lending_health_factor",
            Self::VaultSharePriceDrop => "vault_share_price_drop",
            Self::OracleShock => "oracle_shock",
            Self::ProxyOrAdminMutation => "proxy_or_admin_mutation",
        }
    }

    /// Returns `true` when this trigger class is safely backrun-able on Ethereum L1
    /// (`[T_threat, T_exit]` with `canRevert: false`, `SPEC-14 §3.5`).
    #[must_use]
    pub const fn is_l1_backrun_safe(self) -> bool {
        matches!(
            self,
            Self::PriceDepegBps
                | Self::LpRangeCliff
                | Self::LendingHealthFactor
                | Self::OracleShock
                | Self::ProxyOrAdminMutation
        )
    }
}

/// Trigger rule for [`TriggerClass::PoolReserveDrain`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PoolReserveDrainRule {
    /// Maximum tolerated single-tx reserve drop in basis points (`1..=10_000`).
    pub max_reserve_drain_bps: u16,
}

/// Trigger rule for [`TriggerClass::PriceDepegBps`] (`spot_twap_depeg`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PriceDepegRule {
    /// Maximum tolerated `|spot - twap| / twap` deviation in basis points (`1..=10_000`).
    pub max_depeg_bps: u16,
    /// Reference TWAP lookback window in seconds (`>= 60`).
    pub twap_window_secs: u64,
}

/// Trigger rule for [`TriggerClass::LpRangeCliff`] (`lp_out_of_range_cliff`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LpRangeCliffRule {
    /// Non-negative tick safety buffer inside `[tick_lower, tick_upper]`.
    pub buffer_ticks: i32,
    /// Maximum single-sided LP inventory skew in basis points (`1..=10_000`).
    pub max_skew_bps: u16,
}

/// Trigger rule for [`TriggerClass::LendingHealthFactor`] (`lending_health_drop`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LendingHealthRule {
    /// Health-factor threshold in basis points (`10_000 = 1.00x`) initiating proactive de-risk.
    pub trigger_hf_bps: u32,
    /// Critical health-factor floor (`10_000 <= critical_hf_bps <= trigger_hf_bps`).
    pub critical_hf_bps: u32,
}

/// Trigger rule for [`TriggerClass::VaultSharePriceDrop`] (`vault_share_price_drop`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VaultShareDropRule {
    /// Maximum tolerated ERC-4626 share-rate drop in basis points (`1..=10_000`).
    pub max_share_drop_bps: u16,
    /// High-water mark observation window in seconds (`>= 60`).
    pub mark_window_secs: u64,
}

/// Trigger rule for [`TriggerClass::OracleShock`] (`oracle_shock`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OracleShockRule {
    /// Maximum tolerated single-update oracle jump in basis points (`1..=10_000`).
    pub max_jump_bps: u16,
    /// Maximum tolerated elapsed heartbeat staleness in seconds (`>= 1`).
    pub max_heartbeat_secs: u64,
    /// Whether an L2 sequencer uptime feed outage triggers immediate protection.
    pub require_l2_sequencer_up: bool,
}

/// Bitmask controlling which structural/admin mutations fire [`TriggerClass::ProxyOrAdminMutation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AdminMutationFlags(u8);

impl AdminMutationFlags {
    /// Trigger on EIP-1967 / beacon / Unitroller / diamond implementation changes.
    pub const PROXY_IMPL_CHANGE: u8 = 1 << 0;
    /// Trigger on protocol `Paused` or critical borrow/supply cap freeze events.
    pub const PAUSE_EVENT: u8 = 1 << 1;
    /// Trigger on governance timelock queue or execution targeting watched contracts.
    pub const TIMELOCK_QUEUE: u8 = 1 << 2;
    /// Trigger on runtime `EXTCODEHASH` drift, `SELFDESTRUCT`, or unexpected EIP-7702 delegation.
    pub const CODEHASH_DRIFT: u8 = 1 << 3;

    /// All four structural/admin mutation triggers enabled.
    pub const ALL: Self = Self(
        Self::PROXY_IMPL_CHANGE | Self::PAUSE_EVENT | Self::TIMELOCK_QUEUE | Self::CODEHASH_DRIFT,
    );

    /// Empty mask (no structural mutation flags set).
    pub const NONE: Self = Self(0);

    /// Constructs flags from raw bitmask.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits & Self::ALL.0)
    }

    /// Raw bit representation.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns `true` iff every bit in `mask` is enabled.
    #[must_use]
    pub const fn contains(self, mask: u8) -> bool {
        (self.0 & mask) == mask
    }

    /// Returns `true` iff no flag bit is enabled.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Trigger rule for [`TriggerClass::ProxyOrAdminMutation`] (`protocol_pause_or_upgrade`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProxyOrAdminMutationRule {
    /// Enabled structural/admin mutation trigger bits.
    pub flags: AdminMutationFlags,
}

/// Complete set of configured deterministic triggers inside a `policy "protect"` block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProtectTriggers {
    /// Optional [`TriggerClass::PoolReserveDrain`] rule.
    pub pool_reserve_drain: Option<PoolReserveDrainRule>,
    /// Optional [`TriggerClass::PriceDepegBps`] rule.
    pub price_depeg: Option<PriceDepegRule>,
    /// Optional [`TriggerClass::LpRangeCliff`] rule.
    pub lp_range_cliff: Option<LpRangeCliffRule>,
    /// Optional [`TriggerClass::LendingHealthFactor`] rule.
    pub lending_health: Option<LendingHealthRule>,
    /// Optional [`TriggerClass::VaultSharePriceDrop`] rule.
    pub vault_share_drop: Option<VaultShareDropRule>,
    /// Optional [`TriggerClass::OracleShock`] rule.
    pub oracle_shock: Option<OracleShockRule>,
    /// Optional [`TriggerClass::ProxyOrAdminMutation`] rule.
    pub proxy_or_admin_mutation: Option<ProxyOrAdminMutationRule>,
}

impl ProtectTriggers {
    /// Returns `true` iff zero trigger rules are configured.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.pool_reserve_drain.is_none()
            && self.price_depeg.is_none()
            && self.lp_range_cliff.is_none()
            && self.lending_health.is_none()
            && self.vault_share_drop.is_none()
            && self.oracle_shock.is_none()
            && self.proxy_or_admin_mutation.is_none()
    }

    /// Lists all configured [`TriggerClass`] variants in canonical order.
    #[must_use]
    pub fn enabled_classes(&self) -> SmallVec<[TriggerClass; 7]> {
        let mut out = SmallVec::new();
        if self.pool_reserve_drain.is_some() {
            out.push(TriggerClass::PoolReserveDrain);
        }
        if self.price_depeg.is_some() {
            out.push(TriggerClass::PriceDepegBps);
        }
        if self.lp_range_cliff.is_some() {
            out.push(TriggerClass::LpRangeCliff);
        }
        if self.lending_health.is_some() {
            out.push(TriggerClass::LendingHealthFactor);
        }
        if self.vault_share_drop.is_some() {
            out.push(TriggerClass::VaultSharePriceDrop);
        }
        if self.oracle_shock.is_some() {
            out.push(TriggerClass::OracleShock);
        }
        if self.proxy_or_admin_mutation.is_some() {
            out.push(TriggerClass::ProxyOrAdminMutation);
        }
        out
    }
}

/// Bounded ONNX ML assistance operating mode (`SPEC-14 §4.3`, `INV-SENT-07`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed four-mode INV-SENT-07 ONNX policy operating ontology"
)]
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum OnnxAssistMode {
    /// ONNX sidecar is never invoked; purely deterministic Bloom + `evm2` + 7-trigger mode.
    #[default]
    Disabled = 0,
    /// ONNX runs for telemetry logging (`W9150`) only with zero execution effect.
    Shadow = 1,
    /// ONNX may prioritize Stage-2 `evm2` queues, emit alerts, and compute advisory clamped
    /// scores, but NEVER triggers or elevates automated exits (`alert_only` / `advisory_clamp`).
    AdvisoryClamp = 2,
    /// ONNX may modulate `p_material_bps` strictly inside `[p_material_floor_bps, p_material_ceil_bps]`
    /// subject to `uncertainty_bps <= max_uncertainty_bps` and deterministic `evm2` + `hpm-kernel`
    /// + `HpmPostConditionGuardV2` verification (`policy_gated` / `policy_assisted`).
    PolicyGated = 3,
}

impl OnnxAssistMode {
    /// Stable wire/hash discriminant byte (`0..=3`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Disabled => 0,
            Self::Shadow => 1,
            Self::AdvisoryClamp => 2,
            Self::PolicyGated => 3,
        }
    }
}

/// Policy-bounded ONNX configuration block (`SPEC-14 §3.1 & §4.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OnnxAssistConfig {
    /// Operating mode (`Disabled`, `Shadow`, `AdvisoryClamp`, `PolicyGated`).
    pub mode: OnnxAssistMode,
    /// Minimum Tier-A non-benign probability (`10_000 - p_benign`) promoting unknown wrappers to
    /// Stage-2 `evm2` (`0..=10_000`).
    pub tier_a_escalate_bps: u16,
    /// Minimum Tier-B non-benign probability emitting an operator alert (`0..=10_000`).
    pub tier_b_alert_bps: u16,
    /// Lower clamp bound for ML-modulated `p_material_bps` (`INV-SENT-07`).
    pub p_material_floor_bps: u16,
    /// Upper clamp bound for ML-modulated `p_material_bps` (`INV-SENT-07`).
    pub p_material_ceil_bps: u16,
    /// Maximum allowed verdict uncertainty; values above this force `AlertOnly` (`W9155`).
    pub max_uncertainty_bps: u16,
}

impl Default for OnnxAssistConfig {
    fn default() -> Self {
        Self {
            mode: OnnxAssistMode::Disabled,
            tier_a_escalate_bps: 6_500,
            tier_b_alert_bps: 7_500,
            p_material_floor_bps: 2_500,
            p_material_ceil_bps: 9_500,
            max_uncertainty_bps: 2_500,
        }
    }
}

/// Economic guard and confirmation-tier multiplier parameters feeding `hpm-kernel::protection_math`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProtectEconomics {
    /// Hard exit-cost ceiling `(I2)` in basis points of `V_pre` (`1..=10_000`).
    pub max_exit_cost_bps: u16,
    /// Estimated re-entry slippage included in `C_reentry_buf` (`0..=10_000`).
    pub reentry_slippage_bps: u16,
    /// Forgone yield horizon in seconds included in `C_reentry_buf`.
    pub forgone_yield_horizon_secs: u64,
    /// Tier-0 unconfirmed L1 mempool safety multiplier (`>= 10_000`, default `30_000` = `3.00x`).
    pub tier0_safety_mult_bps: u32,
    /// Tier-1 preconfirmation safety multiplier (`>= 10_000`, default `15_000` = `1.50x`).
    pub tier1_safety_mult_bps: u32,
    /// Tier-2 canonical block safety multiplier (`>= 10_000`, default `11_500` = `1.15x`).
    pub tier2_safety_mult_bps: u32,
    /// Bounded catastrophic override exception to `(I2)`.
    pub catastrophic_override: CatastrophicOverride,
    /// Absolute policy priority-fee / bribe ceiling in `base_currency` smallest integer units.
    pub policy_fee_ceiling_base: U256,
}

impl ProtectEconomics {
    /// Returns the configured safety multiplier `M_tier_bps` for `tier`.
    #[must_use]
    pub const fn safety_mult_bps(&self, tier: ConfirmationTier) -> u32 {
        match tier {
            ConfirmationTier::Tier0UnconfirmedMempool => self.tier0_safety_mult_bps,
            ConfirmationTier::Tier1SequencerPreconf => self.tier1_safety_mult_bps,
            ConfirmationTier::Tier2CanonicalBlock => self.tier2_safety_mult_bps,
        }
    }
}

impl Default for ProtectEconomics {
    fn default() -> Self {
        Self {
            max_exit_cost_bps: 200,
            reentry_slippage_bps: 35,
            forgone_yield_horizon_secs: 86_400,
            tier0_safety_mult_bps: TIER0_DEFAULT_SAFETY_MULT_BPS,
            tier1_safety_mult_bps: TIER1_DEFAULT_SAFETY_MULT_BPS,
            tier2_safety_mult_bps: TIER2_DEFAULT_SAFETY_MULT_BPS,
            catastrophic_override: CatastrophicOverride::Disabled,
            policy_fee_ceiling_base: U256::MAX,
        }
    }
}

/// Bitflags for Layer-1/2 anti-bait enforcement switches inside [`AntiGriefingConfig`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AntiGriefingFlags(u8);

impl AntiGriefingFlags {
    /// Require L1 atomic bundle conditioning (`canRevert: false`, `T_threat` omitted from
    /// `revertingTxHashes`/`droppingTxHashes`).
    pub const REQUIRE_ATOMIC_L1_BUNDLE_COND: u8 = 1 << 0;
    /// Require opening `HpmPostConditionGuardV2::assertPreconditions` on Safe/Makina exits.
    pub const REQUIRE_GUARD_V2_PRECONDITION: u8 = 1 << 1;

    /// Both Layer-1 and Layer-2 protections enabled (default fail-safe).
    pub const ALL: Self =
        Self(Self::REQUIRE_ATOMIC_L1_BUNDLE_COND | Self::REQUIRE_GUARD_V2_PRECONDITION);

    /// Constructs flags from raw bitmask.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits & Self::ALL.0)
    }

    /// Raw bit representation.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns `true` iff every bit in `mask` is enabled.
    #[must_use]
    pub const fn contains(self, mask: u8) -> bool {
        (self.0 & mask) == mask
    }
}

/// Layer-1..4 anti-griefing parameters (`SPEC-14 §3.1 & §3.5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AntiGriefingConfig {
    /// Minimum per-position cooldown between consecutive exits in seconds.
    pub cooldown_secs: u64,
    /// Re-entry hysteresis margin in basis points (`reenter` strictly safer than `exit`).
    pub hysteresis_reenter_margin_bps: u16,
    /// Rolling 24-hour cumulative protection cost cap in basis points of `V_pre` (`E9112`).
    pub max_protection_cost_bps_per_24h: u16,
    /// Layer-1 atomic conditioning and Layer-2 `HpmPostConditionGuardV2` flags.
    pub flags: AntiGriefingFlags,
}

impl Default for AntiGriefingConfig {
    fn default() -> Self {
        Self {
            cooldown_secs: 600,
            hysteresis_reenter_margin_bps: 50,
            max_protection_cost_bps_per_24h: 300,
            flags: AntiGriefingFlags::ALL,
        }
    }
}

/// Layer-3 confirmation-tier partial de-risk ladder (`SPEC-14 §3.1 & §3.5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ActionLadderConfig {
    /// Default partial unwind percentage on Tier-0 unconfirmed L1 mempool threats (`1..=10_000`).
    pub tier0_unconfirmed_default_pct_bps: u16,
    /// Counterfactual `evm2`-proven loss bps at or above which Tier-0 escalates to full `100%` exit.
    pub tier0_severe_full_exit_loss_bps: u16,
    /// Unwind percentage on confirmed Tier-1/Tier-2 threats (`1..=10_000`, default `10_000`).
    pub tier1_and_tier2_pct_bps: u16,
}

impl Default for ActionLadderConfig {
    fn default() -> Self {
        Self {
            tier0_unconfirmed_default_pct_bps: 5_000,
            tier0_severe_full_exit_loss_bps: 500,
            tier1_and_tier2_pct_bps: 10_000,
        }
    }
}

/// Authorized exit recipient declaration inside [`ProtectScope`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed three-form exit recipient declaration ontology (SPEC-14 §3.1)"
)]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ExitRecipientTarget {
    /// Always route exit proceeds back to the position's own holder account (`"holder"`).
    Holder,
    /// Named recipient declared in the governing `MandateV2::recipients` map.
    MandateNamed(String),
    /// Explicit address literal (rejected with `E9102` unless equal to holder or mandate-listed).
    LiteralAddress(Address),
}

/// Position and asset scope bound to a `policy "protect"` block.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProtectScope {
    /// Protected position references (e.g., `"position.aero_cl_usdc_weth"`).
    pub positions: Vec<String>,
    /// Base valuation currency reference (e.g., `"asset.usdc_base"`).
    pub base_currency: String,
    /// Target exit sink asset reference (e.g., `"asset.usdc_base"`).
    pub exit_sink_asset: String,
    /// Target exit recipient (validated against holder / mandate allowlist via `E9102`).
    pub exit_recipient: ExitRecipientTarget,
}

/// Parsed and validated declarative HCL `policy "protect"` specification (`SPEC-14 §3.1`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProtectPolicySpec {
    /// Unique policy block label (e.g., `"base_clmm_and_vault_shield"`).
    pub label: String,
    /// Semantic version string declared on the policy (e.g., `"1.0.0"`).
    pub version: String,
    /// Reference to the strategy's single `risk_mandate` (e.g., `"risk_mandate.guard"`).
    pub risk_mandate_ref: String,
    /// Protected positions, sink asset, and exit recipient.
    pub scope: ProtectScope,
    /// Enabled deterministic 7-class trigger thresholds.
    pub triggers: ProtectTriggers,
    /// Zero-float fixed-point cost optimization bounds.
    pub economics: ProtectEconomics,
    /// 4-layer anti-griefing configuration.
    pub anti_griefing: AntiGriefingConfig,
    /// Bounded ONNX ML assistance configuration (`INV-SENT-07`).
    pub onnx_assist: OnnxAssistConfig,
    /// Zero-custody or delegated guardian execution tier.
    pub custody_tier: GuardianCustodyTier,
    /// Optional opt-in manifest-pinned Safe Sentinel Exit Module address (`Tier2SafeModule`).
    pub allowed_sentinel_module: Option<Address>,
    /// Tier-0 partial de-risk vs Tier-1/2 full exit ladder.
    pub action_ladder: ActionLadderConfig,
}

impl ProtectPolicySpec {
    /// Computes the deterministic, domain-separated BLAKE3 policy digest (`policy_id`) bound into
    /// outbound [`hpm_exex_core::ProtectionTriggerIntent`] frames.
    #[must_use]
    pub fn policy_id(&self) -> B256 {
        let mut w = CanonicalWriter::new(PROTECT_POLICY_DIGEST_DOMAIN);
        w.write_str(&self.label)
            .write_str(&self.version)
            .write_str(&self.risk_mandate_ref);
        w.write_len(self.scope.positions.len());
        for pos in &self.scope.positions {
            w.write_str(pos);
        }
        w.write_str(&self.scope.base_currency)
            .write_str(&self.scope.exit_sink_asset);
        match &self.scope.exit_recipient {
            ExitRecipientTarget::Holder => {
                w.write_u8(0);
            }
            ExitRecipientTarget::MandateNamed(name) => {
                w.write_u8(1).write_str(name);
            }
            ExitRecipientTarget::LiteralAddress(addr) => {
                w.write_u8(2).write_address(*addr);
            }
        }
        write_triggers_canonical(&mut w, &self.triggers);
        w.write_u16(self.economics.max_exit_cost_bps)
            .write_u16(self.economics.reentry_slippage_bps)
            .write_u64(self.economics.forgone_yield_horizon_secs)
            .write_u32(self.economics.tier0_safety_mult_bps)
            .write_u32(self.economics.tier1_safety_mult_bps)
            .write_u32(self.economics.tier2_safety_mult_bps);
        match self.economics.catastrophic_override {
            CatastrophicOverride::Disabled => {
                w.write_u8(0);
            }
            CatastrophicOverride::Enabled { min_loss_bps } => {
                w.write_u8(1).write_u16(min_loss_bps);
            }
        }
        w.write_u256(self.economics.policy_fee_ceiling_base)
            .write_u64(self.anti_griefing.cooldown_secs)
            .write_u16(self.anti_griefing.hysteresis_reenter_margin_bps)
            .write_u16(self.anti_griefing.max_protection_cost_bps_per_24h)
            .write_u8(self.anti_griefing.flags.bits())
            .write_u8(self.onnx_assist.mode.as_u8())
            .write_u16(self.onnx_assist.tier_a_escalate_bps)
            .write_u16(self.onnx_assist.tier_b_alert_bps)
            .write_u16(self.onnx_assist.p_material_floor_bps)
            .write_u16(self.onnx_assist.p_material_ceil_bps)
            .write_u16(self.onnx_assist.max_uncertainty_bps)
            .write_u8(self.custody_tier.as_u8());
        match self.allowed_sentinel_module {
            Some(addr) => {
                w.write_u8(1).write_address(addr);
            }
            None => {
                w.write_u8(0);
            }
        }
        w.write_u16(self.action_ladder.tier0_unconfirmed_default_pct_bps)
            .write_u16(self.action_ladder.tier0_severe_full_exit_loss_bps)
            .write_u16(self.action_ladder.tier1_and_tier2_pct_bps);
        w.finalize()
    }
}

fn write_triggers_canonical(w: &mut CanonicalWriter, t: &ProtectTriggers) {
    match t.pool_reserve_drain {
        Some(r) => {
            w.write_u8(1).write_u16(r.max_reserve_drain_bps);
        }
        None => {
            w.write_u8(0);
        }
    }
    match t.price_depeg {
        Some(r) => {
            w.write_u8(1)
                .write_u16(r.max_depeg_bps)
                .write_u64(r.twap_window_secs);
        }
        None => {
            w.write_u8(0);
        }
    }
    match t.lp_range_cliff {
        Some(r) => {
            w.write_u8(1)
                .write_u32(u32::from_le_bytes(r.buffer_ticks.to_le_bytes()))
                .write_u16(r.max_skew_bps);
        }
        None => {
            w.write_u8(0);
        }
    }
    match t.lending_health {
        Some(r) => {
            w.write_u8(1)
                .write_u32(r.trigger_hf_bps)
                .write_u32(r.critical_hf_bps);
        }
        None => {
            w.write_u8(0);
        }
    }
    match t.vault_share_drop {
        Some(r) => {
            w.write_u8(1)
                .write_u16(r.max_share_drop_bps)
                .write_u64(r.mark_window_secs);
        }
        None => {
            w.write_u8(0);
        }
    }
    match t.oracle_shock {
        Some(r) => {
            w.write_u8(1)
                .write_u16(r.max_jump_bps)
                .write_u64(r.max_heartbeat_secs)
                .write_u8(u8::from(r.require_l2_sequencer_up));
        }
        None => {
            w.write_u8(0);
        }
    }
    match t.proxy_or_admin_mutation {
        Some(r) => {
            w.write_u8(1).write_u8(r.flags.bits());
        }
        None => {
            w.write_u8(0);
        }
    }
}

/// Mandate subsumption view unifying schema `1.x` [`RiskMandate`] and schema `2.0` [`MandateV2`]
/// for Stage-1 protection policy validation (`E9100`, `E9102`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MandateConstraintView {
    /// Canonical mandate label (e.g., `"guard"`).
    pub name: String,
    /// Maximum allowed swap slippage in basis points.
    pub max_slippage_bps: u32,
    /// Maximum allowed step drain / exit cost in basis points.
    pub max_drain_bps: u32,
    /// Optional lending health-factor intermediate floor in basis points (`>= 10_000`).
    pub health_intermediate_floor_bps: Option<u32>,
    /// Position holder address (always authorized for `exit_recipient = "holder"`).
    pub holder: Address,
    /// Explicitly allowlisted external recipients `(name, address)`.
    pub allowed_recipients: Vec<(String, Address)>,
    /// Optional manifest-pinned Safe Sentinel Exit Module explicitly enabled by mandate
    /// (`ADR-030 §3` Safe Path B opt-in).
    pub pinned_safe_sentinel_module: Option<Address>,
}

impl MandateConstraintView {
    /// Constructs a [`MandateConstraintView`] from a schema `1.x` [`RiskMandate`] and holder
    /// address.
    #[must_use]
    pub fn from_risk_mandate(mandate: &RiskMandate, holder: Address) -> Self {
        Self {
            name: mandate.name.clone(),
            max_slippage_bps: mandate.max_slippage_bps.raw(),
            max_drain_bps: mandate.max_drain_bps.raw(),
            health_intermediate_floor_bps: Some(mandate.health.intermediate_floor_bps()),
            holder,
            allowed_recipients: Vec::new(),
            pinned_safe_sentinel_module: None,
        }
    }

    /// Constructs a [`MandateConstraintView`] from a schema `2.0` [`MandateV2`] and holder
    /// address.
    #[must_use]
    pub fn from_mandate_v2(mandate: &MandateV2, holder: Address) -> Self {
        let allowed_recipients = mandate
            .recipients()
            .iter()
            .map(|(name, decl)| (name.clone(), decl.address))
            .collect();
        Self {
            name: mandate.name().to_owned(),
            max_slippage_bps: mandate.max_slippage_bps().raw(),
            max_drain_bps: mandate.max_drain_bps().raw(),
            health_intermediate_floor_bps: mandate
                .health()
                .map(hpm_domain::HealthBand::intermediate_floor_bps),
            holder,
            allowed_recipients,
            pinned_safe_sentinel_module: None,
        }
    }

    /// Enables the opt-in `ADR-030` manifest-pinned Safe Sentinel Exit Module carve-out for
    /// `module_address`.
    #[must_use]
    pub const fn with_pinned_safe_sentinel_module(mut self, module_address: Address) -> Self {
        self.pinned_safe_sentinel_module = Some(module_address);
        self
    }
}

/// Parses every `policy "protect" "<label>" { ... }` block from an HCL source string and validates
/// all threshold and basis-point bounds (`E9100`, `E9101`, `E9102`).
///
/// Leaves `hpm-hcl`'s schema `2.0.0` `E1212` gate untouched so existing strategies remain 100%
/// deterministic while enabling Phase-7 `policy "protect"` configurations.
///
/// # Examples
///
/// ```
/// use hpm_exex_sentinel::{SentinelError, parse_protect_policies_hcl};
///
/// fn example() -> Result<(), SentinelError> {
///     let hcl = r#"
/// policy "protect" "pool_shield" {
///   version      = "1.0.0"
///   risk_mandate = risk_mandate.guard
///   scope {
///     positions       = [position.usdc_vault]
///     base_currency   = asset.usdc
///     exit_sink_asset = asset.usdc
///     exit_recipient  = "holder"
///   }
///   triggers {
///     pool_reserve_drain {
///       max_reserve_drain_bps = bps(1500)
///     }
///   }
/// }
/// "#;
///     let policies = parse_protect_policies_hcl(hcl)?;
///     assert_eq!(policies.len(), 1);
///     Ok(())
/// }
/// assert!(example().is_ok());
/// ```
///
/// # Errors
///
/// Returns [`SentinelError::ProtectPolicyMandateViolation`] (`E9100`) on HCL syntax or structural
/// schema errors, [`SentinelError::ProtectPolicyInvalidThresholdBps`] (`E9101`) on float literals
/// or out-of-range basis-point/multiplier bounds, or
/// [`SentinelError::ProtectPolicyForeignRecipient`] (`E9102`) on malformed/zero recipient literals.
pub fn parse_protect_policies_hcl(source: &str) -> Result<Vec<ProtectPolicySpec>, SentinelError> {
    let body = hcl_edit::parser::parse_body(source).map_err(|err| {
        SentinelError::ProtectPolicyMandateViolation(format!(
            "failed to parse HCL protect policy: {err}"
        ))
    })?;

    let mut policies = Vec::new();
    for structure in &body {
        let Structure::Block(block) = structure else {
            continue;
        };
        if block.ident.as_str() != "policy" {
            continue;
        }
        let kind_label = block_label_str(block.labels.first());
        if kind_label != Some("protect") {
            continue;
        }
        let Some(policy_label) = block_label_str(block.labels.get(1)) else {
            return Err(SentinelError::ProtectPolicyMandateViolation(
                "policy \"protect\" block requires a second label naming the policy".to_owned(),
            ));
        };
        if block.labels.len() != 2 {
            return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                "policy \"protect\" \"{policy_label}\" must have exactly 2 labels"
            )));
        }
        let spec = parse_single_protect_block(source, policy_label, block)?;
        validate_policy_thresholds(&spec)?;
        policies.push(spec);
    }

    if policies.is_empty() {
        return Err(SentinelError::ProtectPolicyMandateViolation(
            "no `policy \"protect\"` block found in HCL source".to_owned(),
        ));
    }

    Ok(policies)
}

/// Validates standalone threshold, probability, multiplier, and structural invariants on a
/// [`ProtectPolicySpec`] (`E9100`, `E9101`, `E9102`).
///
/// # Errors
///
/// Returns [`SentinelError::ProtectPolicyMandateViolation`] (`E9100`),
/// [`SentinelError::ProtectPolicyInvalidThresholdBps`] (`E9101`), or
/// [`SentinelError::ProtectPolicyForeignRecipient`] (`E9102`).
pub fn validate_policy_thresholds(spec: &ProtectPolicySpec) -> Result<(), SentinelError> {
    if spec.label.trim().is_empty() {
        return Err(SentinelError::ProtectPolicyMandateViolation(
            "protect policy label cannot be blank".to_owned(),
        ));
    }
    validate_semver_triple(&spec.version)?;
    if spec.risk_mandate_ref.trim().is_empty() {
        return Err(SentinelError::ProtectPolicyMandateViolation(format!(
            "policy `{}` must reference a risk_mandate",
            spec.label
        )));
    }
    if spec.scope.positions.is_empty() {
        return Err(SentinelError::ProtectPolicyMandateViolation(format!(
            "policy `{}` scope.positions cannot be empty",
            spec.label
        )));
    }
    if spec.scope.base_currency.trim().is_empty() || spec.scope.exit_sink_asset.trim().is_empty() {
        return Err(SentinelError::ProtectPolicyMandateViolation(format!(
            "policy `{}` scope requires non-empty base_currency and exit_sink_asset",
            spec.label
        )));
    }
    if let ExitRecipientTarget::LiteralAddress(addr) = spec.scope.exit_recipient
        && addr.is_zero()
    {
        return Err(SentinelError::ProtectPolicyForeignRecipient(format!(
            "policy `{}` exit_recipient cannot be the zero address",
            spec.label
        )));
    }
    if spec.triggers.is_empty() {
        return Err(SentinelError::ProtectPolicyMandateViolation(format!(
            "policy `{}` must declare at least one deterministic trigger rule",
            spec.label
        )));
    }

    validate_trigger_thresholds(&spec.triggers)?;
    validate_economics_thresholds(&spec.economics)?;
    validate_antigriefing_thresholds(&spec.anti_griefing)?;
    validate_onnx_thresholds(&spec.onnx_assist)?;
    validate_action_ladder_thresholds(spec.action_ladder)?;

    if spec.custody_tier == GuardianCustodyTier::Tier2SafeModule
        && spec
            .allowed_sentinel_module
            .is_none_or(|addr| addr.is_zero())
    {
        return Err(SentinelError::ProtectPolicyMandateViolation(format!(
            "policy `{}` with tier2_safe_module requires a non-zero allowed_sentinel_module",
            spec.label
        )));
    }

    Ok(())
}

/// Validates strict mandate subsumption (`SPEC-14 §3.1`, `E9100`, `E9102`):
/// - `policy.risk_mandate_ref` MUST name `mandate.name`.
/// - `policy.scope.exit_recipient` MUST equal holder or a mandate-listed recipient (`E9102`).
/// - `policy.economics.max_exit_cost_bps <= mandate.max_drain_bps` (`E9100`).
/// - `policy.economics.reentry_slippage_bps <= mandate.max_slippage_bps` (`E9100`).
/// - Lending `critical_hf_bps >= mandate.health_intermediate_floor_bps` (`E9100`).
/// - Safe Path B (`Tier2SafeModule`) requires explicit mandate pin matching
///   `allowed_sentinel_module` (`E9100`).
///
/// # Errors
///
/// Returns [`SentinelError::ProtectPolicyMandateViolation`] (`E9100`),
/// [`SentinelError::ProtectPolicyInvalidThresholdBps`] (`E9101`), or
/// [`SentinelError::ProtectPolicyForeignRecipient`] (`E9102`).
pub fn validate_policy_against_mandate(
    spec: &ProtectPolicySpec,
    mandate: &MandateConstraintView,
) -> Result<(), SentinelError> {
    validate_policy_thresholds(spec)?;

    let referenced_name = spec
        .risk_mandate_ref
        .strip_prefix("risk_mandate.")
        .unwrap_or(spec.risk_mandate_ref.as_str());
    if referenced_name != mandate.name {
        return Err(SentinelError::ProtectPolicyMandateViolation(format!(
            "policy `{}` references risk_mandate `{}` but governing mandate is `{}`",
            spec.label, spec.risk_mandate_ref, mandate.name
        )));
    }

    if mandate.holder.is_zero() {
        return Err(SentinelError::ProtectPolicyForeignRecipient(
            "mandate holder address cannot be zero".to_owned(),
        ));
    }

    match &spec.scope.exit_recipient {
        ExitRecipientTarget::Holder => {}
        ExitRecipientTarget::MandateNamed(name) => {
            let clean = name.strip_prefix("recipient.").unwrap_or(name.as_str());
            if !mandate
                .allowed_recipients
                .iter()
                .any(|(allowed_name, _)| allowed_name == clean)
            {
                return Err(SentinelError::ProtectPolicyForeignRecipient(format!(
                    "policy `{}` names exit_recipient `{name}`, which is not declared in mandate `{}`",
                    spec.label, mandate.name
                )));
            }
        }
        ExitRecipientTarget::LiteralAddress(addr) => {
            let allowed = *addr == mandate.holder
                || mandate
                    .allowed_recipients
                    .iter()
                    .any(|(_, allowed_addr)| allowed_addr == addr);
            if !allowed {
                return Err(SentinelError::ProtectPolicyForeignRecipient(format!(
                    "policy `{}` exit_recipient {addr} is neither holder {} nor a mandate-listed recipient",
                    spec.label, mandate.holder
                )));
            }
        }
    }

    if u32::from(spec.economics.max_exit_cost_bps) > mandate.max_drain_bps {
        return Err(SentinelError::ProtectPolicyMandateViolation(format!(
            "policy `{}` max_exit_cost_bps ({}) exceeds mandate max_drain_bps ({})",
            spec.label, spec.economics.max_exit_cost_bps, mandate.max_drain_bps
        )));
    }

    if u32::from(spec.economics.reentry_slippage_bps) > mandate.max_slippage_bps {
        return Err(SentinelError::ProtectPolicyMandateViolation(format!(
            "policy `{}` reentry_slippage_bps ({}) exceeds mandate max_slippage_bps ({})",
            spec.label, spec.economics.reentry_slippage_bps, mandate.max_slippage_bps
        )));
    }

    if let (Some(lending), Some(floor_bps)) = (
        spec.triggers.lending_health,
        mandate.health_intermediate_floor_bps,
    ) && lending.critical_hf_bps < floor_bps
    {
        return Err(SentinelError::ProtectPolicyMandateViolation(format!(
            "policy `{}` critical_hf_bps ({}) weakens mandate health floor ({floor_bps})",
            spec.label, lending.critical_hf_bps
        )));
    }

    if spec.custody_tier == GuardianCustodyTier::Tier2SafeModule {
        match (
            mandate.pinned_safe_sentinel_module,
            spec.allowed_sentinel_module,
        ) {
            (Some(pinned), Some(declared)) if pinned == declared && !pinned.is_zero() => {}
            (None, _) => {
                return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                    "policy `{}` enables tier2_safe_module without opt-in mandate Safe Sentinel module pin",
                    spec.label
                )));
            }
            (Some(pinned), declared) => {
                return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                    "policy `{}` allowed_sentinel_module ({declared:?}) does not match mandate pin {pinned}",
                    spec.label
                )));
            }
        }
    }

    Ok(())
}

fn validate_semver_triple(version: &str) -> Result<(), SentinelError> {
    let mut parts = version.split('.');
    let valid = parts.next().is_some_and(|p| p.parse::<u32>().is_ok())
        && parts.next().is_some_and(|p| p.parse::<u32>().is_ok())
        && parts.next().is_some_and(|p| p.parse::<u32>().is_ok())
        && parts.next().is_none();
    if !valid {
        return Err(SentinelError::ProtectPolicyMandateViolation(format!(
            "invalid protect policy semver `{version}` (expected MAJOR.MINOR.PATCH)"
        )));
    }
    Ok(())
}

fn check_bps_nonzero(field: &str, value: u16) -> Result<(), SentinelError> {
    if value == 0 || u32::from(value) > BPS_DENOMINATOR {
        return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
            "{field} = {value} out of allowed range 1..={BPS_DENOMINATOR}"
        )));
    }
    Ok(())
}

fn check_bps_inclusive(field: &str, value: u16) -> Result<(), SentinelError> {
    if u32::from(value) > BPS_DENOMINATOR {
        return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
            "{field} = {value} exceeds {BPS_DENOMINATOR}"
        )));
    }
    Ok(())
}

fn validate_trigger_thresholds(triggers: &ProtectTriggers) -> Result<(), SentinelError> {
    if let Some(r) = triggers.pool_reserve_drain {
        check_bps_nonzero(
            "pool_reserve_drain.max_reserve_drain_bps",
            r.max_reserve_drain_bps,
        )?;
    }
    if let Some(r) = triggers.price_depeg {
        check_bps_nonzero("spot_twap_depeg.max_depeg_bps", r.max_depeg_bps)?;
        if r.twap_window_secs < 60 {
            return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                "spot_twap_depeg.twap_window_secs = {} must be >= 60",
                r.twap_window_secs
            )));
        }
    }
    if let Some(r) = triggers.lp_range_cliff {
        if r.buffer_ticks < 0 {
            return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                "lp_out_of_range_cliff.buffer_ticks = {} must be >= 0",
                r.buffer_ticks
            )));
        }
        check_bps_nonzero("lp_out_of_range_cliff.max_skew_bps", r.max_skew_bps)?;
    }
    if let Some(r) = triggers.lending_health {
        if r.critical_hf_bps < BPS_DENOMINATOR {
            return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                "lending_health_drop.critical_hf_bps = {} must be >= {BPS_DENOMINATOR} (1.00x)",
                r.critical_hf_bps
            )));
        }
        if r.trigger_hf_bps < r.critical_hf_bps {
            return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                "lending_health_drop.trigger_hf_bps ({}) must be >= critical_hf_bps ({})",
                r.trigger_hf_bps, r.critical_hf_bps
            )));
        }
    }
    if let Some(r) = triggers.vault_share_drop {
        check_bps_nonzero(
            "vault_share_price_drop.max_share_drop_bps",
            r.max_share_drop_bps,
        )?;
        if r.mark_window_secs < 60 {
            return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                "vault_share_price_drop.mark_window_secs = {} must be >= 60",
                r.mark_window_secs
            )));
        }
    }
    if let Some(r) = triggers.oracle_shock {
        check_bps_nonzero("oracle_shock.max_jump_bps", r.max_jump_bps)?;
        if r.max_heartbeat_secs == 0 {
            return Err(SentinelError::ProtectPolicyInvalidThresholdBps(
                "oracle_shock.max_heartbeat_secs must be >= 1".to_owned(),
            ));
        }
    }
    if let Some(r) = triggers.proxy_or_admin_mutation
        && r.flags.is_empty()
    {
        return Err(SentinelError::ProtectPolicyInvalidThresholdBps(
            "protocol_pause_or_upgrade must enable at least one mutation condition".to_owned(),
        ));
    }
    Ok(())
}

fn validate_economics_thresholds(econ: &ProtectEconomics) -> Result<(), SentinelError> {
    check_bps_nonzero("economics.max_exit_cost_bps", econ.max_exit_cost_bps)?;
    check_bps_inclusive("economics.reentry_slippage_bps", econ.reentry_slippage_bps)?;
    if econ.tier2_safety_mult_bps < BPS_DENOMINATOR
        || econ.tier1_safety_mult_bps < econ.tier2_safety_mult_bps
        || econ.tier0_safety_mult_bps < econ.tier1_safety_mult_bps
    {
        return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
            "confirmation-tier multipliers must satisfy tier0 ({}) >= tier1 ({}) >= tier2 ({}) >= {BPS_DENOMINATOR}",
            econ.tier0_safety_mult_bps, econ.tier1_safety_mult_bps, econ.tier2_safety_mult_bps
        )));
    }
    if let CatastrophicOverride::Enabled { min_loss_bps } = econ.catastrophic_override {
        check_bps_nonzero("economics.catastrophic_loss_bps", min_loss_bps)?;
    }
    Ok(())
}

fn validate_antigriefing_thresholds(ag: &AntiGriefingConfig) -> Result<(), SentinelError> {
    if ag.hysteresis_reenter_margin_bps > MAX_HYSTERESIS_MARGIN_BPS {
        return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
            "anti_griefing.hysteresis_reenter_margin_bps = {} exceeds {MAX_HYSTERESIS_MARGIN_BPS}",
            ag.hysteresis_reenter_margin_bps
        )));
    }
    check_bps_nonzero(
        "anti_griefing.max_protection_cost_bps_per_24h",
        ag.max_protection_cost_bps_per_24h,
    )?;
    Ok(())
}

fn validate_onnx_thresholds(onnx: &OnnxAssistConfig) -> Result<(), SentinelError> {
    check_bps_inclusive("onnx_assist.tier_a_escalate_bps", onnx.tier_a_escalate_bps)?;
    check_bps_inclusive("onnx_assist.tier_b_alert_bps", onnx.tier_b_alert_bps)?;
    check_bps_inclusive(
        "onnx_assist.p_material_floor_bps",
        onnx.p_material_floor_bps,
    )?;
    check_bps_inclusive("onnx_assist.p_material_ceil_bps", onnx.p_material_ceil_bps)?;
    check_bps_inclusive("onnx_assist.max_uncertainty_bps", onnx.max_uncertainty_bps)?;
    if onnx.p_material_floor_bps > onnx.p_material_ceil_bps {
        return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
            "onnx_assist.p_material_floor_bps ({}) > p_material_ceil_bps ({})",
            onnx.p_material_floor_bps, onnx.p_material_ceil_bps
        )));
    }
    Ok(())
}

fn validate_action_ladder_thresholds(ladder: ActionLadderConfig) -> Result<(), SentinelError> {
    check_bps_nonzero(
        "action_ladder.tier0_unconfirmed_default_pct_bps",
        ladder.tier0_unconfirmed_default_pct_bps,
    )?;
    check_bps_nonzero(
        "action_ladder.tier0_severe_full_exit_loss_bps",
        ladder.tier0_severe_full_exit_loss_bps,
    )?;
    check_bps_nonzero(
        "action_ladder.tier1_and_tier2_pct_bps",
        ladder.tier1_and_tier2_pct_bps,
    )?;
    Ok(())
}

// ============================================================================
// Private HCL CST Extraction Helpers (hcl-edit, zero floats)
// ============================================================================

fn block_label_str(label: Option<&BlockLabel>) -> Option<&str> {
    match label? {
        BlockLabel::String(s) => Some(s.as_str()),
        BlockLabel::Ident(i) => Some(i.as_str()),
    }
}

fn parse_single_protect_block(
    source: &str,
    label: &str,
    block: &Block,
) -> Result<ProtectPolicySpec, SentinelError> {
    let mut version: Option<String> = None;
    let mut risk_mandate_ref: Option<String> = None;
    let mut scope: Option<ProtectScope> = None;
    let mut triggers: Option<ProtectTriggers> = None;
    let mut economics: Option<ProtectEconomics> = None;
    let mut anti_griefing: Option<AntiGriefingConfig> = None;
    let mut onnx_assist: Option<OnnxAssistConfig> = None;
    let mut custody: Option<(GuardianCustodyTier, Option<Address>)> = None;
    let mut action_ladder: Option<ActionLadderConfig> = None;

    for structure in &block.body {
        match structure {
            Structure::Attribute(attr) => match attr.key.as_str() {
                "version" => version = Some(eval_string_expr(&attr.value, "version")?),
                "risk_mandate" => {
                    risk_mandate_ref = Some(eval_ref_or_string(&attr.value, "risk_mandate")?);
                }
                other => {
                    return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                        "unknown attribute `{other}` in policy \"protect\" \"{label}\""
                    )));
                }
            },
            Structure::Block(child) => match child.ident.as_str() {
                "scope" => scope = Some(parse_scope_block(child)?),
                "triggers" => triggers = Some(parse_triggers_block(source, child)?),
                "economics" => economics = Some(parse_economics_block(source, child)?),
                "anti_griefing" => {
                    anti_griefing = Some(parse_antigriefing_block(source, child)?);
                }
                "onnx_assist" => onnx_assist = Some(parse_onnx_block(source, child)?),
                "custody" => custody = Some(parse_custody_block(child)?),
                "action_ladder" => {
                    action_ladder = Some(parse_action_ladder_block(source, child)?);
                }
                other => {
                    return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                        "unknown nested block `{other}` in policy \"protect\" \"{label}\""
                    )));
                }
            },
        }
    }

    let (custody_tier, allowed_sentinel_module) =
        custody.unwrap_or((GuardianCustodyTier::Tier0UnsignedWebhook, None));

    Ok(ProtectPolicySpec {
        label: label.to_owned(),
        version: version.ok_or_else(|| {
            SentinelError::ProtectPolicyMandateViolation(format!(
                "policy \"{label}\" missing required `version` attribute"
            ))
        })?,
        risk_mandate_ref: risk_mandate_ref.ok_or_else(|| {
            SentinelError::ProtectPolicyMandateViolation(format!(
                "policy \"{label}\" missing required `risk_mandate` attribute"
            ))
        })?,
        scope: scope.ok_or_else(|| {
            SentinelError::ProtectPolicyMandateViolation(format!(
                "policy \"{label}\" missing required `scope` block"
            ))
        })?,
        triggers: triggers.ok_or_else(|| {
            SentinelError::ProtectPolicyMandateViolation(format!(
                "policy \"{label}\" missing required `triggers` block"
            ))
        })?,
        economics: economics.unwrap_or_default(),
        anti_griefing: anti_griefing.unwrap_or_default(),
        onnx_assist: onnx_assist.unwrap_or_default(),
        custody_tier,
        allowed_sentinel_module,
        action_ladder: action_ladder.unwrap_or_default(),
    })
}

fn parse_scope_block(block: &Block) -> Result<ProtectScope, SentinelError> {
    let mut positions: Vec<String> = Vec::new();
    let mut base_currency: Option<String> = None;
    let mut exit_sink_asset: Option<String> = None;
    let mut exit_recipient = ExitRecipientTarget::Holder;

    for structure in &block.body {
        let Structure::Attribute(attr) = structure else {
            return Err(SentinelError::ProtectPolicyMandateViolation(
                "unexpected nested block inside `scope`".to_owned(),
            ));
        };
        match attr.key.as_str() {
            "positions" => {
                let Expression::Array(arr) = &attr.value else {
                    return Err(SentinelError::ProtectPolicyMandateViolation(
                        "scope.positions must be a list of position references".to_owned(),
                    ));
                };
                for item in arr {
                    positions.push(eval_ref_or_string(item, "scope.positions[]")?);
                }
            }
            "base_currency" => {
                base_currency = Some(eval_ref_or_string(&attr.value, "scope.base_currency")?);
            }
            "exit_sink_asset" => {
                exit_sink_asset = Some(eval_ref_or_string(&attr.value, "scope.exit_sink_asset")?);
            }
            "exit_recipient" => {
                let raw = eval_ref_or_string(&attr.value, "scope.exit_recipient")?;
                exit_recipient = parse_exit_recipient(&raw)?;
            }
            other => {
                return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                    "unknown attribute `{other}` inside `scope`"
                )));
            }
        }
    }

    Ok(ProtectScope {
        positions,
        base_currency: base_currency.ok_or_else(|| {
            SentinelError::ProtectPolicyMandateViolation(
                "scope missing required `base_currency`".to_owned(),
            )
        })?,
        exit_sink_asset: exit_sink_asset.ok_or_else(|| {
            SentinelError::ProtectPolicyMandateViolation(
                "scope missing required `exit_sink_asset`".to_owned(),
            )
        })?,
        exit_recipient,
    })
}

fn parse_exit_recipient(raw: &str) -> Result<ExitRecipientTarget, SentinelError> {
    if raw == "holder" {
        return Ok(ExitRecipientTarget::Holder);
    }
    if raw.starts_with("0x") || raw.starts_with("0X") {
        let addr = parse_eip55_address(raw).map_err(|err| {
            SentinelError::ProtectPolicyForeignRecipient(format!(
                "invalid exit_recipient address `{raw}`: {err}"
            ))
        })?;
        return Ok(ExitRecipientTarget::LiteralAddress(addr));
    }
    if raw.trim().is_empty() {
        return Err(SentinelError::ProtectPolicyForeignRecipient(
            "exit_recipient cannot be empty".to_owned(),
        ));
    }
    Ok(ExitRecipientTarget::MandateNamed(raw.to_owned()))
}

fn parse_triggers_block(source: &str, block: &Block) -> Result<ProtectTriggers, SentinelError> {
    let mut triggers = ProtectTriggers::default();
    for structure in &block.body {
        let Structure::Block(child) = structure else {
            return Err(SentinelError::ProtectPolicyMandateViolation(
                "triggers block accepts only typed trigger sub-blocks".to_owned(),
            ));
        };
        match child.ident.as_str() {
            "pool_reserve_drain" => {
                triggers.pool_reserve_drain = Some(parse_pool_reserve_drain_rule(source, child)?);
            }
            "spot_twap_depeg" | "price_depeg_bps" => {
                triggers.price_depeg = Some(parse_price_depeg_rule(source, child)?);
            }
            "lp_out_of_range_cliff" | "lp_range_cliff" => {
                triggers.lp_range_cliff = Some(parse_lp_range_cliff_rule(source, child)?);
            }
            "lending_health_drop" | "lending_health_factor" => {
                triggers.lending_health = Some(parse_lending_health_rule(source, child)?);
            }
            "vault_share_price_drop" => {
                triggers.vault_share_drop = Some(parse_vault_share_drop_rule(source, child)?);
            }
            "oracle_shock" => {
                triggers.oracle_shock = Some(parse_oracle_shock_rule(source, child)?);
            }
            "protocol_pause_or_upgrade" | "proxy_or_admin_mutation" => {
                triggers.proxy_or_admin_mutation = Some(parse_proxy_or_admin_mutation_rule(child)?);
            }
            other => {
                return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                    "unknown trigger block `{other}`"
                )));
            }
        }
    }
    Ok(triggers)
}

fn parse_pool_reserve_drain_rule(
    source: &str,
    child: &Block,
) -> Result<PoolReserveDrainRule, SentinelError> {
    let mut max_bps: Option<u16> = None;
    for attr in iter_attrs_only(child, "pool_reserve_drain")? {
        match attr.key.as_str() {
            "max_reserve_drain_bps" => {
                max_bps = Some(eval_bps_u16(source, &attr.value, "max_reserve_drain_bps")?);
            }
            other => return Err(unknown_attr("pool_reserve_drain", other)),
        }
    }
    Ok(PoolReserveDrainRule {
        max_reserve_drain_bps: max_bps
            .ok_or_else(|| missing_attr("pool_reserve_drain", "max_reserve_drain_bps"))?,
    })
}

fn parse_price_depeg_rule(source: &str, child: &Block) -> Result<PriceDepegRule, SentinelError> {
    let mut max_bps: Option<u16> = None;
    let mut twap_secs: u64 = 1_800;
    for attr in iter_attrs_only(child, "spot_twap_depeg")? {
        match attr.key.as_str() {
            "max_depeg_bps" => {
                max_bps = Some(eval_bps_u16(source, &attr.value, "max_depeg_bps")?);
            }
            "twap_window_secs" => {
                twap_secs = eval_u64(source, &attr.value, "twap_window_secs")?;
            }
            other => return Err(unknown_attr("spot_twap_depeg", other)),
        }
    }
    Ok(PriceDepegRule {
        max_depeg_bps: max_bps.ok_or_else(|| missing_attr("spot_twap_depeg", "max_depeg_bps"))?,
        twap_window_secs: twap_secs,
    })
}

fn parse_lp_range_cliff_rule(
    source: &str,
    child: &Block,
) -> Result<LpRangeCliffRule, SentinelError> {
    let mut buffer_ticks: i32 = 0;
    let mut max_skew_bps: Option<u16> = None;
    for attr in iter_attrs_only(child, "lp_out_of_range_cliff")? {
        match attr.key.as_str() {
            "buffer_ticks" => {
                buffer_ticks = eval_i32(source, &attr.value, "buffer_ticks")?;
            }
            "max_skew_bps" => {
                max_skew_bps = Some(eval_bps_u16(source, &attr.value, "max_skew_bps")?);
            }
            other => return Err(unknown_attr("lp_out_of_range_cliff", other)),
        }
    }
    Ok(LpRangeCliffRule {
        buffer_ticks,
        max_skew_bps: max_skew_bps
            .ok_or_else(|| missing_attr("lp_out_of_range_cliff", "max_skew_bps"))?,
    })
}

fn parse_lending_health_rule(
    source: &str,
    child: &Block,
) -> Result<LendingHealthRule, SentinelError> {
    let mut trigger_hf: Option<u32> = None;
    let mut critical_hf: Option<u32> = None;
    for attr in iter_attrs_only(child, "lending_health_drop")? {
        match attr.key.as_str() {
            "trigger_hf_bps" => {
                trigger_hf = Some(eval_u32(source, &attr.value, "trigger_hf_bps")?);
            }
            "critical_hf_bps" => {
                critical_hf = Some(eval_u32(source, &attr.value, "critical_hf_bps")?);
            }
            other => return Err(unknown_attr("lending_health_drop", other)),
        }
    }
    let trigger_hf_bps =
        trigger_hf.ok_or_else(|| missing_attr("lending_health_drop", "trigger_hf_bps"))?;
    let critical_hf_bps = critical_hf.unwrap_or(trigger_hf_bps);
    Ok(LendingHealthRule {
        trigger_hf_bps,
        critical_hf_bps,
    })
}

fn parse_vault_share_drop_rule(
    source: &str,
    child: &Block,
) -> Result<VaultShareDropRule, SentinelError> {
    let mut max_drop: Option<u16> = None;
    let mut window_secs: u64 = 3_600;
    for attr in iter_attrs_only(child, "vault_share_price_drop")? {
        match attr.key.as_str() {
            "max_share_drop_bps" => {
                max_drop = Some(eval_bps_u16(source, &attr.value, "max_share_drop_bps")?);
            }
            "mark_window_secs" => {
                window_secs = eval_u64(source, &attr.value, "mark_window_secs")?;
            }
            other => return Err(unknown_attr("vault_share_price_drop", other)),
        }
    }
    Ok(VaultShareDropRule {
        max_share_drop_bps: max_drop
            .ok_or_else(|| missing_attr("vault_share_price_drop", "max_share_drop_bps"))?,
        mark_window_secs: window_secs,
    })
}

fn parse_oracle_shock_rule(source: &str, child: &Block) -> Result<OracleShockRule, SentinelError> {
    let mut max_jump: Option<u16> = None;
    let mut max_hb: u64 = 3_600;
    let mut req_seq = true;
    for attr in iter_attrs_only(child, "oracle_shock")? {
        match attr.key.as_str() {
            "max_jump_bps" => {
                max_jump = Some(eval_bps_u16(source, &attr.value, "max_jump_bps")?);
            }
            "max_heartbeat_secs" => {
                max_hb = eval_u64(source, &attr.value, "max_heartbeat_secs")?;
            }
            "require_l2_sequencer_up" => {
                req_seq = eval_bool(&attr.value, "require_l2_sequencer_up")?;
            }
            other => return Err(unknown_attr("oracle_shock", other)),
        }
    }
    Ok(OracleShockRule {
        max_jump_bps: max_jump.ok_or_else(|| missing_attr("oracle_shock", "max_jump_bps"))?,
        max_heartbeat_secs: max_hb,
        require_l2_sequencer_up: req_seq,
    })
}

fn parse_proxy_or_admin_mutation_rule(
    child: &Block,
) -> Result<ProxyOrAdminMutationRule, SentinelError> {
    let mut bits: u8 = 0;
    for attr in iter_attrs_only(child, "protocol_pause_or_upgrade")? {
        match attr.key.as_str() {
            "on_proxy_impl_change" => {
                if eval_bool(&attr.value, "on_proxy_impl_change")? {
                    bits |= AdminMutationFlags::PROXY_IMPL_CHANGE;
                }
            }
            "on_pause_event" => {
                if eval_bool(&attr.value, "on_pause_event")? {
                    bits |= AdminMutationFlags::PAUSE_EVENT;
                }
            }
            "on_timelock_queue" => {
                if eval_bool(&attr.value, "on_timelock_queue")? {
                    bits |= AdminMutationFlags::TIMELOCK_QUEUE;
                }
            }
            "on_codehash_drift" => {
                if eval_bool(&attr.value, "on_codehash_drift")? {
                    bits |= AdminMutationFlags::CODEHASH_DRIFT;
                }
            }
            other => return Err(unknown_attr("protocol_pause_or_upgrade", other)),
        }
    }
    Ok(ProxyOrAdminMutationRule {
        flags: AdminMutationFlags::from_bits(bits),
    })
}

fn parse_economics_block(source: &str, block: &Block) -> Result<ProtectEconomics, SentinelError> {
    let mut econ = ProtectEconomics::default();
    let mut allow_catastrophic = false;
    let mut catastrophic_loss_bps: Option<u16> = None;

    for attr in iter_attrs_only(block, "economics")? {
        match attr.key.as_str() {
            "max_exit_cost_bps" => {
                econ.max_exit_cost_bps = eval_bps_u16(source, &attr.value, "max_exit_cost_bps")?;
            }
            "reentry_slippage_bps" => {
                econ.reentry_slippage_bps =
                    eval_bps_u16(source, &attr.value, "reentry_slippage_bps")?;
            }
            "forgone_yield_horizon_secs" => {
                econ.forgone_yield_horizon_secs =
                    eval_u64(source, &attr.value, "forgone_yield_horizon_secs")?;
            }
            "tier0_safety_mult_bps" => {
                econ.tier0_safety_mult_bps =
                    eval_u32(source, &attr.value, "tier0_safety_mult_bps")?;
            }
            "tier1_safety_mult_bps" => {
                econ.tier1_safety_mult_bps =
                    eval_u32(source, &attr.value, "tier1_safety_mult_bps")?;
            }
            "tier2_safety_mult_bps" => {
                econ.tier2_safety_mult_bps =
                    eval_u32(source, &attr.value, "tier2_safety_mult_bps")?;
            }
            "allow_catastrophic_override" => {
                allow_catastrophic = eval_bool(&attr.value, "allow_catastrophic_override")?;
            }
            "catastrophic_loss_bps" => {
                catastrophic_loss_bps =
                    Some(eval_bps_u16(source, &attr.value, "catastrophic_loss_bps")?);
            }
            "policy_fee_ceiling_base" => {
                let v = eval_u128(source, &attr.value, "policy_fee_ceiling_base")?;
                econ.policy_fee_ceiling_base = U256::from(v);
            }
            other => return Err(unknown_attr("economics", other)),
        }
    }

    econ.catastrophic_override = if allow_catastrophic {
        CatastrophicOverride::Enabled {
            min_loss_bps: catastrophic_loss_bps.unwrap_or(2_500),
        }
    } else {
        CatastrophicOverride::Disabled
    };
    Ok(econ)
}

fn parse_antigriefing_block(
    source: &str,
    block: &Block,
) -> Result<AntiGriefingConfig, SentinelError> {
    let mut ag = AntiGriefingConfig::default();
    let mut flag_bits = ag.flags.bits();

    for attr in iter_attrs_only(block, "anti_griefing")? {
        match attr.key.as_str() {
            "cooldown_secs" => {
                ag.cooldown_secs = eval_u64(source, &attr.value, "cooldown_secs")?;
            }
            "hysteresis_reenter_margin_bps" => {
                ag.hysteresis_reenter_margin_bps =
                    eval_bps_u16(source, &attr.value, "hysteresis_reenter_margin_bps")?;
            }
            "max_protection_cost_bps_per_24h" => {
                ag.max_protection_cost_bps_per_24h =
                    eval_bps_u16(source, &attr.value, "max_protection_cost_bps_per_24h")?;
            }
            "require_atomic_l1_bundle_cond" => {
                if eval_bool(&attr.value, "require_atomic_l1_bundle_cond")? {
                    flag_bits |= AntiGriefingFlags::REQUIRE_ATOMIC_L1_BUNDLE_COND;
                } else {
                    flag_bits &= !AntiGriefingFlags::REQUIRE_ATOMIC_L1_BUNDLE_COND;
                }
            }
            "require_guard_v2_precondition" => {
                if eval_bool(&attr.value, "require_guard_v2_precondition")? {
                    flag_bits |= AntiGriefingFlags::REQUIRE_GUARD_V2_PRECONDITION;
                } else {
                    flag_bits &= !AntiGriefingFlags::REQUIRE_GUARD_V2_PRECONDITION;
                }
            }
            other => return Err(unknown_attr("anti_griefing", other)),
        }
    }
    ag.flags = AntiGriefingFlags::from_bits(flag_bits);
    Ok(ag)
}

fn parse_onnx_block(source: &str, block: &Block) -> Result<OnnxAssistConfig, SentinelError> {
    let mut cfg = OnnxAssistConfig::default();
    for attr in iter_attrs_only(block, "onnx_assist")? {
        match attr.key.as_str() {
            "mode" => {
                let raw = eval_string_expr(&attr.value, "onnx_assist.mode")?;
                cfg.mode = match raw.as_str() {
                    "disabled" => OnnxAssistMode::Disabled,
                    "shadow" => OnnxAssistMode::Shadow,
                    "alert_only" | "advisory_clamp" => OnnxAssistMode::AdvisoryClamp,
                    "policy_assisted" | "policy_gated" => OnnxAssistMode::PolicyGated,
                    other => {
                        return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                            "unknown onnx_assist.mode `{other}`"
                        )));
                    }
                };
            }
            "tier_a_escalate_bps" => {
                cfg.tier_a_escalate_bps = eval_bps_u16(source, &attr.value, "tier_a_escalate_bps")?;
            }
            "tier_b_alert_bps" => {
                cfg.tier_b_alert_bps = eval_bps_u16(source, &attr.value, "tier_b_alert_bps")?;
            }
            "p_material_floor_bps" => {
                cfg.p_material_floor_bps =
                    eval_bps_u16(source, &attr.value, "p_material_floor_bps")?;
            }
            "p_material_ceil_bps" => {
                cfg.p_material_ceil_bps = eval_bps_u16(source, &attr.value, "p_material_ceil_bps")?;
            }
            "max_uncertainty_bps" => {
                cfg.max_uncertainty_bps = eval_bps_u16(source, &attr.value, "max_uncertainty_bps")?;
            }
            other => return Err(unknown_attr("onnx_assist", other)),
        }
    }
    Ok(cfg)
}

fn parse_custody_block(
    block: &Block,
) -> Result<(GuardianCustodyTier, Option<Address>), SentinelError> {
    let mut tier = GuardianCustodyTier::Tier0UnsignedWebhook;
    let mut module_addr: Option<Address> = None;

    for attr in iter_attrs_only(block, "custody")? {
        match attr.key.as_str() {
            "tier" => {
                let raw = eval_string_expr(&attr.value, "custody.tier")?;
                tier = match raw.as_str() {
                    "tier0_unsigned_webhook" => GuardianCustodyTier::Tier0UnsignedWebhook,
                    "tier1_makina_leaf" => GuardianCustodyTier::Tier1MakinaLeaf,
                    "tier2_safe_presigned" => GuardianCustodyTier::Tier2SafePresigned,
                    "tier2_safe_module" => GuardianCustodyTier::Tier2SafeModule,
                    "tier2_eoa_guardian" => GuardianCustodyTier::Tier2EoaGuardian,
                    other => {
                        return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                            "unknown custody.tier `{other}`"
                        )));
                    }
                };
            }
            "allowed_sentinel_module" => {
                let raw = eval_string_expr(&attr.value, "custody.allowed_sentinel_module")?;
                let parsed = parse_eip55_address(&raw).map_err(|err| {
                    SentinelError::ProtectPolicyMandateViolation(format!(
                        "invalid custody.allowed_sentinel_module `{raw}`: {err}"
                    ))
                })?;
                module_addr = Some(parsed);
            }
            other => return Err(unknown_attr("custody", other)),
        }
    }

    Ok((tier, module_addr))
}

fn parse_action_ladder_block(
    source: &str,
    block: &Block,
) -> Result<ActionLadderConfig, SentinelError> {
    let mut ladder = ActionLadderConfig::default();
    for attr in iter_attrs_only(block, "action_ladder")? {
        match attr.key.as_str() {
            "tier0_unconfirmed_default_pct_bps" => {
                ladder.tier0_unconfirmed_default_pct_bps =
                    eval_bps_u16(source, &attr.value, "tier0_unconfirmed_default_pct_bps")?;
            }
            "tier0_severe_full_exit_loss_bps" => {
                ladder.tier0_severe_full_exit_loss_bps =
                    eval_bps_u16(source, &attr.value, "tier0_severe_full_exit_loss_bps")?;
            }
            "tier1_and_tier2_pct_bps" => {
                ladder.tier1_and_tier2_pct_bps =
                    eval_bps_u16(source, &attr.value, "tier1_and_tier2_pct_bps")?;
            }
            other => return Err(unknown_attr("action_ladder", other)),
        }
    }
    Ok(ladder)
}

fn iter_attrs_only<'a>(
    block: &'a Block,
    block_name: &str,
) -> Result<Vec<&'a hcl_edit::structure::Attribute>, SentinelError> {
    let mut attrs = Vec::new();
    for structure in &block.body {
        match structure {
            Structure::Attribute(attr) => attrs.push(attr),
            Structure::Block(nested) => {
                return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                    "unexpected nested block `{}` inside `{block_name}`",
                    nested.ident.as_str()
                )));
            }
        }
    }
    Ok(attrs)
}

fn unknown_attr(block: &str, attr: &str) -> SentinelError {
    SentinelError::ProtectPolicyMandateViolation(format!(
        "unknown attribute `{attr}` in `{block}` block"
    ))
}

fn missing_attr(block: &str, attr: &str) -> SentinelError {
    SentinelError::ProtectPolicyMandateViolation(format!(
        "missing required attribute `{attr}` in `{block}` block"
    ))
}

fn eval_bool(expr: &Expression, field: &str) -> Result<bool, SentinelError> {
    match expr {
        Expression::Bool(b) => Ok(*b.value()),
        Expression::Parenthesis(p) => eval_bool(p.inner(), field),
        _ => Err(SentinelError::ProtectPolicyMandateViolation(format!(
            "`{field}` must be a boolean literal"
        ))),
    }
}

fn eval_string_expr(expr: &Expression, field: &str) -> Result<String, SentinelError> {
    match expr {
        Expression::String(s) => Ok(s.value().to_owned()),
        Expression::Parenthesis(p) => eval_string_expr(p.inner(), field),
        _ => Err(SentinelError::ProtectPolicyMandateViolation(format!(
            "`{field}` must be a string literal"
        ))),
    }
}

fn eval_ref_or_string(expr: &Expression, field: &str) -> Result<String, SentinelError> {
    match expr {
        Expression::String(s) => Ok(s.value().to_owned()),
        Expression::Variable(v) => Ok(v.as_str().to_owned()),
        Expression::Traversal(trav) => {
            let mut out = eval_ref_or_string(&trav.expr, field)?;
            for op in &trav.operators {
                match op.value() {
                    TraversalOperator::GetAttr(ident) => {
                        out.push('.');
                        out.push_str(ident.as_str());
                    }
                    _ => {
                        return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                            "unsupported traversal operator in `{field}`"
                        )));
                    }
                }
            }
            Ok(out)
        }
        Expression::Parenthesis(p) => eval_ref_or_string(p.inner(), field),
        _ => Err(SentinelError::ProtectPolicyMandateViolation(format!(
            "`{field}` must be a string or identifier reference"
        ))),
    }
}

fn eval_bps_u16(source: &str, expr: &Expression, field: &str) -> Result<u16, SentinelError> {
    let raw = match expr {
        Expression::FuncCall(fc) => {
            if fc.name.name.as_str() != "bps" || !fc.name.namespace.is_empty() {
                return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                    "`{field}` only supports `bps(N)` integer calls"
                )));
            }
            let mut iter = fc.args.iter();
            let first = iter.next().ok_or_else(|| {
                SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                    "`{field}` bps() requires exactly 1 integer argument"
                ))
            })?;
            if iter.next().is_some() {
                return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                    "`{field}` bps() accepts only 1 argument"
                )));
            }
            eval_u64(source, first, field)?
        }
        Expression::Parenthesis(p) => return eval_bps_u16(source, p.inner(), field),
        other => eval_u64(source, other, field)?,
    };
    u16::try_from(raw).map_err(|_| {
        SentinelError::ProtectPolicyInvalidThresholdBps(format!(
            "`{field}` = {raw} exceeds u16 / {BPS_DENOMINATOR} bps"
        ))
    })
}

fn eval_u32(source: &str, expr: &Expression, field: &str) -> Result<u32, SentinelError> {
    let raw = eval_u64(source, expr, field)?;
    u32::try_from(raw).map_err(|_| {
        SentinelError::ProtectPolicyInvalidThresholdBps(format!("`{field}` = {raw} overflows u32"))
    })
}

fn eval_i32(source: &str, expr: &Expression, field: &str) -> Result<i32, SentinelError> {
    match expr {
        Expression::UnaryOp(u) if matches!(*u.operator.value(), UnaryOperator::Neg) => {
            let mag = eval_u64(source, &u.expr, field)?;
            let signed = i64::try_from(mag)
                .ok()
                .and_then(i64::checked_neg)
                .and_then(|v| i32::try_from(v).ok())
                .ok_or_else(|| {
                    SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                        "`{field}` = -{mag} overflows i32"
                    ))
                })?;
            Ok(signed)
        }
        Expression::Parenthesis(p) => eval_i32(source, p.inner(), field),
        other => {
            let raw = eval_u64(source, other, field)?;
            i32::try_from(raw).map_err(|_| {
                SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                    "`{field}` = {raw} overflows i32"
                ))
            })
        }
    }
}

fn eval_u64(source: &str, expr: &Expression, field: &str) -> Result<u64, SentinelError> {
    let val = eval_u128(source, expr, field)?;
    u64::try_from(val).map_err(|_| {
        SentinelError::ProtectPolicyInvalidThresholdBps(format!("`{field}` = {val} overflows u64"))
    })
}

fn eval_u128(source: &str, expr: &Expression, field: &str) -> Result<u128, SentinelError> {
    match expr {
        Expression::Number(num) => {
            let raw_lexeme = num
                .span()
                .and_then(|r| source.get(r))
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(raw) = raw_lexeme {
                if raw.contains(['.', 'e', 'E']) {
                    return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                        "`{field}` forbids floating-point literal `{raw}` (use exact integers)"
                    )));
                }
                if raw.starts_with('-') {
                    return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                        "`{field}` forbids negative literal `{raw}`"
                    )));
                }
                return raw.parse::<u128>().map_err(|err| {
                    SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                        "`{field}` invalid unsigned integer `{raw}`: {err}"
                    ))
                });
            }
            num.value().as_u64().map(u128::from).ok_or_else(|| {
                SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                    "`{field}` requires an exact unsigned integer literal"
                ))
            })
        }
        Expression::Parenthesis(p) => eval_u128(source, p.inner(), field),
        _ => Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
            "`{field}` requires an exact unsigned integer literal"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use alloy_primitives::address;
    use hpm_domain::{Bps, Chain, DiagCode, HealthBand, MandateV2Parts, RecipientDecl};

    use super::*;

    const SAMPLE_POLICY_HCL: &str = r#"
policy "protect" "base_clmm_and_vault_shield" {
  version      = "1.0.0"
  risk_mandate = risk_mandate.guard

  scope {
    positions       = [position.aero_cl_usdc_weth, position.morpho_usdc]
    base_currency   = asset.usdc_base
    exit_sink_asset = asset.usdc_base
    exit_recipient  = "holder"
  }

  triggers {
    pool_reserve_drain {
      max_reserve_drain_bps = bps(1500)
    }
    spot_twap_depeg {
      max_depeg_bps    = bps(250)
      twap_window_secs = 1800
    }
    lp_out_of_range_cliff {
      buffer_ticks = 60
      max_skew_bps = bps(9000)
    }
    lending_health_drop {
      trigger_hf_bps  = 11500
      critical_hf_bps = 10600
    }
    vault_share_price_drop {
      max_share_drop_bps = bps(150)
      mark_window_secs   = 3600
    }
    oracle_shock {
      max_jump_bps          = bps(500)
      max_heartbeat_secs    = 3600
      require_l2_sequencer_up = true
    }
    protocol_pause_or_upgrade {
      on_proxy_impl_change = true
      on_pause_event       = true
      on_timelock_queue    = true
      on_codehash_drift    = true
    }
  }

  economics {
    max_exit_cost_bps           = bps(200)
    reentry_slippage_bps        = bps(35)
    forgone_yield_horizon_secs  = 86400
    tier0_safety_mult_bps       = 30000
    tier1_safety_mult_bps       = 15000
    tier2_safety_mult_bps       = 11500
    allow_catastrophic_override = true
    catastrophic_loss_bps       = bps(2500)
  }

  anti_griefing {
    cooldown_secs                   = 600
    hysteresis_reenter_margin_bps   = bps(50)
    max_protection_cost_bps_per_24h = bps(300)
    require_atomic_l1_bundle_cond   = true
    require_guard_v2_precondition   = true
  }

  onnx_assist {
    mode                 = "policy_gated"
    tier_a_escalate_bps  = 6500
    tier_b_alert_bps     = 7500
    p_material_floor_bps = 2500
    p_material_ceil_bps  = 9500
    max_uncertainty_bps  = 2500
  }

  custody {
    tier = "tier0_unsigned_webhook"
  }

  action_ladder {
    tier0_unconfirmed_default_pct_bps = bps(5000)
    tier0_severe_full_exit_loss_bps   = bps(500)
    tier1_and_tier2_pct_bps           = bps(10000)
  }
}
"#;

    fn sample_mandate() -> MandateConstraintView {
        let holder = address!("1111111111111111111111111111111111111111");
        let treasury = address!("2222222222222222222222222222222222222222");
        let mut chains = BTreeSet::new();
        chains.insert(Chain::Base);
        let mut protocols = BTreeSet::new();
        protocols.insert("aerodrome".to_owned());
        let mut recipients = BTreeMap::new();
        recipients.insert(
            "treasury".to_owned(),
            RecipientDecl {
                chain: Chain::Base,
                address: treasury,
            },
        );
        let v2 = MandateV2::new(MandateV2Parts {
            name: "guard".to_owned(),
            chains,
            protocols,
            max_slippage_bps: Bps::new(100).expect("valid bps"),
            max_drain_bps: Bps::new(250).expect("valid bps"),
            max_price_deviation_bps: Bps::new(300).expect("valid bps"),
            twap_window_secs: 1800,
            allow_metamorphic: false,
            health: Some(
                HealthBand::new(12_000, 500, 10_500, hpm_domain::BorrowAuthority::Forbidden)
                    .expect("valid health band"),
            ),
            recipients,
            outflow_caps: Vec::new(),
        })
        .expect("valid MandateV2");
        MandateConstraintView::from_mandate_v2(&v2, holder)
    }

    #[test]
    fn parses_all_seven_triggers_and_passes_mandate_subsumption() {
        let policies = parse_protect_policies_hcl(SAMPLE_POLICY_HCL).expect("parse protect HCL");
        assert_eq!(policies.len(), 1);
        let policy = policies.first().expect("one policy");
        assert_eq!(policy.label, "base_clmm_and_vault_shield");
        assert_eq!(policy.triggers.enabled_classes().len(), 7);
        assert_eq!(policy.onnx_assist.mode, OnnxAssistMode::PolicyGated);
        assert_eq!(
            policy.custody_tier,
            GuardianCustodyTier::Tier0UnsignedWebhook
        );
        assert_eq!(
            policy.economics.catastrophic_override,
            CatastrophicOverride::Enabled {
                min_loss_bps: 2_500
            }
        );

        let mandate = sample_mandate();
        validate_policy_against_mandate(policy, &mandate).expect("subsumption valid");
        assert_ne!(policy.policy_id(), B256::ZERO);
    }

    #[test]
    fn rejects_float_literals_and_invalid_bps_with_e9101() {
        let float_hcl = SAMPLE_POLICY_HCL.replace("bps(1500)", "15.5");
        let err = parse_protect_policies_hcl(&float_hcl).unwrap_err();
        assert_eq!(err.diag_code(), DiagCode::E9101);

        let over_10k = SAMPLE_POLICY_HCL.replace("bps(1500)", "bps(10001)");
        let err = parse_protect_policies_hcl(&over_10k).unwrap_err();
        assert_eq!(err.diag_code(), DiagCode::E9101);

        let bad_mult = SAMPLE_POLICY_HCL.replace(
            "tier0_safety_mult_bps       = 30000",
            "tier0_safety_mult_bps = 12000",
        );
        let err = parse_protect_policies_hcl(&bad_mult).unwrap_err();
        assert_eq!(err.diag_code(), DiagCode::E9101);

        let inverted_onnx_clamp =
            SAMPLE_POLICY_HCL.replace("p_material_floor_bps = 2500", "p_material_floor_bps = 9600");
        let err = parse_protect_policies_hcl(&inverted_onnx_clamp).unwrap_err();
        assert_eq!(err.diag_code(), DiagCode::E9101);
    }

    #[test]
    fn rejects_foreign_recipient_e9102_and_mandate_violations_e9100() {
        let mandate = sample_mandate();

        // Foreign undeclared recipient address -> E9102.
        let foreign_hcl = SAMPLE_POLICY_HCL.replace(
            "exit_recipient  = \"holder\"",
            "exit_recipient = \"0x9999999999999999999999999999999999999999\"",
        );
        let foreign_policy = parse_protect_policies_hcl(&foreign_hcl).expect("parse foreign");
        let err =
            validate_policy_against_mandate(foreign_policy.first().expect("policy"), &mandate)
                .unwrap_err();
        assert_eq!(err.diag_code(), DiagCode::E9102);

        // Named mandate recipient passes.
        let named_hcl = SAMPLE_POLICY_HCL.replace(
            "exit_recipient  = \"holder\"",
            "exit_recipient = \"recipient.treasury\"",
        );
        let named_policy = parse_protect_policies_hcl(&named_hcl).expect("parse named");
        validate_policy_against_mandate(named_policy.first().expect("policy"), &mandate)
            .expect("mandate-listed recipient passes");

        // Weakened exit cost ceiling > mandate.max_drain_bps (250) -> E9100.
        let high_cost = SAMPLE_POLICY_HCL.replace(
            "max_exit_cost_bps           = bps(200)",
            "max_exit_cost_bps = bps(400)",
        );
        let high_cost_policy = parse_protect_policies_hcl(&high_cost).expect("parse high cost");
        let err =
            validate_policy_against_mandate(high_cost_policy.first().expect("policy"), &mandate)
                .unwrap_err();
        assert_eq!(err.diag_code(), DiagCode::E9100);

        // Weakened lending critical HF < mandate intermediate floor (10_500) -> E9100.
        let low_hf =
            SAMPLE_POLICY_HCL.replace("critical_hf_bps = 10600", "critical_hf_bps = 10200");
        let low_hf_policy = parse_protect_policies_hcl(&low_hf).expect("parse low hf");
        let err = validate_policy_against_mandate(low_hf_policy.first().expect("policy"), &mandate)
            .unwrap_err();
        assert_eq!(err.diag_code(), DiagCode::E9100);
    }
}
