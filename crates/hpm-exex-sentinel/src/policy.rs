//! Declarative HCL `policy "protect"` parser and `RiskMandate` / `MandateV2` subsumption validator
//! (`SPEC-14 §3.1`, `E9100..=E9102`).
//!
//! Keeps `hpm-hcl`'s schema `2.0.0` reservation (`E1212`) completely intact while providing full
//! Phase-7 single-pass, zero-CST recursive-descent parsing and fail-closed static validation of
//! `policy "protect"` declarations with strictly integer arithmetic (zero floats, zero `as` casts,
//! zero panics).

use std::borrow::Cow;

use alloy_primitives::{Address, B256, U256};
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
    let mut cursor = HclCursor::new(source);
    let policies = cursor.parse_top_level_policies()?;

    for spec in &policies {
        validate_policy_thresholds(spec)?;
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
// Private Single-Pass Zero-CST HCL2 Recursive-Descent Parser (zero floats)
// ============================================================================

/// Maximum recursive nesting depth for expressions, templates, and blocks.
const MAX_HCL_NESTING_DEPTH: usize = 128;

/// Controls whether newlines are ignored as expression whitespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExprSpace {
    /// Inside attribute values at body level: newlines terminate the expression.
    Inline,
    /// Inside `(...)`, `[...]`, `{...}`: newlines are ordinary trivia.
    Multiline,
}

/// Whether the parser is at top-level EOF or inside a `{ ... }` block body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyContext {
    TopLevel,
    InsideBlock,
}

/// Kind of HCL2 `for` comprehension being skipped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ForKind {
    Tuple,
    Object,
}

/// Zero-allocation duplicate attribute key tracker for top-level and skipped blocks.
///
/// Stays completely stack-inline (`SmallVec`) for blocks with `<= 8` attributes and promotes to
/// `hashbrown::HashSet` above 8 keys so adversarial skipped blocks remain `O(N)`.
enum AttrKeySet<'a> {
    Inline(SmallVec<[&'a str; 8]>),
    Hashed(hashbrown::HashSet<&'a str>),
}

impl<'a> AttrKeySet<'a> {
    const fn new() -> Self {
        Self::Inline(SmallVec::new_const())
    }

    fn insert(&mut self, key: &'a str) -> bool {
        match self {
            Self::Inline(list) => {
                if list.contains(&key) {
                    return false;
                }
                if list.len() < 8 {
                    list.push(key);
                    return true;
                }
                let mut set = hashbrown::HashSet::with_capacity(16);
                for &existing in list.iter() {
                    set.insert(existing);
                }
                set.insert(key);
                *self = Self::Hashed(set);
                true
            }
            Self::Hashed(set) => set.insert(key),
        }
    }
}

/// Checks and records an attribute bit inside a typed `policy "protect"` block (zero allocations).
fn mark_attr_seen(seen_mask: &mut u16, bit: u16, key: &str) -> Result<(), SentinelError> {
    if (*seen_mask & bit) != 0 {
        return Err(syntax_err(&format!(
            "duplicate attribute `{key}` in HCL block"
        )));
    }
    *seen_mask |= bit;
    Ok(())
}

/// Outcome of scanning a single-line or multi-line statement header inside a body.
enum BodyItem<'a> {
    /// `ident = ...` (cursor positioned right after `=`).
    Attr(&'a str),
    /// `ident label* {` (cursor positioned right after `{`).
    Block {
        ident: &'a str,
        labels: SmallVec<[Cow<'a, str>; 2]>,
    },
}

/// Zero-CST single-pass HCL2 cursor over UTF-8 source text.
struct HclCursor<'a> {
    src: &'a str,
    pos: usize,
    depth: usize,
}

impl<'a> HclCursor<'a> {
    const fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            depth: 0,
        }
    }

    fn rest(&self) -> &'a str {
        self.src.get(self.pos..).unwrap_or("")
    }

    fn rest_bytes(&self) -> &'a [u8] {
        self.rest().as_bytes()
    }

    fn peek(&self) -> Option<u8> {
        self.src.as_bytes().get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.pos
            .checked_add(offset)
            .and_then(|idx| self.src.as_bytes().get(idx).copied())
    }

    fn advance(&mut self, n: usize) {
        self.pos = self.pos.saturating_add(n).min(self.src.len());
    }

    fn slice(&self, start: usize, end: usize) -> &'a str {
        self.src.get(start..end).unwrap_or("")
    }

    fn enter_depth(&mut self) -> Result<(), SentinelError> {
        if self.depth >= MAX_HCL_NESTING_DEPTH {
            return Err(syntax_err("HCL nesting depth exceeds maximum limit"));
        }
        self.depth = self.depth.saturating_add(1);
        Ok(())
    }

    const fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    /// Consumes horizontal spaces (`' '`, `'\t'`), inline `/* ... */` block comments, and
    /// `#` / `//` line comments (stopping right before `\n` or `\r\n`).
    fn skip_inline_trivia(&mut self) -> Result<(), SentinelError> {
        loop {
            let bytes = self.rest_bytes();
            let mut n = 0usize;
            for &b in bytes {
                if b == b' ' || b == b'\t' {
                    n = n.saturating_add(1);
                } else {
                    break;
                }
            }
            if n > 0 {
                self.advance(n);
            }
            match self.peek() {
                Some(b'#') => self.skip_line_comment(),
                Some(b'/') if self.peek_at(1) == Some(b'/') => self.skip_line_comment(),
                Some(b'/') if self.peek_at(1) == Some(b'*') => self.skip_block_comment()?,
                _ => return Ok(()),
            }
        }
    }

    /// Consumes spaces, tabs, newlines (`\n` / `\r\n`), and all comment forms.
    fn skip_multiline_trivia(&mut self) -> Result<(), SentinelError> {
        loop {
            let bytes = self.rest_bytes();
            let mut n = 0usize;
            for &b in bytes {
                let is_ws = b == b' '
                    || b == b'\t'
                    || b == b'\n'
                    || (b == b'\r' && bytes.get(n.saturating_add(1)) == Some(&b'\n'));
                if is_ws {
                    n = n.saturating_add(1);
                } else {
                    break;
                }
            }
            if n > 0 {
                self.advance(n);
            }
            match self.peek() {
                Some(b'#') => self.skip_line_comment(),
                Some(b'/') if self.peek_at(1) == Some(b'/') => self.skip_line_comment(),
                Some(b'/') if self.peek_at(1) == Some(b'*') => self.skip_block_comment()?,
                _ => return Ok(()),
            }
        }
    }

    fn skip_expr_trivia(&mut self, mode: ExprSpace) -> Result<(), SentinelError> {
        match mode {
            ExprSpace::Inline => self.skip_inline_trivia(),
            ExprSpace::Multiline => self.skip_multiline_trivia(),
        }
    }

    fn skip_line_comment(&mut self) {
        let bytes = self.rest_bytes();
        let mut n = 0usize;
        for &b in bytes {
            if b == b'\n' || (b == b'\r' && bytes.get(n.saturating_add(1)) == Some(&b'\n')) {
                break;
            }
            n = n.saturating_add(1);
        }
        self.advance(n);
    }

    fn skip_block_comment(&mut self) -> Result<(), SentinelError> {
        // Consume opening `/*`.
        self.advance(2);
        let bytes = self.rest_bytes();
        let mut i = 0usize;
        while let Some(&b) = bytes.get(i) {
            if b == b'*' && bytes.get(i.saturating_add(1)) == Some(&b'/') {
                self.advance(i.saturating_add(2));
                return Ok(());
            }
            i = i.saturating_add(1);
        }
        Err(syntax_err("unterminated `/*` block comment"))
    }

    fn try_consume_newline(&mut self) -> bool {
        match self.peek() {
            Some(b'\n') => {
                self.advance(1);
                true
            }
            Some(b'\r') if self.peek_at(1) == Some(b'\n') => {
                self.advance(2);
                true
            }
            _ => false,
        }
    }

    /// Enforces HCL2 statement termination after an attribute or block.
    fn expect_stmt_end(&mut self, ctx: BodyContext) -> Result<(), SentinelError> {
        self.skip_inline_trivia()?;
        if self.try_consume_newline() {
            return Ok(());
        }
        match (self.peek(), ctx) {
            (None, BodyContext::TopLevel) | (Some(b'}'), BodyContext::InsideBlock) => Ok(()),
            _ => Err(syntax_err(
                "expected newline or end of block after HCL statement",
            )),
        }
    }

    /// Parses an HCL2 identifier (`[A-Za-z_][A-Za-z0-9_-]*` + Unicode IDs).
    fn parse_ident(&mut self) -> Result<&'a str, SentinelError> {
        let start = self.pos;
        let Some(first) = self.peek() else {
            return Err(syntax_err("expected HCL identifier, found EOF"));
        };
        if is_ascii_ident_start(first) {
            let bytes = self.rest_bytes();
            let mut n = 1usize;
            while let Some(&b) = bytes.get(n) {
                if is_ascii_ident_continue(b) {
                    n = n.saturating_add(1);
                } else if b >= 0x80 {
                    self.advance(n);
                    self.consume_unicode_ident_tail();
                    return Ok(self.slice(start, self.pos));
                } else {
                    break;
                }
            }
            self.advance(n);
            return Ok(self.slice(start, self.pos));
        }
        if first >= 0x80 {
            let mut chars = self.rest().chars();
            if let Some(ch) = chars.next()
                && is_unicode_ident_start(ch)
            {
                self.advance(ch.len_utf8());
                self.consume_unicode_ident_tail();
                return Ok(self.slice(start, self.pos));
            }
        }
        Err(syntax_err("expected HCL identifier"))
    }

    fn consume_unicode_ident_tail(&mut self) {
        let mut n = 0usize;
        for ch in self.rest().chars() {
            if is_unicode_ident_continue(ch) {
                n = n.saturating_add(ch.len_utf8());
            } else {
                break;
            }
        }
        self.advance(n);
    }

    /// Checks whether the upcoming identifier equals `kw` and is not immediately followed by an
    /// identifier continuation character.
    fn peek_keyword(&self, kw: &str) -> bool {
        let rest = self.rest();
        let Some(after) = rest.strip_prefix(kw) else {
            return false;
        };
        after
            .chars()
            .next()
            .is_none_or(|ch| !is_unicode_ident_continue(ch))
    }

    /// Parses an attribute key (`ident =`) or block header (`ident label* {`).
    fn parse_body_item(&mut self) -> Result<BodyItem<'a>, SentinelError> {
        let ident = self.parse_ident()?;
        self.skip_inline_trivia()?;
        if self.peek() == Some(b'=') && self.peek_at(1) != Some(b'=') {
            self.advance(1);
            return Ok(BodyItem::Attr(ident));
        }
        let mut labels: SmallVec<[Cow<'a, str>; 2]> = SmallVec::new();
        loop {
            match self.peek() {
                Some(b'{') => {
                    self.advance(1);
                    return Ok(BodyItem::Block { ident, labels });
                }
                Some(b'"') => {
                    let s = self.parse_quoted_plain_string()?;
                    labels.push(s);
                }
                Some(b) if is_ascii_ident_start(b) || b >= 0x80 => {
                    let lbl = self.parse_ident()?;
                    labels.push(Cow::Borrowed(lbl));
                }
                _ => {
                    return Err(syntax_err(
                        "expected `=`, block label, or `{` after identifier",
                    ));
                }
            }
            self.skip_inline_trivia()?;
        }
    }

    /// Parses a quoted string literal (`"..."`) without template interpolations/directives.
    /// Returns `Cow::Borrowed` with zero heap allocations when no escape sequences occur.
    fn parse_quoted_plain_string(&mut self) -> Result<Cow<'a, str>, SentinelError> {
        if self.peek() != Some(b'"') {
            return Err(syntax_err("expected quoted string literal"));
        }
        self.advance(1);
        let content_start = self.pos;
        let bytes = self.rest_bytes();
        let mut i = 0usize;
        while let Some(&b) = bytes.get(i) {
            match b {
                b'"' => {
                    let end = content_start.saturating_add(i);
                    self.pos = end.saturating_add(1);
                    return Ok(Cow::Borrowed(self.slice(content_start, end)));
                }
                b'\\' => {
                    return self.parse_escaped_plain_string(content_start, i);
                }
                b'$' | b'%' if bytes.get(i.saturating_add(1)) == Some(&b'{') => {
                    return Err(syntax_err(
                        "template interpolation/directive is not allowed in plain string literal",
                    ));
                }
                b'$' if bytes.get(i.saturating_add(1)) == Some(&b'$')
                    && bytes.get(i.saturating_add(2)) == Some(&b'{') =>
                {
                    return Err(syntax_err(
                        "escaped template sequence is treated as template, not plain string literal",
                    ));
                }
                b'%' if bytes.get(i.saturating_add(1)) == Some(&b'%')
                    && bytes.get(i.saturating_add(2)) == Some(&b'{') =>
                {
                    return Err(syntax_err(
                        "escaped template directive is treated as template, not plain string literal",
                    ));
                }
                b'\n' | b'\r' => {
                    return Err(syntax_err("unterminated quoted string before newline"));
                }
                _ => {
                    i = i.saturating_add(1);
                }
            }
        }
        Err(syntax_err("unterminated quoted string literal"))
    }

    fn parse_escaped_plain_string(
        &mut self,
        content_start: usize,
        first_escape_offset: usize,
    ) -> Result<Cow<'a, str>, SentinelError> {
        let mut out = String::with_capacity(first_escape_offset.saturating_add(16));
        let prefix_end = content_start.saturating_add(first_escape_offset);
        out.push_str(self.slice(content_start, prefix_end));
        self.pos = prefix_end;

        loop {
            let Some(b) = self.peek() else {
                return Err(syntax_err("unterminated quoted string literal"));
            };
            match b {
                b'"' => {
                    self.advance(1);
                    return Ok(Cow::Owned(out));
                }
                b'\\' => {
                    self.advance(1);
                    let decoded = self.decode_escape_char()?;
                    out.push(decoded);
                }
                b'$' | b'%' if self.peek_at(1) == Some(b'{') => {
                    return Err(syntax_err(
                        "template interpolation/directive is not allowed in plain string literal",
                    ));
                }
                b'$' if self.peek_at(1) == Some(b'$') && self.peek_at(2) == Some(b'{') => {
                    return Err(syntax_err(
                        "escaped template sequence is treated as template, not plain string literal",
                    ));
                }
                b'%' if self.peek_at(1) == Some(b'%') && self.peek_at(2) == Some(b'{') => {
                    return Err(syntax_err(
                        "escaped template directive is treated as template, not plain string literal",
                    ));
                }
                b'\n' | b'\r' => {
                    return Err(syntax_err("unterminated quoted string before newline"));
                }
                _ => {
                    let chunk_start = self.pos;
                    let bytes = self.rest_bytes();
                    let mut n = 0usize;
                    while let Some(&c) = bytes.get(n) {
                        if matches!(c, b'"' | b'\\' | b'$' | b'%' | b'\n' | b'\r') {
                            break;
                        }
                        n = n.saturating_add(1);
                    }
                    if n == 0 {
                        // Standalone `$` or `%` not followed by `{` or `$$`/`%%`+`{`.
                        n = 1;
                    }
                    let chunk_end = chunk_start.saturating_add(n);
                    out.push_str(self.slice(chunk_start, chunk_end));
                    self.pos = chunk_end;
                }
            }
        }
    }

    fn decode_escape_char(&mut self) -> Result<char, SentinelError> {
        let Some(esc) = self.peek() else {
            return Err(syntax_err("unterminated escape sequence in string literal"));
        };
        self.advance(1);
        match esc {
            b'"' => Ok('"'),
            b'\\' => Ok('\\'),
            b'n' => Ok('\n'),
            b'r' => Ok('\r'),
            b't' => Ok('\t'),
            b'u' => {
                let code = self.parse_hex_u32(4)?;
                char::from_u32(code).ok_or_else(|| syntax_err("invalid Unicode code point in \\u"))
            }
            b'U' => {
                let code = self.parse_hex_u32(8)?;
                char::from_u32(code).ok_or_else(|| syntax_err("invalid Unicode code point in \\U"))
            }
            _ => Err(syntax_err("invalid escape sequence in string literal")),
        }
    }

    fn parse_hex_u32(&mut self, digits: usize) -> Result<u32, SentinelError> {
        let mut acc: u32 = 0;
        let bytes = self.rest_bytes();
        for idx in 0..digits {
            let Some(&b) = bytes.get(idx) else {
                return Err(syntax_err("truncated Unicode hex escape sequence"));
            };
            let nib = match b {
                b'0'..=b'9' => u32::from(b.saturating_sub(b'0')),
                b'a'..=b'f' => u32::from(b.saturating_sub(b'a')).saturating_add(10),
                b'A'..=b'F' => u32::from(b.saturating_sub(b'A')).saturating_add(10),
                _ => return Err(syntax_err("non-hex character in Unicode escape sequence")),
            };
            acc = acc
                .checked_mul(16)
                .and_then(|v| v.checked_add(nib))
                .ok_or_else(|| syntax_err("Unicode escape overflow"))?;
        }
        self.advance(digits);
        Ok(acc)
    }

    // ------------------------------------------------------------------------
    // Top-level & policy "protect" direct parsers
    // ------------------------------------------------------------------------

    fn parse_top_level_policies(&mut self) -> Result<Vec<ProtectPolicySpec>, SentinelError> {
        let mut policies = Vec::new();
        let mut seen_top_attrs = AttrKeySet::new();
        loop {
            self.skip_multiline_trivia()?;
            if self.peek().is_none() {
                break;
            }
            match self.parse_body_item()? {
                BodyItem::Attr(key) => {
                    if !seen_top_attrs.insert(key) {
                        return Err(syntax_err(&format!(
                            "duplicate top-level attribute `{key}`"
                        )));
                    }
                    self.skip_expr(ExprSpace::Inline)?;
                    self.expect_stmt_end(BodyContext::TopLevel)?;
                }
                BodyItem::Block { ident, labels } => {
                    let is_protect =
                        ident == "policy" && labels.first().map(Cow::as_ref) == Some("protect");
                    if is_protect {
                        let Some(policy_label) = labels.get(1).map(Cow::as_ref) else {
                            return Err(SentinelError::ProtectPolicyMandateViolation(
                                "policy \"protect\" block requires a second label naming the policy"
                                    .to_owned(),
                            ));
                        };
                        if labels.len() != 2 {
                            return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                                "policy \"protect\" \"{policy_label}\" must have exactly 2 labels"
                            )));
                        }
                        let spec = self.parse_single_protect_body(policy_label)?;
                        self.expect_stmt_end(BodyContext::TopLevel)?;
                        policies.push(spec);
                    } else {
                        self.skip_block_body()?;
                        self.expect_stmt_end(BodyContext::TopLevel)?;
                    }
                }
            }
        }
        Ok(policies)
    }

    /// Drives a block body (supporting both empty `{}`, single-line `{ k = v }`, and multi-line).
    fn parse_block_body_with<F>(&mut self, mut on_item: F) -> Result<(), SentinelError>
    where
        F: FnMut(&mut Self, BodyItem<'a>) -> Result<(), SentinelError>,
    {
        self.enter_depth()?;
        let res = self.parse_block_body_inner(&mut on_item);
        self.leave_depth();
        res
    }

    fn parse_block_body_inner<F>(&mut self, on_item: &mut F) -> Result<(), SentinelError>
    where
        F: FnMut(&mut Self, BodyItem<'a>) -> Result<(), SentinelError>,
    {
        self.skip_inline_trivia()?;
        if self.peek() == Some(b'}') {
            self.advance(1);
            return Ok(());
        }
        if !self.try_consume_newline() {
            // HCL2 one-line block: at most one attribute on the same line, then `}`.
            let item = self.parse_body_item()?;
            if matches!(item, BodyItem::Block { .. }) {
                return Err(syntax_err(
                    "one-line HCL block may not contain nested blocks without a newline",
                ));
            }
            on_item(self, item)?;
            self.skip_inline_trivia()?;
            if self.peek() != Some(b'}') {
                return Err(syntax_err("expected `}` closing one-line HCL block"));
            }
            self.advance(1);
            return Ok(());
        }

        loop {
            self.skip_multiline_trivia()?;
            if self.peek() == Some(b'}') {
                self.advance(1);
                return Ok(());
            }
            if self.peek().is_none() {
                return Err(syntax_err("unexpected EOF inside HCL block (missing `}`)"));
            }
            let item = self.parse_body_item()?;
            on_item(self, item)?;
            self.expect_stmt_end(BodyContext::InsideBlock)?;
        }
    }

    fn parse_single_protect_body(
        &mut self,
        label: &str,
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

        let mut seen_attrs: u16 = 0;

        self.parse_block_body_with(|cur, item| match item {
            BodyItem::Attr(key) => match key {
                "version" => {
                    mark_attr_seen(&mut seen_attrs, 1 << 0, key)?;
                    let s = cur.parse_string_expr("version")?;
                    version = Some(s.into_owned());
                    Ok(())
                }
                "risk_mandate" => {
                    mark_attr_seen(&mut seen_attrs, 1 << 1, key)?;
                    risk_mandate_ref = Some(cur.parse_ref_or_string_owned("risk_mandate")?);
                    Ok(())
                }
                other => Err(SentinelError::ProtectPolicyMandateViolation(format!(
                    "unknown attribute `{other}` in policy \"protect\" \"{label}\""
                ))),
            },
            BodyItem::Block { ident, .. } => match ident {
                "scope" => {
                    scope = Some(cur.parse_scope_body()?);
                    Ok(())
                }
                "triggers" => {
                    triggers = Some(cur.parse_triggers_body()?);
                    Ok(())
                }
                "economics" => {
                    economics = Some(cur.parse_economics_body()?);
                    Ok(())
                }
                "anti_griefing" => {
                    anti_griefing = Some(cur.parse_antigriefing_body()?);
                    Ok(())
                }
                "onnx_assist" => {
                    onnx_assist = Some(cur.parse_onnx_body()?);
                    Ok(())
                }
                "custody" => {
                    custody = Some(cur.parse_custody_body()?);
                    Ok(())
                }
                "action_ladder" => {
                    action_ladder = Some(cur.parse_action_ladder_body()?);
                    Ok(())
                }
                other => Err(SentinelError::ProtectPolicyMandateViolation(format!(
                    "unknown nested block `{other}` in policy \"protect\" \"{label}\""
                ))),
            },
        })?;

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

    fn parse_scope_body(&mut self) -> Result<ProtectScope, SentinelError> {
        let mut positions: Vec<String> = Vec::new();
        let mut base_currency: Option<String> = None;
        let mut exit_sink_asset: Option<String> = None;
        let mut exit_recipient = ExitRecipientTarget::Holder;
        let mut seen_attrs: u16 = 0;

        self.parse_block_body_with(|cur, item| match item {
            BodyItem::Block { .. } => Err(SentinelError::ProtectPolicyMandateViolation(
                "unexpected nested block inside `scope`".to_owned(),
            )),
            BodyItem::Attr(key) => match key {
                "positions" => {
                    mark_attr_seen(&mut seen_attrs, 1 << 0, key)?;
                    cur.parse_scope_positions_array(&mut positions)
                }
                "base_currency" => {
                    mark_attr_seen(&mut seen_attrs, 1 << 1, key)?;
                    base_currency = Some(cur.parse_ref_or_string_owned("scope.base_currency")?);
                    Ok(())
                }
                "exit_sink_asset" => {
                    mark_attr_seen(&mut seen_attrs, 1 << 2, key)?;
                    exit_sink_asset = Some(cur.parse_ref_or_string_owned("scope.exit_sink_asset")?);
                    Ok(())
                }
                "exit_recipient" => {
                    mark_attr_seen(&mut seen_attrs, 1 << 3, key)?;
                    let raw = cur.parse_ref_or_string_cow("scope.exit_recipient")?;
                    exit_recipient = parse_exit_recipient(&raw)?;
                    Ok(())
                }
                other => Err(SentinelError::ProtectPolicyMandateViolation(format!(
                    "unknown attribute `{other}` inside `scope`"
                ))),
            },
        })?;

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

    fn parse_scope_positions_array(
        &mut self,
        positions: &mut Vec<String>,
    ) -> Result<(), SentinelError> {
        self.skip_inline_trivia()?;
        if self.peek() != Some(b'[') {
            self.skip_expr(ExprSpace::Inline)?;
            return Err(SentinelError::ProtectPolicyMandateViolation(
                "scope.positions must be a list of position references".to_owned(),
            ));
        }
        self.advance(1);
        self.enter_depth()?;
        let res = self.parse_scope_positions_items(positions);
        self.leave_depth();
        res?;
        // Ensure no trailing binary/postfix operator after `[...]` (which would make it a
        // non-Array expression in HCL2).
        self.skip_inline_trivia()?;
        if self.peek_starts_expr_continuation(ExprSpace::Inline) {
            self.skip_expr_tail(ExprSpace::Inline)?;
            return Err(SentinelError::ProtectPolicyMandateViolation(
                "scope.positions must be a list of position references".to_owned(),
            ));
        }
        Ok(())
    }

    fn parse_scope_positions_items(
        &mut self,
        positions: &mut Vec<String>,
    ) -> Result<(), SentinelError> {
        loop {
            self.skip_multiline_trivia()?;
            if self.peek() == Some(b']') {
                self.advance(1);
                return Ok(());
            }
            if self.peek().is_none() {
                return Err(syntax_err("unterminated `scope.positions` array"));
            }
            // Reject `for` tuple expression inside `scope.positions` with E9100.
            if self.peek_keyword("for") {
                return Err(SentinelError::ProtectPolicyMandateViolation(
                    "scope.positions must be a list of position references".to_owned(),
                ));
            }
            let item =
                self.parse_ref_or_string_owned_in("scope.positions[]", ExprSpace::Multiline)?;
            positions.push(item);
            self.skip_multiline_trivia()?;
            match self.peek() {
                Some(b',') => {
                    self.advance(1);
                }
                Some(b']') => {
                    self.advance(1);
                    return Ok(());
                }
                _ => {
                    return Err(syntax_err("expected `,` or `]` in `scope.positions` array"));
                }
            }
        }
    }

    fn parse_triggers_body(&mut self) -> Result<ProtectTriggers, SentinelError> {
        let mut triggers = ProtectTriggers::default();
        self.parse_block_body_with(|cur, item| match item {
            BodyItem::Attr(_) => Err(SentinelError::ProtectPolicyMandateViolation(
                "triggers block accepts only typed trigger sub-blocks".to_owned(),
            )),
            BodyItem::Block { ident, .. } => match ident {
                "pool_reserve_drain" => {
                    triggers.pool_reserve_drain = Some(cur.parse_pool_reserve_drain_body()?);
                    Ok(())
                }
                "spot_twap_depeg" | "price_depeg_bps" => {
                    triggers.price_depeg = Some(cur.parse_price_depeg_body()?);
                    Ok(())
                }
                "lp_out_of_range_cliff" | "lp_range_cliff" => {
                    triggers.lp_range_cliff = Some(cur.parse_lp_range_cliff_body()?);
                    Ok(())
                }
                "lending_health_drop" | "lending_health_factor" => {
                    triggers.lending_health = Some(cur.parse_lending_health_body()?);
                    Ok(())
                }
                "vault_share_price_drop" => {
                    triggers.vault_share_drop = Some(cur.parse_vault_share_drop_body()?);
                    Ok(())
                }
                "oracle_shock" => {
                    triggers.oracle_shock = Some(cur.parse_oracle_shock_body()?);
                    Ok(())
                }
                "protocol_pause_or_upgrade" | "proxy_or_admin_mutation" => {
                    triggers.proxy_or_admin_mutation =
                        Some(cur.parse_proxy_or_admin_mutation_body()?);
                    Ok(())
                }
                other => Err(SentinelError::ProtectPolicyMandateViolation(format!(
                    "unknown trigger block `{other}`"
                ))),
            },
        })?;
        Ok(triggers)
    }

    fn parse_attrs_only_body<F>(
        &mut self,
        block_name: &str,
        mut on_attr: F,
    ) -> Result<(), SentinelError>
    where
        F: FnMut(&mut Self, &'a str) -> Result<(), SentinelError>,
    {
        self.parse_block_body_with(|cur, item| match item {
            BodyItem::Attr(key) => on_attr(cur, key),
            BodyItem::Block { ident, .. } => Err(SentinelError::ProtectPolicyMandateViolation(
                format!("unexpected nested block `{ident}` inside `{block_name}`"),
            )),
        })
    }

    fn parse_pool_reserve_drain_body(&mut self) -> Result<PoolReserveDrainRule, SentinelError> {
        let mut max_bps: Option<u16> = None;
        let mut seen: u16 = 0;
        self.parse_attrs_only_body("pool_reserve_drain", |cur, key| match key {
            "max_reserve_drain_bps" => {
                mark_attr_seen(&mut seen, 1 << 0, key)?;
                max_bps = Some(cur.parse_bps_u16_expr("max_reserve_drain_bps")?);
                Ok(())
            }
            other => Err(unknown_attr("pool_reserve_drain", other)),
        })?;
        Ok(PoolReserveDrainRule {
            max_reserve_drain_bps: max_bps
                .ok_or_else(|| missing_attr("pool_reserve_drain", "max_reserve_drain_bps"))?,
        })
    }

    fn parse_price_depeg_body(&mut self) -> Result<PriceDepegRule, SentinelError> {
        let mut max_bps: Option<u16> = None;
        let mut twap_secs: u64 = 1_800;
        let mut seen: u16 = 0;
        self.parse_attrs_only_body("spot_twap_depeg", |cur, key| match key {
            "max_depeg_bps" => {
                mark_attr_seen(&mut seen, 1 << 0, key)?;
                max_bps = Some(cur.parse_bps_u16_expr("max_depeg_bps")?);
                Ok(())
            }
            "twap_window_secs" => {
                mark_attr_seen(&mut seen, 1 << 1, key)?;
                twap_secs = cur.parse_u64_expr("twap_window_secs")?;
                Ok(())
            }
            other => Err(unknown_attr("spot_twap_depeg", other)),
        })?;
        Ok(PriceDepegRule {
            max_depeg_bps: max_bps
                .ok_or_else(|| missing_attr("spot_twap_depeg", "max_depeg_bps"))?,
            twap_window_secs: twap_secs,
        })
    }

    fn parse_lp_range_cliff_body(&mut self) -> Result<LpRangeCliffRule, SentinelError> {
        let mut buffer_ticks: i32 = 0;
        let mut max_skew_bps: Option<u16> = None;
        let mut seen: u16 = 0;
        self.parse_attrs_only_body("lp_out_of_range_cliff", |cur, key| match key {
            "buffer_ticks" => {
                mark_attr_seen(&mut seen, 1 << 0, key)?;
                buffer_ticks = cur.parse_i32_expr("buffer_ticks")?;
                Ok(())
            }
            "max_skew_bps" => {
                mark_attr_seen(&mut seen, 1 << 1, key)?;
                max_skew_bps = Some(cur.parse_bps_u16_expr("max_skew_bps")?);
                Ok(())
            }
            other => Err(unknown_attr("lp_out_of_range_cliff", other)),
        })?;
        Ok(LpRangeCliffRule {
            buffer_ticks,
            max_skew_bps: max_skew_bps
                .ok_or_else(|| missing_attr("lp_out_of_range_cliff", "max_skew_bps"))?,
        })
    }

    fn parse_lending_health_body(&mut self) -> Result<LendingHealthRule, SentinelError> {
        let mut trigger_hf: Option<u32> = None;
        let mut critical_hf: Option<u32> = None;
        let mut seen: u16 = 0;
        self.parse_attrs_only_body("lending_health_drop", |cur, key| match key {
            "trigger_hf_bps" => {
                mark_attr_seen(&mut seen, 1 << 0, key)?;
                trigger_hf = Some(cur.parse_u32_expr("trigger_hf_bps")?);
                Ok(())
            }
            "critical_hf_bps" => {
                mark_attr_seen(&mut seen, 1 << 1, key)?;
                critical_hf = Some(cur.parse_u32_expr("critical_hf_bps")?);
                Ok(())
            }
            other => Err(unknown_attr("lending_health_drop", other)),
        })?;
        let trigger_hf_bps =
            trigger_hf.ok_or_else(|| missing_attr("lending_health_drop", "trigger_hf_bps"))?;
        let critical_hf_bps = critical_hf.unwrap_or(trigger_hf_bps);
        Ok(LendingHealthRule {
            trigger_hf_bps,
            critical_hf_bps,
        })
    }

    fn parse_vault_share_drop_body(&mut self) -> Result<VaultShareDropRule, SentinelError> {
        let mut max_drop: Option<u16> = None;
        let mut window_secs: u64 = 3_600;
        let mut seen: u16 = 0;
        self.parse_attrs_only_body("vault_share_price_drop", |cur, key| match key {
            "max_share_drop_bps" => {
                mark_attr_seen(&mut seen, 1 << 0, key)?;
                max_drop = Some(cur.parse_bps_u16_expr("max_share_drop_bps")?);
                Ok(())
            }
            "mark_window_secs" => {
                mark_attr_seen(&mut seen, 1 << 1, key)?;
                window_secs = cur.parse_u64_expr("mark_window_secs")?;
                Ok(())
            }
            other => Err(unknown_attr("vault_share_price_drop", other)),
        })?;
        Ok(VaultShareDropRule {
            max_share_drop_bps: max_drop
                .ok_or_else(|| missing_attr("vault_share_price_drop", "max_share_drop_bps"))?,
            mark_window_secs: window_secs,
        })
    }

    fn parse_oracle_shock_body(&mut self) -> Result<OracleShockRule, SentinelError> {
        let mut max_jump: Option<u16> = None;
        let mut max_hb: u64 = 3_600;
        let mut req_seq = true;
        let mut seen: u16 = 0;
        self.parse_attrs_only_body("oracle_shock", |cur, key| match key {
            "max_jump_bps" => {
                mark_attr_seen(&mut seen, 1 << 0, key)?;
                max_jump = Some(cur.parse_bps_u16_expr("max_jump_bps")?);
                Ok(())
            }
            "max_heartbeat_secs" => {
                mark_attr_seen(&mut seen, 1 << 1, key)?;
                max_hb = cur.parse_u64_expr("max_heartbeat_secs")?;
                Ok(())
            }
            "require_l2_sequencer_up" => {
                mark_attr_seen(&mut seen, 1 << 2, key)?;
                req_seq = cur.parse_bool_expr("require_l2_sequencer_up")?;
                Ok(())
            }
            other => Err(unknown_attr("oracle_shock", other)),
        })?;
        Ok(OracleShockRule {
            max_jump_bps: max_jump.ok_or_else(|| missing_attr("oracle_shock", "max_jump_bps"))?,
            max_heartbeat_secs: max_hb,
            require_l2_sequencer_up: req_seq,
        })
    }

    fn parse_proxy_or_admin_mutation_body(
        &mut self,
    ) -> Result<ProxyOrAdminMutationRule, SentinelError> {
        let mut bits: u8 = 0;
        let mut seen: u16 = 0;
        self.parse_attrs_only_body("protocol_pause_or_upgrade", |cur, key| match key {
            "on_proxy_impl_change" => {
                mark_attr_seen(&mut seen, 1 << 0, key)?;
                if cur.parse_bool_expr("on_proxy_impl_change")? {
                    bits |= AdminMutationFlags::PROXY_IMPL_CHANGE;
                }
                Ok(())
            }
            "on_pause_event" => {
                mark_attr_seen(&mut seen, 1 << 1, key)?;
                if cur.parse_bool_expr("on_pause_event")? {
                    bits |= AdminMutationFlags::PAUSE_EVENT;
                }
                Ok(())
            }
            "on_timelock_queue" => {
                mark_attr_seen(&mut seen, 1 << 2, key)?;
                if cur.parse_bool_expr("on_timelock_queue")? {
                    bits |= AdminMutationFlags::TIMELOCK_QUEUE;
                }
                Ok(())
            }
            "on_codehash_drift" => {
                mark_attr_seen(&mut seen, 1 << 3, key)?;
                if cur.parse_bool_expr("on_codehash_drift")? {
                    bits |= AdminMutationFlags::CODEHASH_DRIFT;
                }
                Ok(())
            }
            other => Err(unknown_attr("protocol_pause_or_upgrade", other)),
        })?;
        Ok(ProxyOrAdminMutationRule {
            flags: AdminMutationFlags::from_bits(bits),
        })
    }

    fn parse_economics_body(&mut self) -> Result<ProtectEconomics, SentinelError> {
        let mut econ = ProtectEconomics::default();
        let mut allow_catastrophic = false;
        let mut catastrophic_loss_bps: Option<u16> = None;
        let mut seen: u16 = 0;

        self.parse_attrs_only_body("economics", |cur, key| match key {
            "max_exit_cost_bps" => {
                mark_attr_seen(&mut seen, 1 << 0, key)?;
                econ.max_exit_cost_bps = cur.parse_bps_u16_expr("max_exit_cost_bps")?;
                Ok(())
            }
            "reentry_slippage_bps" => {
                mark_attr_seen(&mut seen, 1 << 1, key)?;
                econ.reentry_slippage_bps = cur.parse_bps_u16_expr("reentry_slippage_bps")?;
                Ok(())
            }
            "forgone_yield_horizon_secs" => {
                mark_attr_seen(&mut seen, 1 << 2, key)?;
                econ.forgone_yield_horizon_secs =
                    cur.parse_u64_expr("forgone_yield_horizon_secs")?;
                Ok(())
            }
            "tier0_safety_mult_bps" => {
                mark_attr_seen(&mut seen, 1 << 3, key)?;
                econ.tier0_safety_mult_bps = cur.parse_u32_expr("tier0_safety_mult_bps")?;
                Ok(())
            }
            "tier1_safety_mult_bps" => {
                mark_attr_seen(&mut seen, 1 << 4, key)?;
                econ.tier1_safety_mult_bps = cur.parse_u32_expr("tier1_safety_mult_bps")?;
                Ok(())
            }
            "tier2_safety_mult_bps" => {
                mark_attr_seen(&mut seen, 1 << 5, key)?;
                econ.tier2_safety_mult_bps = cur.parse_u32_expr("tier2_safety_mult_bps")?;
                Ok(())
            }
            "allow_catastrophic_override" => {
                mark_attr_seen(&mut seen, 1 << 6, key)?;
                allow_catastrophic = cur.parse_bool_expr("allow_catastrophic_override")?;
                Ok(())
            }
            "catastrophic_loss_bps" => {
                mark_attr_seen(&mut seen, 1 << 7, key)?;
                catastrophic_loss_bps = Some(cur.parse_bps_u16_expr("catastrophic_loss_bps")?);
                Ok(())
            }
            "policy_fee_ceiling_base" => {
                mark_attr_seen(&mut seen, 1 << 8, key)?;
                let v = cur.parse_u128_expr("policy_fee_ceiling_base")?;
                econ.policy_fee_ceiling_base = U256::from(v);
                Ok(())
            }
            other => Err(unknown_attr("economics", other)),
        })?;

        econ.catastrophic_override = if allow_catastrophic {
            CatastrophicOverride::Enabled {
                min_loss_bps: catastrophic_loss_bps.unwrap_or(2_500),
            }
        } else {
            CatastrophicOverride::Disabled
        };
        Ok(econ)
    }

    fn parse_antigriefing_body(&mut self) -> Result<AntiGriefingConfig, SentinelError> {
        let mut ag = AntiGriefingConfig::default();
        let mut flag_bits = ag.flags.bits();
        let mut seen: u16 = 0;

        self.parse_attrs_only_body("anti_griefing", |cur, key| match key {
            "cooldown_secs" => {
                mark_attr_seen(&mut seen, 1 << 0, key)?;
                ag.cooldown_secs = cur.parse_u64_expr("cooldown_secs")?;
                Ok(())
            }
            "hysteresis_reenter_margin_bps" => {
                mark_attr_seen(&mut seen, 1 << 1, key)?;
                ag.hysteresis_reenter_margin_bps =
                    cur.parse_bps_u16_expr("hysteresis_reenter_margin_bps")?;
                Ok(())
            }
            "max_protection_cost_bps_per_24h" => {
                mark_attr_seen(&mut seen, 1 << 2, key)?;
                ag.max_protection_cost_bps_per_24h =
                    cur.parse_bps_u16_expr("max_protection_cost_bps_per_24h")?;
                Ok(())
            }
            "require_atomic_l1_bundle_cond" => {
                mark_attr_seen(&mut seen, 1 << 3, key)?;
                if cur.parse_bool_expr("require_atomic_l1_bundle_cond")? {
                    flag_bits |= AntiGriefingFlags::REQUIRE_ATOMIC_L1_BUNDLE_COND;
                } else {
                    flag_bits &= !AntiGriefingFlags::REQUIRE_ATOMIC_L1_BUNDLE_COND;
                }
                Ok(())
            }
            "require_guard_v2_precondition" => {
                mark_attr_seen(&mut seen, 1 << 4, key)?;
                if cur.parse_bool_expr("require_guard_v2_precondition")? {
                    flag_bits |= AntiGriefingFlags::REQUIRE_GUARD_V2_PRECONDITION;
                } else {
                    flag_bits &= !AntiGriefingFlags::REQUIRE_GUARD_V2_PRECONDITION;
                }
                Ok(())
            }
            other => Err(unknown_attr("anti_griefing", other)),
        })?;
        ag.flags = AntiGriefingFlags::from_bits(flag_bits);
        Ok(ag)
    }

    fn parse_onnx_body(&mut self) -> Result<OnnxAssistConfig, SentinelError> {
        let mut cfg = OnnxAssistConfig::default();
        let mut seen: u16 = 0;
        self.parse_attrs_only_body("onnx_assist", |cur, key| match key {
            "mode" => {
                mark_attr_seen(&mut seen, 1 << 0, key)?;
                let raw = cur.parse_string_expr("onnx_assist.mode")?;
                cfg.mode = match raw.as_ref() {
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
                Ok(())
            }
            "tier_a_escalate_bps" => {
                mark_attr_seen(&mut seen, 1 << 1, key)?;
                cfg.tier_a_escalate_bps = cur.parse_bps_u16_expr("tier_a_escalate_bps")?;
                Ok(())
            }
            "tier_b_alert_bps" => {
                mark_attr_seen(&mut seen, 1 << 2, key)?;
                cfg.tier_b_alert_bps = cur.parse_bps_u16_expr("tier_b_alert_bps")?;
                Ok(())
            }
            "p_material_floor_bps" => {
                mark_attr_seen(&mut seen, 1 << 3, key)?;
                cfg.p_material_floor_bps = cur.parse_bps_u16_expr("p_material_floor_bps")?;
                Ok(())
            }
            "p_material_ceil_bps" => {
                mark_attr_seen(&mut seen, 1 << 4, key)?;
                cfg.p_material_ceil_bps = cur.parse_bps_u16_expr("p_material_ceil_bps")?;
                Ok(())
            }
            "max_uncertainty_bps" => {
                mark_attr_seen(&mut seen, 1 << 5, key)?;
                cfg.max_uncertainty_bps = cur.parse_bps_u16_expr("max_uncertainty_bps")?;
                Ok(())
            }
            other => Err(unknown_attr("onnx_assist", other)),
        })?;
        Ok(cfg)
    }

    fn parse_custody_body(
        &mut self,
    ) -> Result<(GuardianCustodyTier, Option<Address>), SentinelError> {
        let mut tier = GuardianCustodyTier::Tier0UnsignedWebhook;
        let mut module_addr: Option<Address> = None;
        let mut seen: u16 = 0;

        self.parse_attrs_only_body("custody", |cur, key| match key {
            "tier" => {
                mark_attr_seen(&mut seen, 1 << 0, key)?;
                let raw = cur.parse_string_expr("custody.tier")?;
                tier = match raw.as_ref() {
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
                Ok(())
            }
            "allowed_sentinel_module" => {
                mark_attr_seen(&mut seen, 1 << 1, key)?;
                let raw = cur.parse_string_expr("custody.allowed_sentinel_module")?;
                let parsed = parse_eip55_address(raw.as_ref()).map_err(|err| {
                    SentinelError::ProtectPolicyMandateViolation(format!(
                        "invalid custody.allowed_sentinel_module `{raw}`: {err}"
                    ))
                })?;
                module_addr = Some(parsed);
                Ok(())
            }
            other => Err(unknown_attr("custody", other)),
        })?;

        Ok((tier, module_addr))
    }

    fn parse_action_ladder_body(&mut self) -> Result<ActionLadderConfig, SentinelError> {
        let mut ladder = ActionLadderConfig::default();
        let mut seen: u16 = 0;
        self.parse_attrs_only_body("action_ladder", |cur, key| match key {
            "tier0_unconfirmed_default_pct_bps" => {
                mark_attr_seen(&mut seen, 1 << 0, key)?;
                ladder.tier0_unconfirmed_default_pct_bps =
                    cur.parse_bps_u16_expr("tier0_unconfirmed_default_pct_bps")?;
                Ok(())
            }
            "tier0_severe_full_exit_loss_bps" => {
                mark_attr_seen(&mut seen, 1 << 1, key)?;
                ladder.tier0_severe_full_exit_loss_bps =
                    cur.parse_bps_u16_expr("tier0_severe_full_exit_loss_bps")?;
                Ok(())
            }
            "tier1_and_tier2_pct_bps" => {
                mark_attr_seen(&mut seen, 1 << 2, key)?;
                ladder.tier1_and_tier2_pct_bps =
                    cur.parse_bps_u16_expr("tier1_and_tier2_pct_bps")?;
                Ok(())
            }
            other => Err(unknown_attr("action_ladder", other)),
        })?;
        Ok(ladder)
    }

    // ------------------------------------------------------------------------
    // Typed Value Expression Parsers (exact E9100 / E9101 parity)
    // ------------------------------------------------------------------------

    fn parse_bool_expr(&mut self, field: &str) -> Result<bool, SentinelError> {
        self.parse_bool_expr_in(field, ExprSpace::Inline)
    }

    fn parse_bool_expr_in(&mut self, field: &str, mode: ExprSpace) -> Result<bool, SentinelError> {
        self.skip_expr_trivia(mode)?;
        if self.peek() == Some(b'(') {
            self.advance(1);
            self.enter_depth()?;
            let inner = self.parse_bool_expr_in(field, ExprSpace::Multiline);
            self.leave_depth();
            let val = inner?;
            self.skip_multiline_trivia()?;
            if self.peek() != Some(b')') {
                return Err(syntax_err("expected `)` closing parenthesized expression"));
            }
            self.advance(1);
            self.skip_expr_trivia(mode)?;
            if self.peek_starts_expr_continuation(mode) {
                self.skip_expr_tail(mode)?;
                return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                    "`{field}` must be a boolean literal"
                )));
            }
            return Ok(val);
        }
        let val = if self.peek_keyword("true") {
            self.advance(4);
            true
        } else if self.peek_keyword("false") {
            self.advance(5);
            false
        } else {
            self.skip_expr(mode)?;
            return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                "`{field}` must be a boolean literal"
            )));
        };
        self.skip_expr_trivia(mode)?;
        if self.peek_starts_expr_continuation(mode) {
            self.skip_expr_tail(mode)?;
            return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                "`{field}` must be a boolean literal"
            )));
        }
        Ok(val)
    }

    fn parse_string_expr(&mut self, field: &str) -> Result<Cow<'a, str>, SentinelError> {
        self.parse_string_expr_in(field, ExprSpace::Inline)
    }

    fn parse_string_expr_in(
        &mut self,
        field: &str,
        mode: ExprSpace,
    ) -> Result<Cow<'a, str>, SentinelError> {
        self.skip_expr_trivia(mode)?;
        if self.peek() == Some(b'(') {
            self.advance(1);
            self.enter_depth()?;
            let inner = self.parse_string_expr_in(field, ExprSpace::Multiline);
            self.leave_depth();
            let val = inner?;
            self.skip_multiline_trivia()?;
            if self.peek() != Some(b')') {
                return Err(syntax_err("expected `)` closing parenthesized expression"));
            }
            self.advance(1);
            self.skip_expr_trivia(mode)?;
            if self.peek_starts_expr_continuation(mode) {
                self.skip_expr_tail(mode)?;
                return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                    "`{field}` must be a string literal"
                )));
            }
            return Ok(val);
        }
        if self.peek() == Some(b'"') {
            let s = self.parse_quoted_plain_string()?;
            self.skip_expr_trivia(mode)?;
            if self.peek_starts_expr_continuation(mode) {
                self.skip_expr_tail(mode)?;
                return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                    "`{field}` must be a string literal"
                )));
            }
            return Ok(s);
        }
        self.skip_expr(mode)?;
        Err(SentinelError::ProtectPolicyMandateViolation(format!(
            "`{field}` must be a string literal"
        )))
    }

    fn parse_ref_or_string_owned(&mut self, field: &str) -> Result<String, SentinelError> {
        self.parse_ref_or_string_owned_in(field, ExprSpace::Inline)
    }

    fn parse_ref_or_string_owned_in(
        &mut self,
        field: &str,
        mode: ExprSpace,
    ) -> Result<String, SentinelError> {
        Ok(self.parse_ref_or_string_in(field, mode)?.into_owned())
    }

    fn parse_ref_or_string_cow(&mut self, field: &str) -> Result<Cow<'a, str>, SentinelError> {
        self.parse_ref_or_string_in(field, ExprSpace::Inline)
    }

    fn parse_ref_or_string_base(
        &mut self,
        field: &str,
        mode: ExprSpace,
    ) -> Result<(Cow<'a, str>, bool), SentinelError> {
        let base_start = self.pos;
        if self.peek() == Some(b'(') {
            self.advance(1);
            self.enter_depth()?;
            let inner = self.parse_ref_or_string_in(field, ExprSpace::Multiline);
            self.leave_depth();
            let val = inner?;
            self.skip_multiline_trivia()?;
            if self.peek() != Some(b')') {
                return Err(syntax_err("expected `)` closing parenthesized expression"));
            }
            self.advance(1);
            return Ok((val, false));
        }
        if self.peek() == Some(b'"') {
            return Ok((self.parse_quoted_plain_string()?, false));
        }
        if self
            .peek()
            .is_some_and(|b| is_ascii_ident_start(b) || b >= 0x80)
        {
            if self.peek_keyword("true") || self.peek_keyword("false") || self.peek_keyword("null")
            {
                self.skip_expr(mode)?;
                return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                    "`{field}` must be a string or identifier reference"
                )));
            }
            let ident = self.parse_ident()?;
            let saved = self.pos;
            self.skip_expr_trivia(mode)?;
            if self.peek() == Some(b'(')
                || (self.peek() == Some(b':') && self.peek_at(1) == Some(b':'))
            {
                self.pos = base_start;
                self.skip_expr(mode)?;
                return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                    "`{field}` must be a string or identifier reference"
                )));
            }
            self.pos = saved;
            return Ok((Cow::Borrowed(ident), true));
        }
        self.skip_expr(mode)?;
        Err(SentinelError::ProtectPolicyMandateViolation(format!(
            "`{field}` must be a string or identifier reference"
        )))
    }

    fn parse_ref_or_string_in(
        &mut self,
        field: &str,
        mode: ExprSpace,
    ) -> Result<Cow<'a, str>, SentinelError> {
        self.skip_expr_trivia(mode)?;
        let base_start = self.pos;
        let (base, is_plain_ident_chain) = self.parse_ref_or_string_base(field, mode)?;

        // Fast path: contiguous `a.b.c` with no whitespace around `.` stays a single borrowed slice!
        let mut owned: Option<String> = None;
        loop {
            let before_ws = self.pos;
            self.skip_expr_trivia(mode)?;
            let had_ws = self.pos != before_ws;
            if self.peek() == Some(b'.') {
                self.advance(1);
                let after_dot = self.pos;
                self.skip_expr_trivia(mode)?;
                let had_dot_ws = self.pos != after_dot;
                if self.peek() == Some(b'*') || self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    if self.peek() == Some(b'*') {
                        self.advance(1);
                    } else {
                        self.consume_digits();
                    }
                    self.skip_expr_tail(mode)?;
                    return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                        "unsupported traversal operator in `{field}`"
                    )));
                }
                let attr = self.parse_ident()?;
                if is_plain_ident_chain && !had_ws && !had_dot_ws && owned.is_none() {
                    continue;
                }
                let buf = owned.get_or_insert_with(|| {
                    if is_plain_ident_chain {
                        self.slice(base_start, before_ws).to_owned()
                    } else {
                        base.as_ref().to_owned()
                    }
                });
                buf.push('.');
                buf.push_str(attr);
            } else if self.peek() == Some(b'[') {
                self.skip_expr_tail(mode)?;
                return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                    "unsupported traversal operator in `{field}`"
                )));
            } else {
                if self.peek_starts_binary_or_ternary(mode) {
                    self.skip_expr_tail(mode)?;
                    return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                        "`{field}` must be a string or identifier reference"
                    )));
                }
                if let Some(s) = owned {
                    return Ok(Cow::Owned(s));
                }
                if is_plain_ident_chain {
                    return Ok(Cow::Borrowed(self.slice(base_start, before_ws)));
                }
                return Ok(base);
            }
        }
    }

    fn parse_bps_u16_expr(&mut self, field: &str) -> Result<u16, SentinelError> {
        let raw = self.parse_bps_u64_in(field, ExprSpace::Inline)?;
        u16::try_from(raw).map_err(|_| {
            SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                "`{field}` = {raw} exceeds u16 / {BPS_DENOMINATOR} bps"
            ))
        })
    }

    fn parse_bps_u64_in(&mut self, field: &str, mode: ExprSpace) -> Result<u64, SentinelError> {
        self.skip_expr_trivia(mode)?;
        if self.peek() == Some(b'(') {
            self.advance(1);
            self.enter_depth()?;
            let inner = self.parse_bps_u64_in(field, ExprSpace::Multiline);
            self.leave_depth();
            let val = inner?;
            self.skip_multiline_trivia()?;
            if self.peek() != Some(b')') {
                return Err(syntax_err("expected `)` closing parenthesized expression"));
            }
            self.advance(1);
            self.skip_expr_trivia(mode)?;
            if self.peek_starts_expr_continuation(mode) {
                self.skip_expr_tail(mode)?;
                return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                    "`{field}` requires an exact unsigned integer literal"
                )));
            }
            return Ok(val);
        }
        // Check for `bps(...)` or another function call `ident(...)` / `ns::fn(...)`.
        if self
            .peek()
            .is_some_and(|b| is_ascii_ident_start(b) || b >= 0x80)
        {
            let start = self.pos;
            let ident = self.parse_ident()?;
            self.skip_expr_trivia(mode)?;
            if ident == "bps" && self.peek() == Some(b'(') {
                self.advance(1);
                self.enter_depth()?;
                let res = self.parse_bps_call_args(field);
                self.leave_depth();
                let val = res?;
                self.skip_expr_trivia(mode)?;
                if self.peek_starts_expr_continuation(mode) {
                    self.skip_expr_tail(mode)?;
                    return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                        "`{field}` requires an exact unsigned integer literal"
                    )));
                }
                return Ok(val);
            }
            // Any other function call or identifier expression: validate HCL syntax then E9101.
            self.pos = start;
            self.skip_expr(mode)?;
            return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                "`{field}` only supports `bps(N)` integer calls"
            )));
        }
        self.parse_u64_expr_in(field, mode)
    }

    fn parse_bps_call_args(&mut self, field: &str) -> Result<u64, SentinelError> {
        self.skip_multiline_trivia()?;
        if self.peek() == Some(b')') {
            self.advance(1);
            return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                "`{field}` bps() requires exactly 1 integer argument"
            )));
        }
        let val = self.parse_u64_expr_in(field, ExprSpace::Multiline)?;
        self.skip_multiline_trivia()?;
        if self.peek() == Some(b'.')
            && self.peek_at(1) == Some(b'.')
            && self.peek_at(2) == Some(b'.')
        {
            self.advance(3);
            self.skip_multiline_trivia()?;
        }
        if self.peek() == Some(b',') {
            self.advance(1);
            self.skip_multiline_trivia()?;
            if self.peek() == Some(b')') {
                self.advance(1);
                return Ok(val);
            }
            // Extra argument(s): validate remaining args syntactically then return E9101.
            self.skip_func_args_rest()?;
            return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                "`{field}` bps() accepts only 1 argument"
            )));
        }
        if self.peek() != Some(b')') {
            return Err(syntax_err("expected `)` closing `bps(...)` call"));
        }
        self.advance(1);
        Ok(val)
    }

    fn parse_u32_expr(&mut self, field: &str) -> Result<u32, SentinelError> {
        let raw = self.parse_u64_expr(field)?;
        u32::try_from(raw).map_err(|_| {
            SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                "`{field}` = {raw} overflows u32"
            ))
        })
    }

    fn parse_i32_expr(&mut self, field: &str) -> Result<i32, SentinelError> {
        self.parse_i32_expr_in(field, ExprSpace::Inline)
    }

    fn parse_i32_expr_in(&mut self, field: &str, mode: ExprSpace) -> Result<i32, SentinelError> {
        self.skip_expr_trivia(mode)?;
        if self.peek() == Some(b'(') {
            self.advance(1);
            self.enter_depth()?;
            let inner = self.parse_i32_expr_in(field, ExprSpace::Multiline);
            self.leave_depth();
            let val = inner?;
            self.skip_multiline_trivia()?;
            if self.peek() != Some(b')') {
                return Err(syntax_err("expected `)` closing parenthesized expression"));
            }
            self.advance(1);
            self.skip_expr_trivia(mode)?;
            if self.peek_starts_expr_continuation(mode) {
                self.skip_expr_tail(mode)?;
                return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                    "`{field}` requires an exact integer literal"
                )));
            }
            return Ok(val);
        }
        if self.peek() == Some(b'-') {
            self.advance(1);
            let mag = self.parse_u64_expr_in(field, mode)?;
            return i64::try_from(mag)
                .ok()
                .and_then(i64::checked_neg)
                .and_then(|v| i32::try_from(v).ok())
                .ok_or_else(|| {
                    SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                        "`{field}` = -{mag} overflows i32"
                    ))
                });
        }
        let raw = self.parse_u64_expr_in(field, mode)?;
        i32::try_from(raw).map_err(|_| {
            SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                "`{field}` = {raw} overflows i32"
            ))
        })
    }

    fn parse_u64_expr(&mut self, field: &str) -> Result<u64, SentinelError> {
        self.parse_u64_expr_in(field, ExprSpace::Inline)
    }

    fn parse_u64_expr_in(&mut self, field: &str, mode: ExprSpace) -> Result<u64, SentinelError> {
        let val = self.parse_u128_expr_in(field, mode)?;
        u64::try_from(val).map_err(|_| {
            SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                "`{field}` = {val} overflows u64"
            ))
        })
    }

    fn parse_u128_expr(&mut self, field: &str) -> Result<u128, SentinelError> {
        self.parse_u128_expr_in(field, ExprSpace::Inline)
    }

    fn parse_u128_expr_in(&mut self, field: &str, mode: ExprSpace) -> Result<u128, SentinelError> {
        self.skip_expr_trivia(mode)?;
        if self.peek() == Some(b'(') {
            self.advance(1);
            self.enter_depth()?;
            let inner = self.parse_u128_expr_in(field, ExprSpace::Multiline);
            self.leave_depth();
            let val = inner?;
            self.skip_multiline_trivia()?;
            if self.peek() != Some(b')') {
                return Err(syntax_err("expected `)` closing parenthesized expression"));
            }
            self.advance(1);
            self.skip_expr_trivia(mode)?;
            if self.peek_starts_expr_continuation(mode) {
                self.skip_expr_tail(mode)?;
                return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                    "`{field}` requires an exact unsigned integer literal"
                )));
            }
            return Ok(val);
        }
        if self.peek().is_some_and(|b| b.is_ascii_digit()) {
            let (raw, is_float) = self.scan_number_lexeme()?;
            self.skip_expr_trivia(mode)?;
            if self.peek_starts_expr_continuation(mode) {
                self.skip_expr_tail(mode)?;
                return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                    "`{field}` requires an exact unsigned integer literal"
                )));
            }
            if is_float {
                return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                    "`{field}` forbids floating-point literal `{raw}` (use exact integers)"
                )));
            }
            return raw.parse::<u128>().map_err(|err| {
                SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                    "`{field}` invalid unsigned integer `{raw}`: {err}"
                ))
            });
        }
        // Any other valid HCL expression (negative `-1`, string, bool, ident, etc.) -> E9101.
        self.skip_expr(mode)?;
        Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
            "`{field}` requires an exact unsigned integer literal"
        )))
    }

    /// Scans a valid HCL2 number literal (`[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?`).
    /// Returns `(lexeme, is_float)`.
    fn scan_number_lexeme(&mut self) -> Result<(&'a str, bool), SentinelError> {
        let start = self.pos;
        if self.consume_digits() == 0 {
            return Err(syntax_err("expected integer digits"));
        }
        let has_frac = if self.peek() == Some(b'.') {
            self.advance(1);
            if self.consume_digits() == 0 {
                return Err(syntax_err("expected fractional digits after `.` in number"));
            }
            true
        } else {
            false
        };
        let has_exp = if matches!(self.peek(), Some(b'e' | b'E')) {
            self.advance(1);
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.advance(1);
            }
            if self.consume_digits() == 0 {
                return Err(syntax_err("expected exponent digits in number"));
            }
            true
        } else {
            false
        };
        let is_float = has_frac || has_exp;
        let lexeme = self.slice(start, self.pos);
        // Match `hcl-edit`'s `Number` parser: pure integer literals exceeding `u64::MAX` are
        // rejected at HCL parse level (`E9100`).
        if !is_float && lexeme.parse::<u64>().is_err() {
            return Err(syntax_err("integer literal exceeds HCL 64-bit range"));
        }
        Ok((lexeme, is_float))
    }

    fn consume_digits(&mut self) -> usize {
        let bytes = self.rest_bytes();
        let mut n = 0usize;
        for &b in bytes {
            if b.is_ascii_digit() {
                n = n.saturating_add(1);
            } else {
                break;
            }
        }
        self.advance(n);
        n
    }

    // ------------------------------------------------------------------------
    // Zero-Allocation Validating HCL2 Block & Expression Skipper
    // ------------------------------------------------------------------------

    fn skip_block_body(&mut self) -> Result<(), SentinelError> {
        let mut seen_attrs = AttrKeySet::new();
        self.parse_block_body_with(|cur, item| match item {
            BodyItem::Attr(key) => {
                if !seen_attrs.insert(key) {
                    return Err(syntax_err(&format!(
                        "duplicate attribute `{key}` in HCL block"
                    )));
                }
                cur.skip_expr(ExprSpace::Inline)
            }
            BodyItem::Block { .. } => cur.skip_block_body(),
        })
    }

    fn skip_expr(&mut self, mode: ExprSpace) -> Result<(), SentinelError> {
        self.enter_depth()?;
        let res = self.skip_expr_inner(mode);
        self.leave_depth();
        res
    }

    fn skip_expr_inner(&mut self, mode: ExprSpace) -> Result<(), SentinelError> {
        self.skip_unary_expr(mode)?;
        self.skip_binary_and_ternary(mode)
    }

    fn skip_unary_expr(&mut self, mode: ExprSpace) -> Result<(), SentinelError> {
        loop {
            self.skip_expr_trivia(mode)?;
            match self.peek() {
                Some(b'-' | b'!') => {
                    self.advance(1);
                }
                _ => break,
            }
        }
        self.skip_primary_expr(mode)?;
        self.skip_postfix_ops(mode)
    }

    fn skip_expr_tail(&mut self, mode: ExprSpace) -> Result<(), SentinelError> {
        self.skip_postfix_ops(mode)?;
        self.skip_binary_and_ternary(mode)
    }

    fn skip_binary_and_ternary(&mut self, mode: ExprSpace) -> Result<(), SentinelError> {
        loop {
            let saved = self.pos;
            self.skip_expr_trivia(mode)?;
            if self.try_consume_binary_op() {
                self.skip_unary_expr(mode)?;
            } else {
                self.pos = saved;
                break;
            }
        }
        let saved = self.pos;
        self.skip_expr_trivia(mode)?;
        if self.peek() == Some(b'?') {
            self.advance(1);
            self.skip_expr(mode)?;
            self.skip_expr_trivia(mode)?;
            if self.peek() != Some(b':') {
                return Err(syntax_err("expected `:` in conditional `? :` expression"));
            }
            self.advance(1);
            self.skip_expr(mode)?;
        } else {
            self.pos = saved;
        }
        Ok(())
    }

    fn peek_starts_expr_continuation(&self, mode: ExprSpace) -> bool {
        let _ = mode;
        matches!(self.peek(), Some(b'.' | b'[')) || self.peek_starts_binary_or_ternary(mode)
    }

    fn peek_starts_binary_or_ternary(&self, _mode: ExprSpace) -> bool {
        match self.peek() {
            Some(b'?' | b'+' | b'-' | b'*' | b'/' | b'%' | b'<' | b'>') => true,
            Some(b'=' | b'!') => self.peek_at(1) == Some(b'='),
            Some(b'&') => self.peek_at(1) == Some(b'&'),
            Some(b'|') => self.peek_at(1) == Some(b'|'),
            _ => false,
        }
    }

    fn try_consume_binary_op(&mut self) -> bool {
        let Some(b) = self.peek() else {
            return false;
        };
        let b2 = self.peek_at(1);
        match (b, b2) {
            (b'|', Some(b'|')) | (b'&', Some(b'&')) | (b'=' | b'!' | b'<' | b'>', Some(b'=')) => {
                self.advance(2);
                true
            }
            // Heredoc (`<<`) and comments (`//`, `/*`) are not binary operators.
            (b'<', Some(b'<')) | (b'/', Some(b'/' | b'*')) => false,
            (b'+' | b'-' | b'*' | b'%' | b'<' | b'>' | b'/', _) => {
                self.advance(1);
                true
            }
            _ => false,
        }
    }

    fn skip_primary_expr(&mut self, mode: ExprSpace) -> Result<(), SentinelError> {
        self.skip_expr_trivia(mode)?;
        let Some(b) = self.peek() else {
            return Err(syntax_err("expected HCL expression, found EOF"));
        };
        match b {
            b'(' => {
                self.advance(1);
                self.skip_expr(ExprSpace::Multiline)?;
                self.skip_multiline_trivia()?;
                if self.peek() != Some(b')') {
                    return Err(syntax_err("expected `)` closing parenthesized expression"));
                }
                self.advance(1);
                Ok(())
            }
            b'[' => self.skip_tuple_or_for(),
            b'{' => self.skip_object_or_for(),
            b'"' => self.skip_quoted_template_string(),
            b'<' if self.peek_at(1) == Some(b'<') => self.skip_heredoc_template(),
            b'0'..=b'9' => {
                let _ = self.scan_number_lexeme()?;
                Ok(())
            }
            _ if is_ascii_ident_start(b) || b >= 0x80 => {
                let _ = self.parse_ident()?;
                let saved = self.pos;
                self.skip_expr_trivia(mode)?;
                let mut consumed_namespace = false;
                // Namespaced function call `ns::fn(...)` or direct function call `fn(...)`.
                while self.peek() == Some(b':') && self.peek_at(1) == Some(b':') {
                    consumed_namespace = true;
                    self.advance(2);
                    self.skip_expr_trivia(mode)?;
                    let _ = self.parse_ident()?;
                    self.skip_expr_trivia(mode)?;
                }
                if self.peek() == Some(b'(') {
                    self.advance(1);
                    self.skip_func_args()?;
                    return Ok(());
                }
                if consumed_namespace {
                    return Err(syntax_err(
                        "namespaced function call missing argument list `(...)`",
                    ));
                }
                self.pos = saved;
                Ok(())
            }
            _ => Err(syntax_err("unexpected token in HCL expression")),
        }
    }

    fn skip_postfix_ops(&mut self, mode: ExprSpace) -> Result<(), SentinelError> {
        loop {
            let saved = self.pos;
            self.skip_expr_trivia(mode)?;
            match self.peek() {
                Some(b'.') => {
                    // Do not consume `...` ellipsis token (belongs to func/for).
                    if self.peek_at(1) == Some(b'.') && self.peek_at(2) == Some(b'.') {
                        self.pos = saved;
                        return Ok(());
                    }
                    self.advance(1);
                    self.skip_expr_trivia(mode)?;
                    if self.peek() == Some(b'*') {
                        self.advance(1);
                    } else if self.peek().is_some_and(|b| b.is_ascii_digit()) {
                        let _ = self.consume_digits();
                    } else {
                        let _ = self.parse_ident()?;
                    }
                }
                Some(b'[') => {
                    self.advance(1);
                    self.skip_multiline_trivia()?;
                    if self.peek() == Some(b'*') {
                        self.advance(1);
                    } else {
                        self.skip_expr(ExprSpace::Multiline)?;
                    }
                    self.skip_multiline_trivia()?;
                    if self.peek() != Some(b']') {
                        return Err(syntax_err("expected `]` closing index/splat operator"));
                    }
                    self.advance(1);
                }
                _ => {
                    self.pos = saved;
                    return Ok(());
                }
            }
        }
    }

    fn skip_func_args(&mut self) -> Result<(), SentinelError> {
        self.skip_multiline_trivia()?;
        if self.peek() == Some(b')') {
            self.advance(1);
            return Ok(());
        }
        self.skip_func_args_rest()
    }

    fn skip_func_args_rest(&mut self) -> Result<(), SentinelError> {
        loop {
            self.skip_expr(ExprSpace::Multiline)?;
            self.skip_multiline_trivia()?;
            if self.peek() == Some(b'.')
                && self.peek_at(1) == Some(b'.')
                && self.peek_at(2) == Some(b'.')
            {
                self.advance(3);
                self.skip_multiline_trivia()?;
                if self.peek() == Some(b',') {
                    self.advance(1);
                    self.skip_multiline_trivia()?;
                }
                if self.peek() != Some(b')') {
                    return Err(syntax_err("expected `)` after `...` expansion argument"));
                }
                self.advance(1);
                return Ok(());
            }
            match self.peek() {
                Some(b',') => {
                    self.advance(1);
                    self.skip_multiline_trivia()?;
                    if self.peek() == Some(b')') {
                        self.advance(1);
                        return Ok(());
                    }
                }
                Some(b')') => {
                    self.advance(1);
                    return Ok(());
                }
                _ => return Err(syntax_err("expected `,` or `)` in function argument list")),
            }
        }
    }

    fn skip_tuple_or_for(&mut self) -> Result<(), SentinelError> {
        self.advance(1); // consume `[`
        self.skip_multiline_trivia()?;
        if self.peek() == Some(b']') {
            self.advance(1);
            return Ok(());
        }
        if self.peek_keyword("for") {
            return self.skip_for_expr(ForKind::Tuple);
        }
        loop {
            self.skip_expr(ExprSpace::Multiline)?;
            self.skip_multiline_trivia()?;
            match self.peek() {
                Some(b',') => {
                    self.advance(1);
                    self.skip_multiline_trivia()?;
                    if self.peek() == Some(b']') {
                        self.advance(1);
                        return Ok(());
                    }
                }
                Some(b']') => {
                    self.advance(1);
                    return Ok(());
                }
                _ => return Err(syntax_err("expected `,` or `]` in tuple literal")),
            }
        }
    }

    fn skip_object_or_for(&mut self) -> Result<(), SentinelError> {
        self.advance(1); // consume `{`
        self.skip_multiline_trivia()?;
        if self.peek() == Some(b'}') {
            self.advance(1);
            return Ok(());
        }
        if self.peek_keyword("for") {
            let saved = self.pos;
            self.advance(3);
            self.skip_multiline_trivia()?;
            // Disambiguate `{ for = 1 }` / `{ for: 1 }` object key vs `{ for x in y : ... }`.
            let is_object_key = matches!(self.peek(), Some(b'=' | b':'));
            self.pos = saved;
            if !is_object_key {
                return self.skip_for_expr(ForKind::Object);
            }
        }
        loop {
            // Fast path: bare identifier object key immediately followed by `=` or `:`.
            let key_start = self.pos;
            let fast_key_done = if self
                .peek()
                .is_some_and(|b| is_ascii_ident_start(b) || b >= 0x80)
            {
                let _ = self.parse_ident()?;
                self.skip_inline_trivia()?;
                match self.peek() {
                    Some(b'=')
                        if self.peek_at(1) != Some(b'=') && self.peek_at(1) != Some(b'>') =>
                    {
                        self.advance(1);
                        true
                    }
                    Some(b':') if self.peek_at(1) != Some(b':') => {
                        self.advance(1);
                        true
                    }
                    _ => {
                        self.pos = key_start;
                        false
                    }
                }
            } else {
                false
            };
            if !fast_key_done {
                // General HCL2 object key expression (string, `(expr)`, traversal, etc.).
                self.skip_expr(ExprSpace::Multiline)?;
                self.skip_multiline_trivia()?;
                match self.peek() {
                    Some(b'=')
                        if self.peek_at(1) != Some(b'=') && self.peek_at(1) != Some(b'>') =>
                    {
                        self.advance(1);
                    }
                    Some(b':') => {
                        self.advance(1);
                    }
                    _ => return Err(syntax_err("expected `=` or `:` after object key")),
                }
            }
            self.skip_expr(ExprSpace::Inline)?;
            // In HCL2 objects, items are separated by `,` OR newline (or terminated by `}`).
            self.skip_inline_trivia()?;
            match self.peek() {
                Some(b',') => {
                    self.advance(1);
                    self.skip_multiline_trivia()?;
                    if self.peek() == Some(b'}') {
                        self.advance(1);
                        return Ok(());
                    }
                }
                Some(b'}') => {
                    self.advance(1);
                    return Ok(());
                }
                Some(b'\n') => {
                    self.skip_multiline_trivia()?;
                    if self.peek() == Some(b'}') {
                        self.advance(1);
                        return Ok(());
                    }
                }
                Some(b'\r') if self.peek_at(1) == Some(b'\n') => {
                    self.skip_multiline_trivia()?;
                    if self.peek() == Some(b'}') {
                        self.advance(1);
                        return Ok(());
                    }
                }
                _ => {
                    return Err(syntax_err(
                        "expected `,`, newline, or `}` after object entry",
                    ));
                }
            }
        }
    }

    fn skip_for_expr(&mut self, kind: ForKind) -> Result<(), SentinelError> {
        self.advance(3); // consume `for`
        self.skip_multiline_trivia()?;
        let _ = self.parse_ident()?;
        self.skip_multiline_trivia()?;
        if self.peek() == Some(b',') {
            self.advance(1);
            self.skip_multiline_trivia()?;
            let _ = self.parse_ident()?;
            self.skip_multiline_trivia()?;
        }
        if !self.peek_keyword("in") {
            return Err(syntax_err("expected `in` in `for` expression"));
        }
        self.advance(2);
        self.skip_expr(ExprSpace::Multiline)?;
        self.skip_multiline_trivia()?;
        if self.peek() != Some(b':') {
            return Err(syntax_err("expected `:` in `for` expression"));
        }
        self.advance(1);
        self.skip_expr(ExprSpace::Multiline)?;
        if kind == ForKind::Object {
            self.skip_multiline_trivia()?;
            if self.peek() != Some(b'=') || self.peek_at(1) != Some(b'>') {
                return Err(syntax_err("expected `=>` in object `for` expression"));
            }
            self.advance(2);
            self.skip_expr(ExprSpace::Multiline)?;
            self.skip_multiline_trivia()?;
            if self.peek() == Some(b'.')
                && self.peek_at(1) == Some(b'.')
                && self.peek_at(2) == Some(b'.')
            {
                self.advance(3);
            }
        }
        self.skip_multiline_trivia()?;
        if self.peek_keyword("if") {
            self.advance(2);
            self.skip_expr(ExprSpace::Multiline)?;
            self.skip_multiline_trivia()?;
        }
        let close = match kind {
            ForKind::Tuple => b']',
            ForKind::Object => b'}',
        };
        if self.peek() != Some(close) {
            return Err(syntax_err("unterminated `for` expression"));
        }
        self.advance(1);
        Ok(())
    }

    fn skip_quoted_template_string(&mut self) -> Result<(), SentinelError> {
        self.advance(1); // consume opening `"`
        loop {
            let bytes = self.rest_bytes();
            let mut n = 0usize;
            while let Some(&b) = bytes.get(n) {
                if matches!(b, b'"' | b'\\' | b'$' | b'%' | b'\n' | b'\r') {
                    break;
                }
                n = n.saturating_add(1);
            }
            self.advance(n);
            match self.peek() {
                Some(b'"') => {
                    self.advance(1);
                    return Ok(());
                }
                Some(b'\\') => {
                    self.advance(1);
                    let _ = self.decode_escape_char()?;
                }
                Some(b'$') if self.peek_at(1) == Some(b'$') && self.peek_at(2) == Some(b'{') => {
                    self.advance(3);
                }
                Some(b'%') if self.peek_at(1) == Some(b'%') && self.peek_at(2) == Some(b'{') => {
                    self.advance(3);
                }
                Some(b'$') if self.peek_at(1) == Some(b'{') => {
                    self.advance(2);
                    self.skip_template_interpolation()?;
                }
                Some(b'%') if self.peek_at(1) == Some(b'{') => {
                    self.advance(2);
                    self.skip_template_directive()?;
                }
                Some(b'$' | b'%') => {
                    self.advance(1);
                }
                Some(b'\n' | b'\r') => {
                    return Err(syntax_err("unterminated quoted string before newline"));
                }
                _ => return Err(syntax_err("unterminated quoted string literal")),
            }
        }
    }

    fn skip_template_interpolation(&mut self) -> Result<(), SentinelError> {
        if self.peek() == Some(b'~') {
            self.advance(1);
        }
        self.skip_expr(ExprSpace::Multiline)?;
        self.skip_multiline_trivia()?;
        if self.peek() == Some(b'~') {
            self.advance(1);
        }
        if self.peek() != Some(b'}') {
            return Err(syntax_err("expected `}` closing template interpolation"));
        }
        self.advance(1);
        Ok(())
    }

    fn skip_template_directive(&mut self) -> Result<(), SentinelError> {
        if self.peek() == Some(b'~') {
            self.advance(1);
        }
        self.skip_multiline_trivia()?;
        if self.peek_keyword("if") {
            self.advance(2);
            self.skip_expr(ExprSpace::Multiline)?;
        } else if self.peek_keyword("else") {
            self.advance(4);
        } else if self.peek_keyword("endif") {
            self.advance(5);
        } else if self.peek_keyword("for") {
            self.advance(3);
            self.skip_multiline_trivia()?;
            let _ = self.parse_ident()?;
            self.skip_multiline_trivia()?;
            if self.peek() == Some(b',') {
                self.advance(1);
                self.skip_multiline_trivia()?;
                let _ = self.parse_ident()?;
                self.skip_multiline_trivia()?;
            }
            if !self.peek_keyword("in") {
                return Err(syntax_err(
                    "expected `in` in template `%{for ...}` directive",
                ));
            }
            self.advance(2);
            self.skip_expr(ExprSpace::Multiline)?;
        } else if self.peek_keyword("endfor") {
            self.advance(6);
        } else {
            return Err(syntax_err("unknown template directive inside `%{...}`"));
        }
        self.skip_multiline_trivia()?;
        if self.peek() == Some(b'~') {
            self.advance(1);
        }
        if self.peek() != Some(b'}') {
            return Err(syntax_err("expected `}` closing template directive"));
        }
        self.advance(1);
        Ok(())
    }

    fn skip_heredoc_template(&mut self) -> Result<(), SentinelError> {
        self.advance(2); // consume `<<`
        let indented = if self.peek() == Some(b'-') {
            self.advance(1);
            true
        } else {
            false
        };
        let delimiter = self.parse_ident()?;
        if !self.try_consume_newline() {
            return Err(syntax_err(
                "expected newline immediately after heredoc delimiter",
            ));
        }

        loop {
            if self.peek().is_none() {
                return Err(syntax_err("unterminated heredoc template"));
            }
            let line_start = self.pos;
            if indented {
                let bytes = self.rest_bytes();
                let mut ws = 0usize;
                for &b in bytes {
                    if b == b' ' || b == b'\t' {
                        ws = ws.saturating_add(1);
                    } else {
                        break;
                    }
                }
                self.advance(ws);
            }
            if let Some(after) = self.rest().strip_prefix(delimiter) {
                let rest_bytes = after.as_bytes();
                let end_ok = match rest_bytes.first() {
                    None | Some(b'\n') => true,
                    Some(b'\r') => rest_bytes.get(1) == Some(&b'\n'),
                    _ => false,
                };
                if end_ok {
                    self.advance(delimiter.len());
                    return Ok(());
                }
            }
            // Scan heredoc body line while validating embedded `${...}` / `%{...}`.
            self.pos = line_start;
            loop {
                let bytes = self.rest_bytes();
                let mut n = 0usize;
                while let Some(&b) = bytes.get(n) {
                    if matches!(b, b'\n' | b'$' | b'%') {
                        break;
                    }
                    n = n.saturating_add(1);
                }
                self.advance(n);
                match self.peek() {
                    Some(b'\n') => {
                        self.advance(1);
                        break;
                    }
                    Some(b'$')
                        if self.peek_at(1) == Some(b'$') && self.peek_at(2) == Some(b'{') =>
                    {
                        self.advance(3);
                    }
                    Some(b'%')
                        if self.peek_at(1) == Some(b'%') && self.peek_at(2) == Some(b'{') =>
                    {
                        self.advance(3);
                    }
                    Some(b'$') if self.peek_at(1) == Some(b'{') => {
                        self.advance(2);
                        self.skip_template_interpolation()?;
                    }
                    Some(b'%') if self.peek_at(1) == Some(b'{') => {
                        self.advance(2);
                        self.skip_template_directive()?;
                    }
                    Some(b'$' | b'%') => {
                        self.advance(1);
                    }
                    _ => return Err(syntax_err("unterminated heredoc template")),
                }
            }
        }
    }
}

const fn is_ascii_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_ascii_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_unicode_ident_start(ch: char) -> bool {
    if ch.is_ascii() {
        return ch.is_ascii_alphabetic() || ch == '_';
    }
    let mut buf = [0u8; 4];
    let encoded: &str = ch.encode_utf8(&mut buf);
    hcl_edit::Ident::try_new(encoded).is_ok()
}

fn is_unicode_ident_continue(ch: char) -> bool {
    if ch.is_ascii() {
        return ch.is_ascii_alphanumeric() || ch == '_' || ch == '-';
    }
    let mut buf = [b'_', 0, 0, 0, 0];
    let Some(tail) = buf.get_mut(1..) else {
        return false;
    };
    let len = ch.encode_utf8(tail).len().saturating_add(1);
    let Some(encoded) = buf
        .get(..len)
        .and_then(|bytes| core::str::from_utf8(bytes).ok())
    else {
        return false;
    };
    hcl_edit::Ident::try_new(encoded).is_ok()
}

fn syntax_err(msg: &str) -> SentinelError {
    SentinelError::ProtectPolicyMandateViolation(format!(
        "failed to parse HCL protect policy: {msg}"
    ))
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

    // ========================================================================
    // Test-Only Reference `hcl-edit` Oracle for Differential Parity Hardening
    // ========================================================================

    mod hcl_edit_oracle {
        use alloy_primitives::{Address, U256};
        use hcl_edit::Span as HclSpan;
        use hcl_edit::expr::{Expression, TraversalOperator, UnaryOperator};
        use hcl_edit::structure::{Block, BlockLabel, Structure};
        use hpm_domain::parse_eip55_address;
        use hpm_exex_core::GuardianCustodyTier;
        use hpm_kernel::{BPS_DENOMINATOR, CatastrophicOverride};

        use super::super::{
            ActionLadderConfig, AdminMutationFlags, AntiGriefingConfig, AntiGriefingFlags,
            ExitRecipientTarget, LendingHealthRule, LpRangeCliffRule, OnnxAssistConfig,
            OnnxAssistMode, OracleShockRule, PoolReserveDrainRule, PriceDepegRule,
            ProtectEconomics, ProtectPolicySpec, ProtectScope, ProtectTriggers,
            ProxyOrAdminMutationRule, VaultShareDropRule, missing_attr, parse_exit_recipient,
            unknown_attr, validate_policy_thresholds,
        };
        use crate::error::SentinelError;

        pub(super) fn parse_ref(source: &str) -> Result<Vec<ProtectPolicySpec>, SentinelError> {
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
                if block_label_str(block.labels.first()) != Some("protect") {
                    continue;
                }
                let Some(policy_label) = block_label_str(block.labels.get(1)) else {
                    return Err(SentinelError::ProtectPolicyMandateViolation(
                        "policy \"protect\" block requires a second label naming the policy"
                            .to_owned(),
                    ));
                };
                if block.labels.len() != 2 {
                    return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                        "policy \"protect\" \"{policy_label}\" must have exactly 2 labels"
                    )));
                }
                let spec = parse_single(source, policy_label, block)?;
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

        fn block_label_str(label: Option<&BlockLabel>) -> Option<&str> {
            match label? {
                BlockLabel::String(s) => Some(s.as_str()),
                BlockLabel::Ident(i) => Some(i.as_str()),
            }
        }

        fn parse_single(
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
                        "version" => version = Some(eval_string(&attr.value, "version")?),
                        "risk_mandate" => {
                            risk_mandate_ref = Some(eval_ref_or_str(&attr.value, "risk_mandate")?);
                        }
                        other => {
                            return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                                "unknown attribute `{other}` in policy \"protect\" \"{label}\""
                            )));
                        }
                    },
                    Structure::Block(child) => match child.ident.as_str() {
                        "scope" => scope = Some(parse_scope(child)?),
                        "triggers" => triggers = Some(parse_triggers(source, child)?),
                        "economics" => economics = Some(parse_economics(source, child)?),
                        "anti_griefing" => anti_griefing = Some(parse_ag(source, child)?),
                        "onnx_assist" => onnx_assist = Some(parse_onnx(source, child)?),
                        "custody" => custody = Some(parse_custody(child)?),
                        "action_ladder" => action_ladder = Some(parse_ladder(source, child)?),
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

        fn parse_scope(block: &Block) -> Result<ProtectScope, SentinelError> {
            let mut positions = Vec::new();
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
                            positions.push(eval_ref_or_str(item, "scope.positions[]")?);
                        }
                    }
                    "base_currency" => {
                        base_currency = Some(eval_ref_or_str(&attr.value, "scope.base_currency")?);
                    }
                    "exit_sink_asset" => {
                        exit_sink_asset =
                            Some(eval_ref_or_str(&attr.value, "scope.exit_sink_asset")?);
                    }
                    "exit_recipient" => {
                        let raw = eval_ref_or_str(&attr.value, "scope.exit_recipient")?;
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

        fn parse_triggers(source: &str, block: &Block) -> Result<ProtectTriggers, SentinelError> {
            let mut triggers = ProtectTriggers::default();
            for structure in &block.body {
                let Structure::Block(child) = structure else {
                    return Err(SentinelError::ProtectPolicyMandateViolation(
                        "triggers block accepts only typed trigger sub-blocks".to_owned(),
                    ));
                };
                match child.ident.as_str() {
                    "pool_reserve_drain" => {
                        triggers.pool_reserve_drain = Some(parse_drain(source, child)?);
                    }
                    "spot_twap_depeg" | "price_depeg_bps" => {
                        triggers.price_depeg = Some(parse_depeg(source, child)?);
                    }
                    "lp_out_of_range_cliff" | "lp_range_cliff" => {
                        triggers.lp_range_cliff = Some(parse_lp_cliff(source, child)?);
                    }
                    "lending_health_drop" | "lending_health_factor" => {
                        triggers.lending_health = Some(parse_lending(source, child)?);
                    }
                    "vault_share_price_drop" => {
                        triggers.vault_share_drop = Some(parse_vault_drop(source, child)?);
                    }
                    "oracle_shock" => {
                        triggers.oracle_shock = Some(parse_oracle(source, child)?);
                    }
                    "protocol_pause_or_upgrade" | "proxy_or_admin_mutation" => {
                        triggers.proxy_or_admin_mutation = Some(parse_admin(child)?);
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

        fn parse_drain(source: &str, child: &Block) -> Result<PoolReserveDrainRule, SentinelError> {
            let mut max_bps = None;
            for attr in attrs_only(child, "pool_reserve_drain")? {
                match attr.key.as_str() {
                    "max_reserve_drain_bps" => {
                        max_bps = Some(eval_bps(source, &attr.value, "max_reserve_drain_bps")?);
                    }
                    other => return Err(unknown_attr("pool_reserve_drain", other)),
                }
            }
            Ok(PoolReserveDrainRule {
                max_reserve_drain_bps: max_bps
                    .ok_or_else(|| missing_attr("pool_reserve_drain", "max_reserve_drain_bps"))?,
            })
        }

        fn parse_depeg(source: &str, child: &Block) -> Result<PriceDepegRule, SentinelError> {
            let mut max_bps = None;
            let mut twap_secs = 1_800u64;
            for attr in attrs_only(child, "spot_twap_depeg")? {
                match attr.key.as_str() {
                    "max_depeg_bps" => {
                        max_bps = Some(eval_bps(source, &attr.value, "max_depeg_bps")?);
                    }
                    "twap_window_secs" => {
                        twap_secs = eval_u64(source, &attr.value, "twap_window_secs")?;
                    }
                    other => return Err(unknown_attr("spot_twap_depeg", other)),
                }
            }
            Ok(PriceDepegRule {
                max_depeg_bps: max_bps
                    .ok_or_else(|| missing_attr("spot_twap_depeg", "max_depeg_bps"))?,
                twap_window_secs: twap_secs,
            })
        }

        fn parse_lp_cliff(source: &str, child: &Block) -> Result<LpRangeCliffRule, SentinelError> {
            let mut buffer_ticks = 0i32;
            let mut max_skew_bps = None;
            for attr in attrs_only(child, "lp_out_of_range_cliff")? {
                match attr.key.as_str() {
                    "buffer_ticks" => {
                        buffer_ticks = eval_i32(source, &attr.value, "buffer_ticks")?;
                    }
                    "max_skew_bps" => {
                        max_skew_bps = Some(eval_bps(source, &attr.value, "max_skew_bps")?);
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

        fn parse_lending(source: &str, child: &Block) -> Result<LendingHealthRule, SentinelError> {
            let mut trigger_hf = None;
            let mut critical_hf = None;
            for attr in attrs_only(child, "lending_health_drop")? {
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
            Ok(LendingHealthRule {
                trigger_hf_bps,
                critical_hf_bps: critical_hf.unwrap_or(trigger_hf_bps),
            })
        }

        fn parse_vault_drop(
            source: &str,
            child: &Block,
        ) -> Result<VaultShareDropRule, SentinelError> {
            let mut max_drop = None;
            let mut window_secs = 3_600u64;
            for attr in attrs_only(child, "vault_share_price_drop")? {
                match attr.key.as_str() {
                    "max_share_drop_bps" => {
                        max_drop = Some(eval_bps(source, &attr.value, "max_share_drop_bps")?);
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

        fn parse_oracle(source: &str, child: &Block) -> Result<OracleShockRule, SentinelError> {
            let mut max_jump = None;
            let mut max_hb = 3_600u64;
            let mut req_seq = true;
            for attr in attrs_only(child, "oracle_shock")? {
                match attr.key.as_str() {
                    "max_jump_bps" => {
                        max_jump = Some(eval_bps(source, &attr.value, "max_jump_bps")?);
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
                max_jump_bps: max_jump
                    .ok_or_else(|| missing_attr("oracle_shock", "max_jump_bps"))?,
                max_heartbeat_secs: max_hb,
                require_l2_sequencer_up: req_seq,
            })
        }

        fn parse_admin(child: &Block) -> Result<ProxyOrAdminMutationRule, SentinelError> {
            let mut bits = 0u8;
            for attr in attrs_only(child, "protocol_pause_or_upgrade")? {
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

        fn parse_economics(source: &str, block: &Block) -> Result<ProtectEconomics, SentinelError> {
            let mut econ = ProtectEconomics::default();
            let mut allow_catastrophic = false;
            let mut catastrophic_loss_bps = None;
            for attr in attrs_only(block, "economics")? {
                match attr.key.as_str() {
                    "max_exit_cost_bps" => {
                        econ.max_exit_cost_bps =
                            eval_bps(source, &attr.value, "max_exit_cost_bps")?;
                    }
                    "reentry_slippage_bps" => {
                        econ.reentry_slippage_bps =
                            eval_bps(source, &attr.value, "reentry_slippage_bps")?;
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
                            Some(eval_bps(source, &attr.value, "catastrophic_loss_bps")?);
                    }
                    "policy_fee_ceiling_base" => {
                        econ.policy_fee_ceiling_base =
                            U256::from(eval_u128(source, &attr.value, "policy_fee_ceiling_base")?);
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

        fn parse_ag(source: &str, block: &Block) -> Result<AntiGriefingConfig, SentinelError> {
            let mut ag = AntiGriefingConfig::default();
            let mut flag_bits = ag.flags.bits();
            for attr in attrs_only(block, "anti_griefing")? {
                match attr.key.as_str() {
                    "cooldown_secs" => {
                        ag.cooldown_secs = eval_u64(source, &attr.value, "cooldown_secs")?;
                    }
                    "hysteresis_reenter_margin_bps" => {
                        ag.hysteresis_reenter_margin_bps =
                            eval_bps(source, &attr.value, "hysteresis_reenter_margin_bps")?;
                    }
                    "max_protection_cost_bps_per_24h" => {
                        ag.max_protection_cost_bps_per_24h =
                            eval_bps(source, &attr.value, "max_protection_cost_bps_per_24h")?;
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

        fn parse_onnx(source: &str, block: &Block) -> Result<OnnxAssistConfig, SentinelError> {
            let mut cfg = OnnxAssistConfig::default();
            for attr in attrs_only(block, "onnx_assist")? {
                match attr.key.as_str() {
                    "mode" => {
                        let raw = eval_string(&attr.value, "onnx_assist.mode")?;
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
                        cfg.tier_a_escalate_bps =
                            eval_bps(source, &attr.value, "tier_a_escalate_bps")?;
                    }
                    "tier_b_alert_bps" => {
                        cfg.tier_b_alert_bps = eval_bps(source, &attr.value, "tier_b_alert_bps")?;
                    }
                    "p_material_floor_bps" => {
                        cfg.p_material_floor_bps =
                            eval_bps(source, &attr.value, "p_material_floor_bps")?;
                    }
                    "p_material_ceil_bps" => {
                        cfg.p_material_ceil_bps =
                            eval_bps(source, &attr.value, "p_material_ceil_bps")?;
                    }
                    "max_uncertainty_bps" => {
                        cfg.max_uncertainty_bps =
                            eval_bps(source, &attr.value, "max_uncertainty_bps")?;
                    }
                    other => return Err(unknown_attr("onnx_assist", other)),
                }
            }
            Ok(cfg)
        }

        fn parse_custody(
            block: &Block,
        ) -> Result<(GuardianCustodyTier, Option<Address>), SentinelError> {
            let mut tier = GuardianCustodyTier::Tier0UnsignedWebhook;
            let mut module_addr = None;
            for attr in attrs_only(block, "custody")? {
                match attr.key.as_str() {
                    "tier" => {
                        let raw = eval_string(&attr.value, "custody.tier")?;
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
                        let raw = eval_string(&attr.value, "custody.allowed_sentinel_module")?;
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

        fn parse_ladder(source: &str, block: &Block) -> Result<ActionLadderConfig, SentinelError> {
            let mut ladder = ActionLadderConfig::default();
            for attr in attrs_only(block, "action_ladder")? {
                match attr.key.as_str() {
                    "tier0_unconfirmed_default_pct_bps" => {
                        ladder.tier0_unconfirmed_default_pct_bps =
                            eval_bps(source, &attr.value, "tier0_unconfirmed_default_pct_bps")?;
                    }
                    "tier0_severe_full_exit_loss_bps" => {
                        ladder.tier0_severe_full_exit_loss_bps =
                            eval_bps(source, &attr.value, "tier0_severe_full_exit_loss_bps")?;
                    }
                    "tier1_and_tier2_pct_bps" => {
                        ladder.tier1_and_tier2_pct_bps =
                            eval_bps(source, &attr.value, "tier1_and_tier2_pct_bps")?;
                    }
                    other => return Err(unknown_attr("action_ladder", other)),
                }
            }
            Ok(ladder)
        }

        fn attrs_only<'a>(
            block: &'a Block,
            name: &str,
        ) -> Result<Vec<&'a hcl_edit::structure::Attribute>, SentinelError> {
            let mut attrs = Vec::new();
            for s in &block.body {
                match s {
                    Structure::Attribute(a) => attrs.push(a),
                    Structure::Block(b) => {
                        return Err(SentinelError::ProtectPolicyMandateViolation(format!(
                            "unexpected nested block `{}` inside `{name}`",
                            b.ident.as_str()
                        )));
                    }
                }
            }
            Ok(attrs)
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

        fn eval_string(expr: &Expression, field: &str) -> Result<String, SentinelError> {
            match expr {
                Expression::String(s) => Ok(s.value().to_owned()),
                Expression::Parenthesis(p) => eval_string(p.inner(), field),
                _ => Err(SentinelError::ProtectPolicyMandateViolation(format!(
                    "`{field}` must be a string literal"
                ))),
            }
        }

        fn eval_ref_or_str(expr: &Expression, field: &str) -> Result<String, SentinelError> {
            match expr {
                Expression::String(s) => Ok(s.value().to_owned()),
                Expression::Variable(v) => Ok(v.as_str().to_owned()),
                Expression::Traversal(trav) => {
                    let mut out = eval_ref_or_str(&trav.expr, field)?;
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
                Expression::Parenthesis(p) => eval_ref_or_str(p.inner(), field),
                _ => Err(SentinelError::ProtectPolicyMandateViolation(format!(
                    "`{field}` must be a string or identifier reference"
                ))),
            }
        }

        fn eval_bps(source: &str, expr: &Expression, field: &str) -> Result<u16, SentinelError> {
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
                Expression::Parenthesis(p) => return eval_bps(source, p.inner(), field),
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
                SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                    "`{field}` = {raw} overflows u32"
                ))
            })
        }

        fn eval_i32(source: &str, expr: &Expression, field: &str) -> Result<i32, SentinelError> {
            match expr {
                Expression::UnaryOp(u) if matches!(*u.operator.value(), UnaryOperator::Neg) => {
                    let mag = eval_u64(source, &u.expr, field)?;
                    i64::try_from(mag)
                        .ok()
                        .and_then(i64::checked_neg)
                        .and_then(|v| i32::try_from(v).ok())
                        .ok_or_else(|| {
                            SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                                "`{field}` = -{mag} overflows i32"
                            ))
                        })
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
                SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                    "`{field}` = {val} overflows u64"
                ))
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
    }

    fn assert_differential_parity(case: &str, src: &str) {
        let actual = parse_protect_policies_hcl(src);
        let expected = hcl_edit_oracle::parse_ref(src);
        match (actual, expected) {
            (Ok(a), Ok(e)) => {
                assert_eq!(
                    a, e,
                    "AST mismatch against hcl-edit oracle on case `{case}`"
                );
                let a_ids: Vec<B256> = a.iter().map(ProtectPolicySpec::policy_id).collect();
                let e_ids: Vec<B256> = e.iter().map(ProtectPolicySpec::policy_id).collect();
                assert_eq!(
                    a_ids, e_ids,
                    "policy_id BLAKE3 mismatch against hcl-edit oracle on case `{case}`"
                );
            }
            (Err(a_err), Err(e_err)) => {
                assert_eq!(
                    a_err.diag_code(),
                    e_err.diag_code(),
                    "DiagCode mismatch on case `{case}`: actual={a_err:?}, expected={e_err:?}"
                );
            }
            (a, e) => {
                assert_eq!(
                    a.is_ok(),
                    e.is_ok(),
                    "Outcome mismatch against hcl-edit oracle on case `{case}`:\n  actual:   {a:?}\n  expected: {e:?}"
                );
            }
        }
    }

    #[test]
    fn differential_parity_valid_multi_policy_and_aliases() {
        let multi = r#"
# Top-level hash comment
// Top-level slash comment
/* Top-level block comment with { braces } and "quotes" */
policy "protect" "shield_one" {
  version      = ("1.2.3")
  risk_mandate = (risk_mandate . guard)

  scope {
    positions       = [
      position.aero_a,
      "position.custom_b",
    ]
    base_currency   = asset.usdc_base
    exit_sink_asset = "asset.usdc_base"
    exit_recipient  = "0x1111111111111111111111111111111111111111"
  }

  triggers {
    pool_reserve_drain { max_reserve_drain_bps = bps(1250,) }
    price_depeg_bps {
      max_depeg_bps = (bps((300)))
    }
    lp_range_cliff {
      buffer_ticks = 0
      max_skew_bps = 8500
    }
    lending_health_factor {
      trigger_hf_bps = 12000
    }
    vault_share_price_drop {
      max_share_drop_bps = bps(200)
    }
    oracle_shock {
      max_jump_bps            = bps(400)
      require_l2_sequencer_up = (false)
    }
    proxy_or_admin_mutation {
      on_pause_event    = true
      on_codehash_drift = true
    }
  }

  economics {
    allow_catastrophic_override = false
    policy_fee_ceiling_base     = 1000000000000000000
  }

  anti_griefing {
    require_atomic_l1_bundle_cond = false
    require_guard_v2_precondition = false
  }

  onnx_assist {
    mode = "alert_only"
  }

  custody {
    tier                    = "tier2_safe_module"
    allowed_sentinel_module = "0x2222222222222222222222222222222222222222"
  }

  action_ladder {}
}

policy protect bare_label_shield {
  version = "0.1.0"
  risk_mandate = "risk_mandate.guard"
  scope {
    positions = [position.only_one]
    base_currency = asset.eth
    exit_sink_asset = asset.eth
    exit_recipient = "recipient.treasury"
  }
  triggers {
    pool_reserve_drain {
      max_reserve_drain_bps = bps(500)
    }
  }
  economics {}
  anti_griefing {}
  onnx_assist { mode = "shadow" }
  custody { tier = "tier1_makina_leaf" }
}
"#;
        assert_differential_parity("sample_policy", SAMPLE_POLICY_HCL);
        assert_differential_parity("multi_policy_and_aliases", multi);
        let crlf = SAMPLE_POLICY_HCL.replace('\n', "\r\n");
        assert_differential_parity("crlf_line_endings", &crlf);
    }

    #[test]
    fn differential_parity_mixed_strategy_heredocs_comments_escapes_and_utf8() {
        let mixed = r#"
top_scalar = 1 + 2 * (3 - 4) / 2 % 3 == 0 ? "ok" : "nope"
top_logic  = !false && (true || 1 <= 2 && 3 >= 2 && 1 != 2 && 1 < 2 && 2 > 1)
top_heredoc = <<EOF
plain heredoc line with { braces } and "quotes" and # not a comment
interpolation: ${format("%s-%d", "k", 42)}
escaped interp: $${not_interp} and %%{not_dir}
directive: %{if true}yes%{else}no%{endif}
non-ascii: café 日本語 🚀
EOF

schema { version = "2.0.0" }

policy "rebalance" "ignored_non_protect" {
  note = <<-INDENT
    indented heredoc with tabs and spaces
	%{for k, v in { a = 1, b: 2 }}
      ${~ k ~}=${v}
	%{endfor}
    INDENT
  nested_obj = {
    "quoted\"key\\n\t\u03b1\u00e9\U0001F680": [
      for idx, item in [1, 2, 3,] : item if idx != 0
    ],
    comp_obj = { for k, v in { x = 10, y = 20 } : k => v... if k != "z" },
    for = 42,
    (expr_key) = provider::math::sum([1, 2]...),
    splats = [a.*.b, a[*].c, a.0, a[0]["k"]],
    interp = "hello ${"world \"nested\""} $${lit} %%{lit}",
  }
}

# Unicode identifier in skipped block
café_block "αβγ" {
  β_val = "日本語 \"quoted\" \\path\\to\\file" /* inline comment */
}

policy "protect" "shield_\u03b2\u00e9_\"quoted\"_🚀" {
  version /* c1 */ = /* c2 */ "2.0.0" // trailing slash comment
  risk_mandate = risk_mandate.guard # trailing hash comment
  scope {
    positions       = [position.vault_a, position.vault_b,]
    base_currency   = asset.usdc
    exit_sink_asset = asset.usdc
    exit_recipient  = "holder"
  }
  triggers {
    pool_reserve_drain {
      max_reserve_drain_bps = bps(1000)
    }
  }
}
"#;
        assert_differential_parity("mixed_heredocs_comments_escapes_utf8", mixed);
    }

    #[test]
    fn differential_parity_duplicate_attrs_and_blocks() {
        // Duplicate blocks (multiple `policy "protect"`, duplicate nested `scope`/`triggers` sub-blocks)
        // are valid HCL2 and match `hcl-edit` last-wins / multi-policy semantics.
        let dup_blocks_hcl = r#"
policy "protect" "dup_policy" {
  version      = "2.1.0"
  risk_mandate = risk_mandate.guard

  scope {
    positions       = [position.first]
    base_currency   = asset.dai
    exit_sink_asset = asset.dai
  }
  scope {
    positions       = [position.second, position.third]
    base_currency   = asset.usdc
    exit_sink_asset = asset.usdc
  }

  triggers {
    pool_reserve_drain {
      max_reserve_drain_bps = bps(500)
    }
    pool_reserve_drain {
      max_reserve_drain_bps = bps(900)
    }
  }
}

policy "protect" "dup_policy" {
  version      = "3.0.0"
  risk_mandate = risk_mandate.guard
  scope {
    positions       = [position.fourth]
    base_currency   = asset.weth
    exit_sink_asset = asset.weth
  }
  triggers {
    pool_reserve_drain {
      max_reserve_drain_bps = bps(750)
    }
  }
}
"#;
        assert_differential_parity("duplicate_blocks_valid", dup_blocks_hcl);

        // Duplicate attributes anywhere (top-level, policy block, nested block, skipped block)
        // must fail with E9100 matching `hcl-edit`.
        let dup_attr_cases: &[(&str, String)] = &[
            (
                "dup_attr_top_level",
                format!("x = 1\nx = 2\n{SAMPLE_POLICY_HCL}"),
            ),
            (
                "dup_attr_policy_block",
                SAMPLE_POLICY_HCL.replace(
                    "version      = \"1.0.0\"",
                    "version = \"1.0.0\"\n  version = \"2.0.0\"",
                ),
            ),
            (
                "dup_attr_scope_block",
                SAMPLE_POLICY_HCL.replace(
                    "base_currency   = asset.usdc_base",
                    "base_currency = asset.dai\n    base_currency = asset.usdc_base",
                ),
            ),
            (
                "dup_attr_trigger_block",
                SAMPLE_POLICY_HCL.replace(
                    "max_reserve_drain_bps = bps(1500)",
                    "max_reserve_drain_bps = bps(500)\n      max_reserve_drain_bps = bps(1500)",
                ),
            ),
            (
                "dup_attr_skipped_block",
                format!("position \"p\" {{\n  k = 1\n  k = 2\n}}\n{SAMPLE_POLICY_HCL}"),
            ),
        ];
        for (name, src) in dup_attr_cases {
            assert_differential_parity(name, src);
            let err = parse_protect_policies_hcl(src)
                .expect_err(&format!("duplicate attr `{name}` must fail"));
            assert_eq!(err.diag_code(), DiagCode::E9100);
        }
    }

    fn assert_error_parity_cases(cases: &[(&str, String, DiagCode)]) {
        for (name, src, expected_code) in cases {
            assert_differential_parity(name, src);
            let err = parse_protect_policies_hcl(src)
                .expect_err(&format!("case `{name}` must fail with {expected_code:?}"));
            assert_eq!(
                err.diag_code(),
                *expected_code,
                "wrong diag code for `{name}`"
            );
        }
    }

    #[test]
    fn differential_parity_threshold_diagnostics() {
        let rep = |old: &str, new: &str| SAMPLE_POLICY_HCL.replace(old, new);
        let cases: Vec<(&str, String, DiagCode)> = vec![
            (
                "float_decimal_e9101",
                rep("bps(1500)", "15.5"),
                DiagCode::E9101,
            ),
            (
                "float_scientific_e9101",
                rep("bps(1500)", "1e3"),
                DiagCode::E9101,
            ),
            (
                "float_inside_bps_e9101",
                rep("bps(1500)", "bps(15.0)"),
                DiagCode::E9101,
            ),
            (
                "negative_unsigned_e9101",
                rep("twap_window_secs = 1800", "twap_window_secs = -60"),
                DiagCode::E9101,
            ),
            (
                "negative_buffer_ticks_e9101",
                rep("buffer_ticks = 60", "buffer_ticks = -10"),
                DiagCode::E9101,
            ),
            (
                "string_for_int_e9101",
                rep("twap_window_secs = 1800", "twap_window_secs = \"1800\""),
                DiagCode::E9101,
            ),
            (
                "bps_zero_args_e9101",
                rep("bps(1500)", "bps()"),
                DiagCode::E9101,
            ),
            (
                "bps_two_args_e9101",
                rep("bps(1500)", "bps(1500, 200)"),
                DiagCode::E9101,
            ),
            (
                "wrong_func_for_bps_e9101",
                rep("bps(1500)", "pct(15)"),
                DiagCode::E9101,
            ),
            (
                "namespaced_bps_e9101",
                rep("bps(1500)", "math::bps(1500)"),
                DiagCode::E9101,
            ),
            (
                "binary_expr_for_bps_e9101",
                rep("bps(1500)", "bps(1000) + 500"),
                DiagCode::E9101,
            ),
            (
                "u32_overflow_e9101",
                rep(
                    "tier0_safety_mult_bps       = 30000",
                    "tier0_safety_mult_bps = 4294967296",
                ),
                DiagCode::E9101,
            ),
            (
                "u64_max_u32_overflow_e9101",
                rep(
                    "tier0_safety_mult_bps       = 30000",
                    "tier0_safety_mult_bps = 18446744073709551615",
                ),
                DiagCode::E9101,
            ),
            (
                "over_u64_max_literal_e9100",
                rep(
                    "tier0_safety_mult_bps       = 30000",
                    "tier0_safety_mult_bps = 99999999999999999999999999999999999999999",
                ),
                DiagCode::E9100,
            ),
        ];
        assert_error_parity_cases(&cases);
    }

    #[test]
    fn differential_parity_recipient_diagnostics() {
        let rep = |old: &str, new: &str| SAMPLE_POLICY_HCL.replace(old, new);
        let cases: Vec<(&str, String, DiagCode)> = vec![
            (
                "zero_recipient_e9102",
                rep(
                    "exit_recipient  = \"holder\"",
                    "exit_recipient = \"0x0000000000000000000000000000000000000000\"",
                ),
                DiagCode::E9102,
            ),
            (
                "malformed_hex_recipient_e9102",
                rep(
                    "exit_recipient  = \"holder\"",
                    "exit_recipient = \"0xnotanaddress\"",
                ),
                DiagCode::E9102,
            ),
            (
                "blank_recipient_e9102",
                rep("exit_recipient  = \"holder\"", "exit_recipient = \"  \""),
                DiagCode::E9102,
            ),
        ];
        assert_error_parity_cases(&cases);
    }

    #[test]
    fn differential_parity_structural_and_mandate_diagnostics() {
        let cases: Vec<(&str, String, DiagCode)> = vec![
            (
                "no_protect_policy_e9100",
                "schema { version = \"2.0.0\" }\n".to_owned(),
                DiagCode::E9100,
            ),
            (
                "missing_second_label_e9100",
                "policy \"protect\" {}\n".to_owned(),
                DiagCode::E9100,
            ),
            (
                "extra_third_label_e9100",
                "policy \"protect\" \"a\" \"b\" {}\n".to_owned(),
                DiagCode::E9100,
            ),
            (
                "unknown_top_attr_e9100",
                SAMPLE_POLICY_HCL
                    .replace("version      = \"1.0.0\"", "version = \"1.0.0\"\nextra = 1"),
                DiagCode::E9100,
            ),
            (
                "unknown_nested_block_e9100",
                SAMPLE_POLICY_HCL.replace("custody {", "bogus {}\n  custody {"),
                DiagCode::E9100,
            ),
            (
                "template_string_version_e9100",
                SAMPLE_POLICY_HCL.replace("version      = \"1.0.0\"", "version = \"1.${var.x}.0\""),
                DiagCode::E9100,
            ),
            (
                "bool_as_risk_mandate_e9100",
                SAMPLE_POLICY_HCL
                    .replace("risk_mandate = risk_mandate.guard", "risk_mandate = true"),
                DiagCode::E9100,
            ),
            (
                "index_traversal_ref_e9100",
                SAMPLE_POLICY_HCL.replace(
                    "risk_mandate = risk_mandate.guard",
                    "risk_mandate = risk_mandate[0]",
                ),
                DiagCode::E9100,
            ),
            (
                "splat_traversal_ref_e9100",
                SAMPLE_POLICY_HCL.replace(
                    "risk_mandate = risk_mandate.guard",
                    "risk_mandate = risk_mandate.*",
                ),
                DiagCode::E9100,
            ),
            (
                "parenthesized_positions_array_e9100",
                SAMPLE_POLICY_HCL.replace(
                    "[position.aero_cl_usdc_weth, position.morpho_usdc]",
                    "([position.aero_cl_usdc_weth])",
                ),
                DiagCode::E9100,
            ),
            (
                "bad_custody_tier_e9100",
                SAMPLE_POLICY_HCL.replace("tier0_unsigned_webhook", "tier99_unknown"),
                DiagCode::E9100,
            ),
            (
                "tier2_module_missing_addr_e9100",
                SAMPLE_POLICY_HCL.replace("tier0_unsigned_webhook", "tier2_safe_module"),
                DiagCode::E9100,
            ),
        ];
        assert_error_parity_cases(&cases);
    }

    #[test]
    fn differential_parity_malformed_hcl_syntax_and_separators() {
        let malformed_cases: &[(&str, &str)] = &[
            (
                "missing_stmt_separator_attrs",
                "policy \"protect\" \"p\" {\n  version = \"1.0.0\" risk_mandate = risk_mandate.guard\n}\n",
            ),
            (
                "missing_stmt_separator_blocks",
                "policy \"protect\" \"a\" {} policy \"protect\" \"b\" {}\n",
            ),
            (
                "one_line_nested_block",
                "policy \"protect\" \"a\" { scope { base_currency = asset.x } }\n",
            ),
            ("unterminated_string", "a = \"unterminated\n"),
            ("newline_in_string", "a = \"line1\nline2\"\n"),
            ("invalid_escape", "a = \"\\q\"\n"),
            ("truncated_unicode_escape", "a = \"\\u12\"\n"),
            ("unpaired_surrogate", "a = \"\\uD800\"\n"),
            ("surrogate_pair_not_hcl2", "a = \"\\uD83D\\uDE80\"\n"),
            ("unterminated_heredoc", "a = <<EOF\nhello world\n"),
            ("unterminated_indented_heredoc", "a = <<-EOF\n  hello\n"),
            (
                "heredoc_trailing_tokens_on_marker",
                "a = <<EOF extra\nEOF\n",
            ),
            ("unterminated_heredoc_interp", "a = <<EOF\n${1 + \nEOF\n"),
            ("unterminated_block_comment", "/* never closed\n"),
            (
                "unclosed_brace",
                "policy \"protect\" \"a\" {\n  version = \"1.0.0\"\n",
            ),
            ("unclosed_bracket", "a = [1, 2\n"),
            ("unclosed_paren", "a = (1 + 2\n"),
            ("missing_comma_in_array", "a = [1 2]\n"),
            ("trailing_dot_number", "a = 15.\n"),
            ("missing_exponent_digits", "a = 1e\n"),
            ("stray_closing_brace", "}\n"),
            ("missing_equals", "version \"1.0.0\"\n"),
            (
                "syntax_error_after_valid_policy",
                &format!("{SAMPLE_POLICY_HCL}\nbroken = \"unterminated\n"),
            ),
        ];

        for &(name, src) in malformed_cases {
            assert_differential_parity(name, src);
            let err = parse_protect_policies_hcl(src)
                .expect_err(&format!("malformed case `{name}` must fail"));
            assert_eq!(
                err.diag_code(),
                DiagCode::E9100,
                "case `{name}` must be E9100"
            );
        }

        // Guard against stack overflow on pathological nesting depth.
        let deep = format!("a = {}{}{}\n", "(".repeat(200), "1", ")".repeat(200));
        let err = parse_protect_policies_hcl(&deep).expect_err("deep nesting must fail cleanly");
        assert_eq!(err.diag_code(), DiagCode::E9100);
    }

    #[test]
    fn differential_parity_hardening_edge_cases() {
        // 1. Escaped trailing backslash in string, stars inside `/* ... */`, heredoc ending at EOF,
        //    `u64::MAX` in `policy_fee_ceiling_base`, and >8 skipped attrs triggering AttrKeySet::Hashed.
        let wide_skipped_and_eof_heredoc = r#"
wide_block "lots_of_attrs" {
  k01 = "trailing_backslash\\"
  k02 = "stars" /* a * b ** c ***/
  k03 = 3
  k04 = 4
  k05 = 5
  k06 = 6
  k07 = 7
  k08 = 8
  k09 = 9
  k10 = 10
  k11 = 11
  newline_obj = {
    note = "first entry separated by newline"
    tags = ["clmm", "tier_0"]
    nested = {
      a = 1
      b = 2
    }
  }
}

policy /* c1 */ "protect" /* c2 */ "hardened_shield" /* c3 */ {
  version      = "1.0.0"
  risk_mandate = risk_mandate.guard
  scope {
    positions       = [position.a]
    base_currency   = asset.usdc
    exit_sink_asset = asset.usdc
  }
  triggers {
    pool_reserve_drain { max_reserve_drain_bps = bps(1000) }
  }
  economics {
    policy_fee_ceiling_base = 18446744073709551615
  }
}

tail_doc = <<-END
  heredoc ending directly at EOF without trailing newline
  END"#;
        assert_differential_parity("wide_skipped_and_eof_heredoc", wide_skipped_and_eof_heredoc);

        // 2. Duplicate attr after AttrKeySet::Hashed promotion (> 8 attributes).
        let dup_after_spill = format!(
            "wide_dup {{\n  a1=1\n  a2=2\n  a3=3\n  a4=4\n  a5=5\n  a6=6\n  a7=7\n  a8=8\n  a9=9\n  a2=99\n}}\n{SAMPLE_POLICY_HCL}"
        );
        assert_differential_parity("dup_after_attr_set_spill", &dup_after_spill);

        // 3. Exact u64::MAX + 1 integer boundary, multiline block comment separator, and `$${` in version.
        let boundary_cases: &[(&str, String)] = &[
            (
                "u64_max_plus_one",
                SAMPLE_POLICY_HCL.replace(
                    "tier0_safety_mult_bps       = 30000",
                    "tier0_safety_mult_bps = 18446744073709551616",
                ),
            ),
            (
                "multiline_block_comment_no_stmt_sep",
                format!("a = 1 /*\n*/ b = 2\n{SAMPLE_POLICY_HCL}"),
            ),
            (
                "escaped_interp_in_plain_version_attr",
                SAMPLE_POLICY_HCL.replace("version      = \"1.0.0\"", "version = \"$${1.0.0}\""),
            ),
        ];
        for (name, src) in boundary_cases {
            assert_differential_parity(name, src);
        }
    }

    #[test]
    fn differential_parity_comments_with_namespace_colons_and_unicode_continuations() {
        // P2 #1 regression: comments containing `::` after bare identifiers must never be
        // mistaken for namespaced function calls.
        let comment_colons = format!(
            r#"
ignored_block_comment = foo /* provider::fn */
ignored_slash_comment = bar // provider::fn
ignored_hash_comment  = baz # provider::fn
ignored_expr_comment  = alpha /* ns::call */ + beta // ns::other
ignored_call_comment  = fn_call /* a::b */ (1, 2)
skipped_block "with_comments" {{
  ref_a = some_ident /* provider::ns::fn */
  ref_b = other_ident // a::b
  ref_c = third_ident # c::d
  arr   = [item_a /* x::y */, item_b // z::w
  ]
}}
{SAMPLE_POLICY_HCL}
"#
        );
        assert_differential_parity("comments_with_namespace_colons", &comment_colons);

        // Actual missing `(` after real namespace operator must still fail with E9100.
        let real_missing_args = format!("bad_ns = provider::fn\n{SAMPLE_POLICY_HCL}");
        assert_differential_parity("real_namespace_missing_args", &real_missing_args);
        let err = parse_protect_policies_hcl(&real_missing_args)
            .expect_err("bare provider::fn must fail");
        assert_eq!(err.diag_code(), DiagCode::E9100);

        // P2 #2 regression: decomposed Unicode identifiers (combining marks Mn/Mc, connector
        // punctuation Pc, non-ASCII digits Nd) in both skipped blocks and protect references.
        let mn_acute = char::from_u32(0x0301).expect("combining acute accent");
        let mn_diaeresis = char::from_u32(0x0308).expect("combining diaeresis");
        let mc_visarga = char::from_u32(0x0903).expect("devanagari visarga");
        let pc_undertie = char::from_u32(0x203F).expect("undertie connector");
        let nd_zero = char::from_u32(0x0660).expect("arabic-indic digit zero");
        let cafe = format!("cafe{mn_acute}");
        let pool_id = format!("pool{pc_undertie}{nd_zero}");
        let unicode_ident_hcl = format!(
            r#"skipped_{cafe} "label" {{
  combining_mn{mn_acute}{mn_diaeresis} = 1
  combining_mc_{mc_visarga} = 2
  connector_pc{pc_undertie}end = 3
  digit_nd_{nd_zero} = 4
  for{mn_acute} = 5
}}
policy "protect" "{cafe}_shield" {{
  version      = "1.0.0"
  risk_mandate = risk_mandate.guard_{cafe}
  scope {{
    positions       = [position.vault_{cafe}, position.{pool_id}]
    base_currency   = asset.usdc_{cafe}
    exit_sink_asset = asset.usdc_{cafe}
    exit_recipient  = "holder"
  }}
  triggers {{
    pool_reserve_drain {{
      max_reserve_drain_bps = bps(1500)
    }}
  }}
}}
"#
        );
        assert_differential_parity("unicode_combining_and_connector_idents", &unicode_ident_hcl);
        let parsed = parse_protect_policies_hcl(&unicode_ident_hcl)
            .expect("decomposed Unicode identifiers must parse");
        let policy = parsed.first().expect("one policy");
        assert_eq!(
            policy.risk_mandate_ref,
            format!("risk_mandate.guard_{cafe}")
        );
        assert_eq!(
            policy.scope.positions,
            vec![
                format!("position.vault_{cafe}"),
                format!("position.{pool_id}"),
            ]
        );

        // Combining mark at identifier start is NOT valid XID_Start -> must fail E9100 matching hcl-edit.
        let invalid_start = format!("{mn_acute}bad = 1\n{SAMPLE_POLICY_HCL}");
        assert_differential_parity("combining_mark_at_ident_start", &invalid_start);
        assert_eq!(
            parse_protect_policies_hcl(&invalid_start)
                .expect_err("combining mark at ident start must fail")
                .diag_code(),
            DiagCode::E9100
        );
    }

    #[test]
    fn exhaustive_unicode_ident_predicates_match_hcl_edit() {
        // Exhaustively verify all 1,112,064 Unicode scalar values match `hcl_edit::Ident::try_new`.
        let mut buf = [0u8; 4];
        let mut cont_buf = [b'_', 0, 0, 0, 0];
        for ch in '\0'..=char::MAX {
            let start_str: &str = ch.encode_utf8(&mut buf);
            let expected_start = hcl_edit::Ident::try_new(start_str).is_ok();
            assert_eq!(
                is_unicode_ident_start(ch),
                expected_start,
                "is_unicode_ident_start mismatch for U+{:04X}",
                u32::from(ch)
            );
            if ch.is_ascii() {
                assert_eq!(
                    is_ascii_ident_start(u8::try_from(u32::from(ch)).expect("ascii byte")),
                    expected_start,
                    "is_ascii_ident_start mismatch for U+{:04X}",
                    u32::from(ch)
                );
            }

            let tail = cont_buf.get_mut(1..).expect("tail slice");
            let cont_len = ch.encode_utf8(tail).len().saturating_add(1);
            let cont_str = core::str::from_utf8(cont_buf.get(..cont_len).expect("cont slice"))
                .expect("valid utf8");
            let expected_continue = hcl_edit::Ident::try_new(cont_str).is_ok();
            assert_eq!(
                is_unicode_ident_continue(ch),
                expected_continue,
                "is_unicode_ident_continue mismatch for U+{:04X}",
                u32::from(ch)
            );
            if ch.is_ascii() {
                assert_eq!(
                    is_ascii_ident_continue(u8::try_from(u32::from(ch)).expect("ascii byte")),
                    expected_continue,
                    "is_ascii_ident_continue mismatch for U+{:04X}",
                    u32::from(ch)
                );
            }
        }

        // Spot-check tricky Unicode classes directly through `hcl_edit::parser::parse_body`.
        for (scalar, expect_start, expect_continue) in [
            (0x0301_u32, false, true),   // Mn combining acute accent
            (0x0903_u32, false, true),   // Mc Devanagari visarga
            (0x203F_u32, false, true),   // Pc undertie connector punctuation
            (0x0660_u32, false, true),   // Nd Arabic-Indic digit zero
            (0x03B1_u32, true, true),    // Ll Greek alpha
            (0x00A0_u32, false, false),  // Zs non-breaking space
            (0x2014_u32, false, false),  // Pd em-dash
            (0x1F680_u32, false, false), // So rocket emoji
        ] {
            let ch = char::from_u32(scalar).expect("valid Unicode scalar");
            let start_doc = format!("{ch}x = 1\n");
            assert_eq!(
                hcl_edit::parser::parse_body(&start_doc).is_ok(),
                expect_start,
                "parse_body start parity for U+{scalar:04X}"
            );
            assert_eq!(is_unicode_ident_start(ch), expect_start);

            let cont_doc = format!("x{ch} = 1\n");
            assert_eq!(
                hcl_edit::parser::parse_body(&cont_doc).is_ok(),
                expect_continue,
                "parse_body continue parity for U+{scalar:04X}"
            );
            assert_eq!(is_unicode_ident_continue(ch), expect_continue);
        }
    }
}
