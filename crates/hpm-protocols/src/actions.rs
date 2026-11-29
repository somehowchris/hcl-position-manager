//! Static enum-dispatch `ProtocolAdapter` position decomposition & discovery wiring (`SPEC-05 §3.2`):
//! - [`ProtocolAdapter::decompose_position`]: custody-root & `YieldComponentKind` separation
//!   (handling Aerodrome/Velodrome CL staked vs unstaked fee/AERO toggle, Pendle/Spectra maturity,
//!   Makina cooldown lockup, Beefy withdrawal fee, and Aave/Moonwell/Morpho health)
//! - [`ProtocolAdapter::discover_positions`]: generalized RPC-only [`DiscoveryProbeSpec`] wiring.
//!
//! Action templates and calldata wiring live declaratively in Terraform-style `.hcl` modules under
//! `protocols/` (loaded & compiled via [`crate::hcl_modules::ProtocolModuleRegistry`] dogfooding
//! `hpm-hcl`), rather than hardcoded per-protocol Rust action builders.

use alloy_primitives::{Address, U256};
use hpm_domain::{
    AssetId, Chain, Health, ProtocolId, ReceiptStandard, ValuationOutcome, YieldComponentKind,
};
use hpm_registry::ContractRegistry;
use smallvec::SmallVec;

use crate::catalog::ProtocolAdapter;
use crate::discovery::{DiscoveryProbeSpec, build_chain_discovery_spec};
use crate::error::ProtocolError;
use crate::lending::lt_adjusted_health;
use crate::vaults::{CooldownStatus, evaluate_beefy_v7_shares, lst_valuation_outcome};
use crate::yield_tokens::{MaturityPhase, maturity_phase};

/// Staking state of a CLMM / Solidly LP position (explicitly controls swap-fee vs AERO/VELO toggle).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed gauge staking state distinguishing swap fees vs ve(3,3) incentive emissions"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GaugeStakingStatus {
    /// Held directly by owner: earns pool swap fees, zero gauge emissions.
    Unstaked,
    /// Staked in an Aerodrome / Velodrome Gauge: swap fees go to voters, owner earns AERO/VELO.
    StakedInGauge,
}

/// Raw onchain position snapshot fed into [`ProtocolAdapter::decompose_position`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawPositionState {
    /// Chain where this position resides.
    pub chain: Chain,
    /// Custody-root asset identifier (unique claim preventing double-counting, Failure Case #9).
    pub custody_root: AssetId,
    /// Contributed principal in base-currency units.
    pub principal_base: U256,
    /// Current mark value of the position in base-currency units (gross of debt).
    pub gross_value_base: U256,
    /// Uncollected swap fees in base-currency units.
    pub uncollected_swap_fees_base: U256,
    /// Pending claimable incentive emissions in base-currency units (e.g., AERO, VELO, WELL, PENDLE).
    pub pending_incentives_base: U256,
    /// Borrowed debt liability in base-currency units (`0` for non-borrowing positions).
    pub debt_base: U256,
    /// Weighted liquidation threshold in basis points (`0..=10_000`; `0` if non-lending).
    pub liquidation_threshold_bps: u32,
    /// Protocol exit/withdrawal fee in basis points (`0..=10_000`, e.g., Beefy V7 `withdrawalFee`).
    pub exit_fee_bps: u32,
    /// Gauge staking toggle (critical for Aerodrome/Velodrome Slipstream).
    pub staking_status: GaugeStakingStatus,
    /// Optional maturity timestamp (`Pendle` / `Spectra`).
    pub maturity_timestamp: Option<u64>,
    /// Optional cooldown lockup status (`Makina` `SecurityModule` / `Ethena` sUSDe).
    pub cooldown_status: CooldownStatus,
}

/// Single yield or cost bucket emitted by [`ProtocolAdapter::decompose_position`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecomposedYieldSlice {
    /// Attribution category aligned 1:1 with `hpm_domain::YieldComponentKind`.
    pub kind: YieldComponentKind,
    /// Magnitude in base-currency smallest units.
    pub amount_base: U256,
}

/// Normalized position decomposition emitted to `hpm-accounting` (`SPEC-05 §3.2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PositionDecomposition {
    /// Protocol that produced this decomposition.
    pub protocol: ProtocolId,
    /// Unique custody-root claim preventing portfolio double-counting.
    pub custody_root: AssetId,
    /// Receipt standard of the held position.
    pub receipt_standard: ReceiptStandard,
    /// Explicit valuation outcome (`Valued` vs `Locked` during cooldown).
    pub valuation_outcome: ValuationOutcome,
    /// Optional maturity lifecycle phase for Pendle/Spectra.
    pub maturity_phase: Option<MaturityPhase>,
    /// Optional lending health ratio (`Health::NoDebt` or exact collateral/debt ratio).
    pub health: Option<Health>,
    /// Separated yield/fee/principal/liability attribution buckets.
    pub components: SmallVec<[DecomposedYieldSlice; 6]>,
}

impl ProtocolAdapter {
    /// Decomposes raw onchain position metrics into normalized `YieldComponentKind` buckets,
    /// custody-root identity, maturity phase, cooldown lock state, and lending [`Health`]
    /// (`SPEC-05 §3.2`).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::InvalidParameters`] or [`ProtocolError::Math`] on invalid fee or
    /// liquidation-threshold basis points.
    pub fn decompose_position(
        self,
        pos: &RawPositionState,
        now_timestamp: u64,
    ) -> Result<PositionDecomposition, ProtocolError> {
        let desc = self.descriptor();
        let mut components: SmallVec<[DecomposedYieldSlice; 6]> = SmallVec::new();

        components.push(DecomposedYieldSlice {
            kind: YieldComponentKind::Principal,
            amount_base: pos.principal_base,
        });

        let organic_gain = pos.gross_value_base.saturating_sub(pos.principal_base);
        if !organic_gain.is_zero() {
            components.push(DecomposedYieldSlice {
                kind: desc.yield_meta.primary_yield,
                amount_base: organic_gain,
            });
        }

        // Aerodrome & Velodrome Slipstream CL gauge toggle (SPEC-05 §4.2, §4.3):
        // - Staked in CLGauge: 100% swap fees go to veAERO/veVELO voters; LP earns emissions ONLY.
        // - Unstaked: LP earns swap fees ONLY; zero emissions.
        match (self, pos.staking_status) {
            (
                Self::AerodromeSlipstream | Self::VelodromeSlipstream,
                GaugeStakingStatus::StakedInGauge,
            ) => {
                if !pos.pending_incentives_base.is_zero() {
                    components.push(DecomposedYieldSlice {
                        kind: YieldComponentKind::IncentiveEmissions,
                        amount_base: pos.pending_incentives_base,
                    });
                }
            }
            (
                Self::AerodromeSlipstream | Self::VelodromeSlipstream,
                GaugeStakingStatus::Unstaked,
            ) => {
                if !pos.uncollected_swap_fees_base.is_zero() {
                    components.push(DecomposedYieldSlice {
                        kind: YieldComponentKind::SwapFees,
                        amount_base: pos.uncollected_swap_fees_base,
                    });
                }
            }
            _ => {
                if !pos.uncollected_swap_fees_base.is_zero() {
                    components.push(DecomposedYieldSlice {
                        kind: YieldComponentKind::SwapFees,
                        amount_base: pos.uncollected_swap_fees_base,
                    });
                }
                if !pos.pending_incentives_base.is_zero() {
                    components.push(DecomposedYieldSlice {
                        kind: YieldComponentKind::IncentiveEmissions,
                        amount_base: pos.pending_incentives_base,
                    });
                }
            }
        }

        // Deduct exit/withdrawal fees explicitly (e.g. Beefy V7 strategy withdrawalFee).
        if pos.exit_fee_bps > 0 {
            let eval = evaluate_beefy_v7_shares(
                pos.gross_value_base,
                crate::math::fixed::WAD,
                pos.exit_fee_bps,
            )?;
            if !eval.withdrawal_fee.is_zero() {
                components.push(DecomposedYieldSlice {
                    kind: YieldComponentKind::ProtocolFeesPaid,
                    amount_base: eval.withdrawal_fee,
                });
            }
        }

        // Lending health & borrow liability separation.
        let health = if !pos.debt_base.is_zero() || pos.liquidation_threshold_bps > 0 {
            if !pos.debt_base.is_zero() {
                components.push(DecomposedYieldSlice {
                    kind: YieldComponentKind::BorrowInterestPaid,
                    amount_base: pos.debt_base,
                });
            }
            Some(lt_adjusted_health(
                pos.gross_value_base,
                pos.debt_base,
                pos.liquidation_threshold_bps,
            )?)
        } else {
            None
        };

        let mat = pos
            .maturity_timestamp
            .map(|ts| maturity_phase(ts, now_timestamp));
        let valuation_outcome = lst_valuation_outcome(desc.id, pos.cooldown_status, now_timestamp);

        Ok(PositionDecomposition {
            protocol: desc.id,
            custody_root: pos.custody_root,
            receipt_standard: desc.custody.receipt_standard,
            valuation_outcome,
            maturity_phase: mat,
            health,
            components,
        })
    }

    /// Emits a generalized RPC-only [`DiscoveryProbeSpec`] scoped to this protocol on `chain` for
    /// ANY arbitrary `owner` (`SPEC-05 §3.2, §6`).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::UnsupportedChain`] if this protocol is not deployed on `chain`, or
    /// [`ProtocolError::InvalidParameters`] if `owner == Address::ZERO`.
    pub fn discover_positions(
        self,
        chain: Chain,
        owner: Address,
        registry: &ContractRegistry,
    ) -> Result<DiscoveryProbeSpec, ProtocolError> {
        let desc = self.descriptor();
        if !desc.chains.supports(chain) {
            return Err(ProtocolError::UnsupportedChain {
                protocol: desc.id,
                chain,
            });
        }
        build_chain_discovery_spec(registry, chain, owner, &[desc.id])
    }
}
