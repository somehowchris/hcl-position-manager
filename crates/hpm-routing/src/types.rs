//! Public routing request/response contracts, protocol bitmasks, telemetry, and external quote
//! comparison types (`SPEC-06 §6`).

use alloy_primitives::{Address, B256, U256, b256, keccak256};
use hpm_domain::{AssetId, BlockRef, CanonicalWriter, ChainId, DiagCode, PositionId, ProtocolId};
use hpm_kernel::CheckpointAttestation;
use hpm_pool_state::{PoolId, PoolKindTag, SubgraphFilterFlags};
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

use crate::error::RoutingError;

/// Canonical BLAKE3 domain separator committing a [`VerifiedExternalQuoteReceipt`].
pub const EXTERNAL_QUOTE_RECEIPT_DOMAIN: &str = "hpm.dev/v1/external-quote-revm-receipt";

/// `keccak256(&[])` — rejected as a degenerate empty calldata hash for external swap verification.
pub const EMPTY_CALLDATA_KECCAK256: B256 =
    b256!("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");

/// Computes the canonical `keccak256` digest binding an external swap quote's exact calldata bytes.
#[must_use]
pub fn compute_external_calldata_hash(calldata: &[u8]) -> B256 {
    keccak256(calldata)
}

/// Closed source router classification (`SPEC-06 §6`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed swap router provenance ontology per SPEC-06 §6"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwapRouter {
    /// Pure local deterministic convex CFMM multi-hop optimizer (`hpm-routing`).
    LocalConvex,
    /// Opt-in external 1inch Classic Swap v6 candidate (requires explicit opt-in + REVM verify).
    ExternalOneInchV6,
}

/// Explicit two-variant swap direction replacing raw `bool` parameters (`clippy.toml` law).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed binary swap direction ontology for 2-token AMMs"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwapDirection {
    /// Swapping token0 in for token1 out.
    ZeroForOne,
    /// Swapping token1 in for token0 out.
    OneForZero,
}

/// Bitmask over [`PoolKindTag`] for O(1) protocol inclusion/exclusion filtering.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProtocolMask(u16);

impl ProtocolMask {
    /// Empty mask (no protocols selected/excluded).
    pub const NONE: Self = Self(0);

    /// Mask containing every supported [`PoolKindTag`].
    pub const ALL: Self = Self((1u16 << PoolKindTag::COUNT).wrapping_sub(1));

    /// Constructs a mask from raw bits (masked to valid [`PoolKindTag`] bits).
    #[must_use]
    pub const fn from_bits(bits: u16) -> Self {
        Self(bits & Self::ALL.0)
    }

    /// Returns the raw bit representation.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Returns a new mask with `tag` added.
    #[must_use]
    pub const fn with(self, tag: PoolKindTag) -> Self {
        Self((self.0 | tag.mask_bit()) & Self::ALL.0)
    }

    /// Returns a new mask with `tag` removed.
    #[must_use]
    pub const fn without(self, tag: PoolKindTag) -> Self {
        Self(self.0 & !tag.mask_bit())
    }

    /// Returns `true` iff `tag` is present in this mask.
    #[must_use]
    pub const fn contains(self, tag: PoolKindTag) -> bool {
        (self.0 & tag.mask_bit()) != 0
    }

    /// Computes the complement mask of allowed protocols when `self` represents excluded protocols.
    #[must_use]
    pub const fn allowed_complement(self) -> u16 {
        Self::ALL.0 & !self.0
    }
}

/// Individual position swap demand entering Stage 0 `CoW` netting and multi-hop routing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenDemand {
    /// Optional logical position identifier for deterministic integer output attribution.
    pub position_id: Option<PositionId>,
    /// Input asset supplied by this demand (native token units).
    pub token_in: AssetId,
    /// Desired output asset (native token units).
    pub token_out: AssetId,
    /// Exact gross input quantity in smallest units of `token_in`.
    pub amount_in: U256,
    /// Per-position guaranteed minimum output in smallest units of `token_out` (`FC-06`).
    pub min_amount_out: U256,
    /// Non-zero 32-byte custody & entitlement domain commitment (required for Stage-0 `CoW` netting).
    pub custody_domain: [u8; 32],
    /// Verified reward-checkpoint attestation (`FC-06`); `Unpreserved` blocks `CoW` netting fail-closed.
    pub checkpoint: CheckpointAttestation,
}

impl TokenDemand {
    /// Convenience constructor for a single standalone swap demand without cross-position netting.
    #[must_use]
    pub const fn simple(
        token_in: AssetId,
        token_out: AssetId,
        amount_in: U256,
        min_amount_out: U256,
    ) -> Self {
        Self {
            position_id: None,
            token_in,
            token_out,
            amount_in,
            min_amount_out,
            custody_domain: [0u8; 32],
            checkpoint: CheckpointAttestation::NotSensitive,
        }
    }
}

/// Deterministic input specification for [`crate::ConvexRouter::route`] (`SPEC-06 §6`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteRequest {
    /// Target chain ID (must match `PoolSnapshot::header.chain_id`).
    pub chain_id: ChainId,
    /// Pinned snapshot block reference (`EIP-1898`).
    pub snapshot_block: BlockRef,
    /// One or more position swap demands (netted in Stage 0 before AMM routing).
    pub demands: SmallVec<[TokenDemand; 8]>,
    /// Base valuation currency for net-of-gas objective and gas-cost reporting.
    pub base_currency: AssetId,
    /// Maximum hops per path (`1..=4`, default `3`).
    pub max_hops: u8,
    /// Maximum active split paths (`1..=6`, default `4`).
    pub max_splits: u8,
    /// Maximum allowed slippage in basis points applied to `SwapLeg::min_amount_out`.
    pub max_slippage_bps: u16,
    /// L2 / L1 execution gas price in wei per gas unit.
    pub gas_price_wei: u128,
    /// Optional L1 data-availability base fee in wei (Base Fjord/Jovian L1 DA model).
    pub l1_base_fee_wei: Option<u128>,
    /// Protocol families excluded from subgraph selection.
    pub exclude_protocols: ProtocolMask,
    /// Anytime wall-clock solver budget in milliseconds (default `150`).
    pub solve_budget_ms: u64,
    /// Number of Top-$M$ exact-`U256` finalists returned for Stage-5 REVM ranking (default `3`).
    pub top_m_candidates: u8,
    /// Roaring bitmap filter policy applied in Stage 1 (default `DEFAULT_ROUTING`).
    pub filter_flags: SubgraphFilterFlags,
}

impl RouteRequest {
    /// Hard upper bound on hop depth (`SPEC-06 §5.1`).
    pub const HARD_MAX_HOPS: u8 = 4;

    /// Hard upper bound on split count (`SPEC-06 §6`).
    pub const HARD_MAX_SPLITS: u8 = 6;

    /// Default hop depth.
    pub const DEFAULT_MAX_HOPS: u8 = 3;

    /// Default active split limit.
    pub const DEFAULT_MAX_SPLITS: u8 = 4;

    /// Default solver budget in milliseconds.
    pub const DEFAULT_SOLVE_BUDGET_MS: u64 = 150;

    /// Default number of Top-$M$ finalists returned for local REVM verification.
    pub const DEFAULT_TOP_M: u8 = 3;

    /// Constructs a canonical single-demand [`RouteRequest`] with `SPEC-06` defaults.
    #[must_use]
    pub fn single_swap(
        snapshot_block: BlockRef,
        demand: TokenDemand,
        base_currency: AssetId,
        gas_price_wei: u128,
    ) -> Self {
        let mut demands = SmallVec::new();
        demands.push(demand);
        Self {
            chain_id: snapshot_block.chain.chain_id(),
            snapshot_block,
            demands,
            base_currency,
            max_hops: Self::DEFAULT_MAX_HOPS,
            max_splits: Self::DEFAULT_MAX_SPLITS,
            max_slippage_bps: 50,
            gas_price_wei,
            l1_base_fee_wei: None,
            exclude_protocols: ProtocolMask::NONE,
            solve_budget_ms: Self::DEFAULT_SOLVE_BUDGET_MS,
            top_m_candidates: Self::DEFAULT_TOP_M,
            filter_flags: SubgraphFilterFlags::DEFAULT_ROUTING,
        }
    }
}

/// Concrete exact-`U256` swap leg emitted exclusively by Stage-4 sequential replay (`SPEC-06 §6`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapLeg {
    /// Dense pool handle in the pinned `PoolSnapshot`.
    pub pool_id: PoolId,
    /// Onchain pool or singleton manager contract address.
    pub pool_address: Address,
    /// Owning `SoA` protocol partition.
    pub protocol_tag: PoolKindTag,
    /// Canonical Top-50 protocol identifier.
    pub protocol_id: ProtocolId,
    /// Input token asset (native token units).
    pub token_in: AssetId,
    /// Output token asset (native token units).
    pub token_out: AssetId,
    /// Exact input amount in smallest units of `token_in` (ZERO floats).
    pub amount_in: U256,
    /// Exact Stage-4 sequential-replay output in smallest units of `token_out` (ZERO floats).
    pub expected_amount_out: U256,
    /// Slippage-protected minimum output (`expected_amount_out * (10_000 - bps) / 10_000`).
    pub min_amount_out: U256,
    /// Discontinuous fixed + per-tick gas units attributed to this leg.
    pub estimated_gas: u64,
    /// Number of initialized CLMM ticks crossed during exact replay (`0` for non-CLMM pools).
    pub crossed_ticks: u16,
    /// Split path index (`0..max_splits`) to which this sequential leg belongs.
    pub split_index: u8,
}

/// Record of an internal zero-AMM-fee `CoW` match performed in Stage 0 (`FC-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CowNettingRecord {
    /// Index of the first matched demand in `RouteRequest::demands`.
    pub demand_a_index: usize,
    /// Index of the opposing matched demand in `RouteRequest::demands`.
    pub demand_b_index: usize,
    /// Token supplied by demand A and received internally by demand B.
    pub token_a: AssetId,
    /// Exact units of `token_a` transferred internally at zero AMM fee.
    pub amount_a_netted: U256,
    /// Token supplied by demand B and received internally by demand A.
    pub token_b: AssetId,
    /// Exact units of `token_b` transferred internally at zero AMM fee.
    pub amount_b_netted: U256,
    /// Authenticated custody & entitlement domain shared by both demands.
    pub custody_domain: [u8; 32],
}

/// Exact integer attribution of combined `CoW` + external AMM proceeds back to each input demand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PositionAllocation {
    /// Index of the demand inside `RouteRequest::demands`.
    pub demand_index: usize,
    /// Optional logical position ID copied from the demand.
    pub position_id: Option<PositionId>,
    /// Input asset supplied by this demand.
    pub token_in: AssetId,
    /// Output asset received by this demand.
    pub token_out: AssetId,
    /// Total gross input committed (`cow_netted_in + external_routed_in`).
    pub total_amount_in: U256,
    /// Portion of `total_amount_in` satisfied internally via Stage-0 `CoW` netting.
    pub cow_netted_in: U256,
    /// Portion of `total_amount_in` routed through external AMMs.
    pub external_routed_in: U256,
    /// Exact integer output attributed to this demand (verified `>= enforceable_min_amount_out`).
    pub allocated_amount_out: U256,
    /// Post-slippage enforceable output floor (`cow_received_out + external_leg_min_share`,
    /// strictly verified `>= min_amount_out`).
    pub enforceable_min_amount_out: U256,
    /// Demand's individual guaranteed minimum output.
    pub min_amount_out: U256,
}

/// Identifies which Stage-2 mathematical engine produced the winning continuous split allocation.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Stage-2 solver backend taxonomy"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConvexBackendUsed {
    /// All demands settled 100% internally via Stage-0 `CoW` netting (zero AMM legs).
    CowOnlyZeroExternal,
    /// Single incumbent path won after discontinuous fixed-gas pruning.
    SinglePathIncumbent,
    /// Fast bracketed KKT marginal-price equalization over disjoint concave paths.
    BracketedKkt,
    /// Clean-room Projected Frank-Wolfe / Dual-Decomposition warm-start.
    DualDecompositionFrankWolfe,
    /// Pure-Rust `clarabel` CSC conic interior-point solver (`SOCP` / `PowerCone` / hypograph).
    ClarabelConic,
}

/// Deterministic solver performance and pruning diagnostics attached to every [`RoutePlan`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolverTelemetry {
    /// Pools examined during Stage-1 CSR / Roaring pruning.
    pub candidate_pools_scanned: u32,
    /// Candidate pools retained (`<= 32`) after Stage-1 pruning.
    pub candidate_pools_selected: u32,
    /// Candidate simple paths enumerated (`<= 24`) in Stage 1.
    pub candidate_paths_enumerated: u32,
    /// `clarabel` interior-point iterations executed in Stage 2.
    pub conic_iterations: u32,
    /// Clean-room Dual-Decomposition / Frank-Wolfe iterations executed in Stage 2.
    pub dual_decomp_iterations: u32,
    /// Distinct discrete active sets evaluated in Stage 3.
    pub active_set_evaluations: u32,
    /// Unprofitable dust splits eliminated by discontinuous fixed-gas pruning in Stage 3.
    pub pruned_dust_splits: u32,
    /// Opposing position pairs matched internally in Stage 0 `CoW` netting.
    pub cow_netted_pairs: u32,
    /// Stage 1 subgraph pruning elapsed microseconds.
    pub stage1_prune_us: u64,
    /// Stage 2 continuous convex solve elapsed microseconds.
    pub stage2_convex_us: u64,
    /// Stage 3 discontinuous fixed-gas active-set pruning elapsed microseconds.
    pub stage3_gas_prune_us: u64,
    /// Stage 4 exact `U256` sequential replay elapsed microseconds.
    pub stage4_replay_us: u64,
    /// End-to-end warm in-memory solve elapsed microseconds.
    pub total_solve_us: u64,
    /// Which Stage-2 backend produced the winning active split.
    pub solver_backend: Option<ConvexBackendUsed>,
}

/// Complete exact-`U256` executable routing plan (`SPEC-06 §6`, zero floats).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutePlan {
    /// Local convex optimizer or opt-in external quote source.
    pub source: SwapRouter,
    /// Pinned snapshot block hash (`EIP-1898`).
    pub snapshot_block_hash: B256,
    /// Ordered concrete swap legs in exact sequential execution order.
    pub legs: Vec<SwapLeg>,
    /// Stage-0 internal `CoW` netting records (verified via `hpm-kernel`).
    pub cow_netting: Vec<CowNettingRecord>,
    /// Exact per-position integer output attributions.
    pub position_allocations: Vec<PositionAllocation>,
    /// Aggregate net external input spent per token (in native token units).
    pub net_in_by_token: SmallVec<[(AssetId, U256); 4]>,
    /// Aggregate net external output received per token (in native token units).
    pub net_out_by_token: SmallVec<[(AssetId, U256); 4]>,
    /// Total discontinuous execution gas units (`base + sum(pool_gas + tick_gas)`).
    pub expected_gas_units: u64,
    /// Total gas + L1 DA cost expressed in `RouteRequest::base_currency` smallest units.
    pub gas_cost_base: U256,
    /// Total gas + L1 DA cost expressed in primary output token smallest units.
    pub gas_cost_out_token: U256,
    /// Net-of-gas primary output (`gross_out.saturating_sub(gas_cost_out_token)`).
    pub net_output_after_gas: U256,
    /// Realized price impact versus best single-pool spot rate in basis points.
    pub price_impact_bps: u32,
    /// Per-stage solver telemetry.
    pub telemetry: SolverTelemetry,
}

/// Mandatory local REVM verification status for Stage-5 finalist ranking (`SPEC-06 §5.5`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Stage-5 REVM verification lifecycle state"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RevmVerificationState {
    /// Candidate produced by exact offline Stage-4 replay; awaiting local REVM simulation.
    PendingSimulation,
    /// Locally simulated against the exact pinned snapshot block in REVM 42 and passed all guards.
    Verified {
        /// Recipient net token output observed in REVM state diff.
        observed_net_out: U256,
        /// Actual EVM gas consumed in REVM execution.
        observed_gas_used: u64,
        /// Observed net value in `base_currency` after L2 gas, L1 DA, and operator fees.
        observed_net_value_base: U256,
    },
    /// Rejected during local REVM simulation (revert, drain guard `E5010`, or state mismatch).
    Rejected {
        /// Diagnostic code explaining rejection.
        diag_code: DiagCode,
    },
}

/// Ranked finalist candidate emitted by Stage 5 for local REVM verification (`SPEC-06 §5.5`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteCandidate {
    /// 1-based rank (`1` = best offline net-of-gas candidate).
    pub rank: u8,
    /// Concrete exact-`U256` route plan.
    pub plan: RoutePlan,
    /// Mandatory local REVM verification gate state.
    pub revm_verified: RevmVerificationState,
}

/// Full Stage-5 result containing the winning [`RoutePlan`] and Top-$M$ [`RouteCandidate`] finalists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutingResult {
    /// Top-ranked offline exact-`U256` route plan.
    pub best: RoutePlan,
    /// Top-$M$ distinct finalists sorted deterministically for local REVM re-ranking.
    pub finalists: SmallVec<[RouteCandidate; 4]>,
}

/// Explicit opt-in switch governing external quote comparison (`E4021` when disabled).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed external quote opt-in policy preventing raw bool params"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExternalQuoteOptIn {
    /// Default fail-closed: external quote comparison rejected with `E4021`.
    Disabled,
    /// Explicitly enabled by operator via `--allow-external-quote 1inch`.
    AllowedOneInchV6,
}

/// Pure offline data record describing an externally fetched quote (e.g. 1inch v6) supplied by
/// `hpm-runtime` / CLI for apples-to-apples Stage-5 comparison (ZERO HTTP inside `hpm-routing`).
///
/// Carries ONLY the external transaction identity (`target`, `calldata_hash`, `snapshot_block_hash`)
/// and informational provider telemetry (`quoted_gross_out`, `quoted_gas_units`, `quote_latency_us`,
/// `block_delta`). Stage-5 winner selection NEVER trusts provider-quoted outputs or gas costs; it
/// strictly requires a bound [`VerifiedExternalQuoteReceipt`] produced by local REVM 42 execution
/// over `(target, calldata)` on `snapshot_block_hash`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalQuoteSubmission {
    /// External provider provenance (must be [`SwapRouter::ExternalOneInchV6`]).
    pub source: SwapRouter,
    /// Pinned snapshot block hash on which both quotes are evaluated (must be non-zero).
    pub snapshot_block_hash: B256,
    /// Input asset.
    pub token_in: AssetId,
    /// Output asset.
    pub token_out: AssetId,
    /// Input quantity in smallest units of `token_in`.
    pub amount_in: U256,
    /// External swap router target contract proposed by the provider (must be non-zero).
    pub target: Address,
    /// `keccak256` digest of the exact external swap calldata proposed by the provider
    /// (must be non-zero and not `keccak256(&[])`).
    pub calldata_hash: B256,
    /// Provider-reported gross output in smallest units of `token_out` (informational only;
    /// NEVER used for Stage-5 winner selection).
    pub quoted_gross_out: U256,
    /// Provider-estimated gas units (informational only; NEVER used for Stage-5 winner selection).
    pub quoted_gas_units: u64,
    /// Wall-clock external quote HTTP latency in microseconds.
    pub quote_latency_us: u64,
    /// Block age (`quote_block - snapshot_block` saturation) recording quote staleness.
    pub block_delta: u32,
}

/// Cryptographically bound local REVM 42 verification receipt for an external swap quote
/// (`SPEC-06 §5.5 & §7`).
///
/// Produced exclusively after simulating the external quote's concrete `(target, calldata)`
/// against the pinned `snapshot_block_hash` in local REVM 42 (`hpm-sim` via `hpm-runtime`).
/// Binds non-zero `(target, calldata_hash, snapshot_block_hash, simulation_outcome_digest)` to the
/// REVM-observed `(revm_amount_out, revm_gas_used, revm_gas_cost_out_token)` so unverified,
/// mismatched, or inflated caller quotes can NEVER win Stage 5.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedExternalQuoteReceipt {
    /// External router target contract actually executed in local REVM 42 (must be non-zero).
    pub target: Address,
    /// `keccak256` digest of the exact calldata executed in local REVM 42
    /// (must be non-zero and not `keccak256(&[])`).
    pub calldata_hash: B256,
    /// Pinned snapshot block hash against which local REVM 42 ran (must be non-zero).
    pub snapshot_block_hash: B256,
    /// Local REVM 42 simulation outcome digest (`SimulationCertificate::simulation_outcome_digest`,
    /// must be non-zero).
    pub simulation_outcome_digest: B256,
    /// Actual recipient net `token_out` received in local REVM 42 state diff.
    pub revm_amount_out: U256,
    /// Actual EVM gas units consumed in local REVM 42 execution (must be `> 0`).
    pub revm_gas_used: u64,
    /// Actual execution + L1 DA + operator fee cost expressed in `token_out` smallest units
    /// computed from local REVM 42 fees on the pinned snapshot.
    pub revm_gas_cost_out_token: U256,
    /// Observed net value in `base_currency` after REVM-observed fees.
    pub revm_net_value_base: U256,
}

impl VerifiedExternalQuoteReceipt {
    /// Validates all non-zero binding invariants on this local REVM receipt fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`RoutingError::ExternalQuoteUnverified`] (`E7004`) if any binding identity is zero,
    /// `calldata_hash` is empty calldata `keccak256(&[])`, or `revm_gas_used == 0`.
    pub fn validate(&self) -> Result<(), RoutingError> {
        if self.target.is_zero() {
            return Err(RoutingError::ExternalQuoteUnverified(
                "external quote REVM receipt target must be non-zero",
            ));
        }
        if self.calldata_hash.is_zero() || self.calldata_hash == EMPTY_CALLDATA_KECCAK256 {
            return Err(RoutingError::ExternalQuoteUnverified(
                "external quote REVM receipt calldata_hash must bind non-empty calldata",
            ));
        }
        if self.snapshot_block_hash.is_zero() {
            return Err(RoutingError::ExternalQuoteUnverified(
                "external quote REVM receipt snapshot_block_hash must be non-zero",
            ));
        }
        if self.simulation_outcome_digest.is_zero() {
            return Err(RoutingError::ExternalQuoteUnverified(
                "external quote REVM receipt simulation_outcome_digest must be non-zero",
            ));
        }
        if self.revm_gas_used == 0 {
            return Err(RoutingError::ExternalQuoteUnverified(
                "external quote REVM receipt revm_gas_used must be > 0",
            ));
        }
        Ok(())
    }

    /// Computes the canonical domain-separated BLAKE3 digest committing all fields of this receipt.
    #[must_use]
    pub fn receipt_digest(&self) -> B256 {
        let mut w = CanonicalWriter::new(EXTERNAL_QUOTE_RECEIPT_DOMAIN);
        w.write_address(self.target)
            .write_b256(self.calldata_hash)
            .write_b256(self.snapshot_block_hash)
            .write_b256(self.simulation_outcome_digest)
            .write_u256(self.revm_amount_out)
            .write_u64(self.revm_gas_used)
            .write_u256(self.revm_gas_cost_out_token)
            .write_u256(self.revm_net_value_base);
        w.finalize()
    }

    /// Projects this bound REVM receipt into its corresponding [`RevmVerificationState::Verified`].
    #[must_use]
    pub const fn to_revm_verification_state(&self) -> RevmVerificationState {
        RevmVerificationState::Verified {
            observed_net_out: self.revm_amount_out,
            observed_gas_used: self.revm_gas_used,
            observed_net_value_base: self.revm_net_value_base,
        }
    }
}

/// Pure offline comparison record contrasting `hpm-routing` vs an opt-in 1inch v6 candidate
/// (`SPEC-06 §5.5 & §7`, ZERO HTTP calls inside `hpm-routing`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalQuoteComparison {
    /// External source compared against `SwapRouter::LocalConvex`.
    pub external_source: SwapRouter,
    /// Winning router selected strictly by REVM-verified net-of-gas output.
    pub selected_winner: SwapRouter,
    /// Pinned snapshot block hash.
    pub snapshot_block_hash: B256,
    /// Input asset.
    pub token_in: AssetId,
    /// Output asset.
    pub token_out: AssetId,
    /// Input quantity.
    pub amount_in: U256,
    /// Local convex gross output.
    pub local_gross_out: U256,
    /// Local convex gas units.
    pub local_gas_units: u64,
    /// Local convex net-of-gas output.
    pub local_net_out: U256,
    /// Local convex pure solver latency in microseconds.
    pub local_solve_us: u64,
    /// External REVM-observed gross output (NEVER unverified provider quote!).
    pub external_gross_out: U256,
    /// External REVM-observed gas units.
    pub external_gas_units: u64,
    /// External REVM-observed net-of-gas output (`revm_amount_out - revm_gas_cost_out_token`).
    pub external_net_out: U256,
    /// External HTTP quote latency in microseconds.
    pub external_quote_latency_us: u64,
    /// Block delta between snapshot and external quote.
    pub external_block_delta: u32,
    /// Signed basis-point advantage `(local_net_out - external_net_out) * 10_000 / external_net_out`.
    /// Positive means `LocalConvex` beat the external aggregator net of gas!
    pub net_bps_delta: i64,
    /// Bound local REVM 42 execution receipt authenticating the external candidate.
    pub external_receipt: VerifiedExternalQuoteReceipt,
    /// Mandatory REVM verification confirmation derived from `external_receipt`.
    pub revm_verified: RevmVerificationState,
}

/// Maps a [`PoolKindTag`] to its representative canonical [`ProtocolId`].
#[must_use]
pub const fn default_protocol_id(tag: PoolKindTag) -> ProtocolId {
    match tag {
        PoolKindTag::UniV2 => ProtocolId::UniswapV2,
        PoolKindTag::AeroV2 => ProtocolId::AerodromeV2,
        PoolKindTag::UniV3 => ProtocolId::UniswapV3,
        PoolKindTag::AeroCl => ProtocolId::AerodromeSlipstream,
        PoolKindTag::UniV4 => ProtocolId::UniswapV4,
        PoolKindTag::CurveNg => ProtocolId::CurveStableSwapNg,
        PoolKindTag::Balancer => ProtocolId::BalancerV3,
        PoolKindTag::Pendle => ProtocolId::PendleV4,
        PoolKindTag::Erc4626 => ProtocolId::MetaMorpho,
    }
}
