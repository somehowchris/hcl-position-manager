//! Public routing request/response contracts, protocol bitmasks, telemetry, and external quote
//! comparison types (`SPEC-06 §6`).

use alloy_primitives::{Address, B256, U256, b256, keccak256};
use hpm_domain::{
    AssetId, AssetKind, BlockRef, CanonicalWriter, ChainId, DiagCode, PositionId, ProtocolId,
    SimulationCertificate, SimulationReport, TokenDeltaDto,
};
use hpm_kernel::CheckpointAttestation;
use hpm_pool_state::{PoolId, PoolKindTag, PoolSnapshot, SubgraphFilterFlags};
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

use crate::cow::resolve_asset_token_id;
use crate::error::RoutingError;
use crate::gas::convert_wei_fee_to_token_units_ceil;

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

/// Single-call local REVM 42 execution attribution consumed by
/// [`VerifiedExternalQuoteReceipt::from_verified_simulation`] (`SPEC-06 §5.5 & §7`).
///
/// Supplied exclusively by the trusted `hpm-runtime` / `hpm-sim` simulation path after executing
/// a single external swap transaction `(quoted_target, quoted_calldata)` against the pinned
/// [`PoolSnapshot`]. All gas units, native fees, output-denominated fee conversions, and
/// certificate digests are verified and extracted directly from `report` + `snapshot`.
#[derive(Clone, Copy, Debug)]
pub struct ExternalQuoteSimulationEvidence<'a> {
    /// Pinned [`PoolSnapshot`] whose block pin and token pricing govern fee conversion.
    pub snapshot: &'a PoolSnapshot,
    /// Authenticated local REVM 42 [`SimulationReport`] for the single-call external swap.
    pub report: &'a SimulationReport,
    /// Expected `ExecutionId` of the single-call lowered bundle simulated in local REVM 42.
    pub expected_execution_id: B256,
    /// External swap router target contract executed in the single REVM call.
    pub quoted_target: Address,
    /// Raw calldata bytes executed against `quoted_target` in local REVM 42 (`len >= 4`).
    pub quoted_calldata: &'a [u8],
    /// Transaction sender (`from`) whose `input_token` balance was debited by the call.
    pub sender: Address,
    /// Output recipient whose `output_token` balance was credited by the call.
    pub recipient: Address,
    /// Input asset debited from `sender`.
    pub input_token: AssetId,
    /// Output asset credited to `recipient`.
    pub output_token: AssetId,
    /// Single-call input debit attributed to `(sender, input_token)` by the call tracer
    /// (cross-checked against `report.token_deltas`).
    pub call_attributed_input_debited: U256,
    /// Single-call output credit attributed to `(recipient, output_token)` by the call tracer
    /// (cross-checked against `report.token_deltas` to block multi-call output inflation).
    pub call_attributed_output_credited: U256,
}

/// Sealed, cryptographically bound local REVM 42 receipt for a single-call external swap quote.
///
/// All fields are private so callers cannot construct or mutate receipt fields directly;
/// instances can ONLY be minted via [`Self::from_verified_simulation`], which authenticates the
/// [`SimulationCertificate`], reconciles single-call balance attribution against
/// [`SimulationReport::token_deltas`], derives `fee_in_output_units` from the pinned
/// [`PoolSnapshot`], and seals a canonical BLAKE3 `receipt_digest`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedExternalQuoteReceipt {
    snapshot_block_hash: B256,
    quoted_target: Address,
    quoted_calldata_hash: B256,
    sender: Address,
    recipient: Address,
    input_token: AssetId,
    input_amount_debited: U256,
    output_token: AssetId,
    output_amount_credited: U256,
    revm_gas_used: u64,
    revm_total_native_fee_wei: U256,
    fee_in_output_units: U256,
    revm_net_value_base: U256,
    simulation_execution_id: B256,
    simulation_outcome_digest: B256,
    simulation_certificate_digest: B256,
    receipt_digest: B256,
}

impl VerifiedExternalQuoteReceipt {
    /// Mints a sealed [`VerifiedExternalQuoteReceipt`] strictly from authenticated local REVM 42
    /// simulation evidence (`SPEC-06 §5.5 & §7`).
    ///
    /// # Errors
    ///
    /// Returns [`RoutingError::ExternalQuoteUnverified`] (`E7004`) if `report` failed or carries
    /// blocking alerts, `report.certificate` fails `FC-01` authenticated digest recomputation,
    /// snapshot pins diverge, single-call input/output deltas disagree with `report.token_deltas`,
    /// or any identity field is zero/empty; returns [`RoutingError::InvalidSnapshot`] or
    /// [`RoutingError::MathOverflow`] if fee conversion fails closed.
    pub fn from_verified_simulation(
        evidence: ExternalQuoteSimulationEvidence<'_>,
    ) -> Result<Self, RoutingError> {
        let cert = validate_report_and_certificate(
            evidence.snapshot,
            evidence.report,
            evidence.expected_execution_id,
        )?;
        let quoted_calldata_hash = validate_single_call_identity(&evidence, cert)?;

        let revm_gas_used = evidence.report.gas_breakdown.tx_gas_used;
        if revm_gas_used == 0 {
            return Err(RoutingError::ExternalQuoteUnverified(
                "external quote REVM gas_breakdown.tx_gas_used must be > 0",
            ));
        }
        let revm_total_native_fee_wei =
            U256::from_str_radix(&evidence.report.gas_breakdown.total_native_fee_wei, 10).map_err(
                |_| {
                    RoutingError::ExternalQuoteUnverified(
                        "malformed total_native_fee_wei in REVM gas_breakdown",
                    )
                },
            )?;
        let out_token_id = resolve_asset_token_id(evidence.snapshot, evidence.output_token)?;
        let fee_in_output_units = convert_wei_fee_to_token_units_ceil(
            evidence.snapshot,
            revm_total_native_fee_wei,
            out_token_id,
        )?;

        let report_input_debited = extract_report_input_debit(
            evidence.report,
            evidence.sender,
            evidence.input_token,
            revm_total_native_fee_wei,
        )?;
        if report_input_debited != evidence.call_attributed_input_debited {
            return Err(RoutingError::ExternalQuoteUnverified(
                "single-call attributed input debit does not match REVM SimulationReport token_deltas",
            ));
        }

        let report_output_credited = extract_report_output_credit(
            evidence.report,
            evidence.sender,
            evidence.recipient,
            evidence.output_token,
            revm_total_native_fee_wei,
        )?;
        if report_output_credited != evidence.call_attributed_output_credited {
            return Err(RoutingError::ExternalQuoteUnverified(
                "single-call attributed output credit does not match REVM SimulationReport token_deltas",
            ));
        }

        let revm_net_value_base = extract_dual_valuation_base(evidence.report);
        let snapshot_block_hash = evidence.snapshot.header.block_hash.to_b256();

        let mut receipt = Self {
            snapshot_block_hash,
            quoted_target: evidence.quoted_target,
            quoted_calldata_hash,
            sender: evidence.sender,
            recipient: evidence.recipient,
            input_token: evidence.input_token,
            input_amount_debited: report_input_debited,
            output_token: evidence.output_token,
            output_amount_credited: report_output_credited,
            revm_gas_used,
            revm_total_native_fee_wei,
            fee_in_output_units,
            revm_net_value_base,
            simulation_execution_id: cert.execution_id,
            simulation_outcome_digest: cert.simulation_outcome_digest,
            simulation_certificate_digest: cert.approval_digest,
            receipt_digest: B256::ZERO,
        };
        receipt.receipt_digest = receipt.compute_receipt_digest();
        receipt.verify_integrity()?;
        Ok(receipt)
    }

    /// Pinned snapshot block hash verified against both `PoolSnapshot` and `SimulationCertificate`.
    #[must_use]
    pub const fn snapshot_block_hash(&self) -> B256 {
        self.snapshot_block_hash
    }

    /// External router target contract actually executed in local REVM 42.
    #[must_use]
    pub const fn quoted_target(&self) -> Address {
        self.quoted_target
    }

    /// `keccak256` digest of the exact calldata executed against `quoted_target`.
    #[must_use]
    pub const fn quoted_calldata_hash(&self) -> B256 {
        self.quoted_calldata_hash
    }

    /// Transaction sender (`from`) whose `input_token` balance was debited.
    #[must_use]
    pub const fn sender(&self) -> Address {
        self.sender
    }

    /// Output recipient whose `output_token` balance was credited.
    #[must_use]
    pub const fn recipient(&self) -> Address {
        self.recipient
    }

    /// Input asset debited from `sender`.
    #[must_use]
    pub const fn input_token(&self) -> AssetId {
        self.input_token
    }

    /// Verified input amount debited from `sender` by the single quote call.
    #[must_use]
    pub const fn input_amount_debited(&self) -> U256 {
        self.input_amount_debited
    }

    /// Output asset credited to `recipient`.
    #[must_use]
    pub const fn output_token(&self) -> AssetId {
        self.output_token
    }

    /// Verified output amount credited to `recipient` by the single quote call.
    #[must_use]
    pub const fn output_amount_credited(&self) -> U256 {
        self.output_amount_credited
    }

    /// Actual EVM gas units consumed in local REVM 42 execution.
    #[must_use]
    pub const fn revm_gas_used(&self) -> u64 {
        self.revm_gas_used
    }

    /// Actual total native fee (`L2 exec + L1 DA + operator fee`) in wei reported by REVM.
    #[must_use]
    pub const fn revm_total_native_fee_wei(&self) -> U256 {
        self.revm_total_native_fee_wei
    }

    /// Total native fee converted into smallest units of `output_token` (ceiling) via pinned snapshot.
    #[must_use]
    pub const fn fee_in_output_units(&self) -> U256 {
        self.fee_in_output_units
    }

    /// Observed net value in `base_currency` extracted from `SimulationReport::dual_valuation`.
    #[must_use]
    pub const fn revm_net_value_base(&self) -> U256 {
        self.revm_net_value_base
    }

    /// Exact lowered `ExecutionId` authenticated by `SimulationCertificate`.
    #[must_use]
    pub const fn simulation_execution_id(&self) -> B256 {
        self.simulation_execution_id
    }

    /// Domain-separated REVM simulation outcome digest from `SimulationCertificate`.
    #[must_use]
    pub const fn simulation_outcome_digest(&self) -> B256 {
        self.simulation_outcome_digest
    }

    /// Authenticated BLAKE3 `SimulationCertificate::approval_digest`.
    #[must_use]
    pub const fn simulation_certificate_digest(&self) -> B256 {
        self.simulation_certificate_digest
    }

    /// Sealed canonical BLAKE3 digest committing all fields of this receipt.
    #[must_use]
    pub const fn receipt_digest(&self) -> B256 {
        self.receipt_digest
    }

    /// Re-verifies all non-zero invariants and the sealed BLAKE3 `receipt_digest` fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`RoutingError::ExternalQuoteUnverified`] (`E7004`) if any binding identity is zero,
    /// `quoted_calldata_hash` is empty calldata `keccak256(&[])`, `revm_gas_used == 0`,
    /// `input_amount_debited == 0`, `output_amount_credited == 0`, or `receipt_digest` mismatches.
    pub fn verify_integrity(&self) -> Result<(), RoutingError> {
        if self.snapshot_block_hash.is_zero()
            || self.quoted_target.is_zero()
            || self.quoted_calldata_hash.is_zero()
            || self.quoted_calldata_hash == EMPTY_CALLDATA_KECCAK256
            || self.sender.is_zero()
            || self.recipient.is_zero()
            || self.input_token == self.output_token
            || self.input_amount_debited.is_zero()
            || self.output_amount_credited.is_zero()
            || self.revm_gas_used == 0
            || self.simulation_execution_id.is_zero()
            || self.simulation_outcome_digest.is_zero()
            || self.simulation_certificate_digest.is_zero()
            || self.receipt_digest.is_zero()
        {
            return Err(RoutingError::ExternalQuoteUnverified(
                "external quote REVM receipt failed non-zero binding invariant",
            ));
        }
        if self.compute_receipt_digest() != self.receipt_digest {
            return Err(RoutingError::ExternalQuoteUnverified(
                "external quote REVM receipt digest integrity check failed",
            ));
        }
        Ok(())
    }

    /// Projects this bound REVM receipt into its corresponding [`RevmVerificationState::Verified`].
    #[must_use]
    pub const fn to_revm_verification_state(&self) -> RevmVerificationState {
        RevmVerificationState::Verified {
            observed_net_out: self.output_amount_credited,
            observed_gas_used: self.revm_gas_used,
            observed_net_value_base: self.revm_net_value_base,
        }
    }

    fn compute_receipt_digest(&self) -> B256 {
        let mut w = CanonicalWriter::new(EXTERNAL_QUOTE_RECEIPT_DOMAIN);
        w.write_b256(self.snapshot_block_hash)
            .write_address(self.quoted_target)
            .write_b256(self.quoted_calldata_hash)
            .write_address(self.sender)
            .write_address(self.recipient);
        write_canonical_asset_id(&mut w, self.input_token);
        w.write_u256(self.input_amount_debited);
        write_canonical_asset_id(&mut w, self.output_token);
        w.write_u256(self.output_amount_credited)
            .write_u64(self.revm_gas_used)
            .write_u256(self.revm_total_native_fee_wei)
            .write_u256(self.fee_in_output_units)
            .write_u256(self.revm_net_value_base)
            .write_b256(self.simulation_execution_id)
            .write_b256(self.simulation_outcome_digest)
            .write_b256(self.simulation_certificate_digest);
        w.finalize()
    }
}

fn write_canonical_asset_id(w: &mut CanonicalWriter, asset: AssetId) {
    w.write_u64(asset.chain.chain_id().0);
    match asset.kind {
        AssetKind::Native => {
            w.write_u8(0);
        }
        AssetKind::Erc20(addr) => {
            w.write_u8(1).write_address(addr);
        }
    }
}

fn validate_report_and_certificate<'a>(
    snapshot: &PoolSnapshot,
    report: &'a SimulationReport,
    expected_execution_id: B256,
) -> Result<&'a SimulationCertificate, RoutingError> {
    if !report.success || report.risk_alerts.iter().any(|a| a.blocks_approval) {
        return Err(RoutingError::ExternalQuoteUnverified(
            "external quote REVM simulation reverted or raised a blocking safety alert",
        ));
    }
    let cert = report
        .certificate
        .as_ref()
        .ok_or(RoutingError::ExternalQuoteUnverified(
            "external quote REVM SimulationReport missing SimulationCertificate",
        ))?;
    if expected_execution_id.is_zero() || cert.mandate_hash.is_zero() {
        return Err(RoutingError::ExternalQuoteUnverified(
            "external quote SimulationCertificate missing execution_id or mandate_hash",
        ));
    }
    if report.approval_digest != cert.approval_digest
        || !cert.verify_authenticated_binding(expected_execution_id, report.approval_digest)
    {
        return Err(RoutingError::ExternalQuoteUnverified(
            "external quote SimulationCertificate failed FC-01 authenticated digest verification",
        ));
    }
    if report.block_ref != cert.block_ref {
        return Err(RoutingError::ExternalQuoteUnverified(
            "SimulationReport block_ref disagrees with SimulationCertificate block_ref",
        ));
    }
    let snapshot_hash = snapshot.header.block_hash.to_b256();
    if snapshot_hash.is_zero()
        || cert.block_ref.hash != snapshot_hash
        || cert.block_ref.number != snapshot.header.block_number
        || cert.block_ref.chain.chain_id().0 != snapshot.header.chain_id
        || report.gas_breakdown.chain != cert.block_ref.chain
    {
        return Err(RoutingError::ExternalQuoteUnverified(
            "external quote SimulationCertificate block pin disagrees with PoolSnapshot",
        ));
    }
    Ok(cert)
}

fn validate_single_call_identity(
    evidence: &ExternalQuoteSimulationEvidence<'_>,
    cert: &SimulationCertificate,
) -> Result<B256, RoutingError> {
    if evidence.quoted_target.is_zero() {
        return Err(RoutingError::ExternalQuoteUnverified(
            "external quote REVM evidence quoted_target must be non-zero",
        ));
    }
    if evidence.quoted_calldata.len() < 4 {
        return Err(RoutingError::ExternalQuoteUnverified(
            "external quote REVM evidence quoted_calldata must contain a 4-byte selector",
        ));
    }
    let calldata_hash = compute_external_calldata_hash(evidence.quoted_calldata);
    if calldata_hash.is_zero() || calldata_hash == EMPTY_CALLDATA_KECCAK256 {
        return Err(RoutingError::ExternalQuoteUnverified(
            "external quote REVM evidence calldata_hash must bind non-empty calldata",
        ));
    }
    if evidence.sender.is_zero() || evidence.recipient.is_zero() {
        return Err(RoutingError::ExternalQuoteUnverified(
            "external quote REVM evidence sender and recipient must be non-zero",
        ));
    }
    if evidence.input_token == evidence.output_token {
        return Err(RoutingError::ExternalQuoteUnverified(
            "external quote REVM evidence input_token and output_token must differ",
        ));
    }
    let expected_chain = cert.block_ref.chain;
    if evidence.input_token.chain != expected_chain || evidence.output_token.chain != expected_chain
    {
        return Err(RoutingError::ExternalQuoteUnverified(
            "external quote REVM evidence tokens must match snapshot chain",
        ));
    }
    if evidence.call_attributed_input_debited.is_zero()
        || evidence.call_attributed_output_credited.is_zero()
    {
        return Err(RoutingError::ExternalQuoteUnverified(
            "external quote REVM evidence requires positive call-attributed debit and credit",
        ));
    }
    Ok(calldata_hash)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DeltaSign {
    Positive,
    Negative,
}

fn find_unique_token_delta(
    deltas: &[TokenDeltaDto],
    account: Address,
    asset: AssetId,
) -> Result<Option<&TokenDeltaDto>, RoutingError> {
    let mut found: Option<&TokenDeltaDto> = None;
    for delta in deltas {
        if delta.account == account && delta.asset == asset {
            if found.is_some() {
                return Err(RoutingError::ExternalQuoteUnverified(
                    "duplicate token_deltas entry in REVM SimulationReport",
                ));
            }
            found = Some(delta);
        }
    }
    Ok(found)
}

fn parse_signed_u256_delta(raw: &str) -> Result<(DeltaSign, U256), RoutingError> {
    if let Some(rest) = raw.strip_prefix('-') {
        let mag = U256::from_str_radix(rest, 10).map_err(|_| {
            RoutingError::ExternalQuoteUnverified("malformed negative token delta in REVM report")
        })?;
        let sign = if mag.is_zero() {
            DeltaSign::Positive
        } else {
            DeltaSign::Negative
        };
        Ok((sign, mag))
    } else {
        let pos = raw.strip_prefix('+').unwrap_or(raw);
        let mag = U256::from_str_radix(pos, 10).map_err(|_| {
            RoutingError::ExternalQuoteUnverified("malformed positive token delta in REVM report")
        })?;
        Ok((DeltaSign::Positive, mag))
    }
}

fn extract_report_input_debit(
    report: &SimulationReport,
    sender: Address,
    input_token: AssetId,
    total_native_fee_wei: U256,
) -> Result<U256, RoutingError> {
    let delta = find_unique_token_delta(&report.token_deltas, sender, input_token)?.ok_or(
        RoutingError::ExternalQuoteUnverified(
            "REVM SimulationReport missing sender input_token debit",
        ),
    )?;
    let (sign, mag) = parse_signed_u256_delta(&delta.delta_raw_signed)?;
    if sign != DeltaSign::Negative || mag.is_zero() {
        return Err(RoutingError::ExternalQuoteUnverified(
            "external quote REVM report did not debit input_token from sender",
        ));
    }
    let debited = match input_token.kind {
        AssetKind::Native => {
            mag.checked_sub(total_native_fee_wei)
                .ok_or(RoutingError::ExternalQuoteUnverified(
                    "sender native ETH debit is smaller than REVM total_native_fee_wei",
                ))?
        }
        AssetKind::Erc20(_) => mag,
    };
    if debited.is_zero() {
        return Err(RoutingError::ExternalQuoteUnverified(
            "external quote REVM report recorded zero net swap input debit",
        ));
    }
    Ok(debited)
}

fn extract_report_output_credit(
    report: &SimulationReport,
    sender: Address,
    recipient: Address,
    output_token: AssetId,
    total_native_fee_wei: U256,
) -> Result<U256, RoutingError> {
    let delta_opt = find_unique_token_delta(&report.token_deltas, recipient, output_token)?;
    let credited = if output_token.kind == AssetKind::Native && recipient == sender {
        match delta_opt {
            Some(delta) => {
                let (sign, mag) = parse_signed_u256_delta(&delta.delta_raw_signed)?;
                match sign {
                    DeltaSign::Positive => mag
                        .checked_add(total_native_fee_wei)
                        .ok_or(RoutingError::MathOverflow)?,
                    DeltaSign::Negative => total_native_fee_wei.checked_sub(mag).ok_or(
                        RoutingError::ExternalQuoteUnverified(
                            "recipient native ETH loss exceeded REVM total_native_fee_wei",
                        ),
                    )?,
                }
            }
            None => total_native_fee_wei,
        }
    } else {
        let delta = delta_opt.ok_or(RoutingError::ExternalQuoteUnverified(
            "REVM SimulationReport missing recipient output_token credit",
        ))?;
        let (sign, mag) = parse_signed_u256_delta(&delta.delta_raw_signed)?;
        if sign != DeltaSign::Positive || mag.is_zero() {
            return Err(RoutingError::ExternalQuoteUnverified(
                "external quote REVM report did not credit positive output_token to recipient",
            ));
        }
        mag
    };
    if credited.is_zero() {
        return Err(RoutingError::ExternalQuoteUnverified(
            "external quote REVM report recorded zero output_token credit",
        ));
    }
    Ok(credited)
}

fn extract_dual_valuation_base(report: &SimulationReport) -> U256 {
    report
        .dual_valuation
        .swap_realizable_base
        .as_deref()
        .or(report.dual_valuation.onchain_mark_base.as_deref())
        .and_then(|s| U256::from_str_radix(s, 10).ok())
        .unwrap_or(U256::ZERO)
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
