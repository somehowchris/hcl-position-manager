//! Public routing request/response contracts, protocol bitmasks, solve budgets, telemetry, and
//! external quote comparison types (`SPEC-06 §6`, design §5.5).

use core::cell::Cell;
use std::time::Instant;

use alloy_primitives::{Address, B256, I256, Keccak256, U256, b256, keccak256};
use hpm_domain::{
    AssetId, BlockRef, ChainId, DiagCode, ExecutionId, PositionId, ProtocolId, ProtocolIdMask,
};
use hpm_kernel::CheckpointAttestation;
use hpm_pool_state::{PoolId, PoolKindTag, PoolSnapshot, SubgraphFilterFlags};
use roaring::RoaringBitmap;
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

use crate::error::RoutingError;

/// Canonical BLAKE3 domain separator for `hpm-sim`'s sealed external quote REVM receipt.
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

/// Where opposite-direction demands are netted (design §5.5).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed netting placement: once in the flow pass, or in the router's Stage 0"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NettingMode {
    /// Desired-state requests: the flow pass has already netted, so the router skips its Stage-0
    /// opposite-pair matching and keeps same-pair aggregation and pro-rata attribution.
    FlowOnly,
    /// Schema 1.x requests: the router nets opposite pairs in Stage 0 (`FC-06`).
    RouterCow,
}

/// Pool kinds one candidate path may chain (design §5.5).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed path-shape policy: any pool kinds, or one pool kind per path"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PathFamilies {
    /// Any pool kind may follow any other along a path.
    Mixed,
    /// Every hop of a path uses the pool kind of its first hop (command-batch venues, where
    /// chaining two kinds is unproven). Kinds are compared as opaque tags, never named.
    Single,
}

/// Solver effort budget of one routing request (design §5.5).
///
/// Under [`Self::Iterations`] the router never reads the clock to decide anything, so equal inputs
/// give equal routes on every machine; the clock feeds telemetry only. [`Self::WallClock`] is the
/// anytime budget of schema 1.x requests, whose results depend on machine speed.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed solver budget model: deterministic iteration caps or a wall-clock deadline"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SolveBudget {
    /// Deterministic iteration caps, applied to every Stage 1 to 3 search of the request. An
    /// exact-output trade runs Stages 2 and 3 at most three times (at its spend ceiling only when
    /// no path or fill split covers, then at its least covering input, and once more at the new
    /// least cover when that round lowered it by more than 1 bp), and searches each candidate
    /// shape with at most [`crate::MAX_BISECTION_ITERATIONS`] `+ 1` gross replays. A shape whose
    /// gross cover misses its price floor may use a separate 128 replays. A bounded allocation
    /// search can also consider partial fills of several disjoint paths.
    Iterations {
        /// Interior-point iterations of the Stage-2 conic solve (`0` skips the conic seed).
        conic: u32,
        /// Dual-ascent iterations of the Stage-2 dual-decomposition seed (`0` skips that seed).
        dual: u32,
        /// Stage-3 active-set evaluations; the single-path incumbents are always evaluated, and
        /// optional work stops once this many evaluations were spent. It also caps the split
        /// shapes one exact-output trade searches (its single paths are always searched).
        active_sets: u32,
    },
    /// Anytime wall-clock budget, one deadline shared by every trade of the request.
    WallClock {
        /// Budget in milliseconds; at least [`SolveBudget::MIN_WALL_CLOCK_MS`] is granted.
        ms: u64,
    },
}

impl SolveBudget {
    /// Conic interior-point iterations granted under [`Self::WallClock`].
    pub const WALL_CLOCK_CONIC_ITERATIONS: u32 = 120;

    /// Dual-ascent iterations granted under [`Self::WallClock`].
    pub const WALL_CLOCK_DUAL_ITERATIONS: u32 = 48;

    /// Smallest wall-clock budget granted, in milliseconds.
    pub const MIN_WALL_CLOCK_MS: u64 = 10;

    /// Longest time the conic solver may run under [`Self::WallClock`], in milliseconds.
    pub const MAX_CONIC_WALL_CLOCK_MS: u64 = 2_000;

    /// Deterministic budget for desired-state requests: the wall-clock iteration caps, and an
    /// active-set cap well above what a complete Stage-3 search evaluates.
    pub const DETERMINISTIC: Self = Self::Iterations {
        conic: Self::WALL_CLOCK_CONIC_ITERATIONS,
        dual: Self::WALL_CLOCK_DUAL_ITERATIONS,
        active_sets: 256,
    };

    /// Interior-point iteration cap of one conic solve.
    #[must_use]
    pub const fn conic_iterations(self) -> u32 {
        match self {
            Self::Iterations { conic, .. } => conic,
            Self::WallClock { .. } => Self::WALL_CLOCK_CONIC_ITERATIONS,
        }
    }

    /// Dual-ascent iteration cap of one dual-decomposition solve.
    #[must_use]
    pub const fn dual_iterations(self) -> u32 {
        match self {
            Self::Iterations { dual, .. } => dual,
            Self::WallClock { .. } => Self::WALL_CLOCK_DUAL_ITERATIONS,
        }
    }
}

/// Microsecond time source read by the router.
///
/// The router reads it for telemetry and, only under [`SolveBudget::WallClock`], to test its
/// deadline. A [`Self::Stepped`] clock stands in for a slow machine, which shows that
/// [`SolveBudget::Iterations`] never depends on the clock.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed clock sources: the process clock or a clock stepped on every read"
)]
#[derive(Clone, Debug)]
pub enum SolveClock {
    /// The process monotonic clock (the default).
    Monotonic(MonotonicClock),
    /// A deterministic clock that advances a fixed step on every read.
    Stepped(SteppedClock),
}

impl SolveClock {
    /// Microseconds since the clock's origin; never decreases.
    #[must_use]
    pub fn now_us(&self) -> u64 {
        match self {
            Self::Monotonic(clock) => clock.now_us(),
            Self::Stepped(clock) => clock.now_us(),
        }
    }
}

impl Default for SolveClock {
    fn default() -> Self {
        Self::Monotonic(MonotonicClock::new())
    }
}

/// Clock backed by [`std::time::Instant`].
#[derive(Clone, Copy, Debug)]
pub struct MonotonicClock {
    origin: Instant,
}

impl MonotonicClock {
    /// Starts a clock whose origin is now.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }

    /// Microseconds since the origin.
    #[must_use]
    pub fn now_us(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_micros()).unwrap_or(u64::MAX)
    }
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

/// Clock that reads `0` first and advances `step_us` after every read.
#[derive(Clone, Debug)]
pub struct SteppedClock {
    now_us: Cell<u64>,
    step_us: u64,
}

impl SteppedClock {
    /// A clock at `0` that advances `step_us` per read.
    #[must_use]
    pub const fn new(step_us: u64) -> Self {
        Self {
            now_us: Cell::new(0),
            step_us,
        }
    }

    /// The current reading; the clock then advances one step.
    #[must_use]
    pub fn now_us(&self) -> u64 {
        let now = self.now_us.get();
        self.now_us.set(now.saturating_add(self.step_us));
        now
    }
}

/// What a [`TokenDemand`] asks of the router (design §5.5).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed swap demand taxonomy: exact input or exact output"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SwapDemandKind {
    /// Exact input: spend all of `amount_in` and receive what the route yields.
    SpendBucket,
    /// Exact output: receive at least `amount_out` of `token_out` while spending as little of
    /// `token_in` as possible, never more than the demand's `amount_in` (the spend ceiling).
    CoverDeficit {
        /// Required output in smallest units of `token_out`.
        amount_out: U256,
    },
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
    /// Exact gross input quantity in smallest units of `token_in`; the spend ceiling of a
    /// [`SwapDemandKind::CoverDeficit`] demand.
    pub amount_in: U256,
    /// Per-position guaranteed minimum output in smallest units of `token_out` (`FC-06`). For a
    /// desired-state demand it is the reference-price floor of the whole `amount_in` (the spend
    /// ceiling of a [`SwapDemandKind::CoverDeficit`] demand); `route_v2` scales it to the input
    /// actually spent.
    pub min_amount_out: U256,
    /// Exact input or exact output.
    pub kind: SwapDemandKind,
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
            kind: SwapDemandKind::SpendBucket,
            custody_domain: [0u8; 32],
            checkpoint: CheckpointAttestation::NotSensitive,
        }
    }

    /// Exact-output demand: receive `amount_out` of `token_out`, spending at most
    /// `max_amount_in` of `token_in`, with `min_amount_out` as the output floor.
    #[must_use]
    pub const fn cover_deficit(
        token_in: AssetId,
        token_out: AssetId,
        max_amount_in: U256,
        amount_out: U256,
        min_amount_out: U256,
    ) -> Self {
        Self {
            position_id: None,
            token_in,
            token_out,
            amount_in: max_amount_in,
            min_amount_out,
            kind: SwapDemandKind::CoverDeficit { amount_out },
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
    /// Exact protocol brand identifiers excluded from subgraph selection (default
    /// [`ProtocolIdMask::NONE`]). Enables excluding one fork (e.g. `SushiSwapV2`) while still
    /// routing through another (`UniswapV2`) sharing the same [`PoolKindTag`].
    pub exclude_protocol_ids: ProtocolIdMask,
    /// Solver effort budget (default [`SolveBudget::WallClock`] of `150` ms; `route_v2`, which
    /// serves desired-state requests, accepts only [`SolveBudget::Iterations`]).
    pub budget: SolveBudget,
    /// Number of Top-$M$ exact-`U256` finalists returned for Stage-5 REVM ranking (default `5`).
    pub top_m_candidates: u8,
    /// Roaring bitmap filter policy applied in Stage 1 (default `DEFAULT_ROUTING`).
    pub filter_flags: SubgraphFilterFlags,
    /// Where opposite-direction demands are netted (default [`NettingMode::RouterCow`]).
    pub netting: NettingMode,
    /// When set, only these pools (bits are [`PoolId`]s of the pinned snapshot) may carry a leg;
    /// intersected with the Stage-1 eligibility bitmaps (default `None`).
    pub allowed_pools: Option<RoaringBitmap>,
    /// Pool kinds one candidate path may chain (default [`PathFamilies::Mixed`]; command-batch
    /// venues, where mixed chaining is unproven, use [`PathFamilies::Single`]).
    pub path_families: PathFamilies,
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

    /// Default wall-clock solver budget in milliseconds.
    pub const DEFAULT_SOLVE_BUDGET_MS: u64 = 150;

    /// Default number of Top-$M$ finalists returned for local REVM verification.
    pub const DEFAULT_TOP_M: u8 = FinalistLimit::DEFAULT.get();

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
            exclude_protocol_ids: ProtocolIdMask::NONE,
            budget: SolveBudget::WallClock {
                ms: Self::DEFAULT_SOLVE_BUDGET_MS,
            },
            top_m_candidates: Self::DEFAULT_TOP_M,
            filter_flags: SubgraphFilterFlags::DEFAULT_ROUTING,
            netting: NettingMode::RouterCow,
            allowed_pools: None,
            path_families: PathFamilies::Mixed,
        }
    }
}

/// Validated count of candidates eligible for measured ranking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FinalistLimit(u8);

impl FinalistLimit {
    /// Default number of candidates.
    pub const DEFAULT: Self = Self(5);
    /// Hard upper bound on the candidate count.
    pub const MAX: u8 = 16;

    /// Validates a count in `1..=16`.
    ///
    /// # Errors
    ///
    /// Returns an invalid request error for any count outside that interval.
    pub const fn new(count: u8) -> Result<Self, RoutingError> {
        if count == 0 || count > Self::MAX {
            return Err(RoutingError::InvalidRequest(
                "top_m_candidates must be within 1..=16",
            ));
        }
        Ok(Self(count))
    }

    /// Returns the validated count.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

impl Default for FinalistLimit {
    fn default() -> Self {
        Self::DEFAULT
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
    /// Demand's individual guaranteed minimum output (`route_v2`: its reference floor scaled to
    /// `total_amount_in`).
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
    /// Exact-output fill split over pool-disjoint paths: the capped paths weighted by their
    /// exact capacities, alone or with the path that buys the rest for least (design §5.5).
    CapacitySplit,
}

/// Deterministic solver performance and pruning diagnostics attached to every [`RoutePlan`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolverTelemetry {
    /// Pools examined during Stage-1 CSR / Roaring pruning.
    pub candidate_pools_scanned: u32,
    /// Candidate pools retained (`<= 64`) after Stage-1 pruning.
    pub candidate_pools_selected: u32,
    /// Candidate simple paths enumerated (`<= 48`) in Stage 1.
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

/// One residual trade routed by [`crate::ConvexRouter::route_v2`] (design §5.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutedTrade {
    /// Exact input or exact output, as the contributing demands asked.
    pub kind: SwapDemandKind,
    /// Input asset.
    pub token_in: AssetId,
    /// Output asset.
    pub token_out: AssetId,
    /// Exact input the legs spend.
    pub amount_in: U256,
    /// Exact Stage-4 replay output of the legs.
    pub amount_out: U256,
    /// Sum of the terminal leg floors: the output the legs enforce on chain.
    pub min_amount_out: U256,
    /// Concrete legs in exact sequential execution order.
    pub legs: Vec<SwapLeg>,
    /// Per-contributor attribution of input, output and floor (no `CoW` part).
    pub allocations: Vec<PositionAllocation>,
    /// Discontinuous execution gas units of the legs (`base + sum(pool_gas + tick_gas)`).
    pub expected_gas_units: u64,
    /// Gas + L1 DA cost in `RouteRequest::base_currency` smallest units.
    pub gas_cost_base: U256,
    /// Gas + L1 DA cost in `token_out` smallest units.
    pub gas_cost_out_token: U256,
    /// Realized price impact versus the best single-pool spot rate, in basis points.
    pub price_impact_bps: u32,
    /// Solver telemetry of this trade, summed over its searches; exact-output bisection
    /// replays count towards `stage4_replay_us`, and `total_solve_us` counts from the request's
    /// start.
    pub telemetry: SolverTelemetry,
}

/// Outcome of one residual trade (design §5.5): routed, or carried over with its reason.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed per-trade outcome: routed or unroutable"
)]
#[derive(Debug)]
pub enum TradeOutcome {
    /// The trade routes; its legs and per-contributor attribution follow (boxed: large variant,
    /// design §4 "Lint-shaped types").
    Routed(Box<RoutedTrade>),
    /// No admissible route: the contributing demands carry over to a later plan.
    Unroutable {
        /// Indices of the contributing demands in `RouteRequest::demands`.
        contributors: SmallVec<[u16; 4]>,
        /// Why the trade does not route.
        reason: RoutingError,
    },
}

/// One independently replayed portfolio in the desired-state shortlist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortfolioFinalist {
    /// One-based analytical rank.
    pub rank: u8,
    /// Stable ID of the concrete route allocations.
    pub candidate_id: B256,
    /// Executable trades in order, with shared immutable prefixes.
    pub trades: Vec<std::sync::Arc<RoutedTrade>>,
}

/// Result of [`crate::ConvexRouter::route_v2`]: one outcome per residual trade (design §5.5).
#[derive(Debug)]
pub struct RoutingResultV2 {
    /// One outcome per residual trade in `(token_in, token_out)` snapshot-token order, then one
    /// per demand whose tokens the snapshot lacks, in demand order.
    pub trades: Vec<TradeOutcome>,
    /// Bounded shortlist of independently replayed executable portfolios.
    pub finalists: Vec<PortfolioFinalist>,
    /// Pinned snapshot block hash every routed leg was solved at.
    pub snapshot_block_hash: B256,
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

/// Terminal outcome of attempting to lower and simulate an analytical finalist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CandidateValidationStatus {
    /// The executed candidate passed all enforceable checks.
    Verified,
    /// Lowering refused to produce an artifact.
    LoweringRefused,
    /// The exact artifact reverted or silently failed.
    Reverted,
    /// The measured spend or delivery failed a required bound.
    FloorMissed,
    /// The simulator could not produce an admissible observation.
    SimulationError,
}

/// Measured result for one analytical finalist, including failed attempts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateValidation {
    /// Stable ID of the analytical candidate.
    pub candidate_id: B256,
    /// One-based analytical rank from the shortlist.
    pub analytical_rank: u8,
    /// Lowered artifact identity, when lowering completed.
    pub execution_id: Option<ExecutionId>,
    /// Terminal validation status.
    pub status: CandidateValidationStatus,
    /// Quoted input in the input score units.
    pub quoted_in: U256,
    /// Quoted output in the output score units.
    pub quoted_out: U256,
    /// Measured input, when available.
    pub observed_in: Option<U256>,
    /// Measured output, when available.
    pub observed_out: Option<U256>,
    /// Measured execution gas, when available.
    pub gas_used: Option<u64>,
    /// Measured execution fee in native wei.
    pub execution_fee_wei: U256,
    /// Measured L1 data availability fee in native wei.
    pub da_fee_wei: U256,
    /// Measured operator fee in native wei.
    pub operator_fee_wei: U256,
    /// Pinned conversion of total fees into the applicable score units.
    pub total_fee_in_score_units: U256,
    /// Recomputed by measured ranking. Higher is better for both objectives.
    pub signed_score: I256,
    /// Explanation of any refusal, revert, missed floor, or simulation error.
    pub failure_detail: Option<String>,
}

/// Selection over a fully completed shortlist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CandidateValidationOutcome<'a> {
    /// A measured winner and all terminal diagnostics in analytical order.
    Winner {
        /// The passing candidate with the best measured score.
        winner: &'a CandidateValidation,
        /// One result for every finalist, including failures.
        diagnostics: &'a [CandidateValidation],
    },
    /// All finalists failed validation.
    NoPassingCandidate {
        /// One result for every finalist.
        diagnostics: &'a [CandidateValidation],
    },
}

impl RouteCandidate {
    /// Derives a stable identity from the pinned snapshot and ordered concrete allocations.
    #[must_use]
    pub fn candidate_id(&self) -> B256 {
        route_candidate_id(self.plan.snapshot_block_hash, self.plan.legs.iter())
    }
}

const CANDIDATE_ID_DOMAIN: &[u8; 28] = b"hpm.dev/v1/routing-candidate";

#[inline]
const fn asset_address_bytes(asset: AssetId) -> [u8; 20] {
    match asset.kind {
        hpm_domain::AssetKind::Native => Address::ZERO.into_array(),
        hpm_domain::AssetKind::Erc20(token) => token.into_array(),
    }
}

pub(crate) fn route_candidate_id<'a>(
    block_hash: B256,
    legs: impl IntoIterator<Item = &'a SwapLeg>,
) -> B256 {
    let mut hasher = Keccak256::new();
    let mut header = [0u8; 60];
    let (domain_dst, hash_dst) = header.split_at_mut(CANDIDATE_ID_DOMAIN.len());
    domain_dst.copy_from_slice(CANDIDATE_ID_DOMAIN);
    hash_dst.copy_from_slice(block_hash.as_slice());
    hasher.update(header.as_slice());

    let mut leg_buf = [0u8; 109];
    for leg in legs {
        let (pool_dst, rest) = leg_buf.split_at_mut(4);
        let (split_dst, rest) = rest.split_at_mut(1);
        let (amount_in_dst, rest) = rest.split_at_mut(32);
        let (min_out_dst, rest) = rest.split_at_mut(32);
        let (token_in_dst, token_out_dst) = rest.split_at_mut(20);
        pool_dst.copy_from_slice(&leg.pool_id.0.to_be_bytes());
        split_dst.copy_from_slice(&[leg.split_index]);
        amount_in_dst.copy_from_slice(&leg.amount_in.to_be_bytes::<32>());
        min_out_dst.copy_from_slice(&leg.min_amount_out.to_be_bytes::<32>());
        token_in_dst.copy_from_slice(&asset_address_bytes(leg.token_in));
        token_out_dst.copy_from_slice(&asset_address_bytes(leg.token_out));
        hasher.update(leg_buf.as_slice());
    }
    hasher.finalize()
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
/// MUST run exclusively through `hpm-sim`'s real local REVM 42 single-transaction simulator and
/// sealed receipt comparator.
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

/// Pure offline comparison record contrasting `hpm-routing` vs an opt-in 1inch v6 candidate
/// (`SPEC-06 §5.5 & §7`, ZERO HTTP calls inside `hpm-routing`).
///
/// Constructed exclusively by `hpm-sim`'s REVM-backed comparator after verifying both candidates
/// against local REVM 42 execution on the pinned snapshot block.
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
    /// External REVM-observed net-of-gas output (`output_amount_credited - fee_in_output_units`).
    pub external_net_out: U256,
    /// External HTTP quote latency in microseconds.
    pub external_quote_latency_us: u64,
    /// Block delta between snapshot and external quote.
    pub external_block_delta: u32,
    /// Signed basis-point advantage `(local_net_out - external_net_out) * 10_000 / external_net_out`.
    /// Positive means `LocalConvex` beat the external aggregator net of gas!
    pub net_bps_delta: i64,
    /// External swap router target contract executed in local REVM 42.
    pub external_target: Address,
    /// `keccak256` digest of the exact external swap calldata executed in local REVM 42.
    pub external_calldata_hash: B256,
    /// Authenticated BLAKE3 `SimulationCertificate::approval_digest` from local REVM 42.
    pub external_simulation_certificate_digest: B256,
    /// Canonical BLAKE3 digest of `hpm-sim`'s sealed `VerifiedExternalQuoteReceipt`.
    pub external_receipt_digest: B256,
    /// Mandatory REVM verification confirmation derived from the sealed external REVM receipt.
    pub revm_verified: RevmVerificationState,
}

/// Maps a [`PoolKindTag`] to its representative canonical [`ProtocolId`] when a legacy
/// [`PoolSnapshot`] has no [`hpm_pool_state::PoolVenueMeta`] row for a pool.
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
        PoolKindTag::CurveCrypto => ProtocolId::CurveCryptoSwap,
        PoolKindTag::GyroElliptic => ProtocolId::Gyroscope,
        PoolKindTag::DiscreteBin => ProtocolId::TraderJoeLb,
        PoolKindTag::ProactivePmm => ProtocolId::Dodo,
        PoolKindTag::ShiftedCp => ProtocolId::FluidDex,
    }
}

/// Resolves the canonical [`ProtocolId`] for `pool_id` from `snapshot.venue_meta(pool_id)`,
/// falling back to [`default_protocol_id`] for legacy snapshots without venue metadata.
#[must_use]
pub fn resolved_protocol_id(
    snapshot: &PoolSnapshot,
    pool_id: PoolId,
    fallback_tag: PoolKindTag,
) -> ProtocolId {
    snapshot.venue_meta(pool_id).map_or_else(
        || default_protocol_id(fallback_tag),
        |meta| meta.protocol_id,
    )
}

#[cfg(test)]
mod tests {
    use hpm_domain::Chain;

    use super::*;

    fn reference_route_candidate_id<'a>(
        block_hash: B256,
        legs: impl IntoIterator<Item = &'a SwapLeg>,
    ) -> B256 {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"hpm.dev/v1/routing-candidate");
        bytes.extend_from_slice(block_hash.as_slice());
        for leg in legs {
            bytes.extend_from_slice(&leg.pool_id.0.to_be_bytes());
            bytes.extend_from_slice(&[leg.split_index]);
            bytes.extend_from_slice(&leg.amount_in.to_be_bytes::<32>());
            bytes.extend_from_slice(&leg.min_amount_out.to_be_bytes::<32>());
            for asset in [leg.token_in, leg.token_out] {
                match asset.kind {
                    hpm_domain::AssetKind::Native => {
                        bytes.extend_from_slice(Address::ZERO.as_slice());
                    }
                    hpm_domain::AssetKind::Erc20(token) => {
                        bytes.extend_from_slice(token.as_slice());
                    }
                }
            }
        }
        keccak256(bytes)
    }

    fn synthetic_leg(idx: u32) -> SwapLeg {
        let mut addr_in = [0u8; 20];
        let mut addr_out = [0u8; 20];
        let (_, tail_in) = addr_in.split_at_mut(16);
        let (_, tail_out) = addr_out.split_at_mut(16);
        tail_in.copy_from_slice(&idx.saturating_add(1).to_be_bytes());
        tail_out.copy_from_slice(&idx.saturating_add(1_001).to_be_bytes());
        let token_in = if idx.is_multiple_of(3) {
            AssetId::native(Chain::Base)
        } else {
            AssetId::erc20(Chain::Base, Address::new(addr_in))
        };
        let token_out = if idx.is_multiple_of(5) {
            AssetId::native(Chain::EthereumMainnet)
        } else {
            AssetId::erc20(Chain::Base, Address::new(addr_out))
        };
        let scale = U256::from(idx.saturating_add(1));
        SwapLeg {
            pool_id: PoolId(idx.wrapping_mul(17).wrapping_add(3)),
            pool_address: Address::new(addr_in),
            protocol_tag: PoolKindTag::UniV3,
            protocol_id: ProtocolId::UniswapV3,
            token_in,
            token_out,
            amount_in: U256::from_limbs([
                u64::from(idx),
                u64::from(idx).wrapping_mul(0xDEAD_BEEF),
                u64::from(idx).wrapping_add(7),
                u64::from(idx % 2),
            ]),
            expected_amount_out: U256::from(2_500_000_000u64).saturating_mul(scale),
            min_amount_out: U256::from_limbs([
                u64::from(idx).wrapping_add(99),
                u64::from(idx).wrapping_mul(0xCAFE_BABE),
                0,
                u64::from(idx % 3),
            ]),
            estimated_gas: 120_000,
            crossed_ticks: 2,
            split_index: u8::try_from(idx % 6).unwrap_or(0),
        }
    }

    #[test]
    fn route_candidate_id_streaming_keccak_matches_vec_concat_encoding_byte_for_byte() {
        let block_hashes = [B256::ZERO, B256::repeat_byte(0xAB), B256::repeat_byte(0xFF)];
        for block_hash in block_hashes {
            for leg_count in [0usize, 1, 4, 64] {
                let legs: Vec<SwapLeg> = (0..leg_count)
                    .map(|i| synthetic_leg(u32::try_from(i).unwrap_or(0)))
                    .collect();
                let candidate = RouteCandidate {
                    rank: 1,
                    plan: RoutePlan {
                        source: SwapRouter::LocalConvex,
                        snapshot_block_hash: block_hash,
                        legs: legs.clone(),
                        cow_netting: Vec::new(),
                        position_allocations: Vec::new(),
                        net_in_by_token: SmallVec::new(),
                        net_out_by_token: SmallVec::new(),
                        expected_gas_units: 200_000,
                        gas_cost_base: U256::ZERO,
                        gas_cost_out_token: U256::ZERO,
                        net_output_after_gas: U256::ZERO,
                        price_impact_bps: 0,
                        telemetry: SolverTelemetry::default(),
                    },
                    revm_verified: RevmVerificationState::PendingSimulation,
                };
                let expected = reference_route_candidate_id(block_hash, legs.iter());
                assert_eq!(
                    route_candidate_id(block_hash, legs.iter()),
                    expected,
                    "streaming route_candidate_id mismatch for leg_count={leg_count}, block_hash={block_hash}"
                );
                assert_eq!(
                    candidate.candidate_id(),
                    expected,
                    "RouteCandidate::candidate_id mismatch for leg_count={leg_count}"
                );
            }
        }
    }
}
