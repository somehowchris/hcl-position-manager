//! Typed error taxonomy for pure deterministic convex routing (`SPEC-06`).

use alloy_primitives::U256;
use hpm_domain::DiagCode;
use hpm_kernel::KernelMathError;
use hpm_pool_state::{PoolId, PoolStateError, TokenId};
use hpm_protocols::ProtocolError;

/// Concrete error enum returned by `hpm-routing` solver stages (zero `anyhow`).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RoutingError {
    /// No feasible executable route found across indexed eligible pools (`E6010`).
    #[error("convex router infeasible: {0}")]
    Infeasible(String),

    /// Enforceable post-slippage leg floor fell below a position's required `min_amount_out` (`E6010`).
    #[error(
        "enforceable post-slippage output {enforceable_out} < required min_amount_out {min_required} for demand index {demand_index}"
    )]
    InsufficientOutput {
        /// Zero-based index of the [`crate::TokenDemand`] whose minimum bound was violated.
        demand_index: usize,
        /// Sum of guaranteed `CoW` proceeds plus enforceable post-slippage external leg floors.
        enforceable_out: U256,
        /// Required minimum output specified by [`crate::TokenDemand::min_amount_out`].
        min_required: U256,
    },

    /// A trade's enforced floor share fell below a contributor's reference-price floor (`E6010`).
    #[error(
        "price deviation: enforced output {enforceable_out} < reference floor {reference_floor} for demand index {demand_index}"
    )]
    PriceDeviation {
        /// Zero-based index of the [`crate::TokenDemand`] whose reference floor was missed.
        demand_index: usize,
        /// The contributor's share of the legs' enforced floor.
        enforceable_out: U256,
        /// The demand's reference-price floor ([`crate::TokenDemand::min_amount_out`]).
        reference_floor: U256,
    },

    /// An exact-output target exceeds what the spend ceiling buys (`E6010`).
    #[error("exact-output target {amount_out} unreachable: the spend ceiling buys {max_out}")]
    CoverUnreachable {
        /// Required output.
        amount_out: U256,
        /// Largest replayed output found at or below the spend ceiling.
        max_out: U256,
    },

    /// A bounded split or reference-floor search left candidate allocations unverified.
    #[error(
        "exact-output search did not establish admissible cover for {amount_out}; largest output observed: {max_out}"
    )]
    CoverSearchIncomplete {
        /// Required output.
        amount_out: U256,
        /// Largest output observed in the search.
        max_out: U256,
    },

    /// A demand's input or output token is absent from the pinned snapshot (`E6010`).
    #[error("demand index {demand_index} names a token absent from the pinned snapshot")]
    TokenAbsent {
        /// Zero-based index of the [`crate::TokenDemand`].
        demand_index: usize,
    },

    /// Gas cannot be valued in a trade's output token: the token has no price hint and no active
    /// pool with the native token, although the native token is priced (`E6010`).
    #[error("no gas price for token {token_id:?}: no price hint and no active native pool")]
    GasUnpriced {
        /// Snapshot handle of the unpriced token.
        token_id: TokenId,
    },

    /// Committing a routed trade's legs to the working snapshot diverged from their Stage-4
    /// replay (`E6010`).
    #[error("committing a leg through pool {pool_id:?} diverged from its Stage-4 replay")]
    CommitDiverged {
        /// Pool of the diverging leg.
        pool_id: PoolId,
    },

    /// An internal invariant of the router failed: an exact-output probe and the Stage-4 replay
    /// of the same shape and input disagreed, or a split allocation did not seat its whole
    /// input. A router fault, never a property of the trade, so it fails the request (`E6010`).
    #[error("routing invariant violated: {0}")]
    InvariantViolated(&'static str),

    /// External quote provider (`1inch v6`) invoked without explicit CLI opt-in (`E4021`).
    #[error("external swap quote provider requires explicit --allow-external-quote opt-in (E4021)")]
    ExternalQuoteDisabled,

    /// External or candidate quote failed mandatory local REVM verification gate (`E7004`).
    #[error("candidate failed mandatory REVM verification gate: {0}")]
    ExternalQuoteUnverified(&'static str),

    /// Caller provided an invalid or out-of-bounds [`crate::RouteRequest`].
    #[error("invalid routing request: {0}")]
    InvalidRequest(&'static str),

    /// Request chain or block reference disagreed with the pinned [`hpm_pool_state::PoolSnapshot`].
    #[error(
        "snapshot pin mismatch: request chain {request_chain} vs snapshot chain {snapshot_chain}"
    )]
    SnapshotMismatch {
        /// Chain ID requested by the caller.
        request_chain: u64,
        /// Chain ID stored in the pinned pool snapshot.
        snapshot_chain: u64,
    },

    /// Snapshot structural corruption or out-of-bounds `SoA` / CSR lookup.
    #[error("invalid pool snapshot state: {0}")]
    InvalidSnapshot(&'static str),

    /// Underlying `hpm-pool-state` error.
    #[error("pool-state error: {0}")]
    PoolState(#[from] PoolStateError),

    /// Stage 0 `CoW` portfolio netting violated `FC-06` conservation, custody, or checkpoint rules.
    #[error("CoW netting rewrite verification failed: {0}")]
    NettingViolation(&'static str),

    /// Stage 4 CLMM swap exhausted its hydrated initialized-tick window (`SPEC-06 §3.3`).
    #[error(
        "CLMM pool {pool_id:?} exhausted hydrated tick window after {crossed_ticks} crossed ticks"
    )]
    TickWindowExhausted {
        /// Pool whose hydrated tick window was exhausted.
        pool_id: PoolId,
        /// Number of initialized ticks crossed prior to hitting the boundary.
        crossed_ticks: u16,
    },

    /// Curve `StableSwap-NG` Newton solver failed to converge within 255 iterations (`SPEC-06 §5.2`).
    #[error("Curve StableSwap Newton solver failed to converge for pool {pool_id:?}")]
    CurveNoConvergence {
        /// Pool that failed to converge.
        pool_id: PoolId,
    },

    /// Pendle market is at or past maturity (`now >= expiry`); swaps are disabled (`SPEC-06 §5.2`).
    #[error("Pendle market {pool_id:?} expired at {expiry} (snapshot timestamp {now})")]
    PendleMarketExpired {
        /// Expired Pendle market pool ID.
        pool_id: PoolId,
        /// Market maturity timestamp in Unix seconds.
        expiry: u64,
        /// Pinned snapshot timestamp in Unix seconds.
        now: u64,
    },

    /// ERC-4626 vault is paused or swap exceeds `maxDeposit` / `maxRedeem` capacity cap.
    #[error("ERC-4626 vault {pool_id:?} is paused or capacity cap exceeded")]
    VaultCapOrPaused {
        /// Vault pool ID.
        pool_id: PoolId,
    },

    /// Uniswap v4 pool has a denied hook policy.
    #[error("Uniswap v4 pool {pool_id:?} has denied hook policy")]
    DeniedHook {
        /// Denied Uniswap v4 pool ID.
        pool_id: PoolId,
    },

    /// Pool lacks sufficient reserves or active liquidity for the requested trade.
    #[error("insufficient liquidity in pool {pool_id:?}")]
    InsufficientLiquidity {
        /// Depleted pool ID.
        pool_id: PoolId,
    },

    /// Checked integer arithmetic error from `hpm-kernel`.
    #[error("checked kernel arithmetic error: {0}")]
    KernelMath(KernelMathError),

    /// Internal integer overflow or division-by-zero in exact `U256` swap math.
    #[error("checked arithmetic overflow or division by zero")]
    MathOverflow,

    /// Stage 2 `clarabel` conic solver setup or numerical failure.
    #[error("clarabel conic solver error: {0}")]
    ConicSolver(String),
}

impl From<KernelMathError> for RoutingError {
    fn from(value: KernelMathError) -> Self {
        Self::KernelMath(value)
    }
}

impl RoutingError {
    /// Converts a [`ProtocolError`] produced by `hpm-protocols::math` for `pool_id` into the
    /// matching [`RoutingError`] variant without losing protocol-specific failure semantics.
    #[must_use]
    pub fn from_protocol_error(pool_id: PoolId, err: ProtocolError) -> Self {
        match err {
            ProtocolError::TickWindowExhausted { .. } => Self::TickWindowExhausted {
                pool_id,
                crossed_ticks: 0,
            },
            ProtocolError::CurveNoConvergence { .. } => Self::CurveNoConvergence { pool_id },
            ProtocolError::MarketExpired { expiry, now } => Self::PendleMarketExpired {
                pool_id,
                expiry,
                now,
            },
            ProtocolError::PoolPaused { .. } | ProtocolError::CapacityCapExceeded { .. } => {
                Self::VaultCapOrPaused { pool_id }
            }
            ProtocolError::HookDenied { .. } | ProtocolError::HookRequiresSimulation { .. } => {
                Self::DeniedHook { pool_id }
            }
            ProtocolError::InsufficientLiquidity { .. }
            | ProtocolError::ZeroInputAmount
            | ProtocolError::PendleDomainError { .. } => Self::InsufficientLiquidity { pool_id },
            ProtocolError::Math(km) => Self::KernelMath(km),
            ProtocolError::PoolState(ps) => Self::PoolState(ps),
            ProtocolError::InvalidParameters(msg) => Self::InvalidRequest(msg),
            other => Self::Infeasible(other.to_string()),
        }
    }

    /// Whether this error condemns only the trade being routed, so that
    /// [`crate::ConvexRouter::route_v2`] carries that trade over and routes the rest. Errors about
    /// the request or the snapshot as a whole fail the request instead.
    #[must_use]
    pub const fn is_trade_local(&self) -> bool {
        match self {
            Self::Infeasible(_)
            | Self::InsufficientOutput { .. }
            | Self::PriceDeviation { .. }
            | Self::CoverUnreachable { .. }
            | Self::CoverSearchIncomplete { .. }
            | Self::TokenAbsent { .. }
            | Self::GasUnpriced { .. }
            | Self::PoolState(_)
            | Self::TickWindowExhausted { .. }
            | Self::CurveNoConvergence { .. }
            | Self::PendleMarketExpired { .. }
            | Self::VaultCapOrPaused { .. }
            | Self::DeniedHook { .. }
            | Self::InsufficientLiquidity { .. }
            | Self::KernelMath(_)
            | Self::MathOverflow
            | Self::ConicSolver(_) => true,
            Self::ExternalQuoteDisabled
            | Self::ExternalQuoteUnverified(_)
            | Self::InvalidRequest(_)
            | Self::SnapshotMismatch { .. }
            | Self::InvalidSnapshot(_)
            | Self::CommitDiverged { .. }
            | Self::InvariantViolated(_)
            | Self::NettingViolation(_) => false,
        }
    }

    /// Maps this routing error to its canonical `SPEC-01` / `SPEC-06` diagnostic code.
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::ExternalQuoteDisabled => DiagCode::E4021,
            Self::ExternalQuoteUnverified(_) => DiagCode::E7004,
            Self::InvalidRequest(_) | Self::SnapshotMismatch { .. } | Self::NettingViolation(_) => {
                DiagCode::E3020
            }
            Self::Infeasible(_)
            | Self::InsufficientOutput { .. }
            | Self::PriceDeviation { .. }
            | Self::CoverUnreachable { .. }
            | Self::CoverSearchIncomplete { .. }
            | Self::TokenAbsent { .. }
            | Self::GasUnpriced { .. }
            | Self::CommitDiverged { .. }
            | Self::InvariantViolated(_)
            | Self::InvalidSnapshot(_)
            | Self::PoolState(_)
            | Self::TickWindowExhausted { .. }
            | Self::CurveNoConvergence { .. }
            | Self::PendleMarketExpired { .. }
            | Self::VaultCapOrPaused { .. }
            | Self::DeniedHook { .. }
            | Self::InsufficientLiquidity { .. }
            | Self::KernelMath(_)
            | Self::MathOverflow
            | Self::ConicSolver(_) => DiagCode::E6010,
        }
    }
}
