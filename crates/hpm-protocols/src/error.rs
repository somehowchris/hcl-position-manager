//! Typed, allocation-light error taxonomy for `hpm-protocols`.

use alloy_primitives::{Address, U256};
use hpm_domain::{AssetId, Chain, DiagCode, DomainError, ProtocolId, ReceiptStandard};
use hpm_kernel::KernelMathError;
use hpm_pool_state::{PoolId, PoolStateError};
use hpm_registry::RegistryError;

use crate::catalog::ProtocolVerb;

/// Concrete error enum returned by all `hpm-protocols` math, adapter, calldata, and discovery
/// operations (zero `anyhow`, zero panics, `&'static str` error metadata per `ADR-024`).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProtocolError {
    /// Checked integer fixed-point math failure from `hpm-kernel`.
    #[error("kernel math error: {0}")]
    Math(KernelMathError),
    /// Domain identifier or validation error.
    #[error("domain error: {0}")]
    Domain(#[from] DomainError),
    /// Pool-state lookup or structural error.
    #[error("pool-state error: {0}")]
    PoolState(#[from] PoolStateError),
    /// Contract registry lookup or verification error.
    #[error("registry error: {0}")]
    Registry(#[from] RegistryError),
    /// Swap or deposit input amount was zero.
    #[error("input amount must be strictly positive")]
    ZeroInputAmount,
    /// Pool lacks sufficient reserves or active liquidity to satisfy the swap.
    #[error("insufficient pool liquidity (pool={pool_id:?}): {detail}")]
    InsufficientLiquidity {
        /// Optional dense pool identifier.
        pool_id: Option<PoolId>,
        /// Static explanation.
        detail: &'static str,
    },
    /// CLMM trade attempted to cross beyond the hydrated initialized-tick window (`SPEC-06 §3.3`).
    ///
    /// Never extrapolates unhydrated liquidity!
    #[error(
        "hydrated CLMM tick window exhausted: current_tick={current_tick}, boundary_tick={boundary_tick}"
    )]
    TickWindowExhausted {
        /// Active tick when boundary was reached.
        current_tick: i32,
        /// Hydrated boundary tick that could not be crossed safely.
        boundary_tick: i32,
    },
    /// Target pool or vault is paused onchain.
    #[error("pool or vault is paused (pool={pool_id:?})")]
    PoolPaused {
        /// Optional dense pool identifier.
        pool_id: Option<PoolId>,
    },
    /// Deposit or redemption exceeded instantaneous onchain vault capacity cap (`maxDeposit`/`maxRedeem`).
    #[error("vault capacity cap exceeded: requested={requested}, max_allowed={max_allowed}")]
    CapacityCapExceeded {
        /// Requested input quantity.
        requested: U256,
        /// Onchain capacity cap.
        max_allowed: U256,
    },
    /// Curve StableSwap-NG Newton iteration did not converge within the Vyper 255-step bound.
    #[error("Curve StableSwap Newton solver failed to converge in {iterations} iterations")]
    CurveNoConvergence {
        /// Iteration limit reached.
        iterations: u16,
    },
    /// Pendle or Spectra market has reached or passed maturity (`now >= expiry`).
    #[error(
        "yield market expired at {expiry} (now={now}); swaps halted, use post-maturity redemption"
    )]
    MarketExpired {
        /// Market maturity Unix timestamp in seconds.
        expiry: u64,
        /// Current snapshot block timestamp in seconds.
        now: u64,
    },
    /// Pendle logit AMM proportion or implied-rate calculation left its valid convex domain.
    #[error("Pendle logit AMM out of valid domain: {detail}")]
    PendleDomainError {
        /// Static explanation.
        detail: &'static str,
    },
    /// Uniswap v4 pool uses a `HookPolicy::Denied` hook contract.
    #[error("Uniswap v4 hook {hooks} (flags=0x{flags:04x}) denied by HookPolicy")]
    HookDenied {
        /// Hook contract address.
        hooks: Address,
        /// Lower 14-bit hook permission flags.
        flags: u16,
    },
    /// Uniswap v4 pool uses a `HookPolicy::SimulationBounded` hook requiring local REVM execution.
    #[error("Uniswap v4 hook {hooks} (flags=0x{flags:04x}) requires REVM simulation")]
    HookRequiresSimulation {
        /// Hook contract address.
        hooks: Address,
        /// Lower 14-bit hook permission flags.
        flags: u16,
    },
    /// Incompatible receipt standard across nested protocol composition (`DiagCode::E3023`).
    #[error(
        "[{code}] incompatible receipt standard: expected {expected:?}, got {actual:?} ({detail})"
    )]
    IncompatibleReceiptStandard {
        /// Canonical diagnostic code (`DiagCode::E3023`).
        code: DiagCode,
        /// Required receipt standard for the downstream protocol slot.
        expected: ReceiptStandard,
        /// Produced receipt standard from the upstream protocol.
        actual: ReceiptStandard,
        /// Static guidance explaining how to bridge/wrap the position.
        detail: &'static str,
    },
    /// Incompatible asset identity across chain or token boundary (`DiagCode::E3020`).
    #[error("[{code}] asset mismatch: expected {expected}, got {actual}")]
    AssetMismatch {
        /// Canonical diagnostic code (`DiagCode::E3020`).
        code: DiagCode,
        /// Expected typed asset.
        expected: AssetId,
        /// Provided typed asset.
        actual: AssetId,
    },
    /// Protocol is not deployed or supported on the requested chain.
    #[error("protocol {protocol} is not supported on chain {chain}")]
    UnsupportedChain {
        /// Target protocol.
        protocol: ProtocolId,
        /// Target chain.
        chain: Chain,
    },
    /// Protocol adapter does not support the requested action verb.
    #[error("protocol {protocol} does not support verb {verb:?}")]
    UnsupportedVerb {
        /// Target protocol.
        protocol: ProtocolId,
        /// Requested verb.
        verb: ProtocolVerb,
    },
    /// Invalid or contradictory input parameters supplied to an adapter or math kernel.
    #[error("invalid protocol parameters: {0}")]
    InvalidParameters(&'static str),
    /// Required manifest contract ID was not found in `ContractRegistry`.
    #[error("manifest contract '{contract_id}' not found in registry")]
    ManifestContractMissing {
        /// Missing manifest contract ID.
        contract_id: &'static str,
    },
    /// Compound v2 / Moonwell returned a non-zero integer error code (`!= 0`).
    #[error("Compound v2 / Moonwell non-zero error code: {code}")]
    CompoundErrorCode {
        /// Returned onchain `uint256` error code.
        code: U256,
    },
    /// Lending action would violate minimum required health factor.
    #[error("health factor below required minimum ({min_bps} bps)")]
    HealthFactorBreach {
        /// Minimum health factor in basis points (`10_000 = 1.0x`).
        min_bps: u32,
    },
    /// Aave v4 spoke draw/add cap headroom exceeded.
    #[error("Aave v4 spoke cap exceeded: requested={requested}, available={available}")]
    SpokeCapExceeded {
        /// Requested supply or borrow amount.
        requested: U256,
        /// Remaining cap headroom on the spoke.
        available: U256,
    },
    /// Native ETH deposit would breach the mandatory ring-fenced gas reserve.
    #[error(
        "native gas reserve breached: balance={balance}, requested={requested}, min_reserve={min_reserve}"
    )]
    GasReserveBreach {
        /// Available native ETH balance.
        balance: U256,
        /// Requested wrap/spend amount.
        requested: U256,
        /// Minimum native gas reserve to keep ring-fenced.
        min_reserve: U256,
    },
    /// I/O or path-safety failure loading a declarative `.hcl` protocol module or manifest.
    #[error("protocol HCL module I/O error: {detail}")]
    ProtocolModuleIo {
        /// Human-readable error detail.
        detail: String,
    },
    /// TOML parse or schema validation error in `protocols/manifest.toml`.
    #[error("protocol manifest parse error: {detail}")]
    ProtocolManifestParse {
        /// Human-readable error detail.
        detail: String,
    },
    /// SHA-256 content-address verification failure for a pinned `.hcl` protocol module.
    #[error("protocol module '{module_id}' SHA-256 mismatch: expected {expected}, actual {actual}")]
    ProtocolModuleHashMismatch {
        /// Module identifier from `protocols/manifest.toml`.
        module_id: String,
        /// Expected lowercase hex SHA-256 digest.
        expected: String,
        /// Actual computed lowercase hex SHA-256 digest.
        actual: String,
    },
    /// Cycle detected in the `protocols/manifest.toml` module dependency graph.
    #[error("cycle detected in protocol module dependency graph involving '{module_path}'")]
    ProtocolModuleCycle {
        /// Module path where the cycle closed.
        module_path: String,
    },
    /// Requested declarative `.hcl` protocol module path was not registered.
    #[error("protocol module '{path}' not found in ProtocolModuleRegistry")]
    ProtocolModuleNotFound {
        /// Missing module source path.
        path: String,
    },
    /// `hpm-hcl` compilation of a protocol module or strategy emitted one or more error diagnostics.
    #[error("HCL compilation failed for '{module_path}' with {error_count} error(s): {summary}")]
    HclCompileFailed {
        /// Target module or strategy path.
        module_path: String,
        /// Number of error-level diagnostics emitted.
        error_count: usize,
        /// Concise diagnostic summary.
        summary: String,
    },
}

impl From<KernelMathError> for ProtocolError {
    fn from(value: KernelMathError) -> Self {
        Self::Math(value)
    }
}
