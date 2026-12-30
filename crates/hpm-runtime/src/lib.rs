#![doc = include_str!("../README.md")]

//! Top-level zero-`dyn` orchestration runtime gluing `compile -> plan & route -> lower & simulate
//! -> approve -> execute -> cross-chain saga -> historical wallet analytics`
//! (`SPEC-02`, `SPEC-03`, `SPEC-07`, `SPEC-08`).
//!
//! Strictly enforces:
//! - Zero first-party `dyn`, zero `unsafe`, zero `f32`/`f64`, zero non-test `unwrap`/`expect`/
//!   `panic!`/`as`-casts, and checked monetary arithmetic (`#![deny(clippy::arithmetic_side_effects)]`).
//! - Zero `alloy-signer-local` imports (all transaction signing delegates strictly to `hpm-exec`).
//! - Zero lossy broadcast channels, zero global REVM check disabling, zero third-party
//!   indexer HTTP APIs, and zero hardcoded held-out benchmark wallet addresses (`ADR-010`).

#![deny(clippy::arithmetic_side_effects)]

pub mod config;
pub mod error;
pub mod inventory;
pub mod runtime;
pub mod simulation_prices;
pub mod state;

pub use config::{DEFAULT_MAX_CALL_FRAMES, DEFAULT_MAX_STALE_BLOCKS, RuntimeConfig};
pub use error::RuntimeError;
pub use runtime::{
    AccountingEvaluationInput, AdvanceSagaRequest, AnalyzeWalletHistoryRequest,
    DesiredRouteValidationRequest, ExternalQuoteCompareOutput, ExternalQuoteCompareRequest,
    HpmRuntime, LiveRouteRequest, LowerAndSimulateOutput, LowerAndSimulateRequest,
    PlanAndRouteOutput, PlanAndRouteRequest, PlanInput, PostAsyncReapproval,
    PostAsyncResimAndApproval, RouteValidationOutput, RouteValidationRequest, SagaAdvanceOutcome,
    SimulationContextInput, WalletAnalyticsBundle, compiled_bundle_route_request,
    compiled_bundle_swaps, resolve_swap_leg_venue_strict, resolve_swap_leg_venue_with,
};
#[cfg(feature = "execution")]
pub use runtime::{ApprovalGrant, ExecuteApprovedRequest, ExecutionSigningInput};

/// Canonical schema version exposed by the runtime orchestrator.
pub const RUNTIME_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;
