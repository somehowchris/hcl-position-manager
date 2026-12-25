//! Zero-`dyn` End-to-End Runtime Orchestrator (`SPEC-02`, `SPEC-03`, `SPEC-07`, `SPEC-08`).
//!
//! Wires together every HPM subsystem with strict static dispatch and fail-closed security gates:
//! 1. `compile_hcl` (`hpm-hcl` + `hpm-registry`)
//! 2. `plan_and_route` (`hpm-flow` 5-pass DAG planner + `hpm-routing` convex optimizer over
//!    `hpm-indexer` active `Arc<PoolSnapshot>`)
//! 3. `lower_and_simulate` (`hpm-lowering` + `hpm-sim` local REVM 43 + `hpm-accounting` dual
//!    valuation / `ClaimGraph` + `hpm-flow::recompute_plan_output_approval_eligibility`, never
//!    self-approving!)
//! 4. `execute_approved` (explicit `ApprovalGrant` + `BoundaryProofEnvelope` -> `hpm-exec::Broadcaster`)
//! 5. `advance_cross_chain_saga` (`hpm-bridge::ArrivalVerifier` + `CrossChainSagaStore` atomic
//!    global CAS + mandatory `FC-07` fresh destination snapshot + fresh REVM re-sim + explicit
//!    re-approval before Wave 1+ execution)
//! 6. `analyze_wallet_history` (100% general arbitrary-wallet `hpm-indexer` discovery/history ->
//!    `hpm-accounting` TWR/MWR/LotLedger/CSV/JSON export)

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, OnceLock};

use alloy_primitives::{Address, B256, U256};
#[cfg(feature = "execution")]
use bytes::Bytes;
use hpm_accounting::{
    AcquisitionRequest, CashFlowKind, ClaimGraph, DeduplicatedNavSummary, DisposalRequest,
    DualValuationPolicy, LotLedger, UnwindValuationInput, build_historical_analytics_export,
    compute_dual_valuation, export_historical_csv, export_historical_json,
};
#[cfg(feature = "execution")]
use hpm_bridge::BoundarySubmissionClaim;
use hpm_bridge::{
    ApprovePostAsyncRequest, ArrivalCheckOutcome, ArrivalScanWindow, ArrivalVerificationRequest,
    ArrivalVerifier, BoundaryProofEnvelope, CrossChainSagaStore, ReservationCasOutcome,
    ReservationGrant, SagaBatchWriteOp, SagaRecord, SagaState, VerifiedArrival,
    validate_arrival_request_against_saga as bridge_validate_arrival_request_against_saga,
};
#[cfg(feature = "execution")]
use hpm_domain::SimulationCertificate;
use hpm_domain::{
    AssetId, AssetKind, BundleSimulationRef, Chain, CostBasisMethod, Diagnostic, DualValuation,
    ExecutionId, ExecutionTarget, HistoricalAnalyticsExport, Known, PlanId, PositionId, ProtocolId,
    ProtocolVersion, RiskMandate, SwapWireAbi,
};
#[cfg(feature = "execution")]
use hpm_exec::{
    BroadcastAuthorization, BroadcastReceipt, BroadcastedTx, Broadcaster, ExecutionMode,
    ExecutionSigner, ReconciliationOutcome,
};
#[cfg(feature = "execution")]
use hpm_execution_ir::LoweredBundle;
use hpm_flow::{
    FlowDagArena, FlowPlanOutput, FlowPlanner, FlowPlannerConfig, VerifiedBundleAttestation,
    recompute_plan_output_approval_eligibility,
};
use hpm_hcl::{CompileOptions, CompileOutcome, CompiledProgram, compile_str};
use hpm_indexer::{
    CashflowDirection, DEFAULT_ACTIVE_BIN_WINDOW, DEFAULT_ACTIVE_TICK_WINDOW_WORDS,
    DeltaSyncEngine, DeltaSyncReport, IndexerStore, LazyPageCache, WalletDiscoveryReport,
    WalletDiscoveryRequest, WalletHistoryReport, WalletHistoryRequest, discover_wallet_positions,
    hydrate_candidate_pages_for_snapshot, reconstruct_wallet_history,
};
use hpm_lowering::{
    CANONICAL_PERMIT2_ADDRESS, CurveLiquidityAbi, CurveSelectorKind, LoweringPolicy,
    LoweringRequest, SealedBundle, ShiftedWireKind, SwapVenueEncoding,
    attach_sealed_to_atomic_bundle, lower_bundle, resolve_manifest_router,
};
use hpm_pool_state::{
    BinFlavor, ClmmFlavor, CurveStableFlavor, HookPolicy, PmmFlavor, PoolKindTag, PoolSnapshot,
    PoolVenueMeta, ShiftedFlavor, SolidlyCurveKind, WrapperMode,
};
use hpm_protocols::amm_registry::{
    DiscoveryAdapterKind, factory_registry_for_protocol_wire, router_for_protocol_wire,
    router_for_venue_wire, venue_by_factory, venues_by_factory,
};
use hpm_protocols::protocol_from_manifest_fields;
use hpm_registry::ContractRegistry;
use hpm_routing::{
    ConvexRouter, ExternalQuoteComparison, ExternalQuoteOptIn, ExternalQuoteSubmission,
    RouteCandidate, RouteRequest, RoutingError, RoutingResult, SwapLeg,
    compute_external_calldata_hash,
};
use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, SnapshotHeader};
use hpm_sim::{
    AssetBasePrice, BaseL1FeeConfig, ContractVerificationSpec, ErpcForkDb, ExpectedOutputCheck,
    HealthReading, PostConditionEnforcement, ProtocolHealthProbe, RegistryEnforcement,
    SimBackendDb, SimulationBlockMode, SimulationOutput, SimulationRequest, Simulator,
    TrackedAllowanceQuery, TrackedBalanceQuery, VerifiedExternalQuoteReceipt,
    VerifiedExternalQuoteRequest, compare_local_vs_external_quote,
    simulate_verified_external_quote,
};
use parking_lot::Mutex;
use url::Url;

use crate::config::RuntimeConfig;
use crate::error::RuntimeError;

mod route_validation;
pub use route_validation::{
    DesiredRouteValidationRequest, LiveRouteRequest, RouteValidationOutput, RouteValidationRequest,
    compiled_bundle_route_request, compiled_bundle_swaps,
};

/// Closed input selector for [`HpmRuntime::plan_and_route`] (static dispatch, zero `dyn`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-variant flow planning input ontology (compiled IR vs pre-built FlowDagArena)"
)]
#[derive(Debug)]
pub enum PlanInput<'a> {
    /// Lift a compiled Stage-1 [`CompiledProgram`] into a [`FlowDagArena`] automatically.
    Compiled {
        /// Stage-1 compiled HCL program.
        program: &'a CompiledProgram,
        /// Optional backend target override (defaults to `config.default_target`).
        default_target: Option<ExecutionTarget>,
        /// Originating sender EOA address.
        default_sender: Address,
        /// Target onchain executor address.
        default_executor: Address,
    },
    /// Plan directly over an already constructed [`FlowDagArena`].
    Arena(FlowDagArena),
}

impl PlanInput<'_> {
    /// Lifts a strategy into the chosen concrete backend, preserving its SSA node identities.
    ///
    /// # Errors
    ///
    /// Returns an error if the strategy cannot be lifted into a flow arena.
    pub fn for_backend(
        program: &CompiledProgram,
        target: ExecutionTarget,
        sender: Address,
        executor: Address,
    ) -> Result<Self, RuntimeError> {
        let mut arena = FlowDagArena::from_program_ir(&program.ir, target, sender, executor)?;
        for vertex in arena.vertices_mut() {
            vertex.target = target;
        }
        Ok(Self::Arena(arena))
    }
}

/// Request payload for [`HpmRuntime::plan_and_route`].
#[derive(Debug)]
pub struct PlanAndRouteRequest<'a> {
    /// Compiled HCL program or pre-built Flow DAG arena.
    pub input: PlanInput<'a>,
    /// Optional 5-pass planner configuration override (defaults from [`RuntimeConfig`]).
    pub planner_config: Option<FlowPlannerConfig>,
    /// Initial diagnostics carried forward from earlier stages.
    pub initial_diagnostics: Vec<Diagnostic>,
    /// Optional multi-hop convex CFMM routing request executed over the pinned pool snapshot.
    pub route_request: Option<&'a RouteRequest>,
    /// Optional explicit immutable `Arc<PoolSnapshot>` (falls back to `IndexerStore::active_snapshot`).
    pub pool_snapshot: Option<Arc<PoolSnapshot>>,
}

/// Output produced by [`HpmRuntime::plan_and_route`].
#[derive(Clone, Debug)]
pub struct PlanAndRouteOutput {
    /// 5-pass planned execution DAG (`response.can_approve` remains `false` until simulated & attested).
    pub plan: FlowPlanOutput,
    /// Optional pure deterministic convex routing result over the active `PoolSnapshot`.
    pub route: Option<RoutingResult>,
}

/// Optional `hpm-accounting` dual-valuation and [`ClaimGraph`] evaluation inputs passed to
/// [`HpmRuntime::lower_and_simulate`].
#[derive(Debug)]
pub struct AccountingEvaluationInput<'a> {
    /// Mark-to-model valuation input with honest [`Known`] freshness.
    pub mark_input: Known<U256>,
    /// Capacity-bounded realizable unwind valuation input (`FC-09`).
    pub unwind_input: &'a UnwindValuationInput,
    /// Freshness and spread classification policy.
    pub policy: DualValuationPolicy,
    /// Optional unique custody-root claim graph for deduplicated portfolio NAV summary (`FC-09`).
    pub claim_graph: Option<&'a ClaimGraph>,
}

/// Chain-specific local REVM context and safety-guard parameters for [`HpmRuntime::lower_and_simulate`].
#[derive(Clone, Debug)]
pub struct SimulationContextInput {
    /// Owning execution plan identifier.
    pub plan_id: PlanId,
    /// Pinned EIP-1898 snapshot header matching `lowering_request.block_ref`.
    pub header: SnapshotHeader,
    /// Hypothetical child block vs. historical pre-tx replay mode.
    pub block_mode: SimulationBlockMode,
    /// Block coinbase / beneficiary address.
    pub beneficiary: Address,
    /// Explicit block `PREVRANDAO` value (NEVER silently substituted with `header.block_hash`).
    pub prevrandao: B256,
    /// Base L1 data fee & Jovian operator fee configuration (ignored on Ethereum Mainnet).
    pub base_l1_fee_config: BaseL1FeeConfig,
    /// Governing operator [`RiskMandate`] passed directly into local REVM simulation (owned, zero clone).
    pub mandate: RiskMandate,
    /// Optional denominator currency override (defaults to `config.base_currency`).
    pub base_currency: Option<AssetId>,
    /// Optional post-condition guard enforcement override (defaults to `config.postcondition_enforcement`).
    pub postcondition_enforcement: Option<PostConditionEnforcement>,
    /// Optional manifest registry enforcement override (defaults to `config.registry_enforcement`).
    pub registry_enforcement: Option<RegistryEnforcement>,
    /// Additional pre-state contract/proxy verification descriptors (`FC-02`).
    pub contract_checks: Vec<ContractVerificationSpec>,
    /// Tracked `(account, token)` ERC-20 pairs observed pre/post via `balanceOf`.
    pub tracked_balances: Vec<TrackedBalanceQuery>,
    /// Tracked `(owner, token, spender)` ERC-20 tuples observed pre/post via `allowance`.
    pub tracked_allowances: Vec<TrackedAllowanceQuery>,
    /// Spenders allowed to retain non-zero bounded allowances.
    pub allowed_spenders: BTreeSet<Address>,
    /// Recipients allowed to receive positive token/ETH outflows.
    pub allowed_recipients: BTreeSet<Address>,
    /// Additional managed custody accounts included in net base-value drain checks (`E5010`).
    pub managed_accounts: BTreeSet<Address>,
    /// Explicit allowlist of known legacy void-returning ERC-20 tokens.
    pub void_return_erc20_allowlist: BTreeSet<Address>,
    /// Optional expected Gnosis Safe module address.
    pub expected_safe_module: Option<Address>,
    /// Asset -> `base_currency` conversion prices for net base-value drain & gas valuation.
    pub asset_prices: BTreeMap<AssetId, AssetBasePrice>,
    /// Optional override for post-simulation realizable unwind value.
    pub realizable_unwind_override_base: Option<u128>,
    /// Optional pre-supplied lending health readings.
    pub health_readings: Vec<HealthReading>,
    /// Live post-simulation lending health probes executed against REVM state overlay.
    pub health_probes: Vec<ProtocolHealthProbe>,
    /// Optional expected swap / post-condition output checks.
    pub expected_outputs: Vec<ExpectedOutputCheck>,
    /// Optional maximum call-frame budget override (defaults to `config.max_call_frames`).
    pub max_call_frames: Option<usize>,
}

/// Request payload for [`HpmRuntime::lower_and_simulate`].
#[derive(Debug)]
pub struct LowerAndSimulateRequest<'a> {
    /// Concrete lowering specification (sealed BEFORE REVM simulation per `ADR-016`).
    pub lowering_request: &'a LoweringRequest,
    /// Optional lowering policy override (defaults to `config.lowering_policy`).
    pub lowering_policy: Option<&'a LoweringPolicy>,
    /// Static-dispatch local REVM state backend (`OfflineWitness` or `ErpcFork`).
    pub backend: SimBackendDb,
    /// Local REVM simulation context and guard parameters.
    pub sim_context: SimulationContextInput,
    /// Optional `hpm-accounting` dual-valuation and `ClaimGraph` evaluation inputs.
    pub accounting: Option<AccountingEvaluationInput<'a>>,
    /// Optional mutable [`FlowPlanOutput`] to bind sealed digests, simulation results, and
    /// recompute `can_approve` fail-closed.
    pub plan_output: Option<&'a mut FlowPlanOutput>,
    /// Optional externally supplied operator approval digest.
    ///
    /// **NEVER self-approving:** when `None`, `recompute_plan_output_approval_eligibility` receives
    /// zero attestations and `plan_output.response.can_approve` strictly stays `false`!
    pub expected_approval_digest: Option<B256>,
    /// Current wall-clock Unix timestamp in seconds.
    pub now_unix_secs: u64,
}

/// Complete output from [`HpmRuntime::lower_and_simulate`].
#[derive(Clone, Debug)]
pub struct LowerAndSimulateOutput {
    /// Immutable sealed lowered execution bundle with canonical `ExecutionId`.
    pub sealed: SealedBundle,
    /// Complete local REVM 43 simulation report, call frames, access list, and receipts.
    pub simulation: SimulationOutput,
    /// Explicit `hpm-accounting` dual valuation when [`AccountingEvaluationInput`] was supplied
    /// (`None` when the simulation's canonical `report.dual_valuation` is authoritative — avoids
    /// redundant heap clones; access either via [`Self::dual_valuation`]).
    pub accounting_dual_valuation: Option<DualValuation>,
    /// Optional deduplicated [`ClaimGraph`] NAV summary (`FC-09`).
    pub nav_summary: Option<DeduplicatedNavSummary>,
    /// Result of [`recompute_plan_output_approval_eligibility`] when `plan_output` was provided
    /// (`false` whenever no external `expected_approval_digest` was supplied!).
    pub approval_eligible: bool,
}

impl LowerAndSimulateOutput {
    /// Borrows the authoritative [`DualValuation`] without cloning: returns the explicit
    /// `hpm-accounting` evaluation when supplied, otherwise `self.simulation.report.dual_valuation`.
    #[must_use]
    pub fn dual_valuation(&self) -> &DualValuation {
        self.accounting_dual_valuation
            .as_ref()
            .unwrap_or(&self.simulation.report.dual_valuation)
    }
}

/// Request payload for [`HpmRuntime::simulate_and_compare_external_quote`] (`M18` / `SPEC-06 §5.5`).
///
/// Runs actual local REVM 43 simulation over the external quote's concrete `(target, calldata)`
/// pinned at `snapshot_block_hash`, verifies the committed call frame executed those exact bytes,
/// derives a bound [`VerifiedExternalQuoteReceipt`], and compares apples-to-apples against the
/// REVM-verified local convex route candidate.
#[derive(Debug)]
pub struct ExternalQuoteCompareRequest<'a> {
    /// Local REVM-verified Stage-5 route candidate (`RevmVerificationState::Verified`).
    pub local_candidate: &'a RouteCandidate,
    /// External provider quote submission (informational quote + pinned `(target, calldata_hash)`).
    pub external_submission: &'a ExternalQuoteSubmission,
    /// Exact external swap router calldata bytes whose `keccak256` must equal
    /// `external_submission.calldata_hash`.
    pub external_calldata: &'a [u8],
    /// Concrete lowering request wrapping the external swap execution pinned at
    /// `external_submission.snapshot_block_hash`.
    pub external_lowering_request: &'a LoweringRequest,
    /// Optional lowering policy override.
    pub lowering_policy: Option<&'a LoweringPolicy>,
    /// Local REVM 43 state backend pinned at `external_submission.snapshot_block_hash`.
    pub backend: SimBackendDb,
    /// Local REVM 43 simulation context pinned at `external_submission.snapshot_block_hash`.
    pub sim_context: SimulationContextInput,
    /// Recipient address whose REVM `token_out` balance delta measures `revm_amount_out`.
    pub recipient: Address,
    /// Pinned [`PoolSnapshot`] used for fail-closed Stage-3 dimensional gas conversion
    /// (`convert_wei_fee_to_token_units_ceil`).
    pub pool_snapshot: &'a PoolSnapshot,
    /// Explicit operator opt-in (`ExternalQuoteOptIn::AllowedOneInchV6` required; `Disabled`
    /// fails closed with `E4021`).
    pub opt_in: ExternalQuoteOptIn,
    /// Current wall-clock Unix timestamp in seconds.
    pub now_unix_secs: u64,
}

/// Complete REVM-bound Stage-5 external quote comparison output (`M18`).
#[derive(Clone, Debug)]
pub struct ExternalQuoteCompareOutput {
    /// Stage-5 apples-to-apples winner selection comparing local convex vs external REVM net output.
    pub comparison: ExternalQuoteComparison,
    /// Bound local REVM 43 verification receipt proving `(target, calldata_hash, snapshot_block_hash)`.
    pub receipt: VerifiedExternalQuoteReceipt,
    /// Full local REVM 43 simulation output for the external quote transaction.
    pub simulation: LowerAndSimulateOutput,
}

/// Explicit caller-supplied approval authorization passed to [`HpmRuntime::execute_approved`].
///
/// Forces the caller to pass both `execution_id` and `expected_approval_digest` explicitly out of
/// band (NEVER synthesized internally from `SimulationCertificate`).
#[cfg(feature = "execution")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApprovalGrant {
    /// Approved canonical [`ExecutionId`] of the lowered bundle.
    pub execution_id: ExecutionId,
    /// Independently held expected operator `approval_digest`.
    pub expected_approval_digest: B256,
    /// Current wall-clock Unix timestamp in seconds.
    pub now_unix_secs: u64,
    /// Explicit execution mode (`DryRunPreview` is strictly rejected fail-closed!).
    pub mode: ExecutionMode,
}

/// Closed signing material input for [`HpmRuntime::execute_approved`] (strictly isolated through
/// `hpm-exec` — zero `alloy-signer-local` imports in `hpm-runtime`!).
#[cfg(feature = "execution")]
#[expect(
    clippy::exhaustive_enums,
    reason = "closed signing dispatch ontology delegating exclusively to hpm-exec"
)]
#[derive(Debug)]
pub enum ExecutionSigningInput<'a> {
    /// Sign sealed transactions inside `hpm-exec` using a local or encrypted-keystore signer.
    Signer(&'a ExecutionSigner),
    /// Submit externally signed raw EIP-2718 RLP transactions (EIP-1193 / `WalletConnect` / QR).
    ExternallySignedRawTxs(&'a [Bytes]),
}

/// Request payload for [`HpmRuntime::execute_approved`].
///
/// For Wave 1+ bundles (`bundle.wave >= 1 || !bundle.required_boundaries.is_empty()`),
/// [`HpmRuntime::execute_approved`] NEVER accepts detached caller-supplied boundary proofs or raw
/// debit amounts: it mints a sealed [`hpm_sim::CertifiedWaveSpendAttestation`] directly from
/// `simulation` (`SimulationOutput::certify_wave_spend_for_recipient`) and acquires an exclusive
/// linear [`BoundarySubmissionClaim`] from [`CrossChainSagaStore`] (`R3-B2`).
#[cfg(feature = "execution")]
#[derive(Debug)]
pub struct ExecuteApprovedRequest<'a> {
    /// Concrete lowered bundle to verify byte-for-byte and broadcast.
    pub bundle: &'a LoweredBundle,
    /// Concrete REVM [`SimulationCertificate`] (`None` is rejected fail-closed!).
    pub certificate: Option<&'a SimulationCertificate>,
    /// Full local REVM 43 [`SimulationOutput`] corresponding to `certificate` (mandatory for
    /// Wave 1+ bundles so `execute_approved` mints a sealed
    /// [`hpm_sim::CertifiedWaveSpendAttestation`] authenticating actual bundle spend debit before
    /// acquiring an exclusive live [`BoundarySubmissionClaim`], `R3-B2`).
    pub simulation: Option<&'a SimulationOutput>,
    /// Explicit caller-supplied approval grant (`expected_approval_digest` + `now_unix_secs`).
    pub grant: ApprovalGrant,
    /// Isolated `hpm-exec` signer or externally signed raw EIP-2718 bytes.
    pub signing: ExecutionSigningInput<'a>,
}

/// Explicit post-arrival operator re-approval bound to a fresh destination snapshot and fresh REVM
/// simulation (`FC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PostAsyncReapproval {
    /// Independently held expected operator `approval_digest` for the freshly re-simulated Wave 1+
    /// bundle.
    pub expected_approval_digest: B256,
    /// Exact destination spend amount (`0 < approved_spend_amount <= verified_delivered_amount`).
    pub approved_spend_amount: U256,
    /// Post-async approval expiration Unix timestamp in seconds (`now < expires_at`).
    pub expires_at_unix_secs: u64,
    /// Current wall-clock Unix timestamp in seconds.
    pub now_unix_secs: u64,
}

/// Fresh post-arrival destination lowering + REVM re-simulation + explicit re-approval bundle
/// enforced by [`HpmRuntime::advance_cross_chain_saga`] before Wave 1+ execution (`FC-07`).
#[derive(Debug)]
pub struct PostAsyncResimAndApproval<'a> {
    /// Fresh destination bundle lowering request (MUST have `wave >= 1`, `chain == dst_chain`,
    /// `required_boundaries` containing `saga.boundary_id`, and `block_ref.number >= dst_block_number`).
    pub lowering_request: &'a LoweringRequest,
    /// Optional lowering policy override.
    pub lowering_policy: Option<&'a LoweringPolicy>,
    /// Fresh local REVM state backend pinned at `sim_context.header` (post-arrival destination state!).
    pub backend: SimBackendDb,
    /// Fresh post-arrival REVM simulation context.
    pub sim_context: SimulationContextInput,
    /// Optional `hpm-accounting` dual-valuation and `ClaimGraph` inputs.
    pub accounting: Option<AccountingEvaluationInput<'a>>,
    /// Explicit operator re-approval bound to the fresh simulation certificate.
    pub reapproval: PostAsyncReapproval,
}

/// Request payload for [`HpmRuntime::advance_cross_chain_saga`].
#[derive(Debug)]
pub struct AdvanceSagaRequest<'a> {
    /// Durable saga identifier stored in [`CrossChainSagaStore`].
    pub saga_id: B256,
    /// Strictly RPC-only arrival verification probe (`hpm-bridge::ArrivalVerifier`).
    pub arrival_request: ArrivalVerificationRequest,
    /// Inclusive destination block scan window and finality policy.
    pub scan_window: ArrivalScanWindow,
    /// Current wall-clock Unix timestamp in seconds.
    pub now_unix_secs: u64,
    /// Optional fresh destination re-simulation + explicit re-approval executed ONLY after
    /// finalized credit is atomically reserved (`FC-07`).
    pub post_async_resim: Option<PostAsyncResimAndApproval<'a>>,
}

/// Closed state-progression outcome emitted by [`HpmRuntime::advance_cross_chain_saga`].
#[expect(
    clippy::exhaustive_enums,
    clippy::large_enum_variant,
    reason = "closed cold-path cross-chain saga advancement ontology enforcing FC-07 post-async re-simulation"
)]
#[derive(Clone, Debug)]
pub enum SagaAdvanceOutcome {
    /// Destination fill log has not appeared onchain yet.
    Pending {
        /// Current saga state snapshot.
        saga: SagaRecord,
    },
    /// Destination fill observed onchain, awaiting confirmation depth / finality.
    ObservedUnfinalized {
        /// Updated saga record in [`SagaState::DestFillObserved`].
        saga: SagaRecord,
        /// Observed destination block hash.
        dst_block_hash: B256,
        /// Observed destination block number.
        dst_block_number: u64,
    },
    /// Unfinalized destination fill was evicted by a chain reorg and scrubbed cleanly.
    DestReorged {
        /// Updated saga record in [`SagaState::DestReorged`].
        saga: SagaRecord,
        /// Evicted non-canonical destination block hash.
        evicted_block_hash: B256,
    },
    /// Competing saga already won the atomic global `receipt_res` CAS; this saga was superseded.
    DuplicateSuperseded {
        /// Updated saga record in [`SagaState::DuplicateSuperseded`].
        saga: SagaRecord,
        /// Winning saga ID that holds the unique reservation.
        winner_saga_id: B256,
    },
    /// Bridge stalled past SLA or destination execution failed (including attestation-honest CCTP
    /// v2 burns — NEVER claiming automatic source refund!).
    NeedsManualRelay {
        /// Updated saga record in [`SagaState::NeedsManualRelay`].
        saga: SagaRecord,
        /// Human-readable diagnostic note.
        reason: Cow<'static, str>,
    },
    /// Refundable bridge crossed `fill_deadline_unix_secs` and entered timeout reconciliation.
    TimeoutReconcile {
        /// Updated saga record in [`SagaState::TimeoutReconcile`].
        saga: SagaRecord,
    },
    /// Destination credit is atomically reserved (`receipt_res` CAS won!), and Wave 1+ now awaits a
    /// fresh destination snapshot + fresh REVM re-simulation + explicit operator re-approval (`FC-07`).
    CreditReservedRequiresFreshResim {
        /// Updated saga record in [`SagaState::CreditReserved`].
        saga: SagaRecord,
        /// Atomic global reservation grant.
        grant: ReservationGrant,
    },
    /// Fresh post-arrival destination snapshot, fresh REVM re-simulation, and explicit operator
    /// re-approval all passed; authenticated [`BoundaryProofEnvelope`] is ready for
    /// `HpmRuntime::execute_approved`.
    PostAsyncApproved {
        /// Updated saga record in [`SagaState::PostAsyncApproved`].
        saga: SagaRecord,
        /// Authenticated `FC-07` boundary reservation proof envelope for `hpm-exec`.
        proof_envelope: BoundaryProofEnvelope,
        /// Freshly lowered & REVM-simulated Wave 1+ bundle output.
        lowered_and_simulated: Box<LowerAndSimulateOutput>,
    },
    /// Saga was already in a terminal or custody-hold state with no further automatic transition.
    UnchangedTerminal {
        /// Existing durable saga record.
        saga: SagaRecord,
    },
}

/// Request payload for [`HpmRuntime::analyze_wallet_history`] (100% general arbitrary wallet —
/// ZERO hardcoded addresses per `ADR-010`).
#[derive(Clone, Debug)]
pub struct AnalyzeWalletHistoryRequest {
    /// Generalized arbitrary-wallet discovery probe request.
    pub discovery: WalletDiscoveryRequest,
    /// Generalized arbitrary-wallet historical checkpoint reconstruction request.
    pub history: WalletHistoryRequest,
    /// Optional cost-basis method override (defaults to `config.cost_basis_method`).
    pub cost_basis_method: Option<CostBasisMethod>,
    /// Optional maximum staleness threshold in blocks (defaults to `config.max_stale_blocks`).
    pub max_stale_blocks: Option<u64>,
}

/// Complete generalized arbitrary-wallet historical analytics bundle emitted by
/// [`HpmRuntime::analyze_wallet_history`].
#[derive(Clone, Debug)]
pub struct WalletAnalyticsBundle {
    /// Current-snapshot RPC-only position discovery report.
    pub discovery: WalletDiscoveryReport,
    /// Chronological archive RPC historical checkpoints & external cashflows.
    pub history: WalletHistoryReport,
    /// Reconciled tax-lot ledger populated from start-block opening holdings and chronological
    /// window cashflows under the active [`CostBasisMethod`].
    pub lot_ledger: LotLedger,
    /// Honest incomplete-accounting warnings (unpriced opening holdings, unpriced cashflows, or
    /// insufficient inventory during lot relief — NEVER silently swallowed!).
    pub lot_accounting_warnings: Vec<String>,
    /// Canonical `hpm-accounting` historical analytics export (TWR, MWR, max drawdown, rows).
    pub export: HistoricalAnalyticsExport,
    /// Deterministic RFC 4180 CSV export string.
    pub csv: String,
    /// Canonical pretty-printed JSON export string.
    pub json: String,
}

/// Maximum number of pinned [`ErpcForkDb`] instances retained across operations on one
/// [`HpmRuntime`] (one per active EVM chain: Ethereum Mainnet, Base, Optimism, Arbitrum One).
const MAX_CACHED_FORK_DBS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ForkErpcSource {
    Derived,
    Explicit,
}

/// Zero-`dyn` end-to-end runtime orchestrator (`SPEC-02`, `SPEC-03`, `SPEC-07`, `SPEC-08`).
///
/// Ties together compilation, 5-pass DAG planning, convex CFMM routing, concrete lowering, local
/// REVM 43 simulation, dual-valuation / `ClaimGraph` accounting, `ExecutionId`-gated broadcasting,
/// cross-chain saga progression, and generalized arbitrary-wallet historical analytics.
pub struct HpmRuntime {
    config: RuntimeConfig,
    registry: Arc<ContractRegistry>,
    erpc: Option<Arc<ErpcClient>>,
    fork_erpc: OnceLock<Arc<ErpcClient>>,
    fork_erpc_source: ForkErpcSource,
    fork_erpc_init: Mutex<()>,
    fork_db_cache: Mutex<Vec<(SnapshotHeader, ErpcForkDb)>>,
    indexer_store: Option<Arc<IndexerStore>>,
    saga_store: Option<Arc<CrossChainSagaStore>>,
    #[cfg(feature = "execution")]
    broadcaster: Option<Arc<Broadcaster>>,
    router: Mutex<ConvexRouter>,
    lazy_route_pages: LazyPageCache,
}

impl fmt::Debug for HpmRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut dbg = f.debug_struct("HpmRuntime");
        dbg.field("config", &self.config)
            .field("has_erpc", &self.erpc.is_some())
            .field("has_fork_erpc", &self.fork_erpc.get().is_some())
            .field("cached_fork_dbs", &self.fork_db_cache.lock().len())
            .field("has_indexer_store", &self.indexer_store.is_some())
            .field("has_saga_store", &self.saga_store.is_some());
        #[cfg(feature = "execution")]
        dbg.field("has_broadcaster", &self.broadcaster.is_some());
        dbg.finish_non_exhaustive()
    }
}

impl HpmRuntime {
    /// Creates a new [`HpmRuntime`] with its configuration and verified [`ContractRegistry`].
    #[must_use]
    pub fn new(config: RuntimeConfig, registry: Arc<ContractRegistry>) -> Self {
        Self {
            config,
            registry,
            erpc: None,
            fork_erpc: OnceLock::new(),
            fork_erpc_source: ForkErpcSource::Derived,
            fork_erpc_init: Mutex::new(()),
            fork_db_cache: Mutex::new(Vec::new()),
            indexer_store: None,
            saga_store: None,
            #[cfg(feature = "execution")]
            broadcaster: None,
            router: Mutex::new(ConvexRouter::new()),
            lazy_route_pages: LazyPageCache::new(),
        }
    }

    /// Attaches a strictly RPC-only [`ErpcClient`], invalidating any previously cached derived
    /// fork client and cached [`ErpcForkDb`] handles so subsequent fork reads target the new
    /// client.
    #[must_use]
    pub fn with_erpc(mut self, erpc: Arc<ErpcClient>) -> Self {
        self.erpc = Some(erpc);
        if self.fork_erpc_source == ForkErpcSource::Derived {
            self.fork_erpc = OnceLock::new();
            let evicted = std::mem::take(self.fork_db_cache.get_mut());
            drop(evicted);
        }
        self
    }

    /// Attaches an independent dedicated [`ErpcClient`] pool for `ErpcForkDb`'s OS-thread Tokio
    /// runtime so live REVM fork DBs reuse a single isolated HTTP client without cloning config,
    /// invalidating any previously cached [`ErpcForkDb`] handles.
    #[must_use]
    pub fn with_fork_erpc(mut self, fork_erpc: Arc<ErpcClient>) -> Self {
        self.fork_erpc = OnceLock::from(fork_erpc);
        self.fork_erpc_source = ForkErpcSource::Explicit;
        let evicted = std::mem::take(self.fork_db_cache.get_mut());
        drop(evicted);
        self
    }

    /// Attaches a durable [`IndexerStore`] serving immutable `Arc<PoolSnapshot>`s and history caches.
    #[must_use]
    pub fn with_indexer_store(mut self, store: Arc<IndexerStore>) -> Self {
        self.indexer_store = Some(store);
        self
    }

    /// Attaches a durable ACID `redb` [`CrossChainSagaStore`].
    #[must_use]
    pub fn with_saga_store(mut self, store: Arc<CrossChainSagaStore>) -> Self {
        self.saga_store = Some(store);
        self
    }

    /// Attaches an `ExecutionId`-gated, journal-before-broadcast [`Broadcaster`].
    #[cfg(feature = "execution")]
    #[must_use]
    pub fn with_broadcaster(mut self, broadcaster: Arc<Broadcaster>) -> Self {
        self.broadcaster = Some(broadcaster);
        self
    }

    /// Borrows the runtime configuration.
    #[must_use]
    pub const fn config(&self) -> &RuntimeConfig {
        &self.config
    }

    /// Borrows the verified [`ContractRegistry`].
    #[must_use]
    pub fn registry(&self) -> &ContractRegistry {
        self.registry.as_ref()
    }

    /// Deterministically resolves a routed [`SwapLeg`] into its exact [`SwapVenueEncoding`]
    /// using pinned [`PoolVenueMeta`] (`protocol_id`, `version`, `wire_abi`, `venue_anchor`),
    /// the wire-specific deployment registry, and this runtime's verified [`ContractRegistry`].
    /// A caller-supplied lookup is available when the runtime permits unregistered dry runs.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::VenueResolution`] fail-closed if the pool lacks required snapshot
    /// rows, uses an unsupported native asset or denied `UniV4` hook, or lacks a verified router.
    pub fn resolve_swap_leg_venue_with<F>(
        &self,
        leg: &SwapLeg,
        snapshot: &PoolSnapshot,
        chain: Chain,
        router_lookup: F,
    ) -> Result<SwapVenueEncoding, RuntimeError>
    where
        F: Fn(Chain, ProtocolId, Address) -> Option<Address>,
    {
        let dynamic_router = if let (Some(store), Some(meta)) =
            (self.indexer_store(), snapshot.venue_meta(leg.pool_id))
            && let Some(parent) =
                factory_registry_for_protocol_wire(chain, meta.protocol_id, meta.wire_abi)
            && store.get_factory_registry_parent_at(
                chain,
                meta.venue_anchor.to_address(),
                snapshot.header.block_number,
            )? == Some(parent)
        {
            router_for_protocol_wire(chain, meta.protocol_id, meta.wire_abi)
        } else {
            None
        };
        let strict = self.config.registry_enforcement
            == RegistryEnforcement::RequireManifestForCertification;
        if strict {
            require_venue_provenance(leg, snapshot, self.registry(), chain, dynamic_router)?;
        }
        resolve_swap_leg_venue_with(
            leg,
            snapshot,
            self.registry(),
            chain,
            |chain, protocol, anchor| {
                dynamic_router.or_else(|| {
                    if strict {
                        None
                    } else {
                        router_lookup(chain, protocol, anchor)
                    }
                })
            },
        )
    }

    /// Returns a zero-cost `Arc` handle to the configured [`ErpcClient`], if present.
    #[must_use]
    pub fn erpc(&self) -> Option<Arc<ErpcClient>> {
        self.erpc.as_ref().map(Arc::clone)
    }

    /// Borrows the configured [`IndexerStore`], if present.
    #[must_use]
    pub fn indexer_store(&self) -> Option<&IndexerStore> {
        self.indexer_store.as_deref()
    }

    /// Borrows the configured [`CrossChainSagaStore`], if present.
    #[must_use]
    pub fn saga_store(&self) -> Option<&CrossChainSagaStore> {
        self.saga_store.as_deref()
    }

    /// Borrows the configured [`Broadcaster`], if present.
    #[cfg(feature = "execution")]
    #[must_use]
    pub fn broadcaster(&self) -> Option<&Broadcaster> {
        self.broadcaster.as_deref()
    }

    /// Constructs or reuses a live EIP-1898 block-hash-pinned [`SimBackendDb::ErpcFork`] backed by
    /// this runtime's [`ErpcClient`] with ZERO caller nonce overrides (`FC-08` compliant).
    ///
    /// Maintains a bounded 4-entry LRU cache keyed by exact [`SnapshotHeader`] equality so
    /// repeated operations pinned to the same block share warm bytecode/account/storage/gas-quote
    /// caches via `O(1)` [`ErpcForkDb::share`] without spawning redundant RPC bridge threads.
    /// Live `M15` canonicality verification (`verify_header_canonical`) is never cached.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::MissingComponent`] if `erpc` is not attached, or
    /// [`RuntimeError::Sim`] if spawning the fork DB bridge fails.
    pub fn build_live_fork_db(&self, header: SnapshotHeader) -> Result<SimBackendDb, RuntimeError> {
        {
            let mut cache = self.fork_db_cache.lock();
            if let Some(pos) = cache
                .iter()
                .position(|(cached_hdr, _)| *cached_hdr == header)
            {
                let entry = cache.remove(pos);
                let shared = entry.1.share();
                cache.push(entry);
                return Ok(SimBackendDb::ErpcFork(shared));
            }
        }
        // Build outside `fork_db_cache` lock so client init or bridge thread spawn never stalls
        // concurrent cache lookups for other pinned headers.
        let dedicated_erpc = self.resolve_fork_erpc(header.chain)?;
        let fork_db = ErpcForkDb::new(dedicated_erpc, header, BTreeMap::new())?;
        let mut evicted: Option<(SnapshotHeader, ErpcForkDb)> = None;
        let mut duplicate_new: Option<ErpcForkDb> = None;
        let returned = {
            let mut cache = self.fork_db_cache.lock();
            if let Some(pos) = cache
                .iter()
                .position(|(cached_hdr, _)| *cached_hdr == header)
            {
                let entry = cache.remove(pos);
                let shared = entry.1.share();
                cache.push(entry);
                duplicate_new = Some(fork_db);
                shared
            } else {
                if cache.len() >= MAX_CACHED_FORK_DBS {
                    evicted = Some(cache.remove(0));
                }
                let shared = fork_db.share();
                cache.push((header, fork_db));
                shared
            }
        };
        // Drop evicted or redundant `ErpcForkDb` strictly outside the mutex lock so background
        // RPC bridge shutdown never executes under `fork_db_cache`.
        drop(evicted);
        drop(duplicate_new);
        Ok(SimBackendDb::ErpcFork(returned))
    }

    fn resolve_fork_erpc(&self, chain: Chain) -> Result<Arc<ErpcClient>, RuntimeError> {
        if let Some(fork_erpc) = self.fork_erpc.get() {
            if !fork_erpc.config().endpoints().contains_key(&chain) {
                return Err(RuntimeError::InvalidRequest(Cow::Borrowed(
                    "no configured eRPC endpoint for requested fork header chain",
                )));
            }
            return Ok(Arc::clone(fork_erpc));
        }
        let erpc = self
            .erpc
            .as_deref()
            .ok_or(RuntimeError::MissingComponent("erpc"))?;
        let cfg = erpc.config();
        if !cfg.endpoints().contains_key(&chain) {
            return Err(RuntimeError::InvalidRequest(Cow::Borrowed(
                "no configured eRPC endpoint for requested fork header chain",
            )));
        }
        let _init_guard = self.fork_erpc_init.lock();
        if let Some(fork_erpc) = self.fork_erpc.get() {
            return Ok(Arc::clone(fork_erpc));
        }
        // Build ONE shared dedicated `ErpcClient` covering all configured endpoints so
        // `ErpcForkDb`'s OS-thread Tokio runtime owns an independent `reqwest` HTTP pool
        // (`SPEC-03 §2.2`, avoiding single-threaded reactor deadlocks) while reusing the TLS
        // store, TCP connection pool, and `code_cache` across all pinned simulations.
        let mut endpoints = BTreeMap::new();
        for (&endpoint_chain, raw_url) in cfg.endpoints() {
            let parsed_url = Url::parse(raw_url.as_str()).map_err(|_| {
                RuntimeError::InvalidRequest(Cow::Borrowed(
                    "failed parsing configured eRPC endpoint URL for fork DB",
                ))
            })?;
            endpoints.insert(endpoint_chain, parsed_url);
        }
        let policy = match cfg.policy() {
            ErpcEndpointPolicy::LoopbackOrClusterInternal => {
                ErpcEndpointPolicy::LoopbackOrClusterInternal
            }
            ErpcEndpointPolicy::AllowlistedHosts(hosts) => {
                let mut owned = BTreeSet::new();
                for host in hosts {
                    owned.insert(String::from(host.as_str()));
                }
                ErpcEndpointPolicy::AllowlistedHosts(owned)
            }
        };
        let fork_cfg = ErpcConfig::from_endpoints(endpoints, policy, cfg.path_mode())?
            .with_timeouts(cfg.connect_timeout(), cfg.request_timeout());
        let built = Arc::new(ErpcClient::new(fork_cfg)?);
        let _ = self.fork_erpc.set(Arc::clone(&built));
        Ok(built)
    }

    /// Synchronizes the active [`PoolSnapshot`] for `chain` to the latest canonical head via
    /// [`DeltaSyncEngine`].
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::MissingComponent`] if `erpc` or `indexer_store` is unconfigured, or
    /// [`RuntimeError::Indexer`] on sync failure.
    pub async fn sync_pool_snapshot_to_head(
        &self,
        chain: Chain,
    ) -> Result<DeltaSyncReport, RuntimeError> {
        let erpc = self
            .erpc
            .as_deref()
            .ok_or(RuntimeError::MissingComponent("erpc"))?;
        let store = self
            .indexer_store
            .as_deref()
            .ok_or(RuntimeError::MissingComponent("indexer_store"))?;
        let engine = DeltaSyncEngine::new(erpc, store, self.config.delta_sync);
        Ok(engine.sync_to_head(chain).await?)
    }

    /// Compiles an HCL source string against the runtime's verified [`ContractRegistry`], returning
    /// the raw [`CompileOutcome`] (including non-fatal warnings and any error diagnostics).
    #[must_use]
    pub fn compile_hcl_outcome(
        &self,
        path: &str,
        source: &str,
        options: &CompileOptions,
    ) -> CompileOutcome {
        compile_str(path, source, Some(self.registry.as_ref()), options)
    }

    /// Compiles an HCL source string against the runtime's verified [`ContractRegistry`], failing
    /// closed with [`RuntimeError::HclCompile`] if any compilation error diagnostic is present.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::HclCompile`] when compilation produces error diagnostics or no
    /// [`CompiledProgram`].
    pub fn compile_hcl(
        &self,
        path: &str,
        source: &str,
        options: &CompileOptions,
    ) -> Result<CompiledProgram, RuntimeError> {
        let outcome = self.compile_hcl_outcome(path, source, options);
        if outcome.diagnostics.has_errors() {
            return Err(RuntimeError::HclCompile {
                diagnostics: outcome.diagnostics,
            });
        }
        outcome.program.ok_or(RuntimeError::HclCompile {
            diagnostics: outcome.diagnostics,
        })
    }

    /// Executes the 5-pass `hpm-flow` DAG planner and optional pure-Rust `hpm-routing` convex
    /// multi-hop swap optimization over `hpm-indexer`'s active `Arc<PoolSnapshot>`.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Flow`], [`RuntimeError::Routing`], or
    /// [`RuntimeError::MissingComponent`] if routing was requested without an explicit or active
    /// `PoolSnapshot`.
    pub fn plan_and_route(
        &self,
        req: PlanAndRouteRequest<'_>,
    ) -> Result<PlanAndRouteOutput, RuntimeError> {
        let atomic_tx_batching = match &req.input {
            PlanInput::Compiled {
                default_target,
                default_sender,
                default_executor,
                ..
            } => {
                default_target.unwrap_or(self.config.default_target) != ExecutionTarget::RawCalldata
                    && default_sender != default_executor
            }
            PlanInput::Arena(_) => self.config.default_target != ExecutionTarget::RawCalldata,
        };
        self.plan_and_route_with_batching(req, atomic_tx_batching)
    }

    /// Plans and routes after hydrating missing pages for candidates at the snapshot's pinned block.
    ///
    /// Set batching to false for holder sequences and true for a private executor's atomic batch.
    ///
    /// # Errors
    ///
    /// Returns an error on planning, routing, or pinned RPC hydration failure, or if candidate
    /// pages are missing and no RPC client is configured.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "mirrors the routing transaction batching flag"
    )]
    pub async fn plan_and_route_with_candidate_hydration(
        &self,
        mut req: PlanAndRouteRequest<'_>,
        atomic_tx_batching: bool,
    ) -> Result<PlanAndRouteOutput, RuntimeError> {
        if let Some(route_request) = req.route_request {
            let mut snapshot = self.route_snapshot(req.pool_snapshot.take(), route_request)?;
            let candidate_pools = self
                .router
                .lock()
                .candidate_pools_for_hydration(&snapshot, route_request)?;
            if route_validation::snapshot_needs_candidate_hydration(
                &snapshot,
                &candidate_pools,
                DEFAULT_ACTIVE_TICK_WINDOW_WORDS,
                DEFAULT_ACTIVE_BIN_WINDOW,
            ) {
                let client = self
                    .erpc
                    .as_deref()
                    .ok_or(RuntimeError::MissingComponent("erpc"))?;
                hydrate_candidate_pages_for_snapshot(
                    client,
                    Arc::make_mut(&mut snapshot),
                    &candidate_pools,
                    &self.lazy_route_pages,
                    DEFAULT_ACTIVE_TICK_WINDOW_WORDS,
                    DEFAULT_ACTIVE_BIN_WINDOW,
                )
                .await?;
            }
            req.pool_snapshot = Some(snapshot);
        }
        self.plan_and_route_with_batching(req, atomic_tx_batching)
    }

    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "mirrors the routing transaction batching flag"
    )]
    fn plan_and_route_with_batching(
        &self,
        req: PlanAndRouteRequest<'_>,
        atomic_tx_batching: bool,
    ) -> Result<PlanAndRouteOutput, RuntimeError> {
        let arena = match req.input {
            PlanInput::Compiled {
                program,
                default_target,
                default_sender,
                default_executor,
            } => FlowDagArena::from_program_ir(
                &program.ir,
                default_target.unwrap_or(self.config.default_target),
                default_sender,
                default_executor,
            )?,
            PlanInput::Arena(arena) => arena,
        };

        let planner_cfg = req.planner_config.unwrap_or_else(|| {
            let mut cfg = FlowPlannerConfig::new(self.config.base_currency);
            cfg.async_strategy = self.config.async_strategy;
            cfg
        });

        let plan = FlowPlanner::new(planner_cfg).plan(arena, req.initial_diagnostics)?;

        let route = if let Some(route_req) = req.route_request {
            let snapshot = self.route_snapshot(req.pool_snapshot, route_req)?;
            let mut router_guard = self.router.lock();
            router_guard.set_atomic_tx_batching(atomic_tx_batching);
            Some(router_guard.route(snapshot.as_ref(), route_req)?)
        } else {
            None
        };

        Ok(PlanAndRouteOutput { plan, route })
    }

    fn route_snapshot(
        &self,
        snapshot: Option<Arc<PoolSnapshot>>,
        route_request: &RouteRequest,
    ) -> Result<Arc<PoolSnapshot>, RuntimeError> {
        if let Some(snapshot) = snapshot {
            return Ok(snapshot);
        }
        let store = self
            .indexer_store
            .as_deref()
            .ok_or(RuntimeError::MissingComponent("indexer_store"))?;
        store
            .active_snapshot(route_request.snapshot_block.chain)
            .ok_or(RuntimeError::InvalidRequest(Cow::Borrowed(
                "no active PoolSnapshot published in IndexerStore for route chain",
            )))
    }

    /// Lowers a concrete [`hpm_execution_ir::LoweredBundle`] via `hpm-lowering` (enforcing
    /// mandatory terminal `HpmPostConditionGuard`), executes local REVM 43 via `hpm-sim`, computes
    /// `hpm-accounting` dual-valuation and optional `ClaimGraph` deduplicated NAV, and binds the
    /// result into [`hpm_flow::recompute_plan_output_approval_eligibility`] without EVER
    /// self-approving!
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Lowering`], [`RuntimeError::Sim`], or [`RuntimeError::Accounting`].
    pub fn lower_and_simulate(
        &self,
        req: LowerAndSimulateRequest<'_>,
    ) -> Result<LowerAndSimulateOutput, RuntimeError> {
        self.lower_and_simulate_with_gas_quote(req, None)
    }

    /// Lowers and simulates a prepared bundle with optional pinned rollup gas pricing.
    ///
    /// # Errors
    ///
    /// Returns errors from concrete lowering and REVM simulation.
    pub fn lower_and_simulate_with_gas_quote(
        &self,
        req: LowerAndSimulateRequest<'_>,
        gas_quote: Option<hpm_rpc::PinnedGasQuote>,
    ) -> Result<LowerAndSimulateOutput, RuntimeError> {
        let policy = req.lowering_policy.unwrap_or(&self.config.lowering_policy);
        let sealed = lower_bundle(req.lowering_request, policy)?;
        let base_currency = req
            .sim_context
            .base_currency
            .unwrap_or(self.config.base_currency);
        let sim_req = self.build_simulation_request(req.sim_context, sealed.execution_id);

        let simulator = Simulator::new(req.backend);
        let simulator = if let Some(quote) = gas_quote {
            simulator.with_pinned_gas_quote(quote)
        } else {
            simulator
        };
        let simulation = simulator.simulate_bundle(&sealed.bundle, &sim_req)?;

        let (accounting_dual_valuation, nav_summary) = match req.accounting {
            Some(acct) => {
                let dv = compute_dual_valuation(
                    base_currency,
                    acct.mark_input,
                    acct.unwind_input,
                    acct.policy,
                )?;
                let nav = match acct.claim_graph {
                    Some(graph) => Some(graph.compute_deduplicated_nav()?),
                    None => None,
                };
                (Some(dv), nav)
            }
            None => (None, None),
        };

        let approval_eligible = if let Some(plan_output) = req.plan_output {
            bind_single_simulation_to_plan(
                plan_output,
                &sealed,
                &simulation,
                req.expected_approval_digest,
                req.now_unix_secs,
            )
        } else {
            false
        };

        Ok(LowerAndSimulateOutput {
            sealed,
            simulation,
            accounting_dual_valuation,
            nav_summary,
            approval_eligible,
        })
    }

    fn build_simulation_request(
        &self,
        sim_ctx: SimulationContextInput,
        expected_execution_id: ExecutionId,
    ) -> SimulationRequest<'_> {
        let base_currency = sim_ctx.base_currency.unwrap_or(self.config.base_currency);
        let postcondition_enforcement = sim_ctx
            .postcondition_enforcement
            .unwrap_or(self.config.postcondition_enforcement);
        let registry_enforcement = sim_ctx
            .registry_enforcement
            .unwrap_or(self.config.registry_enforcement);
        let max_call_frames = sim_ctx
            .max_call_frames
            .unwrap_or(self.config.max_call_frames);

        SimulationRequest {
            plan_id: sim_ctx.plan_id,
            header: sim_ctx.header,
            block_mode: sim_ctx.block_mode,
            beneficiary: sim_ctx.beneficiary,
            prevrandao: sim_ctx.prevrandao,
            base_l1_fee_config: sim_ctx.base_l1_fee_config,
            mandate: sim_ctx.mandate,
            base_currency,
            expected_execution_id: Some(expected_execution_id),
            postcondition_enforcement,
            registry_enforcement,
            registry: Some(self.registry.as_ref()),
            contract_checks: sim_ctx.contract_checks,
            tracked_balances: sim_ctx.tracked_balances,
            tracked_allowances: sim_ctx.tracked_allowances,
            allowed_spenders: sim_ctx.allowed_spenders,
            allowed_recipients: sim_ctx.allowed_recipients,
            managed_accounts: sim_ctx.managed_accounts,
            void_return_erc20_allowlist: sim_ctx.void_return_erc20_allowlist,
            expected_safe_module: sim_ctx.expected_safe_module,
            asset_prices: sim_ctx.asset_prices,
            realizable_unwind_override_base: sim_ctx.realizable_unwind_override_base,
            health_readings: sim_ctx.health_readings,
            health_probes: sim_ctx.health_probes,
            expected_outputs: sim_ctx.expected_outputs,
            max_call_frames,
        }
    }

    /// Simulates a single external swap quote `(target, calldata)` strictly inside `hpm-sim`'s
    /// sealed local REVM 43 verifier ([`simulate_verified_external_quote`]) against the pinned
    /// `snapshot_block_hash`, mints a sealed [`VerifiedExternalQuoteReceipt`] (zero caller-forged
    /// reports or attribution), and compares apples-to-apples against `local_candidate` via
    /// [`compare_local_vs_external_quote`] (`M18` / `R3-M7` / `SPEC-06 §5.5`).
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Routing`], [`RuntimeError::Lowering`], [`RuntimeError::Sim`], or
    /// [`RuntimeError::InvalidRequest`] if external quotes are disabled (`E4021`), calldata or
    /// snapshot bindings diverge, the bundle contains extra non-quote calls, REVM simulation
    /// fails/reverts/omits the exact external call frame, or certificate/delta verification fails.
    #[expect(
        clippy::too_many_lines,
        reason = "enforces opt-in, single-call bundle constraints, snapshot pin, sealed hpm-sim REVM verification, and Stage-5 comparison"
    )]
    pub fn simulate_and_compare_external_quote(
        &self,
        req: ExternalQuoteCompareRequest<'_>,
    ) -> Result<ExternalQuoteCompareOutput, RuntimeError> {
        if req.opt_in != ExternalQuoteOptIn::AllowedOneInchV6 {
            let _ = compare_local_vs_external_quote(
                req.local_candidate,
                req.external_submission,
                None,
                req.opt_in,
            )?;
        }
        if req.external_calldata.len() < 4 {
            return Err(RuntimeError::Routing(
                RoutingError::ExternalQuoteUnverified(
                    "external quote calldata must be at least 4 bytes",
                ),
            ));
        }
        let observed_calldata_hash = compute_external_calldata_hash(req.external_calldata);
        if observed_calldata_hash != req.external_submission.calldata_hash {
            return Err(RuntimeError::Routing(
                RoutingError::ExternalQuoteUnverified(
                    "external quote calldata keccak256 does not match submission calldata_hash",
                ),
            ));
        }
        let pinned_hash = req.external_submission.snapshot_block_hash;
        if pinned_hash.is_zero()
            || req.sim_context.header.block_hash != pinned_hash
            || req.external_lowering_request.block_ref.hash != pinned_hash
            || req.pool_snapshot.header.block_hash.to_b256() != pinned_hash
            || req.sim_context.header.block_number != req.pool_snapshot.header.block_number
            || req.external_lowering_request.block_ref.number
                != req.pool_snapshot.header.block_number
        {
            return Err(RuntimeError::Routing(
                RoutingError::ExternalQuoteUnverified(
                    "external quote REVM simulation, lowering block_ref, and PoolSnapshot must match pinned snapshot_block_hash and block_number",
                ),
            ));
        }

        // R3-M7: Enforce strictly ONE quoted swap call in the lowering request before handing the
        // concrete lowered bundle to `hpm-sim::simulate_verified_external_quote`.
        if req.external_lowering_request.calls.len() != 1 {
            return Err(RuntimeError::Routing(
                RoutingError::ExternalQuoteUnverified(
                    "external quote simulation MUST execute exactly one quoted swap call (multi-call bundles rejected)",
                ),
            ));
        }
        let Some(single_call) = req.external_lowering_request.calls.first() else {
            return Err(RuntimeError::Routing(
                RoutingError::ExternalQuoteUnverified("external quote call list is empty"),
            ));
        };
        if single_call.target != req.external_submission.target {
            return Err(RuntimeError::Routing(
                RoutingError::ExternalQuoteUnverified(
                    "external quote lowering call target does not match submission target",
                ),
            ));
        }
        let expected_native_value = match req.external_submission.token_in.kind {
            AssetKind::Native => req.external_submission.amount_in,
            AssetKind::Erc20(_) => U256::ZERO,
        };
        if single_call.native_value != expected_native_value
            || req.external_lowering_request.native_value != expected_native_value
        {
            return Err(RuntimeError::Routing(
                RoutingError::ExternalQuoteUnverified(
                    "external quote native_value disagrees with submission token_in / amount_in",
                ),
            ));
        }

        let policy = req.lowering_policy.unwrap_or(&self.config.lowering_policy);
        let sealed = lower_bundle(req.external_lowering_request, policy)?;
        let sim_req = self.build_simulation_request(req.sim_context, sealed.execution_id);

        let verified = simulate_verified_external_quote(VerifiedExternalQuoteRequest {
            bundle: &sealed.bundle,
            sim_request: &sim_req,
            backend: req.backend,
            snapshot: req.pool_snapshot,
            quoted_target: req.external_submission.target,
            quoted_calldata: req.external_calldata,
            recipient: req.recipient,
            input_token: req.external_submission.token_in,
            output_token: req.external_submission.token_out,
            expected_input_amount: req.external_submission.amount_in,
        })?;

        let comparison = compare_local_vs_external_quote(
            req.local_candidate,
            req.external_submission,
            Some(&verified.receipt),
            req.opt_in,
        )?;

        Ok(ExternalQuoteCompareOutput {
            comparison,
            receipt: verified.receipt,
            simulation: LowerAndSimulateOutput {
                sealed,
                simulation: verified.simulation,
                accounting_dual_valuation: None,
                nav_summary: None,
                approval_eligible: false,
            },
        })
    }

    /// Recomputes `plan_output.response.can_approve` across one or more independently attested
    /// bundles using [`recompute_plan_output_approval_eligibility`] (never self-approving).
    #[must_use]
    pub fn bind_plan_approval_eligibility(
        plan_output: &mut FlowPlanOutput,
        attestations: &[VerifiedBundleAttestation<'_>],
        now_unix_secs: u64,
    ) -> bool {
        recompute_plan_output_approval_eligibility(plan_output, attestations, now_unix_secs)
    }

    /// Enforces explicit caller-supplied [`ApprovalGrant`], exact `ExecutionId` byte-identity
    /// (`FC-01`), and live [`CrossChainSagaStore`] boundary verification + actual destination
    /// bundle spend debit matching (for Wave 1+, `B1` / `FC-07`), then broadcasts strictly
    /// through [`Broadcaster`] (`redb` Journal-Before-Broadcast + per-tx live-clock expiry check,
    /// zero private key handling outside `hpm-exec`).
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::MissingComponent`], [`RuntimeError::ApprovalRejected`],
    /// [`RuntimeError::Bridge`], or [`RuntimeError::Exec`] on any gate, tampering, expiry,
    /// missing live reservation, spend mismatch, custody, or RPC broadcast failure.
    #[cfg(feature = "execution")]
    pub async fn execute_approved(
        &self,
        req: ExecuteApprovedRequest<'_>,
    ) -> Result<BroadcastReceipt, RuntimeError> {
        let broadcaster = self
            .broadcaster
            .as_deref()
            .ok_or(RuntimeError::MissingComponent("broadcaster"))?;

        req.bundle
            .validate_sealed_invariants()
            .map_err(hpm_exec::ExecError::from)?;
        let recomputed_exec_id = req.bundle.compute_execution_id();
        if recomputed_exec_id != req.grant.execution_id {
            return Err(RuntimeError::ApprovalRejected {
                detail: Cow::Borrowed(
                    "FC-01: candidate bundle ExecutionId disagrees with approved ApprovalGrant",
                ),
            });
        }
        if req.grant.expected_approval_digest.is_zero() {
            return Err(RuntimeError::ApprovalRejected {
                detail: Cow::Borrowed(
                    "FC-01: expected_approval_digest in ApprovalGrant must be non-zero",
                ),
            });
        }

        let live_now = broadcaster.effective_now_unix_secs(req.grant.now_unix_secs)?;
        let boundary_claims = self.resolve_live_submission_claims(
            req.bundle,
            req.certificate,
            req.simulation,
            recomputed_exec_id,
            live_now,
        )?;
        let pre_existing_tx0 = if boundary_claims.is_empty() {
            false
        } else {
            matches!(
                broadcaster.journal().load_entry(recomputed_exec_id, 0),
                Ok(Some(_))
            )
        };

        let result = {
            let auth = BroadcastAuthorization {
                bundle: req.bundle,
                certificate: req.certificate,
                expected_approval_digest: req.grant.expected_approval_digest,
                now_unix_secs: live_now,
                saga_store: self.saga_store.as_deref(),
                boundary_claims: &boundary_claims,
                mode: req.grant.mode,
            };

            match req.signing {
                ExecutionSigningInput::Signer(signer) => {
                    broadcaster.broadcast_bundle(&auth, signer).await
                }
                ExecutionSigningInput::ExternallySignedRawTxs(raw_txs) => {
                    broadcaster
                        .broadcast_externally_signed_bundle(&auth, raw_txs)
                        .await
                }
            }
        };
        match result {
            Ok(receipt) => Ok(receipt),
            Err(err) => {
                // Release every newly acquired unbound linear submission claim that was NOT newly
                // persisted into tx 0 of the execution journal by this call (handles pre-journal
                // failures AND retries against an already-journaled execution without releasing
                // bound claims or claims newly persisted for crash-between-journal-and-bind
                // recovery).
                if !boundary_claims.is_empty()
                    && let Some(saga_store) = self.saga_store.as_deref()
                    && let Ok(after_tx0) = broadcaster.journal().load_entry(recomputed_exec_id, 0)
                {
                    let newly_persisted_claim_ids: BTreeSet<B256> = if pre_existing_tx0 {
                        BTreeSet::new()
                    } else {
                        after_tx0.map_or_default(|entry| {
                            entry
                                .boundary_claim_refs
                                .iter()
                                .map(|claim_ref| claim_ref.claim_id)
                                .collect()
                        })
                    };
                    let to_release: Vec<BoundarySubmissionClaim> = boundary_claims
                        .into_iter()
                        .filter(|claim| !newly_persisted_claim_ids.contains(&claim.claim_id()))
                        .collect();
                    let _ = saga_store.release_submission_claims_batch(to_release);
                }
                Err(RuntimeError::Exec(err))
            }
        }
    }

    /// Resumes an interrupted `ReservedPendingBroadcast` journal entry strictly enforcing the
    /// durably persisted `(bundle_expires_at_unix_secs, approval_expires_at_unix_secs)` deadlines
    /// and live `CrossChainSagaStore` submission claims (`R2-B1` / `R5-M1` / `M1` / `M3`).
    ///
    /// When recovering a Wave 1+ execution that crashed between atomic journal reservation and
    /// claim envelope binding, pass `recovery_bundle: Some(&bundle)` so `Broadcaster` can
    /// authenticate the persisted `raw_eip2718` envelopes against the sealed bundle and finish
    /// claim binding before submitting.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::MissingComponent`] or [`RuntimeError::Exec`] if the broadcaster is
    /// missing, the journal entry is absent/unresumable, any persisted deadline expired, or live
    /// saga authorization is no longer active.
    #[cfg(feature = "execution")]
    pub async fn resume_pending_execution(
        &self,
        execution_id: ExecutionId,
        tx_index: u32,
        recovery_bundle: Option<&LoweredBundle>,
        now_unix_secs: u64,
    ) -> Result<BroadcastedTx, RuntimeError> {
        let broadcaster = self
            .broadcaster
            .as_deref()
            .ok_or(RuntimeError::MissingComponent("broadcaster"))?;
        Ok(broadcaster
            .resume_pending_broadcast(
                execution_id,
                tx_index,
                self.saga_store.as_deref(),
                recovery_bundle,
                now_unix_secs,
            )
            .await?)
    }

    #[cfg(feature = "execution")]
    fn resolve_live_submission_claims(
        &self,
        bundle: &LoweredBundle,
        certificate: Option<&SimulationCertificate>,
        simulation: Option<&SimulationOutput>,
        exec_id: ExecutionId,
        live_now: u64,
    ) -> Result<Vec<BoundarySubmissionClaim>, RuntimeError> {
        if bundle.wave == 0 && bundle.required_boundaries.is_empty() {
            return Ok(Vec::new());
        }
        if bundle.required_boundaries.is_empty() {
            return Err(RuntimeError::ApprovalRejected {
                detail: Cow::Borrowed(
                    "FC-07: Wave 1+ bundle must declare at least one required async boundary",
                ),
            });
        }
        let saga_store = self
            .saga_store
            .as_deref()
            .ok_or(RuntimeError::MissingComponent("saga_store"))?;
        let cert = certificate.ok_or(RuntimeError::ApprovalRejected {
            detail: Cow::Borrowed(
                "FC-01/FC-07: Wave 1+ execution requires a concrete SimulationCertificate",
            ),
        })?;
        let sim_output = simulation.ok_or(RuntimeError::ApprovalRejected {
            detail: Cow::Borrowed(
                "R3-B2/FC-07: Wave 1+ execution requires full local REVM SimulationOutput to mint sealed CertifiedWaveSpendAttestation",
            ),
        })?;
        if cert.execution_id != exec_id.0 || sim_output.report.certificate.as_ref() != Some(cert) {
            return Err(RuntimeError::ApprovalRejected {
                detail: Cow::Borrowed(
                    "R3-B2/FC-07: SimulationCertificate disagrees with Wave 1+ bundle or SimulationOutput",
                ),
            });
        }

        // O(B * log N) indexed boundary lookup via SAGA_BY_BOUNDARY_TABLE inside ONE read txn
        // (eliminates O(N) full list_active_sagas() scan + deserialization on Wave 1+ broadcast).
        let approved_sagas = saga_store
            .load_unique_approved_sagas_for_boundaries(&bundle.required_boundaries)
            .map_err(|err| match err {
                hpm_bridge::BridgeError::ApprovalInvalid { detail, .. } => {
                    RuntimeError::ApprovalRejected { detail }
                }
                other => RuntimeError::Bridge(other),
            })?;

        let mut batch_reqs = Vec::with_capacity(approved_sagas.len());
        for (&boundary_id, saga) in bundle.required_boundaries.iter().zip(approved_sagas.iter()) {
            let attestation = sim_output
                .certify_wave_spend_for_recipient(bundle, saga.expected_dst_asset, saga.recipient)
                .map_err(|_| RuntimeError::ApprovalRejected {
                    detail: Cow::Borrowed(
                        "R3-B2/FC-07: SimulationOutput failed sealed CertifiedWaveSpendAttestation verification",
                    ),
                })?;
            batch_reqs.push((boundary_id, attestation));
        }

        Ok(saga_store.acquire_submission_claims_batch(&batch_reqs, live_now)?)
    }

    /// Reconciles a durable journal entry against live canonical chain state via
    /// [`Broadcaster::reconcile_journal_entry`].
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::MissingComponent`] or [`RuntimeError::Exec`].
    #[cfg(feature = "execution")]
    pub async fn reconcile_execution(
        &self,
        execution_id: ExecutionId,
        tx_index: u32,
        now_unix_secs: u64,
    ) -> Result<ReconciliationOutcome, RuntimeError> {
        let broadcaster = self
            .broadcaster
            .as_deref()
            .ok_or(RuntimeError::MissingComponent("broadcaster"))?;
        Ok(broadcaster
            .reconcile_journal_entry(execution_id, tx_index, now_unix_secs)
            .await?)
    }

    /// Drives the cross-chain saga state machine (`SPEC-07`, `FC-07`) strictly via RPC-only
    /// [`ArrivalVerifier`] and atomic global `redb` `receipt_res` CAS inside
    /// [`CrossChainSagaStore`].
    ///
    /// Enforces `FC-07` before any Wave 1+ execution:
    /// - Finalized arrival wins global `receipt_res` CAS at most once (competing sagas transition
    ///   cleanly to `DuplicateSuperseded`).
    /// - Entering `PostAsyncApproved` requires a fresh destination snapshot (`block_number >=
    ///   saga.dst_block_number`), fresh local REVM re-simulation producing a valid
    ///   [`hpm_domain::SimulationCertificate`], and explicit caller [`PostAsyncReapproval`].
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::MissingComponent`], [`RuntimeError::Bridge`],
    /// [`RuntimeError::PostAsyncReapprovalRequired`], or lowering/simulation errors.
    #[expect(
        clippy::too_many_lines,
        reason = "drives all closed ArrivalCheckOutcome and global receipt_res CAS transitions in one cohesive state machine"
    )]
    pub async fn advance_cross_chain_saga(
        &self,
        req: AdvanceSagaRequest<'_>,
    ) -> Result<SagaAdvanceOutcome, RuntimeError> {
        let erpc = self
            .erpc
            .as_deref()
            .ok_or(RuntimeError::MissingComponent("erpc"))?;
        let saga_store = self
            .saga_store
            .as_deref()
            .ok_or(RuntimeError::MissingComponent("saga_store"))?;

        let saga = saga_store
            .load_saga(req.saga_id)?
            .ok_or(hpm_bridge::BridgeError::SagaNotFound(req.saga_id))?;

        if saga.state == SagaState::CreditReserved
            || saga.state == SagaState::RecoverableCustodyHold
        {
            return self.complete_post_async_resim_step(saga_store, saga, req.post_async_resim);
        }

        if saga.state.is_terminal_or_custody_safe() || saga.state == SagaState::PostAsyncApproved {
            return Ok(SagaAdvanceOutcome::UnchangedTerminal { saga });
        }

        bridge_validate_arrival_request_against_saga(&req.arrival_request, &saga)?;

        let verifier = ArrivalVerifier::new(erpc);

        // If a prior unfinalized destination fill was tracked, verify its block is still canonical.
        if saga.state == SagaState::DestFillObserved
            && let (Some(obs_hash), Some(obs_num)) =
                (saga.observed_dst_block_hash, saga.observed_dst_block_number)
            && !verifier
                .is_observed_block_canonical(saga.dst_chain, obs_hash, obs_num)
                .await?
        {
            let updated =
                saga_store.record_dest_reorged(req.saga_id, obs_hash, req.now_unix_secs)?;
            return Ok(SagaAdvanceOutcome::DestReorged {
                saga: updated,
                evicted_block_hash: obs_hash,
            });
        }

        let mut outcomes = verifier
            .verify_arrivals(&[(req.arrival_request, req.scan_window)])
            .await;
        let outcome = outcomes.pop().ok_or_else(|| {
            RuntimeError::Bridge(hpm_bridge::BridgeError::Storage(
                "verify_arrivals returned empty outcome vector for single request".to_owned(),
            ))
        })??;

        match outcome {
            ArrivalCheckOutcome::Pending => {
                self.handle_pending_arrival(saga_store, saga, req.now_unix_secs)
            }
            ArrivalCheckOutcome::ObservedUnfinalized(arrival) => {
                let dst_block_hash = arrival.dst_block_hash();
                let dst_block_number = arrival.dst_block_number();
                let updated = if saga.state == SagaState::DestFillObserved
                    && saga.observed_dst_block_hash == Some(dst_block_hash)
                {
                    saga
                } else {
                    saga_store.record_dest_fill_observed(
                        req.saga_id,
                        &arrival,
                        req.now_unix_secs,
                    )?
                };
                Ok(SagaAdvanceOutcome::ObservedUnfinalized {
                    saga: updated,
                    dst_block_hash,
                    dst_block_number,
                })
            }
            ArrivalCheckOutcome::Reorged { evicted_block_hash } => {
                let updated = if saga.state == SagaState::DestFillObserved
                    && saga.observed_dst_block_hash == Some(evicted_block_hash)
                {
                    saga_store.record_dest_reorged(
                        req.saga_id,
                        evicted_block_hash,
                        req.now_unix_secs,
                    )?
                } else {
                    saga
                };
                Ok(SagaAdvanceOutcome::DestReorged {
                    saga: updated,
                    evicted_block_hash,
                })
            }
            ArrivalCheckOutcome::NeedsManualRelay { reason, .. } => {
                let updated = saga_store.record_needs_manual_relay(
                    req.saga_id,
                    reason.as_ref(),
                    req.now_unix_secs,
                )?;
                Ok(SagaAdvanceOutcome::NeedsManualRelay {
                    saga: updated,
                    reason,
                })
            }
            ArrivalCheckOutcome::Finalized(arrival) => {
                let cas = saga_store.finalize_and_reserve_credit(
                    req.saga_id,
                    &arrival,
                    req.now_unix_secs,
                )?;
                let refreshed = saga_store
                    .load_saga(req.saga_id)?
                    .ok_or(hpm_bridge::BridgeError::SagaNotFound(req.saga_id))?;
                match cas {
                    ReservationCasOutcome::SupersededBy { winner_saga_id } => {
                        Ok(SagaAdvanceOutcome::DuplicateSuperseded {
                            saga: refreshed,
                            winner_saga_id,
                        })
                    }
                    ReservationCasOutcome::Reserved(grant)
                    | ReservationCasOutcome::AlreadyReservedBySelf(grant) => {
                        if req.post_async_resim.is_some() {
                            self.complete_post_async_resim_step(
                                saga_store,
                                refreshed,
                                req.post_async_resim,
                            )
                        } else {
                            Ok(SagaAdvanceOutcome::CreditReservedRequiresFreshResim {
                                saga: refreshed,
                                grant,
                            })
                        }
                    }
                }
            }
        }
    }

    /// Drives a batch of cross-chain sagas concurrently via [`ArrivalVerifier::verify_arrivals`]
    /// and persists all resulting saga transitions + global `receipt_res` CAS reservations in
    /// **ONE** `Durability::Immediate` `redb` commit via
    /// [`CrossChainSagaStore::execute_batch_isolated_immediate`].
    ///
    /// Preserves 1:1 fail-closed parity with [`Self::advance_cross_chain_saga`] and isolates
    /// per-saga RPC or state-machine errors cleanly in exact input order (`outputs[i]` corresponds
    /// to `requests[i]`).
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::MissingComponent`] if `erpc` or `saga_store` is unconfigured, or
    /// [`RuntimeError::Bridge`] if opening/committing the shared `redb` transaction fails.
    #[expect(
        clippy::too_many_lines,
        reason = "staged batched saga orchestrator sharing one read snapshot, one verify_arrivals pass, and one Durability::Immediate commit"
    )]
    pub async fn advance_cross_chain_sagas(
        &self,
        requests: Vec<AdvanceSagaRequest<'_>>,
    ) -> Result<Vec<Result<SagaAdvanceOutcome, RuntimeError>>, RuntimeError> {
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        let erpc = self
            .erpc
            .as_deref()
            .ok_or(RuntimeError::MissingComponent("erpc"))?;
        let saga_store = self
            .saga_store
            .as_deref()
            .ok_or(RuntimeError::MissingComponent("saga_store"))?;

        let total = requests.len();
        let saga_ids: Vec<B256> = requests.iter().map(|r| r.saga_id).collect();
        let loaded_sagas = saga_store.load_sagas_batch(&saga_ids)?;

        let mut results: Vec<Option<Result<SagaAdvanceOutcome, RuntimeError>>> =
            (0..total).map(|_| None).collect();
        let mut req_meta: Vec<(B256, ArrivalVerificationRequest, ArrivalScanWindow, u64)> =
            Vec::with_capacity(total);
        let mut resims: Vec<Option<PostAsyncResimAndApproval<'_>>> = Vec::with_capacity(total);
        let mut live_sagas: Vec<Option<SagaRecord>> = (0..total).map(|_| None).collect();
        let mut obs_check_indices: Vec<usize> = Vec::new();
        let mut obs_checks: Vec<(Chain, B256, u64)> = Vec::new();
        let mut verify_indices: Vec<usize> = Vec::new();

        for (idx, (req, maybe_saga)) in requests.into_iter().zip(loaded_sagas).enumerate() {
            let AdvanceSagaRequest {
                saga_id,
                arrival_request,
                scan_window,
                now_unix_secs,
                post_async_resim,
            } = req;
            req_meta.push((saga_id, arrival_request, scan_window, now_unix_secs));

            let Some(saga) = maybe_saga else {
                resims.push(None);
                if let Some(slot) = results.get_mut(idx) {
                    *slot = Some(Err(RuntimeError::Bridge(
                        hpm_bridge::BridgeError::SagaNotFound(saga_id),
                    )));
                }
                continue;
            };

            if saga.state == SagaState::CreditReserved
                || saga.state == SagaState::RecoverableCustodyHold
            {
                let step = self.complete_post_async_resim_step(saga_store, saga, post_async_resim);
                resims.push(None);
                if let Some(slot) = results.get_mut(idx) {
                    *slot = Some(step);
                }
                continue;
            }

            if saga.state.is_terminal_or_custody_safe()
                || saga.state == SagaState::PostAsyncApproved
            {
                resims.push(None);
                if let Some(slot) = results.get_mut(idx) {
                    *slot = Some(Ok(SagaAdvanceOutcome::UnchangedTerminal { saga }));
                }
                continue;
            }

            if let Err(err) = bridge_validate_arrival_request_against_saga(&arrival_request, &saga)
            {
                resims.push(None);
                if let Some(slot) = results.get_mut(idx) {
                    *slot = Some(Err(RuntimeError::Bridge(err)));
                }
                continue;
            }

            resims.push(post_async_resim);
            if saga.state == SagaState::DestFillObserved
                && let (Some(obs_hash), Some(obs_num)) =
                    (saga.observed_dst_block_hash, saga.observed_dst_block_number)
            {
                obs_check_indices.push(idx);
                obs_checks.push((saga.dst_chain, obs_hash, obs_num));
            } else {
                verify_indices.push(idx);
            }
            if let Some(slot) = live_sagas.get_mut(idx) {
                *slot = Some(saga);
            }
        }

        let verifier = ArrivalVerifier::new(erpc);

        let mut staged: Vec<StagedSagaAction> = Vec::new();

        // Check previously observed unfinalized blocks concurrently.
        if !obs_checks.is_empty() {
            let canon_outcomes = verifier.are_observed_blocks_canonical(&obs_checks).await;
            for ((idx, &(_, obs_hash, _)), canon_res) in obs_check_indices
                .into_iter()
                .zip(obs_checks.iter())
                .zip(canon_outcomes)
            {
                match canon_res {
                    Ok(true) => verify_indices.push(idx),
                    Ok(false) => {
                        if let Some(&(saga_id, _, _, now_unix_secs)) = req_meta.get(idx) {
                            staged.push(StagedSagaAction::DestReorged {
                                req_idx: idx,
                                saga_id,
                                evicted_block_hash: obs_hash,
                                now_unix_secs,
                            });
                        }
                    }
                    Err(err) => {
                        if let Some(slot) = results.get_mut(idx) {
                            *slot = Some(Err(RuntimeError::Bridge(err)));
                        }
                    }
                }
            }
        }

        // Batched RPC arrival verification across all remaining live sagas.
        if !verify_indices.is_empty() {
            let verify_inputs: Vec<(ArrivalVerificationRequest, ArrivalScanWindow)> =
                verify_indices
                    .iter()
                    .filter_map(|&idx| req_meta.get(idx).map(|&(_, req, win, _)| (req, win)))
                    .collect();
            let arrival_outcomes = verifier.verify_arrivals(&verify_inputs).await;

            for (idx, arrival_res) in verify_indices.into_iter().zip(arrival_outcomes) {
                let Some(&(saga_id, _, _, now_unix_secs)) = req_meta.get(idx) else {
                    continue;
                };
                match arrival_res {
                    Err(err) => {
                        if let Some(slot) = results.get_mut(idx) {
                            *slot = Some(Err(RuntimeError::Bridge(err)));
                        }
                    }
                    Ok(ArrivalCheckOutcome::Pending) => {
                        let Some(saga) = live_sagas.get_mut(idx).and_then(Option::take) else {
                            continue;
                        };
                        let deadline_elapsed =
                            matches!(
                                saga.state,
                                SagaState::SourceConfirmed | SagaState::DestReorged
                            ) && if saga.protocol.supports_automatic_source_refund() {
                                now_unix_secs >= saga.fill_deadline_unix_secs
                            } else {
                                now_unix_secs >= saga.sla_timeout_unix_secs
                            };
                        if deadline_elapsed {
                            staged.push(StagedSagaAction::HandleTimeout {
                                req_idx: idx,
                                saga_id,
                                now_unix_secs,
                            });
                        } else if let Some(slot) = results.get_mut(idx) {
                            *slot = Some(Ok(SagaAdvanceOutcome::Pending { saga }));
                        }
                    }
                    Ok(ArrivalCheckOutcome::ObservedUnfinalized(arrival)) => {
                        let dst_block_hash = arrival.dst_block_hash();
                        let dst_block_number = arrival.dst_block_number();
                        let already_same = live_sagas
                            .get(idx)
                            .and_then(Option::as_ref)
                            .is_some_and(|saga| {
                                saga.state == SagaState::DestFillObserved
                                    && saga.observed_dst_block_hash == Some(dst_block_hash)
                            });
                        if already_same {
                            if let Some(saga) = live_sagas.get_mut(idx).and_then(Option::take)
                                && let Some(slot) = results.get_mut(idx)
                            {
                                *slot = Some(Ok(SagaAdvanceOutcome::ObservedUnfinalized {
                                    saga,
                                    dst_block_hash,
                                    dst_block_number,
                                }));
                            }
                        } else {
                            staged.push(StagedSagaAction::ObservedUnfinalized {
                                req_idx: idx,
                                saga_id,
                                arrival,
                                now_unix_secs,
                            });
                        }
                    }
                    Ok(ArrivalCheckOutcome::Reorged { evicted_block_hash }) => {
                        let needs_record = live_sagas
                            .get(idx)
                            .and_then(Option::as_ref)
                            .is_some_and(|saga| {
                                saga.state == SagaState::DestFillObserved
                                    && saga.observed_dst_block_hash == Some(evicted_block_hash)
                            });
                        if needs_record {
                            staged.push(StagedSagaAction::DestReorged {
                                req_idx: idx,
                                saga_id,
                                evicted_block_hash,
                                now_unix_secs,
                            });
                        } else if let Some(saga) = live_sagas.get_mut(idx).and_then(Option::take)
                            && let Some(slot) = results.get_mut(idx)
                        {
                            *slot = Some(Ok(SagaAdvanceOutcome::DestReorged {
                                saga,
                                evicted_block_hash,
                            }));
                        }
                    }
                    Ok(ArrivalCheckOutcome::NeedsManualRelay { reason, .. }) => {
                        staged.push(StagedSagaAction::NeedsManualRelay {
                            req_idx: idx,
                            saga_id,
                            reason,
                            now_unix_secs,
                        });
                    }
                    Ok(ArrivalCheckOutcome::Finalized(arrival)) => {
                        staged.push(StagedSagaAction::FinalizeCredit {
                            req_idx: idx,
                            saga_id,
                            arrival,
                            now_unix_secs,
                        });
                    }
                }
            }
        }

        // Persist ALL staged saga transitions in ONE atomic Durability::Immediate commit!
        if !staged.is_empty() {
            let batch_ops: Vec<SagaBatchWriteOp<'_>> = staged
                .iter()
                .map(|action| match action {
                    StagedSagaAction::DestReorged {
                        saga_id,
                        evicted_block_hash,
                        now_unix_secs,
                        ..
                    } => SagaBatchWriteOp::RecordDestReorged {
                        saga_id: *saga_id,
                        evicted_dst_block_hash: *evicted_block_hash,
                        now_unix_secs: *now_unix_secs,
                    },
                    StagedSagaAction::ObservedUnfinalized {
                        saga_id,
                        arrival,
                        now_unix_secs,
                        ..
                    } => SagaBatchWriteOp::RecordDestFillObserved {
                        saga_id: *saga_id,
                        arrival,
                        now_unix_secs: *now_unix_secs,
                    },
                    StagedSagaAction::NeedsManualRelay {
                        saga_id,
                        reason,
                        now_unix_secs,
                        ..
                    } => SagaBatchWriteOp::RecordNeedsManualRelay {
                        saga_id: *saga_id,
                        reason: Cow::Borrowed(reason.as_ref()),
                        now_unix_secs: *now_unix_secs,
                    },
                    StagedSagaAction::FinalizeCredit {
                        saga_id,
                        arrival,
                        now_unix_secs,
                        ..
                    } => SagaBatchWriteOp::FinalizeAndReserveCredit {
                        saga_id: *saga_id,
                        arrival,
                        now_unix_secs: *now_unix_secs,
                    },
                    StagedSagaAction::HandleTimeout {
                        saga_id,
                        now_unix_secs,
                        ..
                    } => SagaBatchWriteOp::HandleTimeout {
                        saga_id: *saga_id,
                        now_unix_secs: *now_unix_secs,
                    },
                })
                .collect();

            let batch_results = saga_store.execute_batch_isolated_immediate(&batch_ops)?;

            for (action, op_res) in staged.into_iter().zip(batch_results) {
                match (action, op_res) {
                    (
                        StagedSagaAction::DestReorged { req_idx, .. }
                        | StagedSagaAction::ObservedUnfinalized { req_idx, .. }
                        | StagedSagaAction::NeedsManualRelay { req_idx, .. }
                        | StagedSagaAction::FinalizeCredit { req_idx, .. }
                        | StagedSagaAction::HandleTimeout { req_idx, .. },
                        Err(err),
                    ) => {
                        if let Some(slot) = results.get_mut(req_idx) {
                            *slot = Some(Err(RuntimeError::Bridge(err)));
                        }
                    }
                    (
                        StagedSagaAction::DestReorged {
                            req_idx,
                            evicted_block_hash,
                            ..
                        },
                        Ok(res),
                    ) => {
                        if let Some(slot) = results.get_mut(req_idx) {
                            *slot = Some(Ok(SagaAdvanceOutcome::DestReorged {
                                saga: res.saga,
                                evicted_block_hash,
                            }));
                        }
                    }
                    (
                        StagedSagaAction::ObservedUnfinalized {
                            req_idx, arrival, ..
                        },
                        Ok(res),
                    ) => {
                        if let Some(slot) = results.get_mut(req_idx) {
                            *slot = Some(Ok(SagaAdvanceOutcome::ObservedUnfinalized {
                                saga: res.saga,
                                dst_block_hash: arrival.dst_block_hash(),
                                dst_block_number: arrival.dst_block_number(),
                            }));
                        }
                    }
                    (
                        StagedSagaAction::NeedsManualRelay {
                            req_idx, reason, ..
                        },
                        Ok(res),
                    ) => {
                        if let Some(slot) = results.get_mut(req_idx) {
                            *slot = Some(Ok(SagaAdvanceOutcome::NeedsManualRelay {
                                saga: res.saga,
                                reason,
                            }));
                        }
                    }
                    (StagedSagaAction::HandleTimeout { req_idx, .. }, Ok(res)) => {
                        let outcome = match res.saga.state {
                            SagaState::NeedsManualRelay => SagaAdvanceOutcome::NeedsManualRelay {
                                saga: res.saga,
                                reason: Cow::Borrowed(
                                    "bridge relayer stalled past sla_timeout; manual relay required",
                                ),
                            },
                            SagaState::TimeoutReconcile => {
                                SagaAdvanceOutcome::TimeoutReconcile { saga: res.saga }
                            }
                            _ => SagaAdvanceOutcome::Pending { saga: res.saga },
                        };
                        if let Some(slot) = results.get_mut(req_idx) {
                            *slot = Some(Ok(outcome));
                        }
                    }
                    (StagedSagaAction::FinalizeCredit { req_idx, .. }, Ok(res)) => {
                        let Some(cas) = res.reservation else {
                            if let Some(slot) = results.get_mut(req_idx) {
                                *slot = Some(Err(RuntimeError::Bridge(
                                    hpm_bridge::BridgeError::Storage(
                                        "missing CAS outcome for FinalizeAndReserveCredit"
                                            .to_owned(),
                                    ),
                                )));
                            }
                            continue;
                        };
                        let outcome = match cas {
                            ReservationCasOutcome::SupersededBy { winner_saga_id } => {
                                Ok(SagaAdvanceOutcome::DuplicateSuperseded {
                                    saga: res.saga,
                                    winner_saga_id,
                                })
                            }
                            ReservationCasOutcome::Reserved(grant)
                            | ReservationCasOutcome::AlreadyReservedBySelf(grant) => {
                                let maybe_resim = resims.get_mut(req_idx).and_then(Option::take);
                                if maybe_resim.is_some() {
                                    self.complete_post_async_resim_step(
                                        saga_store,
                                        res.saga,
                                        maybe_resim,
                                    )
                                } else {
                                    Ok(SagaAdvanceOutcome::CreditReservedRequiresFreshResim {
                                        saga: res.saga,
                                        grant,
                                    })
                                }
                            }
                        };
                        if let Some(slot) = results.get_mut(req_idx) {
                            *slot = Some(outcome);
                        }
                    }
                }
            }
        }

        Ok(results
            .into_iter()
            .map(|opt| {
                opt.unwrap_or_else(|| {
                    Err(RuntimeError::Bridge(hpm_bridge::BridgeError::Storage(
                        "internal error: missing batch saga advancement outcome".to_owned(),
                    )))
                })
            })
            .collect())
    }

    /// Commits post-async destination settlement in [`CrossChainSagaStore`] strictly through
    /// [`Broadcaster::verify_and_settle_post_async_saga`] (`R2-M1` / `M2`).
    ///
    /// Verifies ALL `0..total_bundle_txs` envelopes in `ExecutionJournal`, reconciles canonical
    /// onchain receipts with `evm_succeeded == true` for every envelope, and derives settled spend
    /// strictly from the durable saga record (never trusting caller-supplied `tx_index` or spend).
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::MissingComponent`] or [`RuntimeError::Exec`] if any required
    /// envelope is missing/unconfirmed/reverted/reorged or saga settlement invariants fail.
    #[cfg(feature = "execution")]
    pub async fn commit_post_async_settlement(
        &self,
        saga_id: B256,
        execution_id: ExecutionId,
        now_unix_secs: u64,
    ) -> Result<SagaRecord, RuntimeError> {
        let saga_store = self
            .saga_store
            .as_deref()
            .ok_or(RuntimeError::MissingComponent("saga_store"))?;
        let broadcaster = self
            .broadcaster
            .as_deref()
            .ok_or(RuntimeError::MissingComponent("broadcaster"))?;
        Ok(broadcaster
            .verify_and_settle_post_async_saga(saga_store, saga_id, execution_id, now_unix_secs)
            .await?)
    }

    /// Executes 100% general arbitrary-wallet RPC-only discovery (`hpm-indexer`), archive
    /// historical checkpoint reconstruction, and `hpm-accounting` TWR/MWR/LotLedger/CSV/JSON
    /// analytics export (`SPEC-08`, `SPEC-04`, `ADR-010`).
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::MissingComponent`], [`RuntimeError::InvalidRequest`],
    /// [`RuntimeError::Indexer`], [`RuntimeError::EmptyHistoryCheckpoints`], or
    /// [`RuntimeError::Accounting`].
    pub async fn analyze_wallet_history(
        &self,
        req: &AnalyzeWalletHistoryRequest,
    ) -> Result<WalletAnalyticsBundle, RuntimeError> {
        if req.discovery.owner.is_zero() || req.history.owner.is_zero() {
            return Err(RuntimeError::InvalidRequest(Cow::Borrowed(
                "wallet owner address must be non-zero",
            )));
        }
        if req.discovery.owner != req.history.owner {
            return Err(RuntimeError::InvalidRequest(Cow::Borrowed(
                "discovery.owner and history.owner must match",
            )));
        }
        if req.discovery.chain != req.history.chain {
            return Err(RuntimeError::InvalidRequest(Cow::Borrowed(
                "discovery.chain and history.chain must match",
            )));
        }

        let erpc = self
            .erpc
            .as_deref()
            .ok_or(RuntimeError::MissingComponent("erpc"))?;
        let store = self
            .indexer_store
            .as_deref()
            .ok_or(RuntimeError::MissingComponent("indexer_store"))?;

        let discovery =
            discover_wallet_positions(erpc, self.registry.as_ref(), Some(store), &req.discovery)
                .await?;
        let history =
            reconstruct_wallet_history(erpc, self.registry.as_ref(), store, &req.history).await?;

        let max_stale_blocks = req.max_stale_blocks.unwrap_or(self.config.max_stale_blocks);
        let accounting_checkpoints = history.to_accounting_checkpoints(max_stale_blocks);
        if accounting_checkpoints.is_empty() {
            return Err(RuntimeError::EmptyHistoryCheckpoints);
        }

        let cost_basis_method = req
            .cost_basis_method
            .unwrap_or(self.config.cost_basis_method);
        let (lot_ledger, lot_accounting_warnings) =
            populate_wallet_lot_ledger(&history, cost_basis_method, max_stale_blocks)?;
        let export = build_historical_analytics_export(
            req.history.owner,
            req.history.base_currency,
            cost_basis_method,
            &accounting_checkpoints,
        )?;
        let csv = export_historical_csv(&export);
        let json = export_historical_json(&export)?;

        Ok(WalletAnalyticsBundle {
            discovery,
            history,
            lot_ledger,
            lot_accounting_warnings,
            export,
            csv,
            json,
        })
    }

    fn handle_pending_arrival(
        &self,
        saga_store: &CrossChainSagaStore,
        saga: SagaRecord,
        now_unix_secs: u64,
    ) -> Result<SagaAdvanceOutcome, RuntimeError> {
        let _ = self;
        if matches!(
            saga.state,
            SagaState::SourceConfirmed | SagaState::DestReorged
        ) {
            let deadline_elapsed = if saga.protocol.supports_automatic_source_refund() {
                now_unix_secs >= saga.fill_deadline_unix_secs
            } else {
                now_unix_secs >= saga.sla_timeout_unix_secs
            };
            if deadline_elapsed {
                let updated = saga_store.handle_timeout(saga.saga_id, now_unix_secs)?;
                return match updated.state {
                    SagaState::NeedsManualRelay => Ok(SagaAdvanceOutcome::NeedsManualRelay {
                        saga: updated,
                        reason: Cow::Borrowed(
                            "bridge relayer stalled past sla_timeout; manual relay required",
                        ),
                    }),
                    SagaState::TimeoutReconcile => {
                        Ok(SagaAdvanceOutcome::TimeoutReconcile { saga: updated })
                    }
                    _ => Ok(SagaAdvanceOutcome::Pending { saga: updated }),
                };
            }
        }
        Ok(SagaAdvanceOutcome::Pending { saga })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "enforces sequential FC-07 post-arrival snapshot, fresh REVM re-sim, and explicit re-approval checks"
    )]
    fn complete_post_async_resim_step(
        &self,
        saga_store: &CrossChainSagaStore,
        saga: SagaRecord,
        post_async_resim: Option<PostAsyncResimAndApproval<'_>>,
    ) -> Result<SagaAdvanceOutcome, RuntimeError> {
        let Some(resim) = post_async_resim else {
            let grant = build_reservation_grant_from_saga(&saga)?;
            return Ok(SagaAdvanceOutcome::CreditReservedRequiresFreshResim { saga, grant });
        };

        let arrived_dst_block =
            saga.dst_block_number
                .ok_or(RuntimeError::PostAsyncReapprovalRequired {
                    saga_id: saga.saga_id,
                    detail: Cow::Borrowed("reserved saga missing finalized dst_block_number"),
                })?;
        let arrived_dst_hash =
            saga.dst_block_hash
                .ok_or(RuntimeError::PostAsyncReapprovalRequired {
                    saga_id: saga.saga_id,
                    detail: Cow::Borrowed("reserved saga missing finalized dst_block_hash"),
                })?;
        if arrived_dst_hash.is_zero() {
            return Err(RuntimeError::PostAsyncReapprovalRequired {
                saga_id: saga.saga_id,
                detail: Cow::Borrowed("reserved saga finalized dst_block_hash must be non-zero"),
            });
        }
        if resim.lowering_request.chain != saga.dst_chain
            || resim.sim_context.header.chain != saga.dst_chain
        {
            return Err(RuntimeError::PostAsyncReapprovalRequired {
                saga_id: saga.saga_id,
                detail: Cow::Borrowed(
                    "post-async bundle and fresh snapshot must target saga.dst_chain",
                ),
            });
        }
        if resim.sim_context.header.block_number < arrived_dst_block
            || resim.lowering_request.block_ref.number < arrived_dst_block
        {
            return Err(RuntimeError::PostAsyncReapprovalRequired {
                saga_id: saga.saga_id,
                detail: Cow::Borrowed(
                    "FC-07: post-async re-simulation requires a fresh destination snapshot >= finalized arrival block",
                ),
            });
        }
        if (resim.sim_context.header.block_number == arrived_dst_block
            && resim.sim_context.header.block_hash != arrived_dst_hash)
            || (resim.lowering_request.block_ref.number == arrived_dst_block
                && resim.lowering_request.block_ref.hash != arrived_dst_hash)
        {
            return Err(RuntimeError::PostAsyncReapprovalRequired {
                saga_id: saga.saga_id,
                detail: Cow::Borrowed(
                    "FC-07: post-async snapshot at arrival height must match finalized arrival block hash",
                ),
            });
        }
        if resim.lowering_request.wave == 0
            || !resim
                .lowering_request
                .required_boundaries
                .contains(&saga.boundary_id)
        {
            return Err(RuntimeError::PostAsyncReapprovalRequired {
                saga_id: saga.saga_id,
                detail: Cow::Borrowed(
                    "FC-07: post-async bundle must have wave >= 1 and bind saga.boundary_id in required_boundaries",
                ),
            });
        }

        let reapproval = resim.reapproval;
        let mut sim_context = resim.sim_context;
        // R5-B1: Always ensure `saga.recipient` and `(saga.recipient, expected_dst_asset)` are
        // explicitly observed in local REVM 43 so post-arrival wave spend attestation never misses
        // custody balance deltas.
        sim_context.managed_accounts.insert(saga.recipient);
        if let AssetKind::Erc20(dst_token) = saga.expected_dst_asset.kind {
            let query = TrackedBalanceQuery {
                account: saga.recipient,
                token: dst_token,
            };
            if !sim_context.tracked_balances.contains(&query) {
                sim_context.tracked_balances.push(query);
            }
        }
        let lowered_and_simulated = self.lower_and_simulate(LowerAndSimulateRequest {
            lowering_request: resim.lowering_request,
            lowering_policy: resim.lowering_policy,
            backend: resim.backend,
            sim_context,
            accounting: resim.accounting,
            plan_output: None,
            expected_approval_digest: None,
            now_unix_secs: reapproval.now_unix_secs,
        })?;

        let Some(ref cert) = lowered_and_simulated.simulation.report.certificate else {
            return Err(RuntimeError::PostAsyncReapprovalRequired {
                saga_id: saga.saga_id,
                detail: Cow::Borrowed(
                    "FC-07: fresh post-arrival REVM simulation did not issue a valid SimulationCertificate",
                ),
            });
        };

        let bundle = &lowered_and_simulated.sealed.bundle;
        let exec_id = lowered_and_simulated.sealed.execution_id;
        if !cert.verify_against_metadata(
            exec_id.0,
            reapproval.expected_approval_digest,
            bundle.block_ref,
            bundle.mandate_hash,
            bundle.expires_at_unix_secs,
        ) {
            return Err(RuntimeError::PostAsyncReapprovalRequired {
                saga_id: saga.saga_id,
                detail: Cow::Borrowed(
                    "FC-07: explicit operator re-approval digest does not match fresh post-arrival SimulationCertificate",
                ),
            });
        }
        if reapproval.now_unix_secs >= reapproval.expires_at_unix_secs
            || reapproval.expires_at_unix_secs > bundle.expires_at_unix_secs
        {
            return Err(RuntimeError::PostAsyncReapprovalRequired {
                saga_id: saga.saga_id,
                detail: Cow::Borrowed(
                    "FC-07: post-async re-approval expiry is invalid or exceeds bundle expiry",
                ),
            });
        }

        let proof_envelope = saga_store.approve_post_async(ApprovePostAsyncRequest {
            saga_id: saga.saga_id,
            post_exec_id: exec_id,
            spend_amt: reapproval.approved_spend_amount,
            expires_at_unix_secs: reapproval.expires_at_unix_secs,
            now_unix_secs: reapproval.now_unix_secs,
        })?;
        let updated = saga_store
            .load_saga(saga.saga_id)?
            .ok_or(hpm_bridge::BridgeError::SagaNotFound(saga.saga_id))?;

        Ok(SagaAdvanceOutcome::PostAsyncApproved {
            saga: updated,
            proof_envelope,
            lowered_and_simulated: Box::new(lowered_and_simulated),
        })
    }
}

fn bind_single_simulation_to_plan(
    plan_output: &mut FlowPlanOutput,
    sealed: &SealedBundle,
    simulation: &SimulationOutput,
    expected_approval_digest: Option<B256>,
    now_unix_secs: u64,
) -> bool {
    if let Some(atomic) = plan_output
        .response
        .dag
        .atomic_bundles
        .iter_mut()
        .find(|b| b.bundle_id == sealed.bundle.bundle_id)
    {
        attach_sealed_to_atomic_bundle(atomic, sealed);
    }

    let passed = simulation.report.success
        && simulation.report.certificate.is_some()
        && !simulation
            .report
            .risk_alerts
            .iter()
            .any(|alert| alert.blocks_approval);

    plan_output
        .response
        .simulations
        .retain(|s| s.bundle_id != sealed.bundle.bundle_id);
    plan_output.response.simulations.push(BundleSimulationRef {
        bundle_id: sealed.bundle.bundle_id,
        execution_id: sealed.execution_id.0,
        passed,
    });

    if let (Some(ext_digest), Some(cert)) = (
        expected_approval_digest,
        simulation.report.certificate.as_ref(),
    ) {
        let attestation = VerifiedBundleAttestation {
            lowered_bundle: &sealed.bundle,
            expected_approval_digest: ext_digest,
            certificate: cert,
        };
        recompute_plan_output_approval_eligibility(plan_output, &[attestation], now_unix_secs)
    } else {
        // Never self-approve! Passing empty attestations guarantees `can_approve` stays `false`.
        recompute_plan_output_approval_eligibility(plan_output, &[], now_unix_secs)
    }
}

enum StagedSagaAction {
    DestReorged {
        req_idx: usize,
        saga_id: B256,
        evicted_block_hash: B256,
        now_unix_secs: u64,
    },
    ObservedUnfinalized {
        req_idx: usize,
        saga_id: B256,
        arrival: VerifiedArrival,
        now_unix_secs: u64,
    },
    NeedsManualRelay {
        req_idx: usize,
        saga_id: B256,
        reason: Cow<'static, str>,
        now_unix_secs: u64,
    },
    FinalizeCredit {
        req_idx: usize,
        saga_id: B256,
        arrival: VerifiedArrival,
        now_unix_secs: u64,
    },
    HandleTimeout {
        req_idx: usize,
        saga_id: B256,
        now_unix_secs: u64,
    },
}

fn build_reservation_grant_from_saga(saga: &SagaRecord) -> Result<ReservationGrant, RuntimeError> {
    let receipt_key =
        saga.reserved_receipt_key
            .ok_or(RuntimeError::PostAsyncReapprovalRequired {
                saga_id: saga.saga_id,
                detail: Cow::Borrowed("saga missing reserved_receipt_key"),
            })?;
    let dst_block_hash = saga
        .dst_block_hash
        .ok_or(RuntimeError::PostAsyncReapprovalRequired {
            saga_id: saga.saga_id,
            detail: Cow::Borrowed("saga missing finalized dst_block_hash"),
        })?;
    let dst_block_number =
        saga.dst_block_number
            .ok_or(RuntimeError::PostAsyncReapprovalRequired {
                saga_id: saga.saga_id,
                detail: Cow::Borrowed("saga missing finalized dst_block_number"),
            })?;
    Ok(ReservationGrant {
        saga_id: saga.saga_id,
        receipt_key,
        verified_delivered_amount: saga.verified_delivered_amount,
        dst_block_hash,
        dst_block_number,
    })
}

fn format_erc20_position_key(addr: Address) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    const PREFIX: &[u8; 13] = b"wallet_erc20_";
    let mut buf = [0u8; 53];
    if let Some(dst) = buf.get_mut(..13) {
        dst.copy_from_slice(PREFIX);
    }
    for (i, &byte) in addr.as_slice().iter().enumerate() {
        let offset = 13usize.saturating_add(i.saturating_mul(2));
        if let Some(hi) = buf.get_mut(offset) {
            *hi = HEX.get(usize::from(byte >> 4)).copied().unwrap_or(b'0');
        }
        if let Some(lo) = buf.get_mut(offset.saturating_add(1)) {
            *lo = HEX.get(usize::from(byte & 0x0f)).copied().unwrap_or(b'0');
        }
    }
    String::from(std::str::from_utf8(&buf).unwrap_or("wallet_erc20_invalid"))
}

const fn known_u256_accepted(val: &Known<U256>, max_stale_blocks: u64) -> Option<U256> {
    match val {
        Known::Known(v) => Some(*v),
        Known::Stale {
            value,
            older_than_blocks,
            ..
        } if *older_than_blocks <= max_stale_blocks => Some(*value),
        _ => None,
    }
}

/// Populates a deterministic [`LotLedger`] from a reconstructed [`WalletHistoryReport`] (`Major 7`).
///
/// Strictly enforces honest cost-basis accounting:
/// 1. Fails closed with [`RuntimeError::InvalidRequest`] when `cost_basis_method` is
///    [`CostBasisMethod::SpecificId`] (explicit per-disposal lot selections are not recoverable
///    from RPC logs alone).
/// 2. Reconciles opening carry-in lots from the start checkpoint (`history.checkpoints[0]`) as
///    `CashFlowKind::InternalRebalance` (preserving opening inventory without distorting mid-window
///    external cashflows), emitting an explicit warning if the opening native or ERC-20 balance is
///    unavailable (`Known::Unknown` / `Known::Unavailable` / stale).
/// 3. Replays ONLY chronological `history.all_cashflows` strictly AFTER the opening checkpoint
///    block (`cf.block_number > opening_block`) into acquisitions & disposals — because opening
///    checkpoint balances already reflect end-of-block state at `opening_block` — and surfaces ANY
///    unpriced holding, unpriced cashflow, or insufficient-lot relief failure in the returned
///    warning list instead of silently swallowing errors.
/// 4. Reconciles reconstructed open tax-lot quantities against observed closing onchain holdings
///    from `history.checkpoints.last()` (when a closing checkpoint distinct from the opening
///    checkpoint is present), emitting explicit incomplete-reconstruction warnings whenever
///    internal swaps or protocol transfers cause open-lot inventory to diverge from closing
///    onchain balances (or when any closing balance is unavailable/stale).
///
/// # Errors
///
/// Returns [`RuntimeError::InvalidRequest`] if `cost_basis_method == CostBasisMethod::SpecificId`.
#[expect(
    clippy::too_many_lines,
    reason = "reconciles start-block opening holdings and chronological cashflow acquisitions/disposals with explicit incomplete-accounting warnings"
)]
pub fn populate_wallet_lot_ledger(
    history: &WalletHistoryReport,
    cost_basis_method: CostBasisMethod,
    max_stale_blocks: u64,
) -> Result<(LotLedger, Vec<String>), RuntimeError> {
    if cost_basis_method == CostBasisMethod::SpecificId {
        return Err(RuntimeError::InvalidRequest(Cow::Borrowed(
            "CostBasisMethod::SpecificId requires explicit per-disposal lot IDs which are not present in RPC-only historical reconstruction; select Fifo or WeightedAverage",
        )));
    }

    let mut ledger = LotLedger::new(history.base_currency, cost_basis_method);
    let mut warnings: Vec<String> = Vec::new();
    let opening_block: Option<u64> = history.checkpoints.first().map(|cp| cp.block_ref.number);

    // 1. Reconcile opening carry-in lots from start checkpoint holdings (`history.checkpoints[0]`).
    if let Some(first_cp) = history.checkpoints.first() {
        let start_blk = first_cp.block_ref.number;
        let start_ts = first_cp.block_ref.timestamp;

        match known_u256_accepted(&first_cp.native_balance, max_stale_blocks) {
            Some(native_qty) if !native_qty.is_zero() => {
                if let Some(cost_base) =
                    known_u256_accepted(&first_cp.native_value_base, max_stale_blocks)
                {
                    if let Ok(pos_id) = PositionId::new("wallet_native")
                        && let Err(err) = ledger.record_acquisition(AcquisitionRequest {
                            lot_id: format!("opening_native_{start_blk}"),
                            position_id: pos_id,
                            asset: AssetId::native(history.chain),
                            timestamp_unix_secs: start_ts,
                            quantity: native_qty,
                            cost_base,
                            cash_flow_kind: CashFlowKind::InternalRebalance,
                        })
                    {
                        warnings.push(format!(
                            "opening native lot at block {start_blk} failed reconciliation: {err}"
                        ));
                    }
                } else {
                    warnings.push(format!(
                        "opening native balance at block {start_blk} is unpriced; opening cost basis incomplete"
                    ));
                }
            }
            Some(_) => {}
            None => {
                warnings.push(format!(
                    "opening native balance at block {start_blk} is unavailable; opening native lot omitted"
                ));
            }
        }

        for (idx, bal) in first_cp.balances.iter().enumerate() {
            let Some(qty) = known_u256_accepted(&bal.quantity, max_stale_blocks) else {
                warnings.push(format!(
                    "opening balance for contract 0x{:x} at block {start_blk} is unavailable; opening lot omitted",
                    bal.contract
                ));
                continue;
            };
            if qty.is_zero() {
                continue;
            }
            if let Some(cost_base) = known_u256_accepted(&bal.value_base, max_stale_blocks) {
                if let Ok(pos_id) = PositionId::new(format_erc20_position_key(bal.contract))
                    && let Err(err) = ledger.record_acquisition(AcquisitionRequest {
                        lot_id: format!("opening_{:x}_{start_blk}_{idx}", bal.contract),
                        position_id: pos_id,
                        asset: AssetId::erc20(history.chain, bal.contract),
                        timestamp_unix_secs: start_ts,
                        quantity: qty,
                        cost_base,
                        cash_flow_kind: CashFlowKind::InternalRebalance,
                    })
                {
                    warnings.push(format!(
                        "opening lot for 0x{:x} at block {start_blk} failed reconciliation: {err}",
                        bal.contract
                    ));
                }
            } else {
                warnings.push(format!(
                    "opening holding 0x{:x} at block {start_blk} is unpriced; cost basis incomplete for subsequent disposals",
                    bal.contract
                ));
            }
        }
    }

    // 2. Replay chronological window cashflows strictly AFTER `opening_block` (`M7`) so transfers
    //    already included in the opening checkpoint's end-of-block state are never double-counted.
    for (idx, cf) in history.all_cashflows.iter().enumerate() {
        if opening_block.is_some_and(|ob| cf.block_number <= ob) {
            continue;
        }
        if cf.amount_raw.is_zero() {
            continue;
        }
        let (asset_id, pos_key) = if cf.asset.is_zero() {
            (
                AssetId::native(history.chain),
                String::from("wallet_native"),
            )
        } else {
            (
                AssetId::erc20(history.chain, cf.asset),
                format_erc20_position_key(cf.asset),
            )
        };
        let Ok(pos_id) = PositionId::new(pos_key) else {
            warnings.push(format!(
                "invalid position identifier for cashflow at block {} log {}",
                cf.block_number, cf.log_index
            ));
            continue;
        };

        let Some(val_base) = known_u256_accepted(&cf.amount_base, max_stale_blocks) else {
            warnings.push(format!(
                "cashflow {:?} for 0x{:x} at block {} log {} is unpriced; tax-lot accounting incomplete",
                cf.direction, cf.asset, cf.block_number, cf.log_index
            ));
            continue;
        };

        match cf.direction {
            CashflowDirection::Inflow => {
                if let Err(err) = ledger.record_acquisition(AcquisitionRequest {
                    lot_id: format!("cf_{}_{}_{idx}", cf.block_number, cf.log_index),
                    position_id: pos_id,
                    asset: asset_id,
                    timestamp_unix_secs: cf.timestamp,
                    quantity: cf.amount_raw,
                    cost_base: val_base,
                    cash_flow_kind: CashFlowKind::ExternalDeposit,
                }) {
                    warnings.push(format!(
                        "inflow lot acquisition at block {} log {} failed: {err}",
                        cf.block_number, cf.log_index
                    ));
                }
            }
            CashflowDirection::Outflow => {
                if let Err(err) = ledger.record_disposal(&DisposalRequest {
                    position_id: pos_id,
                    asset: asset_id,
                    timestamp_unix_secs: cf.timestamp,
                    quantity: cf.amount_raw,
                    proceeds_base: val_base,
                    specific_lot_id: None,
                    cash_flow_kind: CashFlowKind::ExternalWithdrawal,
                }) {
                    warnings.push(format!(
                        "incomplete lot relief for disposal of 0x{:x} at block {} log {}: {err}",
                        cf.asset, cf.block_number, cf.log_index
                    ));
                }
            }
        }
    }

    // 3. Reconcile reconstructed open tax-lot quantities against observed closing onchain
    //    balances so unrecorded internal swaps or protocol transfers never appear silently
    //    complete.
    reconcile_closing_checkpoint_lots(history, &ledger, max_stale_blocks, &mut warnings);

    Ok((ledger, warnings))
}

fn reconcile_closing_checkpoint_lots(
    history: &WalletHistoryReport,
    ledger: &LotLedger,
    max_stale_blocks: u64,
    warnings: &mut Vec<String>,
) {
    let Some((_first_cp, rest)) = history.checkpoints.split_first() else {
        return;
    };
    let Some(last_cp) = rest.last() else {
        return;
    };
    let closing_blk = last_cp.block_ref.number;

    let mut reconstructed_by_asset: BTreeMap<AssetId, U256> = BTreeMap::new();
    for lot in ledger.open_lots() {
        if lot.remaining_quantity.is_zero() {
            continue;
        }
        reconstructed_by_asset
            .entry(lot.asset)
            .and_modify(|sum| *sum = sum.saturating_add(lot.remaining_quantity))
            .or_insert(lot.remaining_quantity);
    }

    let mut observed_by_asset: BTreeMap<AssetId, U256> = BTreeMap::new();
    let mut unavailable_assets: BTreeSet<AssetId> = BTreeSet::new();

    let native_asset = AssetId::native(history.chain);
    if let Some(qty) = known_u256_accepted(&last_cp.native_balance, max_stale_blocks) {
        if !qty.is_zero() {
            let _ = observed_by_asset.insert(native_asset, qty);
        }
    } else {
        let _ = unavailable_assets.insert(native_asset);
        warnings.push(format!(
            "closing native balance at block {closing_blk} is unavailable; closing tax-lot inventory reconciliation incomplete"
        ));
    }

    for bal in &last_cp.balances {
        let asset = AssetId::erc20(history.chain, bal.contract);
        if let Some(qty) = known_u256_accepted(&bal.quantity, max_stale_blocks) {
            if !qty.is_zero() {
                observed_by_asset
                    .entry(asset)
                    .and_modify(|sum| *sum = sum.saturating_add(qty))
                    .or_insert(qty);
            }
        } else {
            let _ = unavailable_assets.insert(asset);
            warnings.push(format!(
                "closing balance for contract 0x{:x} at block {closing_blk} is unavailable; closing tax-lot inventory reconciliation incomplete",
                bal.contract
            ));
        }
    }

    let mut all_assets: BTreeSet<AssetId> = BTreeSet::new();
    for &asset in reconstructed_by_asset.keys() {
        let _ = all_assets.insert(asset);
    }
    for &asset in observed_by_asset.keys() {
        let _ = all_assets.insert(asset);
    }

    for asset in all_assets {
        if unavailable_assets.contains(&asset) {
            continue;
        }
        let reconstructed_qty = reconstructed_by_asset
            .get(&asset)
            .copied()
            .unwrap_or(U256::ZERO);
        let observed_qty = observed_by_asset.get(&asset).copied().unwrap_or(U256::ZERO);
        if reconstructed_qty != observed_qty {
            warnings.push(format!(
                "closing tax-lot inventory mismatch for {asset} at block {closing_blk}: reconstructed open lots={reconstructed_qty}, observed onchain closing balance={observed_qty}; tax-lot inventory reconstruction is incomplete due to unrecorded internal swaps or protocol transfers"
            ));
        }
    }
}

/// Deterministically resolves a routed [`SwapLeg`] into its exact [`SwapVenueEncoding`].
///
/// Reads pinned [`PoolVenueMeta`] (`protocol_id`, `version`, `wire_abi`, `venue_anchor`) from the
/// [`PoolSnapshot`], verified [`ContractRegistry`], and static `router_lookup` (typically
/// `hpm_protocols::amm_registry::router_for_venue`). Eliminates lossy `(PoolKindTag, Chain)`
/// guessing and refuses cross-brand router substitution (e.g., never mis-routing a `SushiSwap`
/// pool through a Uniswap router). Falls back cleanly to exhaustive [`PoolKindTag`] resolution
/// ONLY for legacy snapshots that carry an empty `venue_meta` table.
///
/// # Errors
///
/// Returns [`RuntimeError::VenueResolution`] fail-closed if any token is an unwrapped native asset,
/// snapshot rows/indices are missing, a Uniswap v4 hook is `HookPolicy::Denied`, or no verified
/// router/vault exists for the venue on `chain`.
pub fn resolve_swap_leg_venue_with<F>(
    leg: &SwapLeg,
    snapshot: &PoolSnapshot,
    contracts: &ContractRegistry,
    chain: Chain,
    router_lookup: F,
) -> Result<SwapVenueEncoding, RuntimeError>
where
    F: Fn(Chain, ProtocolId, Address) -> Option<Address>,
{
    let in_addr = erc20_asset_addr(leg.token_in).ok_or_else(|| {
        RuntimeError::VenueResolution(format!(
            "local route leg for pool {:#x} uses native asset without ERC-20 wrapper; refusing unverified fallback",
            leg.pool_address
        ))
    })?;
    let out_addr = erc20_asset_addr(leg.token_out).ok_or_else(|| {
        RuntimeError::VenueResolution(format!(
            "local route leg for pool {:#x} outputs native asset without ERC-20 wrapper; refusing unverified fallback",
            leg.pool_address
        ))
    })?;
    let loc = snapshot.csr.locator(leg.pool_id).ok_or_else(|| {
        RuntimeError::VenueResolution(format!(
            "local route leg pool {:?} ({:#x}) missing from pinned PoolSnapshot CSR",
            leg.pool_id, leg.pool_address
        ))
    })?;
    let row = usize::try_from(loc.row_index).map_err(|_| {
        RuntimeError::VenueResolution("pool snapshot row_index overflows usize".to_owned())
    })?;

    if let Some(meta) = snapshot.venue_meta(leg.pool_id) {
        return resolve_venue_from_meta(
            leg,
            loc.protocol_tag,
            row,
            in_addr,
            out_addr,
            meta,
            snapshot,
            contracts,
            chain,
            &router_lookup,
        );
    }

    resolve_legacy_pool_kind_venue(
        leg,
        row,
        in_addr,
        out_addr,
        snapshot,
        contracts,
        chain,
        &router_lookup,
    )
}

/// Resolves a swap leg using pinned venue provenance and wire-specific deployment records.
///
/// # Errors
///
/// Returns an error if the venue provenance or execution metadata is missing or inconsistent.
pub fn resolve_swap_leg_venue_strict(
    leg: &SwapLeg,
    snapshot: &PoolSnapshot,
    contracts: &ContractRegistry,
    chain: Chain,
) -> Result<SwapVenueEncoding, RuntimeError> {
    require_venue_provenance(leg, snapshot, contracts, chain, None)?;
    resolve_swap_leg_venue_with(leg, snapshot, contracts, chain, |_, _, _| None)
}

fn require_venue_provenance(
    leg: &SwapLeg,
    snapshot: &PoolSnapshot,
    contracts: &ContractRegistry,
    chain: Chain,
    registry_child_router: Option<Address>,
) -> Result<(), RuntimeError> {
    let verified = snapshot.header.chain_id == chain.chain_id().0
        && leg.token_in.chain == chain
        && leg.token_out.chain == chain
        && snapshot
            .csr
            .locator(leg.pool_id)
            .is_some_and(|loc| loc.protocol_tag == leg.protocol_tag)
        && snapshot.venue_meta(leg.pool_id).is_some_and(|meta| {
            let anchor = meta.venue_anchor.to_address();
            !anchor.is_zero()
                && meta.protocol_id == leg.protocol_id
                && (registry_child_router.is_some()
                    || verified_venue_anchor(leg.protocol_tag, meta, contracts, chain))
        });
    if verified {
        Ok(())
    } else {
        Err(RuntimeError::VenueResolution(format!(
            "pool {:#x} on {chain} lacks consistent executable venue provenance",
            leg.pool_address
        )))
    }
}

fn verified_venue_anchor(
    kind: PoolKindTag,
    meta: PoolVenueMeta,
    contracts: &ContractRegistry,
    chain: Chain,
) -> bool {
    let anchor = meta.venue_anchor.to_address();
    if venue_by_factory(chain, anchor).is_some() {
        return venues_by_factory(chain, anchor).any(|venue| {
            venue.pool_kind == kind
                && venue.protocol_id == meta.protocol_id
                && venue.wire_abi == meta.wire_abi
        }) || curve_anchor_matches(chain, kind, meta);
    }
    contracts
        .get_by_address(chain.chain_id(), anchor)
        .is_some_and(|contract| {
            protocol_from_manifest_fields(&contract.protocol, &contract.version, contract.archetype)
                == Some(meta.protocol_id)
        })
}

fn venue_anchor_matches_wire(chain: Chain, meta: PoolVenueMeta) -> bool {
    let anchor = meta.venue_anchor.to_address();
    let mut entries = venues_by_factory(chain, anchor).peekable();
    entries.peek().is_none()
        || entries
            .any(|venue| venue.protocol_id == meta.protocol_id && venue.wire_abi == meta.wire_abi)
}

fn curve_anchor_matches(chain: Chain, kind: PoolKindTag, meta: PoolVenueMeta) -> bool {
    // A pinned per-pool selector probe can refine the factory's default Curve wire ABI.
    matches!(
        (meta.protocol_id, meta.wire_abi),
        (
            ProtocolId::CurveStableV1 | ProtocolId::CurveStableSwapNg,
            SwapWireAbi::CurveV1Int128
                | SwapWireAbi::CurveNgReceiver
                | SwapWireAbi::CurveUnderlying
        ) | (
            ProtocolId::CurveCryptoSwap,
            SwapWireAbi::CurveV2Uint256 | SwapWireAbi::CurveCryptoReceiver
        )
    ) && venues_by_factory(chain, meta.venue_anchor.to_address())
        .any(|venue| venue.pool_kind == kind && venue.protocol_family == "curve")
}

const fn erc20_asset_addr(asset: AssetId) -> Option<Address> {
    match asset.kind {
        AssetKind::Erc20(addr) => Some(addr),
        AssetKind::Native => None,
    }
}

/// Maps ONLY manifest-pinned canonical protocol brands to their own router ABI path in
/// `contracts/manifest.toml` (never cross-brand-substituting forks like `SushiSwap` -> Uniswap).
const fn manifest_router_abi_for_wire(
    protocol: ProtocolId,
    wire: SwapWireAbi,
) -> Option<&'static str> {
    match (protocol, wire) {
        (ProtocolId::UniswapV2, SwapWireAbi::UniV2) => Some("abis/uniswap/UniswapV2Router02.json"),
        (ProtocolId::AerodromeV2, SwapWireAbi::SolidlyV2) => Some("abis/aerodrome/Router.json"),
        (ProtocolId::VelodromeV2, SwapWireAbi::SolidlyV2) => Some("abis/velodrome/Router.json"),
        (ProtocolId::UniswapV3, SwapWireAbi::UniV3Router02) => {
            Some("abis/uniswap/UniswapV3SwapRouter02.json")
        }
        (ProtocolId::AerodromeSlipstream, SwapWireAbi::SlipstreamCl) => {
            Some("abis/aerodrome/CLSwapRouter.json")
        }
        (ProtocolId::AeroMetaDex, SwapWireAbi::AeroMetaRouter) => {
            Some("abis/aero/IMetarouter.json")
        }
        (ProtocolId::UniswapV4, SwapWireAbi::UniV4Singleton) => {
            Some("abis/uniswap/UniversalRouter.json")
        }
        (ProtocolId::PendleV4, SwapWireAbi::PendleV4) => Some("abis/pendle/PendleRouterV4.json"),
        (ProtocolId::BalancerV3, SwapWireAbi::BalancerV3Router) => {
            Some("abis/tier2/BalancerV3Router.json")
        }
        _ => None,
    }
}

const fn manifest_solidly_factory_abi_for_protocol(protocol: ProtocolId) -> Option<&'static str> {
    match protocol {
        ProtocolId::AerodromeV2 => Some("abis/aerodrome/PoolFactory.json"),
        ProtocolId::VelodromeV2 => Some("abis/velodrome/PoolFactory.json"),
        _ => None,
    }
}

fn resolve_router_for_meta<F>(
    contracts: &ContractRegistry,
    chain: Chain,
    meta: PoolVenueMeta,
    router_lookup: &F,
) -> Option<Address>
where
    F: Fn(Chain, ProtocolId, Address) -> Option<Address>,
{
    if !venue_anchor_matches_wire(chain, meta) {
        return None;
    }
    let anchor = meta.venue_anchor.to_address();
    router_for_venue_wire(chain, meta.protocol_id, anchor, meta.wire_abi)
        .or_else(|| {
            manifest_router_abi_for_wire(meta.protocol_id, meta.wire_abi)
                .and_then(|abi_path| resolve_manifest_router(contracts, chain, abi_path))
        })
        .or_else(|| router_lookup(chain, meta.protocol_id, anchor))
        .filter(|addr| !addr.is_zero())
}

fn require_router_for_meta<F>(
    leg: &SwapLeg,
    contracts: &ContractRegistry,
    chain: Chain,
    meta: PoolVenueMeta,
    router_lookup: &F,
) -> Result<Address, RuntimeError>
where
    F: Fn(Chain, ProtocolId, Address) -> Option<Address>,
{
    resolve_router_for_meta(contracts, chain, meta, router_lookup).ok_or_else(|| {
        RuntimeError::VenueResolution(format!(
            "{} ({}) leg for pool {:#x} on {chain} has no verified router for wire ABI {}",
            meta.protocol_id, meta.version, leg.pool_address, meta.wire_abi
        ))
    })
}

fn clmm_fee_ppm_for_tag(
    snapshot: &PoolSnapshot,
    tag: PoolKindTag,
    row: usize,
    pool_address: Address,
) -> Result<u32, RuntimeError> {
    let fee_opt = match tag {
        PoolKindTag::UniV3 => snapshot.uni_v3.fee_ppm.get(row).copied(),
        PoolKindTag::AeroCl => snapshot.aero_cl.fee_ppm.get(row).copied(),
        PoolKindTag::UniV4 => snapshot.uni_v4.clmm.fee_ppm.get(row).copied(),
        _ => None,
    };
    fee_opt.ok_or_else(|| {
        RuntimeError::VenueResolution(format!(
            "CLMM pool {pool_address:#x} ({}) missing fee_ppm row {row}",
            tag.slug()
        ))
    })
}

fn clmm_tick_spacing_for_tag(
    snapshot: &PoolSnapshot,
    tag: PoolKindTag,
    row: usize,
    pool_address: Address,
) -> Result<i32, RuntimeError> {
    let spacing_opt = match tag {
        PoolKindTag::AeroCl => snapshot.aero_cl.tick_spacing.get(row).copied(),
        PoolKindTag::UniV3 => snapshot.uni_v3.tick_spacing.get(row).copied(),
        PoolKindTag::UniV4 => snapshot.uni_v4.clmm.tick_spacing.get(row).copied(),
        _ => None,
    };
    spacing_opt.ok_or_else(|| {
        RuntimeError::VenueResolution(format!(
            "Slipstream CL pool {pool_address:#x} ({}) missing tick_spacing row {row}",
            tag.slug()
        ))
    })
}

fn resolve_curve_coin_indices(
    leg: &SwapLeg,
    in_addr: Address,
    out_addr: Address,
    snapshot: &PoolSnapshot,
) -> Result<(i128, i128), RuntimeError> {
    let pool_tokens = snapshot.csr.tokens_for_pool(leg.pool_id).ok_or_else(|| {
        RuntimeError::VenueResolution(format!(
            "Curve pool {:#x} missing CSR token incidence",
            leg.pool_address
        ))
    })?;
    let in_tok = snapshot.token_id(in_addr).ok_or_else(|| {
        RuntimeError::VenueResolution("Curve leg token_in missing from snapshot".to_owned())
    })?;
    let out_tok = snapshot.token_id(out_addr).ok_or_else(|| {
        RuntimeError::VenueResolution("Curve leg token_out missing from snapshot".to_owned())
    })?;
    let i_idx = pool_tokens
        .iter()
        .position(|&t| t == in_tok)
        .ok_or_else(|| {
            RuntimeError::VenueResolution("Curve token_in absent from pool coins".to_owned())
        })?;
    let j_idx = pool_tokens
        .iter()
        .position(|&t| t == out_tok)
        .ok_or_else(|| {
            RuntimeError::VenueResolution("Curve token_out absent from pool coins".to_owned())
        })?;
    let i = i128::try_from(i_idx)
        .map_err(|_| RuntimeError::VenueResolution("Curve coin index i overflow".to_owned()))?;
    let j = i128::try_from(j_idx)
        .map_err(|_| RuntimeError::VenueResolution("Curve coin index j overflow".to_owned()))?;
    Ok((i, j))
}

fn resolve_erc4626_direction(
    leg: &SwapLeg,
    row: usize,
    in_addr: Address,
    out_addr: Address,
    snapshot: &PoolSnapshot,
) -> Result<bool, RuntimeError> {
    let asset_tok = snapshot
        .erc4626
        .asset_token
        .get(row)
        .copied()
        .ok_or_else(|| {
            RuntimeError::VenueResolution("ERC-4626 missing asset_token row".to_owned())
        })?;
    let share_tok = snapshot
        .erc4626
        .share_token
        .get(row)
        .copied()
        .ok_or_else(|| {
            RuntimeError::VenueResolution("ERC-4626 missing share_token row".to_owned())
        })?;
    let in_tok = snapshot.token_id(in_addr).ok_or_else(|| {
        RuntimeError::VenueResolution("ERC-4626 leg token_in missing from snapshot".to_owned())
    })?;
    let out_tok = snapshot.token_id(out_addr).ok_or_else(|| {
        RuntimeError::VenueResolution("ERC-4626 leg token_out missing from snapshot".to_owned())
    })?;
    if in_tok == asset_tok && out_tok == share_tok {
        Ok(true)
    } else if in_tok == share_tok && out_tok == asset_tok {
        Ok(false)
    } else {
        Err(RuntimeError::VenueResolution(format!(
            "ERC-4626 / wrapper vault {:#x} leg tokens do not match (asset, share)",
            leg.pool_address
        )))
    }
}

fn resolve_pendle_direction(
    leg: &SwapLeg,
    in_addr: Address,
    out_addr: Address,
    snapshot: &PoolSnapshot,
) -> Result<bool, RuntimeError> {
    let pool_tokens = snapshot.csr.tokens_for_pool(leg.pool_id).ok_or_else(|| {
        RuntimeError::VenueResolution(format!(
            "Pendle market {:#x} missing CSR token incidence",
            leg.pool_address
        ))
    })?;
    let (Some(&pt_tok), Some(&sy_tok)) = (pool_tokens.first(), pool_tokens.get(1)) else {
        return Err(RuntimeError::VenueResolution(format!(
            "Pendle market {:#x} must expose exactly [PT, SY] tokens",
            leg.pool_address
        )));
    };
    let in_tok = snapshot.token_id(in_addr).ok_or_else(|| {
        RuntimeError::VenueResolution("Pendle leg token_in missing from snapshot".to_owned())
    })?;
    let out_tok = snapshot.token_id(out_addr).ok_or_else(|| {
        RuntimeError::VenueResolution("Pendle leg token_out missing from snapshot".to_owned())
    })?;
    if in_tok == sy_tok && out_tok == pt_tok {
        Ok(true)
    } else if in_tok == pt_tok && out_tok == sy_tok {
        Ok(false)
    } else {
        Err(RuntimeError::VenueResolution(format!(
            "Pendle market {:#x} leg tokens do not match [PT, SY] pair",
            leg.pool_address
        )))
    }
}

fn resolve_univ4_encoding(
    leg: &SwapLeg,
    row: usize,
    snapshot: &PoolSnapshot,
    universal_router: Address,
) -> Result<SwapVenueEncoding, RuntimeError> {
    let hook_policy = snapshot
        .uni_v4
        .hook_policy
        .get(row)
        .copied()
        .unwrap_or(HookPolicy::Denied);
    if matches!(hook_policy, HookPolicy::Denied) {
        return Err(RuntimeError::VenueResolution(format!(
            "UniV4 pool {:#x} has HookPolicy::Denied; refusing swap calldata synthesis",
            leg.pool_address
        )));
    }
    let key = snapshot.uni_v4.pool_keys.get(row).ok_or_else(|| {
        RuntimeError::VenueResolution(format!(
            "UniV4 pool {:#x} missing PoolKey row {row} in pinned PoolSnapshot",
            leg.pool_address
        ))
    })?;
    let currency0 = key.currency0.to_address();
    let currency1 = key.currency1.to_address();
    if currency0.is_zero() || currency1.is_zero() {
        return Err(RuntimeError::VenueResolution(format!(
            "UniV4 pool {:#x} uses native ETH currency0; refusing unverified native swap synthesis",
            leg.pool_address
        )));
    }
    Ok(SwapVenueEncoding::UniV4 {
        universal_router,
        currency0,
        currency1,
        fee_ppm: key.fee,
        tick_spacing: key.tick_spacing,
        hooks: key.hooks.to_address(),
    })
}

fn resolve_balancer_v2_pool_id(
    leg: &SwapLeg,
    tag: PoolKindTag,
    row: usize,
    snapshot: &PoolSnapshot,
) -> Result<B256, RuntimeError> {
    let raw = match tag {
        PoolKindTag::Balancer => snapshot.balancer.v2_pool_id_at(row),
        PoolKindTag::GyroElliptic => snapshot.gyro.v2_pool_id.get(row).copied(),
        _ => None,
    }
    .ok_or_else(|| {
        RuntimeError::VenueResolution(format!(
            "Balancer v2 pool {:#x} ({}) missing v2_pool_id row {row}",
            leg.pool_address,
            tag.slug()
        ))
    })?
    .to_b256();
    if raw.is_zero() {
        return Err(RuntimeError::VenueResolution(format!(
            "Balancer v2 pool {:#x} has zero bytes32 pool_id; refusing swap synthesis",
            leg.pool_address
        )));
    }
    Ok(raw)
}

#[expect(
    clippy::too_many_arguments,
    reason = "deterministic PoolVenueMeta dispatch carries snapshot, registry, and static generic router lookup"
)]
#[expect(
    clippy::too_many_lines,
    reason = "closed exhaustive dispatch over all 29 SwapWireAbi variants"
)]
fn resolve_venue_from_meta<F>(
    leg: &SwapLeg,
    tag: PoolKindTag,
    row: usize,
    in_addr: Address,
    out_addr: Address,
    meta: PoolVenueMeta,
    snapshot: &PoolSnapshot,
    contracts: &ContractRegistry,
    chain: Chain,
    router_lookup: &F,
) -> Result<SwapVenueEncoding, RuntimeError>
where
    F: Fn(Chain, ProtocolId, Address) -> Option<Address>,
{
    let anchor = meta.venue_anchor.to_address();
    match meta.wire_abi {
        SwapWireAbi::UniV2 => {
            let router = require_router_for_meta(leg, contracts, chain, meta, router_lookup)?;
            if meta.protocol_id == ProtocolId::CamelotV2 {
                return Ok(SwapVenueEncoding::CamelotV2 {
                    router,
                    referrer: Address::ZERO,
                });
            }
            Ok(SwapVenueEncoding::UniV2 { router })
        }
        SwapWireAbi::SolidlyV2 => {
            let router = require_router_for_meta(leg, contracts, chain, meta, router_lookup)?;
            let factory = if !anchor.is_zero() {
                anchor
            } else if let Some(abi) = manifest_solidly_factory_abi_for_protocol(meta.protocol_id) {
                resolve_manifest_router(contracts, chain, abi).ok_or_else(|| {
                    RuntimeError::VenueResolution(format!(
                        "{} Solidly v2 leg for pool {:#x} on {chain} has no verified factory",
                        meta.protocol_id, leg.pool_address
                    ))
                })?
            } else {
                return Err(RuntimeError::VenueResolution(format!(
                    "{} Solidly v2 leg for pool {:#x} missing venue_anchor factory address",
                    meta.protocol_id, leg.pool_address
                )));
            };
            let curve = snapshot
                .aero_v2
                .curve_kind
                .get(row)
                .copied()
                .ok_or_else(|| {
                    RuntimeError::VenueResolution(format!(
                        "Solidly v2 pool {:#x} missing curve_kind row {row} in pinned PoolSnapshot",
                        leg.pool_address
                    ))
                })?;
            Ok(SwapVenueEncoding::AeroV2 {
                router,
                factory,
                stable: curve == SolidlyCurveKind::Stable,
            })
        }
        SwapWireAbi::UniV3Router02 => {
            let router = require_router_for_meta(leg, contracts, chain, meta, router_lookup)?;
            let fee_ppm = clmm_fee_ppm_for_tag(snapshot, tag, row, leg.pool_address)?;
            if meta.protocol_id == ProtocolId::KyberSwapElastic {
                return Ok(SwapVenueEncoding::KyberElastic {
                    router,
                    fee: fee_ppm,
                    limit_sqrt_p: U256::ZERO,
                });
            }
            Ok(SwapVenueEncoding::UniV3 {
                router,
                fee_ppm,
                has_deadline: false,
            })
        }
        SwapWireAbi::UniV3RouterV1 => {
            let router = require_router_for_meta(leg, contracts, chain, meta, router_lookup)?;
            let fee_ppm = clmm_fee_ppm_for_tag(snapshot, tag, row, leg.pool_address)?;
            Ok(SwapVenueEncoding::UniV3 {
                router,
                fee_ppm,
                has_deadline: true,
            })
        }
        SwapWireAbi::SlipstreamCl => {
            let router = require_router_for_meta(leg, contracts, chain, meta, router_lookup)?;
            let tick_spacing = clmm_tick_spacing_for_tag(snapshot, tag, row, leg.pool_address)?;
            Ok(SwapVenueEncoding::AeroCl {
                router,
                tick_spacing,
            })
        }
        SwapWireAbi::AeroMetaRouter => {
            let router = require_router_for_meta(leg, contracts, chain, meta, router_lookup)?;
            Ok(SwapVenueEncoding::AeroMetaRouter {
                router,
                pool: leg.pool_address,
                is_cl: tag == PoolKindTag::AeroCl,
            })
        }
        SwapWireAbi::AlgebraV3 => {
            let router = require_router_for_meta(leg, contracts, chain, meta, router_lookup)?;
            Ok(SwapVenueEncoding::AlgebraV3 { router })
        }
        SwapWireAbi::UniV4Singleton => {
            if tag != PoolKindTag::UniV4 {
                return Err(RuntimeError::VenueResolution(format!(
                    "{} ({}) pool {:#x} with kind {} requires PoolKindTag::UniV4 PoolKey metadata",
                    meta.protocol_id,
                    meta.wire_abi,
                    leg.pool_address,
                    tag.slug()
                )));
            }
            let universal_router =
                require_router_for_meta(leg, contracts, chain, meta, router_lookup)?;
            resolve_univ4_encoding(leg, row, snapshot, universal_router)
        }
        SwapWireAbi::PancakeInfinity | SwapWireAbi::PancakeInfinityBin => {
            resolve_infinity_venue(leg, tag, row, meta, snapshot, chain)
        }
        SwapWireAbi::CurveV1Int128
        | SwapWireAbi::CurveV2Uint256
        | SwapWireAbi::CurveNgReceiver
        | SwapWireAbi::CurveCryptoReceiver
        | SwapWireAbi::CurveUnderlying => {
            let selector_kind = match meta.wire_abi {
                SwapWireAbi::CurveV1Int128 => CurveSelectorKind::V1Int128,
                SwapWireAbi::CurveV2Uint256 => CurveSelectorKind::V2Uint256,
                SwapWireAbi::CurveNgReceiver => CurveSelectorKind::NgReceiver,
                SwapWireAbi::CurveCryptoReceiver => CurveSelectorKind::CryptoReceiver,
                _ => CurveSelectorKind::Underlying,
            };
            if let Some(liquidity) =
                resolve_curve_liquidity(leg, in_addr, out_addr, snapshot, meta)?
            {
                return Ok(liquidity);
            }
            let (i, j) = resolve_curve_coin_indices(leg, in_addr, out_addr, snapshot)?;
            Ok(SwapVenueEncoding::CurveExchange {
                pool: leg.pool_address,
                selector_kind,
                i,
                j,
            })
        }
        SwapWireAbi::BalancerV2Vault => {
            let vault = if anchor.is_zero() {
                require_router_for_meta(leg, contracts, chain, meta, router_lookup)?
            } else {
                anchor
            };
            let pool_id = resolve_balancer_v2_pool_id(leg, tag, row, snapshot)?;
            Ok(SwapVenueEncoding::BalancerV2Vault { vault, pool_id })
        }
        SwapWireAbi::BalancerV3Router => {
            let router = require_router_for_meta(leg, contracts, chain, meta, router_lookup)?;
            let permit2 = resolve_manifest_router(contracts, chain, "abis/standards/Permit2.json")
                .unwrap_or(CANONICAL_PERMIT2_ADDRESS);
            Ok(SwapVenueEncoding::Balancer {
                router,
                pool: leg.pool_address,
                permit2,
            })
        }
        SwapWireAbi::LiquidityBook => {
            let router = require_router_for_meta(leg, contracts, chain, meta, router_lookup)?;
            let bin_step = snapshot
                .discrete_bin
                .bin_step
                .get(row)
                .copied()
                .ok_or_else(|| {
                    RuntimeError::VenueResolution(format!(
                        "Liquidity Book pool {:#x} missing bin_step row {row}",
                        leg.pool_address
                    ))
                })?;
            if meta.protocol_id == ProtocolId::TraderJoeLb && meta.version == ProtocolVersion::V2 {
                return Ok(SwapVenueEncoding::LiquidityBookV20 { router, bin_step });
            }
            let version = match meta.version {
                ProtocolVersion::V1 => 0,
                ProtocolVersion::V2 => 1,
                ProtocolVersion::V2_2 => 3,
                _ => 2,
            };
            Ok(SwapVenueEncoding::LiquidityBook {
                router,
                bin_step,
                version,
            })
        }
        SwapWireAbi::MaverickV2 => {
            let router = require_router_for_meta(leg, contracts, chain, meta, router_lookup)?;
            if meta.protocol_id == ProtocolId::MaverickV1 {
                return Ok(SwapVenueEncoding::MaverickV1 {
                    router,
                    pool: leg.pool_address,
                    sqrt_price_limit_d18: U256::ZERO,
                });
            }
            Ok(SwapVenueEncoding::MaverickV2 {
                router,
                pool: leg.pool_address,
            })
        }
        SwapWireAbi::FluidDex => Ok(SwapVenueEncoding::FluidDex {
            pool: leg.pool_address,
        }),
        SwapWireAbi::AmbientCroc => {
            let dex = require_router_for_meta(leg, contracts, chain, meta, router_lookup)?;
            let pool_idx = (tag == PoolKindTag::UniV3
                && snapshot.uni_v3.flavor_at(row) == Some(ClmmFlavor::AmbientL))
            .then(|| snapshot.uni_v3.ambient_pool_idx.get(row).copied())
            .flatten()
            .ok_or_else(|| missing_native_venue_metadata(leg, meta))?;
            Ok(SwapVenueEncoding::AmbientCroc {
                dex,
                pool_idx: U256::from(pool_idx),
            })
        }
        SwapWireAbi::EkuboCore => {
            let router = require_router_for_meta(leg, contracts, chain, meta, router_lookup)?;
            let clmm = &snapshot.uni_v3;
            if tag != PoolKindTag::UniV3 || clmm.flavor_at(row) != Some(ClmmFlavor::EkuboQ128) {
                return Err(missing_native_venue_metadata(leg, meta));
            }
            let Some((fee, (tick_spacing, extension))) =
                clmm.ekubo_fee_q64.get(row).copied().flatten().zip(
                    clmm.tick_spacing_ext_at(row)
                        .filter(|&spacing| spacing > 0)
                        .zip(clmm.ekubo_extension.get(row)),
                )
            else {
                return Err(missing_native_venue_metadata(leg, meta));
            };
            Ok(SwapVenueEncoding::EkuboCore {
                router,
                fee,
                tick_spacing,
                extension: extension.to_address(),
            })
        }
        SwapWireAbi::DodoProxy => {
            let proxy = require_router_for_meta(leg, contracts, chain, meta, router_lookup)?;
            let approval_spender = venues_by_factory(chain, anchor)
                .find(|d| {
                    d.discovery_adapter == DiscoveryAdapterKind::DodoFactory
                        && d.router == Some(proxy)
                })
                .and_then(|d| d.aux_address)
                .ok_or_else(|| missing_native_venue_metadata(leg, meta))?;
            let base = snapshot
                .csr
                .tokens_for_pool(leg.pool_id)
                .and_then(|tokens| tokens.first())
                .copied()
                .ok_or_else(|| missing_native_venue_metadata(leg, meta))?;
            Ok(SwapVenueEncoding::DodoProxyWithFunding {
                proxy,
                pool: leg.pool_address,
                approval_spender,
                sell_base: snapshot.token_id(in_addr) == Some(base),
            })
        }
        SwapWireAbi::WooFiRouter => {
            let router = require_router_for_meta(leg, contracts, chain, meta, router_lookup)?;
            Ok(SwapVenueEncoding::WooFiRouter { router })
        }
        SwapWireAbi::ShiftedDirect => resolve_shifted_direct_from_meta(
            leg,
            row,
            meta,
            snapshot,
            contracts,
            chain,
            router_lookup,
        ),
        SwapWireAbi::PendleV4 => {
            let router = require_router_for_meta(leg, contracts, chain, meta, router_lookup)?;
            let sy_to_pt = resolve_pendle_direction(leg, in_addr, out_addr, snapshot)?;
            Ok(SwapVenueEncoding::Pendle {
                router,
                market: leg.pool_address,
                sy_to_pt,
            })
        }
        SwapWireAbi::Erc4626Vault => {
            let is_deposit = resolve_erc4626_direction(leg, row, in_addr, out_addr, snapshot)?;
            Ok(SwapVenueEncoding::Erc4626 { is_deposit })
        }
        SwapWireAbi::ConvexBooster => {
            let booster = if anchor.is_zero() {
                return Err(RuntimeError::VenueResolution(format!(
                    "Convex Booster pool {:#x} missing venue_anchor booster address",
                    leg.pool_address
                )));
            } else {
                anchor
            };
            let is_deposit = resolve_erc4626_direction(leg, row, in_addr, out_addr, snapshot)?;
            if venues_by_factory(chain, booster)
                .any(|d| d.discovery_adapter == DiscoveryAdapterKind::ConvexCrvDepositor)
            {
                if !is_deposit {
                    return Err(missing_native_venue_metadata(leg, meta));
                }
                return Ok(SwapVenueEncoding::ConvexCrvDepositor {
                    depositor: booster,
                    lock: true,
                });
            }
            let pid = (tag == PoolKindTag::Erc4626
                && snapshot.erc4626.mode_at(row) == Some(WrapperMode::ConvexCurveBooster))
            .then(|| snapshot.erc4626.booster_pid_at(row))
            .flatten()
            .ok_or_else(|| missing_native_venue_metadata(leg, meta))?;
            if chain != Chain::EthereumMainnet
                && venues_by_factory(chain, booster)
                    .any(|d| d.discovery_adapter == DiscoveryAdapterKind::ConvexBooster)
            {
                return Ok(SwapVenueEncoding::ConvexSidechainBooster {
                    booster,
                    reward_pool: leg.pool_address,
                    pid,
                    is_deposit,
                });
            }
            Ok(SwapVenueEncoding::ConvexBooster {
                booster,
                pid,
                is_deposit,
            })
        }
        SwapWireAbi::CowAmmPool => Ok(SwapVenueEncoding::ShiftedDirect {
            router: leg.pool_address,
            wire_kind: ShiftedWireKind::CowAmm,
        }),
    }
}

fn resolve_curve_liquidity(
    leg: &SwapLeg,
    in_addr: Address,
    out_addr: Address,
    snapshot: &PoolSnapshot,
    meta: PoolVenueMeta,
) -> Result<Option<SwapVenueEncoding>, RuntimeError> {
    // Only NG pools with a self-issued share token expose an unambiguous LP address here.
    let abi = match meta.wire_abi {
        SwapWireAbi::CurveNgReceiver => CurveLiquidityAbi::StableNg,
        SwapWireAbi::CurveCryptoReceiver => CurveLiquidityAbi::CryptoNg,
        _ => return Ok(None),
    };
    let is_deposit = out_addr == leg.pool_address;
    if !is_deposit && in_addr != leg.pool_address {
        return Ok(None);
    }
    let coin = snapshot.token_id(if is_deposit { in_addr } else { out_addr });
    let share = snapshot.token_id(leg.pool_address);
    let tokens = snapshot
        .csr
        .tokens_for_pool(leg.pool_id)
        .ok_or_else(|| missing_native_venue_metadata(leg, meta))?;
    let coins = || tokens.iter().copied().filter(|token| Some(*token) != share);
    let coin_index = coins()
        .position(|token| Some(token) == coin)
        .and_then(|value| u8::try_from(value).ok())
        .ok_or_else(|| missing_native_venue_metadata(leg, meta))?;
    let coin_count =
        u8::try_from(coins().count()).map_err(|_| missing_native_venue_metadata(leg, meta))?;
    Ok(Some(SwapVenueEncoding::CurveLiquidity {
        pool: leg.pool_address,
        abi,
        coin_index,
        coin_count,
        is_deposit,
    }))
}

fn missing_native_venue_metadata(leg: &SwapLeg, meta: PoolVenueMeta) -> RuntimeError {
    RuntimeError::VenueResolution(format!(
        "{} ({}) pool {:#x} lacks native execution metadata",
        meta.protocol_id, meta.wire_abi, leg.pool_address
    ))
}

fn resolve_infinity_venue(
    leg: &SwapLeg,
    tag: PoolKindTag,
    row: usize,
    meta: PoolVenueMeta,
    snapshot: &PoolSnapshot,
    chain: Chain,
) -> Result<SwapVenueEncoding, RuntimeError> {
    let anchor = meta.venue_anchor.to_address();
    let adapter = venues_by_factory(chain, anchor)
        .find(|venue| venue.protocol_id == meta.protocol_id && venue.wire_abi == meta.wire_abi);
    let (Some(universal_router), Some(permit2)) = (
        router_for_venue_wire(chain, meta.protocol_id, anchor, meta.wire_abi),
        adapter.and_then(|venue| venue.aux_address),
    ) else {
        return Err(missing_native_venue_metadata(leg, meta));
    };
    let column = match (tag, meta.wire_abi) {
        (PoolKindTag::UniV3, SwapWireAbi::PancakeInfinity) => &snapshot.uni_v3.pancake_infinity_key,
        (PoolKindTag::DiscreteBin, SwapWireAbi::PancakeInfinityBin) => {
            &snapshot.discrete_bin.pancake_infinity_key
        }
        _ => return Err(missing_native_venue_metadata(leg, meta)),
    };
    let pool_key = column
        .get(row)
        .copied()
        .flatten()
        .filter(|key| key.pool_manager.to_address() == anchor)
        .ok_or_else(|| missing_native_venue_metadata(leg, meta))?;
    Ok(if meta.wire_abi == SwapWireAbi::PancakeInfinity {
        SwapVenueEncoding::PancakeInfinityCl {
            universal_router,
            permit2,
            pool_key,
        }
    } else {
        SwapVenueEncoding::PancakeInfinityBin {
            universal_router,
            permit2,
            pool_key,
        }
    })
}

fn carbon_wire_kind(
    leg: &SwapLeg,
    snapshot: &PoolSnapshot,
    row: usize,
) -> Result<ShiftedWireKind, RuntimeError> {
    let strategy_id = snapshot.shifted_cp.strategy_id_at(row);
    if strategy_id.is_zero() {
        return Err(RuntimeError::VenueResolution(format!(
            "Carbon pool {:#x} is missing a nonzero strategy ID",
            leg.pool_address
        )));
    }
    Ok(ShiftedWireKind::Carbon { strategy_id })
}

fn resolve_shifted_direct_from_meta<F>(
    leg: &SwapLeg,
    row: usize,
    meta: PoolVenueMeta,
    snapshot: &PoolSnapshot,
    contracts: &ContractRegistry,
    chain: Chain,
    router_lookup: &F,
) -> Result<SwapVenueEncoding, RuntimeError>
where
    F: Fn(Chain, ProtocolId, Address) -> Option<Address>,
{
    let wire_kind = match meta.protocol_id {
        ProtocolId::SmarDex => ShiftedWireKind::SmarDex,
        ProtocolId::KyberSwapClassic => ShiftedWireKind::KyberDmm,
        ProtocolId::BancorV3 => ShiftedWireKind::BancorV3,
        ProtocolId::CarbonDefi => carbon_wire_kind(leg, snapshot, row)?,
        ProtocolId::CowAmm => {
            return Ok(SwapVenueEncoding::ShiftedDirect {
                router: leg.pool_address,
                wire_kind: ShiftedWireKind::CowAmm,
            });
        }
        _ => match snapshot.shifted_cp.flavor.get(row).copied() {
            Some(ShiftedFlavor::FluidDex) => {
                return Ok(SwapVenueEncoding::FluidDex {
                    pool: leg.pool_address,
                });
            }
            Some(ShiftedFlavor::KyberDmm) => ShiftedWireKind::KyberDmm,
            Some(ShiftedFlavor::SmardexFictitious) => ShiftedWireKind::SmarDex,
            Some(ShiftedFlavor::BancorV3) => ShiftedWireKind::BancorV3,
            Some(ShiftedFlavor::CarbonAsym) => carbon_wire_kind(leg, snapshot, row)?,
            None => {
                return Err(RuntimeError::VenueResolution(format!(
                    "shifted-direct pool {:#x} ({}) missing ShiftedFlavor row {row}",
                    leg.pool_address, meta.protocol_id
                )));
            }
        },
    };
    let router = require_router_for_meta(leg, contracts, chain, meta, router_lookup)?;
    Ok(SwapVenueEncoding::ShiftedDirect { router, wire_kind })
}

#[expect(
    clippy::too_many_arguments,
    reason = "legacy fallback resolution when PoolSnapshot carries empty venue_meta"
)]
#[expect(
    clippy::too_many_lines,
    reason = "closed exhaustive fallback over all 14 PoolKindTag variants for legacy snapshots"
)]
fn resolve_legacy_pool_kind_venue<F>(
    leg: &SwapLeg,
    row: usize,
    in_addr: Address,
    out_addr: Address,
    snapshot: &PoolSnapshot,
    contracts: &ContractRegistry,
    chain: Chain,
    router_lookup: &F,
) -> Result<SwapVenueEncoding, RuntimeError>
where
    F: Fn(Chain, ProtocolId, Address) -> Option<Address>,
{
    match leg.protocol_tag {
        PoolKindTag::UniV2 => {
            let router =
                resolve_manifest_router(contracts, chain, "abis/uniswap/UniswapV2Router02.json")
                    .ok_or_else(|| {
                        RuntimeError::VenueResolution(format!(
                            "UniV2 leg for pool {:#x} on {chain} has no manifest-verified UniswapV2Router02",
                            leg.pool_address
                        ))
                    })?;
            Ok(SwapVenueEncoding::UniV2 { router })
        }
        PoolKindTag::AeroV2 => {
            let (router_abi, factory_abi) = match chain {
                Chain::Optimism => (
                    "abis/velodrome/Router.json",
                    "abis/velodrome/PoolFactory.json",
                ),
                _ => (
                    "abis/aerodrome/Router.json",
                    "abis/aerodrome/PoolFactory.json",
                ),
            };
            let router = resolve_manifest_router(contracts, chain, router_abi).ok_or_else(|| {
                RuntimeError::VenueResolution(format!(
                    "AeroV2/Solidly leg for pool {:#x} on {chain} has no manifest-verified router ({router_abi})",
                    leg.pool_address
                ))
            })?;
            let factory = resolve_manifest_router(contracts, chain, factory_abi).ok_or_else(|| {
                RuntimeError::VenueResolution(format!(
                    "AeroV2/Solidly leg for pool {:#x} on {chain} has no manifest-verified factory ({factory_abi})",
                    leg.pool_address
                ))
            })?;
            let curve = snapshot
                .aero_v2
                .curve_kind
                .get(row)
                .copied()
                .ok_or_else(|| {
                    RuntimeError::VenueResolution(format!(
                        "AeroV2 pool {:#x} missing curve_kind row {row} in pinned PoolSnapshot",
                        leg.pool_address
                    ))
                })?;
            Ok(SwapVenueEncoding::AeroV2 {
                router,
                factory,
                stable: curve == SolidlyCurveKind::Stable,
            })
        }
        PoolKindTag::UniV3 => {
            let router = resolve_manifest_router(
                contracts,
                chain,
                "abis/uniswap/UniswapV3SwapRouter02.json",
            )
            .ok_or_else(|| {
                RuntimeError::VenueResolution(format!(
                    "UniV3 leg for pool {:#x} on {chain} has no manifest-verified UniswapV3SwapRouter02",
                    leg.pool_address
                ))
            })?;
            let fee_ppm = snapshot.uni_v3.fee_ppm.get(row).copied().ok_or_else(|| {
                RuntimeError::VenueResolution(format!(
                    "UniV3 pool {:#x} missing fee_ppm row {row}",
                    leg.pool_address
                ))
            })?;
            Ok(SwapVenueEncoding::UniV3 {
                router,
                fee_ppm,
                has_deadline: false,
            })
        }
        PoolKindTag::AeroCl => {
            let router = resolve_manifest_router(
                contracts,
                chain,
                "abis/aerodrome/CLSwapRouter.json",
            )
            .ok_or_else(|| {
                RuntimeError::VenueResolution(format!(
                    "AeroCl leg for pool {:#x} on {chain} has no manifest-verified CLSwapRouter",
                    leg.pool_address
                ))
            })?;
            let tick_spacing =
                snapshot
                    .aero_cl
                    .tick_spacing
                    .get(row)
                    .copied()
                    .ok_or_else(|| {
                        RuntimeError::VenueResolution(format!(
                            "AeroCl pool {:#x} missing tick_spacing row {row}",
                            leg.pool_address
                        ))
                    })?;
            Ok(SwapVenueEncoding::AeroCl {
                router,
                tick_spacing,
            })
        }
        PoolKindTag::UniV4 => {
            let universal_router = resolve_manifest_router(
                contracts,
                chain,
                "abis/uniswap/UniversalRouter.json",
            )
            .ok_or_else(|| {
                RuntimeError::VenueResolution(format!(
                    "UniV4 leg for pool {:#x} on {chain} has no manifest-verified UniversalRouter",
                    leg.pool_address
                ))
            })?;
            resolve_univ4_encoding(leg, row, snapshot, universal_router)
        }
        PoolKindTag::CurveNg => {
            let (i, j) = resolve_curve_coin_indices(leg, in_addr, out_addr, snapshot)?;
            match snapshot.curve_ng.flavor_at(row) {
                Some(CurveStableFlavor::V1Plain) => Ok(SwapVenueEncoding::CurveExchange {
                    pool: leg.pool_address,
                    selector_kind: CurveSelectorKind::V1Int128,
                    i,
                    j,
                }),
                Some(CurveStableFlavor::MetaPool | CurveStableFlavor::LendingUnderlying) => {
                    Ok(SwapVenueEncoding::CurveExchange {
                        pool: leg.pool_address,
                        selector_kind: CurveSelectorKind::Underlying,
                        i,
                        j,
                    })
                }
                _ => Ok(SwapVenueEncoding::CurveNg { i, j }),
            }
        }
        PoolKindTag::Balancer => {
            if snapshot.balancer.vault_version_at(row) == Some(2) {
                let vault = router_lookup(chain, ProtocolId::BalancerV2, Address::ZERO)
                    .filter(|addr| !addr.is_zero())
                    .ok_or_else(|| {
                        RuntimeError::VenueResolution(format!(
                            "Balancer v2 pool {:#x} on {chain} has no verified Balancer v2 Vault",
                            leg.pool_address
                        ))
                    })?;
                let pool_id =
                    resolve_balancer_v2_pool_id(leg, PoolKindTag::Balancer, row, snapshot)?;
                return Ok(SwapVenueEncoding::BalancerV2Vault { vault, pool_id });
            }
            let router =
                resolve_manifest_router(contracts, chain, "abis/tier2/BalancerV3Router.json")
                    .ok_or_else(|| {
                        RuntimeError::VenueResolution(format!(
                            "Balancer pool {:#x} on {chain} has no manifest-verified BalancerV3Router; refusing unverified fallback to strategy contract_calls",
                            leg.pool_address
                        ))
                    })?;
            let permit2 = resolve_manifest_router(contracts, chain, "abis/standards/Permit2.json")
                .ok_or_else(|| {
                    RuntimeError::VenueResolution(format!(
                        "Balancer pool {:#x} on {chain} has no manifest-verified canonical Permit2 allowance router",
                        leg.pool_address
                    ))
                })?;
            Ok(SwapVenueEncoding::Balancer {
                router,
                pool: leg.pool_address,
                permit2,
            })
        }
        PoolKindTag::Pendle => {
            let router =
                resolve_manifest_router(contracts, chain, "abis/pendle/PendleRouterV4.json")
                    .ok_or_else(|| {
                        RuntimeError::VenueResolution(format!(
                            "Pendle leg for market {:#x} on {chain} has no manifest-verified PendleRouterV4",
                            leg.pool_address
                        ))
                    })?;
            let sy_to_pt = resolve_pendle_direction(leg, in_addr, out_addr, snapshot)?;
            Ok(SwapVenueEncoding::Pendle {
                router,
                market: leg.pool_address,
                sy_to_pt,
            })
        }
        PoolKindTag::Erc4626 => {
            let is_deposit = resolve_erc4626_direction(leg, row, in_addr, out_addr, snapshot)?;
            Ok(SwapVenueEncoding::Erc4626 { is_deposit })
        }
        PoolKindTag::CurveCrypto => {
            let (i, j) = resolve_curve_coin_indices(leg, in_addr, out_addr, snapshot)?;
            Ok(SwapVenueEncoding::CurveExchange {
                pool: leg.pool_address,
                selector_kind: CurveSelectorKind::V2Uint256,
                i,
                j,
            })
        }
        PoolKindTag::GyroElliptic => match snapshot.gyro.vault_version.get(row).copied() {
            Some(2) => {
                let vault = router_lookup(chain, ProtocolId::BalancerV2, Address::ZERO)
                    .filter(|addr| !addr.is_zero())
                    .ok_or_else(|| {
                        RuntimeError::VenueResolution(format!(
                            "Gyroscope v2 pool {:#x} on {chain} has no verified Balancer v2 Vault",
                            leg.pool_address
                        ))
                    })?;
                let pool_id =
                    resolve_balancer_v2_pool_id(leg, PoolKindTag::GyroElliptic, row, snapshot)?;
                Ok(SwapVenueEncoding::BalancerV2Vault { vault, pool_id })
            }
            Some(3) => {
                let router =
                    resolve_manifest_router(contracts, chain, "abis/tier2/BalancerV3Router.json")
                        .ok_or_else(|| {
                            RuntimeError::VenueResolution(format!(
                                "Gyroscope v3 pool {:#x} on {chain} has no manifest-verified BalancerV3Router",
                                leg.pool_address
                            ))
                        })?;
                let permit2 = resolve_manifest_router(
                    contracts,
                    chain,
                    "abis/standards/Permit2.json",
                )
                .ok_or_else(|| {
                    RuntimeError::VenueResolution(format!(
                        "Gyroscope v3 pool {:#x} on {chain} has no manifest-verified Permit2",
                        leg.pool_address
                    ))
                })?;
                Ok(SwapVenueEncoding::Balancer {
                    router,
                    pool: leg.pool_address,
                    permit2,
                })
            }
            other => Err(RuntimeError::VenueResolution(format!(
                "Gyroscope pool {:#x} has unsupported vault_version {other:?}",
                leg.pool_address
            ))),
        },
        PoolKindTag::DiscreteBin => match snapshot.discrete_bin.flavor.get(row).copied() {
            Some(BinFlavor::LiquidityBook) => {
                let router = router_lookup(chain, ProtocolId::TraderJoeLb, Address::ZERO)
                    .filter(|addr| !addr.is_zero())
                    .ok_or_else(|| {
                        RuntimeError::VenueResolution(format!(
                            "Liquidity Book pool {:#x} on {chain} has no verified LBRouter",
                            leg.pool_address
                        ))
                    })?;
                let bin_step = snapshot
                    .discrete_bin
                    .bin_step
                    .get(row)
                    .copied()
                    .ok_or_else(|| {
                        RuntimeError::VenueResolution(format!(
                            "Liquidity Book pool {:#x} missing bin_step row {row}",
                            leg.pool_address
                        ))
                    })?;
                Ok(SwapVenueEncoding::LiquidityBook {
                    router,
                    bin_step,
                    version: 2,
                })
            }
            Some(BinFlavor::MaverickV1V2) => {
                let router = router_lookup(chain, ProtocolId::MaverickV2, Address::ZERO)
                    .filter(|addr| !addr.is_zero())
                    .ok_or_else(|| {
                        RuntimeError::VenueResolution(format!(
                            "Maverick pool {:#x} on {chain} has no verified Maverick router",
                            leg.pool_address
                        ))
                    })?;
                Ok(SwapVenueEncoding::MaverickV2 {
                    router,
                    pool: leg.pool_address,
                })
            }
            Some(BinFlavor::PancakeInfinityBin) | None => {
                Err(RuntimeError::VenueResolution(format!(
                    "DiscreteBin pool {:#x} on {chain} requires PoolVenueMeta for deterministic venue resolution",
                    leg.pool_address
                )))
            }
        },
        PoolKindTag::ProactivePmm => match snapshot.proactive_pmm.flavor.get(row).copied() {
            Some(PmmFlavor::WooFiSpmm) => {
                let router = router_lookup(chain, ProtocolId::WooFi, Address::ZERO)
                    .filter(|addr| !addr.is_zero())
                    .ok_or_else(|| {
                        RuntimeError::VenueResolution(format!(
                            "WOOFi pool {:#x} on {chain} has no verified WooRouterV2",
                            leg.pool_address
                        ))
                    })?;
                Ok(SwapVenueEncoding::WooFiRouter { router })
            }
            Some(PmmFlavor::Dodo) => {
                let proxy = router_lookup(chain, ProtocolId::Dodo, Address::ZERO)
                    .filter(|addr| !addr.is_zero())
                    .ok_or_else(|| {
                        RuntimeError::VenueResolution(format!(
                            "DODO pool {:#x} on {chain} has no verified DODOV2Proxy",
                            leg.pool_address
                        ))
                    })?;
                Ok(SwapVenueEncoding::DodoProxy {
                    proxy,
                    pool: leg.pool_address,
                })
            }
            None => Err(RuntimeError::VenueResolution(format!(
                "ProactivePmm pool {:#x} missing PmmFlavor row {row}",
                leg.pool_address
            ))),
        },
        PoolKindTag::ShiftedCp => match snapshot.shifted_cp.flavor.get(row).copied() {
            Some(ShiftedFlavor::FluidDex) => Ok(SwapVenueEncoding::FluidDex {
                pool: leg.pool_address,
            }),
            Some(ShiftedFlavor::KyberDmm) => {
                let router = router_lookup(chain, ProtocolId::KyberSwapClassic, Address::ZERO)
                    .filter(|addr| !addr.is_zero())
                    .ok_or_else(|| {
                        RuntimeError::VenueResolution(format!(
                            "KyberSwap DMM pool {:#x} on {chain} has no verified DMMRouter02",
                            leg.pool_address
                        ))
                    })?;
                Ok(SwapVenueEncoding::ShiftedDirect {
                    router,
                    wire_kind: ShiftedWireKind::KyberDmm,
                })
            }
            Some(ShiftedFlavor::SmardexFictitious) => {
                let router = router_lookup(chain, ProtocolId::SmarDex, Address::ZERO)
                    .filter(|addr| !addr.is_zero())
                    .ok_or_else(|| {
                        RuntimeError::VenueResolution(format!(
                            "SmarDex pool {:#x} on {chain} has no verified SmarDex router",
                            leg.pool_address
                        ))
                    })?;
                Ok(SwapVenueEncoding::ShiftedDirect {
                    router,
                    wire_kind: ShiftedWireKind::SmarDex,
                })
            }
            Some(ShiftedFlavor::BancorV3) => {
                let router = router_lookup(chain, ProtocolId::BancorV3, Address::ZERO)
                    .filter(|addr| !addr.is_zero())
                    .ok_or_else(|| {
                        RuntimeError::VenueResolution(format!(
                            "Bancor v3 pool {:#x} on {chain} has no verified BancorNetwork",
                            leg.pool_address
                        ))
                    })?;
                Ok(SwapVenueEncoding::ShiftedDirect {
                    router,
                    wire_kind: ShiftedWireKind::BancorV3,
                })
            }
            Some(ShiftedFlavor::CarbonAsym) => {
                let router = router_lookup(chain, ProtocolId::CarbonDefi, Address::ZERO)
                    .filter(|addr| !addr.is_zero())
                    .ok_or_else(|| {
                        RuntimeError::VenueResolution(format!(
                            "Carbon DeFi pool {:#x} on {chain} has no verified CarbonController",
                            leg.pool_address
                        ))
                    })?;
                Ok(SwapVenueEncoding::ShiftedDirect {
                    router,
                    wire_kind: carbon_wire_kind(leg, snapshot, row)?,
                })
            }
            None => Err(RuntimeError::VenueResolution(format!(
                "ShiftedCp pool {:#x} missing ShiftedFlavor row {row}",
                leg.pool_address
            ))),
        },
    }
}

#[cfg(test)]
mod lot_reconciliation_tests {
    use alloy_primitives::{Address, B256, U256};
    use hpm_domain::{
        AssetId, BlockRef, Chain, CostBasisMethod, Known, ProtocolId, UnknownReason,
        ValuationCompleteness, YieldComponentKind,
    };
    use hpm_indexer::{
        CacheOrigin, CashflowDirection, DiscoveredPositionKind, ExternalCashflowRecord,
        HistoricalBalanceEntry, PositionActivityStatus, WalletHistoryCheckpoint,
        WalletHistoryReport,
    };

    use super::{RuntimeError, populate_wallet_lot_ledger};

    #[test]
    fn reconciles_opening_lots_relieves_disposals_and_rejects_specific_id() {
        let token = Address::repeat_byte(0x21);
        let base_usdc = AssetId::erc20(Chain::Base, Address::repeat_byte(0x83));
        let owner = Address::repeat_byte(0x42);

        let cp0 = WalletHistoryCheckpoint {
            block_ref: BlockRef {
                chain: Chain::Base,
                number: 1_000,
                hash: B256::repeat_byte(0x11),
                parent_hash: B256::repeat_byte(0x10),
                state_root: B256::repeat_byte(0x12),
                timestamp: 1_795_000_000,
            },
            native_balance: Known::Known(U256::ZERO),
            native_value_base: Known::Known(U256::ZERO),
            balances: vec![HistoricalBalanceEntry {
                contract: token,
                protocol: ProtocolId::Weth,
                kind: DiscoveredPositionKind::TokenBalance,
                yield_tag: YieldComponentKind::Principal,
                status: PositionActivityStatus::Active,
                quantity: Known::Known(U256::from(100u64)),
                debt: None,
                rewards: None,
                exchange_rate_e18: None,
                value_base: Known::Known(U256::from(1_000_000_000u64)), // $1,000 opening cost
            }],
            external_cashflows: Vec::new(),
            total_mark_base: Known::Known(U256::from(1_000_000_000u64)),
            completeness: ValuationCompleteness::Complete,
            origin: CacheOrigin::RpcArchive,
        };

        let disposal = ExternalCashflowRecord {
            block_number: 1_050,
            timestamp: 1_795_000_600,
            tx_hash: B256::repeat_byte(0x55),
            log_index: 1,
            protocol: ProtocolId::Weth,
            asset: token,
            direction: CashflowDirection::Outflow,
            amount_raw: U256::from(50u64),
            amount_base: Known::Known(U256::from(650_000_000u64)), // $650 proceeds vs $500 basis -> +$150 PnL
        };

        let unpriced_inflow = ExternalCashflowRecord {
            block_number: 1_060,
            timestamp: 1_795_000_720,
            tx_hash: B256::repeat_byte(0x56),
            log_index: 2,
            protocol: ProtocolId::Weth,
            asset: Address::repeat_byte(0x99),
            direction: CashflowDirection::Inflow,
            amount_raw: U256::from(10u64),
            amount_base: Known::Unknown(UnknownReason::MissingOraclePrice),
        };

        let report = WalletHistoryReport {
            chain: Chain::Base,
            owner,
            base_currency: base_usdc,
            from_ts: 1_795_000_000,
            to_ts: 1_795_001_000,
            checkpoints: vec![cp0],
            all_cashflows: vec![disposal, unpriced_inflow],
            rpc_timestamp_resolutions: 1,
            cached_timestamp_resolutions: 0,
        };

        // SpecificId MUST fail closed without explicit per-disposal lot selections!
        let spec_err = populate_wallet_lot_ledger(&report, CostBasisMethod::SpecificId, 0)
            .expect_err("SpecificId must fail closed");
        assert!(matches!(spec_err, RuntimeError::InvalidRequest(_)));

        // FIFO reconciles opening lot, relieves half (+$150 realized PnL), and surfaces warning for unpriced inflow!
        let (ledger, warnings) = populate_wallet_lot_ledger(&report, CostBasisMethod::Fifo, 0)
            .expect("FIFO lot reconciliation");
        assert_eq!(
            ledger.cumulative_realized_pnl().to_raw_signed_string(),
            "150000000"
        );
        assert_eq!(ledger.journal().len(), 2); // opening acquisition + disposal
        assert_eq!(warnings.len(), 1);
        assert!(warnings.first().is_some_and(|w| w.contains("unpriced")));
    }

    #[test]
    fn opening_block_cashflows_are_not_double_counted_in_lot_ledger() {
        let token = Address::repeat_byte(0x31);
        let base_usdc = AssetId::erc20(Chain::Base, Address::repeat_byte(0x83));
        let owner = Address::repeat_byte(0x42);

        let cp0 = WalletHistoryCheckpoint {
            block_ref: BlockRef {
                chain: Chain::Base,
                number: 1_000,
                hash: B256::repeat_byte(0x11),
                parent_hash: B256::repeat_byte(0x10),
                state_root: B256::repeat_byte(0x12),
                timestamp: 1_795_000_000,
            },
            native_balance: Known::Known(U256::ZERO),
            native_value_base: Known::Known(U256::ZERO),
            balances: vec![HistoricalBalanceEntry {
                contract: token,
                protocol: ProtocolId::Weth,
                kind: DiscoveredPositionKind::TokenBalance,
                yield_tag: YieldComponentKind::Principal,
                status: PositionActivityStatus::Active,
                quantity: Known::Known(U256::from(100u64)),
                debt: None,
                rewards: None,
                exchange_rate_e18: None,
                value_base: Known::Known(U256::from(1_000_000_000u64)),
            }],
            external_cashflows: Vec::new(),
            total_mark_base: Known::Known(U256::from(1_000_000_000u64)),
            completeness: ValuationCompleteness::Complete,
            origin: CacheOrigin::RpcArchive,
        };

        // Transfer IN at `block_number == opening_block (1_000)` is ALREADY reflected in cp0's
        // end-of-block balance of 100 tokens! Replaying it would double-count to 200 tokens.
        let same_block_inflow = ExternalCashflowRecord {
            block_number: 1_000,
            timestamp: 1_795_000_000,
            tx_hash: B256::repeat_byte(0x54),
            log_index: 0,
            protocol: ProtocolId::Weth,
            asset: token,
            direction: CashflowDirection::Inflow,
            amount_raw: U256::from(100u64),
            amount_base: Known::Known(U256::from(1_000_000_000u64)),
        };

        let post_opening_disposal = ExternalCashflowRecord {
            block_number: 1_010,
            timestamp: 1_795_000_120,
            tx_hash: B256::repeat_byte(0x55),
            log_index: 1,
            protocol: ProtocolId::Weth,
            asset: token,
            direction: CashflowDirection::Outflow,
            amount_raw: U256::from(40u64),
            amount_base: Known::Known(U256::from(480_000_000u64)), // $480 vs $400 basis -> +$80
        };

        let report = WalletHistoryReport {
            chain: Chain::Base,
            owner,
            base_currency: base_usdc,
            from_ts: 1_795_000_000,
            to_ts: 1_795_001_000,
            checkpoints: vec![cp0],
            all_cashflows: vec![same_block_inflow, post_opening_disposal],
            rpc_timestamp_resolutions: 1,
            cached_timestamp_resolutions: 0,
        };

        let (ledger, warnings) = populate_wallet_lot_ledger(&report, CostBasisMethod::Fifo, 0)
            .expect("FIFO reconciliation");
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert_eq!(
            ledger.journal().len(),
            2,
            "same-block opening transfer must not produce a duplicate journal entry"
        );
        let open_lots = ledger.open_lots();
        assert_eq!(open_lots.len(), 1);
        assert_eq!(
            open_lots.first().map(|l| l.remaining_quantity),
            Some(U256::from(60u64)),
            "remaining inventory must be 100 - 40 = 60, NEVER 200 - 40 = 160"
        );
        assert_eq!(
            ledger.cumulative_realized_pnl().to_raw_signed_string(),
            "80000000"
        );
    }

    #[test]
    fn unavailable_opening_native_balance_emits_explicit_warning() {
        let base_usdc = AssetId::erc20(Chain::Base, Address::repeat_byte(0x83));
        let owner = Address::repeat_byte(0x42);

        let cp0 = WalletHistoryCheckpoint {
            block_ref: BlockRef {
                chain: Chain::Base,
                number: 1_000,
                hash: B256::repeat_byte(0x11),
                parent_hash: B256::repeat_byte(0x10),
                state_root: B256::repeat_byte(0x12),
                timestamp: 1_795_000_000,
            },
            native_balance: Known::Unknown(UnknownReason::NotYetObserved),
            native_value_base: Known::Unknown(UnknownReason::NotYetObserved),
            balances: Vec::new(),
            external_cashflows: Vec::new(),
            total_mark_base: Known::Unknown(UnknownReason::NotYetObserved),
            completeness: ValuationCompleteness::Unavailable,
            origin: CacheOrigin::RpcArchive,
        };

        let report = WalletHistoryReport {
            chain: Chain::Base,
            owner,
            base_currency: base_usdc,
            from_ts: 1_795_000_000,
            to_ts: 1_795_001_000,
            checkpoints: vec![cp0],
            all_cashflows: Vec::new(),
            rpc_timestamp_resolutions: 1,
            cached_timestamp_resolutions: 0,
        };

        let (ledger, warnings) = populate_wallet_lot_ledger(&report, CostBasisMethod::Fifo, 0)
            .expect("reconciliation succeeds with explicit warning");
        assert_eq!(ledger.open_lots().len(), 0);
        assert_eq!(warnings.len(), 1);
        assert!(
            warnings
                .first()
                .is_some_and(|w| w.contains("opening native balance at block 1000 is unavailable")),
            "expected explicit unavailable opening native balance warning, got: {warnings:?}"
        );
    }

    fn make_token_entry(
        contract: Address,
        status: PositionActivityStatus,
        quantity: Known<U256>,
        value_base: Known<U256>,
    ) -> HistoricalBalanceEntry {
        HistoricalBalanceEntry {
            contract,
            protocol: ProtocolId::Weth,
            kind: DiscoveredPositionKind::TokenBalance,
            yield_tag: YieldComponentKind::Principal,
            status,
            quantity,
            debt: None,
            rewards: None,
            exchange_rate_e18: None,
            value_base,
        }
    }

    fn make_base_checkpoint(
        block_number: u64,
        timestamp: u64,
        hash_byte: u8,
        balances: Vec<HistoricalBalanceEntry>,
        total_mark_base: Known<U256>,
        completeness: ValuationCompleteness,
    ) -> WalletHistoryCheckpoint {
        WalletHistoryCheckpoint {
            block_ref: BlockRef {
                chain: Chain::Base,
                number: block_number,
                hash: B256::repeat_byte(hash_byte),
                parent_hash: B256::repeat_byte(hash_byte.saturating_sub(1)),
                state_root: B256::repeat_byte(hash_byte.saturating_add(1)),
                timestamp,
            },
            native_balance: Known::Known(U256::ZERO),
            native_value_base: Known::Known(U256::ZERO),
            balances,
            external_cashflows: Vec::new(),
            total_mark_base,
            completeness,
            origin: CacheOrigin::RpcArchive,
        }
    }

    #[test]
    fn internal_swap_divergence_between_lots_and_closing_checkpoint_emits_explicit_warnings() {
        let usdc = Address::repeat_byte(0x83);
        let weth = Address::repeat_byte(0x42);
        let usdc_asset = AssetId::erc20(Chain::Base, usdc);
        let weth_asset = AssetId::erc20(Chain::Base, weth);

        let cp0 = make_base_checkpoint(
            1_000,
            1_795_000_000,
            0x11,
            vec![make_token_entry(
                usdc,
                PositionActivityStatus::Active,
                Known::Known(U256::from(1_000_000u64)),
                Known::Known(U256::from(1_000_000u64)),
            )],
            Known::Known(U256::from(1_000_000u64)),
            ValuationCompleteness::Complete,
        );

        // Internal DEX swap (1_000_000 USDC -> 1e18 WETH) suppressed from `all_cashflows`.
        let cp1 = make_base_checkpoint(
            2_000,
            1_795_010_000,
            0x21,
            vec![
                make_token_entry(
                    usdc,
                    PositionActivityStatus::HistoricalClosed,
                    Known::Known(U256::ZERO),
                    Known::Known(U256::ZERO),
                ),
                make_token_entry(
                    weth,
                    PositionActivityStatus::Active,
                    Known::Known(U256::from(1_000_000_000_000_000_000u128)),
                    Known::Known(U256::from(1_000_000u64)),
                ),
            ],
            Known::Known(U256::from(1_000_000u64)),
            ValuationCompleteness::Complete,
        );

        let report = WalletHistoryReport {
            chain: Chain::Base,
            owner: Address::repeat_byte(0x55),
            base_currency: usdc_asset,
            from_ts: 1_795_000_000,
            to_ts: 1_795_010_000,
            checkpoints: vec![cp0, cp1],
            all_cashflows: Vec::new(),
            rpc_timestamp_resolutions: 2,
            cached_timestamp_resolutions: 0,
        };

        let (_ledger, warnings) = populate_wallet_lot_ledger(&report, CostBasisMethod::Fifo, 0)
            .expect("reconciliation succeeds with explicit divergence warnings");
        assert_eq!(
            warnings.len(),
            2,
            "expected explicit divergence warnings for BOTH USDC and WETH, got: {warnings:?}"
        );
        let usdc_tag = format!("{usdc_asset}");
        let weth_tag = format!("{weth_asset}");
        assert!(
            warnings.iter().any(|w| {
                w.contains(usdc_tag.as_str())
                    && w.contains("reconstructed open lots=1000000")
                    && w.contains("observed onchain closing balance=0")
                    && w.contains("incomplete")
            }),
            "missing USDC closing inventory mismatch warning: {warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| {
                w.contains(weth_tag.as_str())
                    && w.contains("reconstructed open lots=0")
                    && w.contains("observed onchain closing balance=1000000000000000000")
                    && w.contains("incomplete")
            }),
            "missing WETH closing inventory mismatch warning: {warnings:?}"
        );
    }

    #[test]
    fn matching_closing_checkpoint_emits_zero_warnings_and_unknown_closing_warns() {
        let usdc = Address::repeat_byte(0x83);
        let usdc_asset = AssetId::erc20(Chain::Base, usdc);
        let owner = Address::repeat_byte(0x55);

        let make_cp0 = || {
            make_base_checkpoint(
                1_000,
                1_795_000_000,
                0x11,
                vec![make_token_entry(
                    usdc,
                    PositionActivityStatus::Active,
                    Known::Known(U256::from(1_000_000u64)),
                    Known::Known(U256::from(1_000_000u64)),
                )],
                Known::Known(U256::from(1_000_000u64)),
                ValuationCompleteness::Complete,
            )
        };
        let make_outflow = || ExternalCashflowRecord {
            block_number: 1_500,
            timestamp: 1_795_005_000,
            tx_hash: B256::repeat_byte(0x77),
            log_index: 0,
            protocol: ProtocolId::Weth,
            asset: usdc,
            direction: CashflowDirection::Outflow,
            amount_raw: U256::from(400_000u64),
            amount_base: Known::Known(U256::from(400_000u64)),
        };

        let cp1_matched = make_base_checkpoint(
            2_000,
            1_795_010_000,
            0x21,
            vec![make_token_entry(
                usdc,
                PositionActivityStatus::Active,
                Known::Known(U256::from(600_000u64)),
                Known::Known(U256::from(600_000u64)),
            )],
            Known::Known(U256::from(600_000u64)),
            ValuationCompleteness::Complete,
        );
        let matched_report = WalletHistoryReport {
            chain: Chain::Base,
            owner,
            base_currency: usdc_asset,
            from_ts: 1_795_000_000,
            to_ts: 1_795_010_000,
            checkpoints: vec![make_cp0(), cp1_matched],
            all_cashflows: vec![make_outflow()],
            rpc_timestamp_resolutions: 2,
            cached_timestamp_resolutions: 0,
        };
        let (_ledger, matched_warnings) =
            populate_wallet_lot_ledger(&matched_report, CostBasisMethod::Fifo, 0)
                .expect("matched reconciliation");
        assert!(
            matched_warnings.is_empty(),
            "matched closing inventory must emit zero warnings: {matched_warnings:?}"
        );

        let cp1_unknown = make_base_checkpoint(
            2_000,
            1_795_010_000,
            0x21,
            vec![make_token_entry(
                usdc,
                PositionActivityStatus::Active,
                Known::Unknown(UnknownReason::NotYetObserved),
                Known::Unknown(UnknownReason::NotYetObserved),
            )],
            Known::Unknown(UnknownReason::NotYetObserved),
            ValuationCompleteness::Unavailable,
        );
        let unknown_report = WalletHistoryReport {
            chain: Chain::Base,
            owner,
            base_currency: usdc_asset,
            from_ts: 1_795_000_000,
            to_ts: 1_795_010_000,
            checkpoints: vec![make_cp0(), cp1_unknown],
            all_cashflows: vec![make_outflow()],
            rpc_timestamp_resolutions: 2,
            cached_timestamp_resolutions: 0,
        };
        let (_ledger2, unknown_warnings) =
            populate_wallet_lot_ledger(&unknown_report, CostBasisMethod::Fifo, 0)
                .expect("unknown closing reconciliation");
        assert_eq!(
            unknown_warnings.len(),
            1,
            "unknown closing balance must emit exactly one unavailability warning: {unknown_warnings:?}"
        );
        assert!(
            unknown_warnings
                .first()
                .is_some_and(|w| w.contains("closing balance") && w.contains("is unavailable")),
            "expected unavailable closing balance warning: {unknown_warnings:?}"
        );
    }
}

#[cfg(test)]
mod venue_resolution_tests {
    use std::path::Path;

    use alloy_primitives::{Address, B256, U256, address};
    use hpm_domain::{AssetId, BlockRef, Chain, ProtocolId, ProtocolVersion, SwapWireAbi};
    use hpm_lowering::{CurveSelectorKind, ShiftedWireKind, SwapVenueEncoding};
    use hpm_pool_state::{
        AddressBytes, B256Bytes, BalancerSoA, BinFlavor, ClmmSoA, CurveNgSoA, CustodyKind,
        DiscreteBinSoA, Erc4626EdgeSoA, PmmFlavor, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId,
        PoolKindTag, PoolLocator, PoolSnapshot, PoolSnapshotHeader, PoolVenueMeta, ProactivePmmSoA,
        RangeU32, ShiftedCpSoA, ShiftedFlavor, TickPageStore, TickWordCoverage, TokenFlags,
        TokenId, TokenMeta, U256Bytes, UniV2SoA, VaultPauseState, WrapperMode,
    };
    use hpm_registry::ContractRegistry;
    use hpm_routing::SwapLeg;

    use super::resolve_swap_leg_venue_with;

    fn load_contracts() -> ContractRegistry {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        ContractRegistry::load_from_dir(&root.join("contracts")).expect("load contracts manifest")
    }

    fn make_leg(
        pool_id: u32,
        pool_address: Address,
        protocol_tag: PoolKindTag,
        protocol_id: ProtocolId,
        token_in: AssetId,
        token_out: AssetId,
    ) -> SwapLeg {
        SwapLeg {
            pool_id: PoolId(pool_id),
            pool_address,
            protocol_tag,
            protocol_id,
            token_in,
            token_out,
            amount_in: U256::from(1_000u64),
            expected_amount_out: U256::from(990u64),
            min_amount_out: U256::from(980u64),
            estimated_gas: 120_000,
            crossed_ticks: 0,
            split_index: 0,
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises native execution metadata and failure cases across six venue families"
    )]
    #[expect(
        clippy::panic,
        reason = "test fixtures must explicitly define each selected wire ABI"
    )]
    fn resolves_native_venue_keys_and_rejects_missing_provenance() {
        use hpm_pool_state::{ClmmFlavor, PancakeInfinityPoolKey};
        use hpm_protocols::amm_registry::AMM_VENUES;

        let contracts = load_contracts();
        let token0 = Address::repeat_byte(1);
        let token1 = Address::repeat_byte(2);
        let ekubo_fee = 938_473_732_491_555;
        let strategy_id = (U256::from(17u8) << 128usize) | U256::from(42u8);
        for wire in [
            SwapWireAbi::CurveCryptoReceiver,
            SwapWireAbi::PancakeInfinity,
            SwapWireAbi::PancakeInfinityBin,
            SwapWireAbi::AmbientCroc,
            SwapWireAbi::EkuboCore,
            SwapWireAbi::ShiftedDirect,
        ] {
            let venue = AMM_VENUES
                .iter()
                .find(|venue| {
                    venue.wire_abi == wire
                        && (wire != SwapWireAbi::ShiftedDirect
                            || venue.protocol_id == ProtocolId::CarbonDefi)
                })
                .expect("verified venue descriptor");
            let chain = venue.chain;
            let header = PoolSnapshotHeader::from_block_ref(BlockRef {
                chain,
                number: 25_000_000,
                hash: B256::repeat_byte(0x11),
                parent_hash: B256::repeat_byte(0x10),
                state_root: B256::repeat_byte(0x12),
                timestamp: 1_750_000_000,
            });
            let metadata = [token0, token1].map(|token| TokenMeta {
                address: AddressBytes::from(token),
                decimals: 18,
                flags: TokenFlags::default(),
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 0,
            });
            let csr = PoolGraphCsr::build(
                2,
                &[&[TokenId(0), TokenId(1)]],
                vec![PoolLocator {
                    protocol_tag: venue.pool_kind,
                    flags: PoolFlags::new(PoolFlags::ACTIVE),
                    row_index: 0,
                }],
            )
            .expect("fixture CSR");
            let bitmaps = PoolBitmaps::from_csr(&csr);
            let mut snapshot = PoolSnapshot::new(header, metadata.into(), csr, bitmaps);
            let anchor = venue.factory_or_vault;
            let leg = make_leg(
                0,
                anchor,
                venue.pool_kind,
                venue.protocol_id,
                AssetId::erc20(chain, token0),
                AssetId::erc20(chain, token1),
            );
            let resolve = |snapshot: &PoolSnapshot| {
                super::resolve_swap_leg_venue_strict(&leg, snapshot, &contracts, chain).ok()
            };
            assert_eq!(resolve(&snapshot), None, "{wire} without venue provenance");
            snapshot
                .set_venue_meta(vec![PoolVenueMeta {
                    venue_anchor: AddressBytes::from(Address::repeat_byte(0xf2)),
                    ..venue.to_pool_venue_meta()
                }])
                .expect("unregistered venue metadata");
            assert_eq!(
                resolve(&snapshot),
                None,
                "{wire} without a verified venue anchor"
            );
            snapshot
                .set_venue_meta(vec![venue.to_pool_venue_meta()])
                .expect("venue metadata");

            let pool_key = PancakeInfinityPoolKey {
                currency0: AddressBytes::from(token0),
                currency1: AddressBytes::from(token1),
                pool_manager: AddressBytes::from(anchor),
                fee: 500,
                ..PancakeInfinityPoolKey::default()
            };
            let expected = match wire {
                SwapWireAbi::CurveCryptoReceiver => SwapVenueEncoding::CurveExchange {
                    pool: anchor,
                    selector_kind: CurveSelectorKind::CryptoReceiver,
                    i: 0,
                    j: 1,
                },
                SwapWireAbi::PancakeInfinity => {
                    snapshot.uni_v3.pancake_infinity_key.push(Some(pool_key));
                    SwapVenueEncoding::PancakeInfinityCl {
                        universal_router: address!("d9C500DfF816a1Da21A48A732d3498Bf09dc9AEB"),
                        permit2: address!("31c2F6fcFf4F8759b3Bd5Bf0e1084A055615c768"),
                        pool_key,
                    }
                }
                SwapWireAbi::PancakeInfinityBin => {
                    snapshot
                        .discrete_bin
                        .pancake_infinity_key
                        .push(Some(pool_key));
                    SwapVenueEncoding::PancakeInfinityBin {
                        universal_router: address!("d9C500DfF816a1Da21A48A732d3498Bf09dc9AEB"),
                        permit2: address!("31c2F6fcFf4F8759b3Bd5Bf0e1084A055615c768"),
                        pool_key,
                    }
                }
                SwapWireAbi::AmbientCroc => {
                    snapshot.uni_v3.pool_ids.push(PoolId(0));
                    snapshot.uni_v3.flavor.push(ClmmFlavor::AmbientL);
                    snapshot.uni_v3.ambient_pool_idx.push(42_000);
                    SwapVenueEncoding::AmbientCroc {
                        dex: anchor,
                        pool_idx: U256::from(42_000u64),
                    }
                }
                SwapWireAbi::EkuboCore => {
                    snapshot.uni_v3.pool_ids.push(PoolId(0));
                    snapshot.uni_v3.flavor.push(ClmmFlavor::EkuboQ128);
                    snapshot.uni_v3.tick_spacing_ext.push(128);
                    snapshot
                        .uni_v3
                        .ekubo_extension
                        .push(AddressBytes::default());
                    assert_eq!(resolve(&snapshot), None, "Ekubo without native fee");
                    snapshot.uni_v3.ekubo_fee_q64.push(Some(ekubo_fee));
                    SwapVenueEncoding::EkuboCore {
                        router: address!("9995855C00494d039aB6792f18e368e530DFf931"),
                        fee: ekubo_fee,
                        tick_spacing: 128,
                        extension: Address::ZERO,
                    }
                }
                SwapWireAbi::ShiftedDirect => {
                    assert_eq!(resolve(&snapshot), None, "Carbon without strategy ID");
                    snapshot
                        .shifted_cp
                        .carbon_strategy_id
                        .push(U256Bytes::from(strategy_id));
                    SwapVenueEncoding::ShiftedDirect {
                        router: venue.router.expect("Carbon controller"),
                        wire_kind: ShiftedWireKind::Carbon { strategy_id },
                    }
                }
                _ => panic!("unexpected fixture wire {wire}"),
            };
            assert_eq!(resolve(&snapshot), Some(expected), "{wire}");
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies deterministic PoolVenueMeta resolution across all new wire-ABI families and cross-brand refusal"
    )]
    fn resolves_pool_venue_meta_deterministically_and_refuses_cross_brand_router_substitution() {
        let contracts = load_contracts();
        let chain = Chain::Base;
        let weth = address!("0x4200000000000000000000000000000000000006");
        let usdc = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
        let token_in = AssetId::erc20(chain, weth);
        let token_out = AssetId::erc20(chain, usdc);

        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain,
            number: 25_000_000,
            hash: B256::repeat_byte(0x11),
            parent_hash: B256::repeat_byte(0x10),
            state_root: B256::repeat_byte(0x12),
            timestamp: 1_750_000_000,
        });
        let tokens = vec![
            TokenMeta {
                address: AddressBytes::from(weth),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
            TokenMeta {
                address: AddressBytes::from(usdc),
                decimals: 6,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
        ];
        let active =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let locators = vec![
            // 0: AeroMetaDex CL -> AeroMetaRouter { is_cl: true }
            PoolLocator {
                protocol_tag: PoolKindTag::AeroCl,
                flags: active,
                row_index: 0,
            },
            // 1: SushiSwapV2 with no verified router -> MUST fail closed (never UniswapV2 router!)
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags: active,
                row_index: 0,
            },
            // 2: RamsesCL v2 (SwapRouter v1 with deadline) -> UniV3 { has_deadline: true }
            PoolLocator {
                protocol_tag: PoolKindTag::UniV3,
                flags: active,
                row_index: 0,
            },
            // 3: BalancerV2Vault
            PoolLocator {
                protocol_tag: PoolKindTag::Balancer,
                flags: active,
                row_index: 0,
            },
            // 4: Curve v1 MetaPool Underlying
            PoolLocator {
                protocol_tag: PoolKindTag::CurveNg,
                flags: active,
                row_index: 0,
            },
            // 5: LiquidityBook v2.2
            PoolLocator {
                protocol_tag: PoolKindTag::DiscreteBin,
                flags: active,
                row_index: 0,
            },
            // 6: WOOFi sPMM
            PoolLocator {
                protocol_tag: PoolKindTag::ProactivePmm,
                flags: active,
                row_index: 0,
            },
            // 7: Fluid DEX
            PoolLocator {
                protocol_tag: PoolKindTag::ShiftedCp,
                flags: active,
                row_index: 0,
            },
            // 8: Convex Booster
            PoolLocator {
                protocol_tag: PoolKindTag::Erc4626,
                flags: active,
                row_index: 0,
            },
        ];
        let pairs: [&[TokenId]; 9] = [&[TokenId(0), TokenId(1)]; 9];
        let csr = PoolGraphCsr::build(2, &pairs, locators).expect("csr");
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);

        let pool_aero = address!("0x1000000000000000000000000000000000000001");
        let pool_sushi = address!("0x1000000000000000000000000000000000000002");
        let pool_ramses = address!("0x1000000000000000000000000000000000000003");
        let pool_bal2 = address!("0x1000000000000000000000000000000000000004");
        let pool_curve = address!("0x1000000000000000000000000000000000000005");
        let pool_lb = address!("0x1000000000000000000000000000000000000006");
        let pool_woofi = address!("0x1000000000000000000000000000000000000007");
        let pool_fluid = address!("0x1000000000000000000000000000000000000008");
        let pool_cvx = address!("0x1000000000000000000000000000000000000009");

        let bal2_vault = address!("0xBA12222222228d8Ba445958a75a0704d566BF2C8");
        let bal2_id = B256::repeat_byte(0x99);
        let ramses_router = address!("0x2000000000000000000000000000000000000003");
        let lb_router = address!("0x2000000000000000000000000000000000000006");
        let woofi_router = address!("0x4c4AF8DBc524681930a27b2F1Af5bcC8062E6fB7");
        let cvx_booster = address!("0xF403C135812408BFbE8713b5A23a04b3D48AAE31");

        snap.aero_cl = ClmmSoA {
            pool_ids: vec![PoolId(0)],
            addresses: vec![AddressBytes::from(pool_aero)],
            sqrt_price_x96: vec![U256Bytes::from(U256::from(1u128 << 96))],
            tick: vec![0],
            liquidity: vec![1_000_000],
            fee_ppm: vec![500],
            tick_spacing: vec![100],
            tick_page_range: vec![RangeU32 { start: 0, len: 0 }],
            hydrated_word_bounds: vec![TickWordCoverage::None],
            ticks: TickPageStore::default(),
            ..ClmmSoA::default()
        };
        snap.uni_v2 = UniV2SoA {
            pool_ids: vec![PoolId(1)],
            addresses: vec![AddressBytes::from(pool_sushi)],
            reserve0: vec![1_000_000],
            reserve1: vec![1_000_000],
            fee_bps: vec![30],
            gas_overhead: vec![105_000],
            ..UniV2SoA::default()
        };
        snap.uni_v3 = ClmmSoA {
            pool_ids: vec![PoolId(2)],
            addresses: vec![AddressBytes::from(pool_ramses)],
            sqrt_price_x96: vec![U256Bytes::from(U256::from(1u128 << 96))],
            tick: vec![0],
            liquidity: vec![1_000_000],
            fee_ppm: vec![2_500],
            tick_spacing: vec![50],
            tick_page_range: vec![RangeU32 { start: 0, len: 0 }],
            hydrated_word_bounds: vec![TickWordCoverage::None],
            ticks: TickPageStore::default(),
            ..ClmmSoA::default()
        };
        snap.balancer = BalancerSoA {
            pool_ids: vec![PoolId(3)],
            addresses: vec![AddressBytes::from(pool_bal2)],
            token_range: vec![RangeU32 { start: 0, len: 2 }],
            balances: vec![U256Bytes::from(U256::from(1000u64)); 2],
            weights_wad: vec![U256Bytes::from(U256::from(500_000_000_000_000_000u128)); 2],
            scaling_factors: vec![U256Bytes::from(U256::from(1_000_000_000_000_000_000u128)); 2],
            swap_fee_wad: vec![3_000_000_000_000_000],
            amplification: vec![0],
            vault_version: vec![2],
            v2_pool_id: vec![B256Bytes::from(bal2_id)],
            ..BalancerSoA::default()
        };
        snap.curve_ng = CurveNgSoA {
            pool_ids: vec![PoolId(4)],
            addresses: vec![AddressBytes::from(pool_curve)],
            coin_range: vec![RangeU32 { start: 0, len: 2 }],
            balances: vec![U256Bytes::from(U256::from(1000u64)); 2],
            stored_rates: vec![U256Bytes::from(U256::from(1_000_000_000_000_000_000u128)); 2],
            initial_a: vec![100],
            future_a: vec![100],
            initial_a_time: vec![0],
            future_a_time: vec![0],
            fee: vec![4_000_000],
            offpeg_fee_multiplier: vec![0],
            admin_fee: vec![0],
            ..CurveNgSoA::default()
        };
        snap.discrete_bin = DiscreteBinSoA {
            pool_ids: vec![PoolId(5)],
            addresses: vec![AddressBytes::from(pool_lb)],
            pool_key_id: vec![B256Bytes::default()],
            flavor: vec![BinFlavor::LiquidityBook],
            active_id: vec![1 << 23],
            bin_step: vec![15],
            base_factor: vec![5_000],
            var_fee_ctl: vec![0],
            vol_accum: vec![0],
            fee_a_in_ppm: vec![1_500],
            fee_b_in_ppm: vec![1_500],
            bin_page_range: vec![RangeU32 { start: 0, len: 0 }],
            ..DiscreteBinSoA::default()
        };
        snap.proactive_pmm = ProactivePmmSoA {
            pool_ids: vec![PoolId(6)],
            addresses: vec![AddressBytes::from(pool_woofi)],
            flavor: vec![PmmFlavor::WooFiSpmm],
            reserve0: vec![U256Bytes::from(U256::from(1000u64))],
            reserve1: vec![U256Bytes::from(U256::from(1000u64))],
            guide_price_e18: vec![U256Bytes::from(U256::from(1_000_000_000_000_000_000u128))],
            k_e18: vec![U256Bytes::default()],
            b0: vec![U256Bytes::default()],
            q0: vec![U256Bytes::default()],
            r_state: vec![0],
            lp_fee_e18: vec![0],
            mt_fee_e18: vec![0],
            spread_e18: vec![0],
            coeff_e18: vec![0],
            max_gamma_e18: vec![0],
            ..ProactivePmmSoA::default()
        };
        snap.shifted_cp = ShiftedCpSoA {
            pool_ids: vec![PoolId(7)],
            addresses: vec![AddressBytes::from(pool_fluid)],
            flavor: vec![ShiftedFlavor::FluidDex],
            real_r0: vec![U256Bytes::from(U256::from(1000u64))],
            real_r1: vec![U256Bytes::from(U256::from(1000u64))],
            virtual_r0: vec![U256Bytes::from(U256::from(500u64))],
            virtual_r1: vec![U256Bytes::from(U256::from(500u64))],
            fee_ppm_01: vec![500],
            fee_ppm_10: vec![500],
            ..ShiftedCpSoA::default()
        };
        snap.erc4626 = Erc4626EdgeSoA {
            pool_ids: vec![PoolId(8)],
            vault_addresses: vec![AddressBytes::from(pool_cvx)],
            asset_token: vec![TokenId(0)],
            share_token: vec![TokenId(1)],
            total_assets: vec![U256Bytes::from(U256::from(1000u64))],
            total_supply: vec![U256Bytes::from(U256::from(1000u64))],
            max_deposit: vec![U256Bytes::from(U256::from(1000u64))],
            max_redeem: vec![U256Bytes::from(U256::from(1000u64))],
            entry_fee_bps: vec![0],
            exit_fee_bps: vec![0],
            pause_state: vec![VaultPauseState::Active],
            mode: vec![WrapperMode::ConvexCurveBooster],
            linked_pool_id: vec![u32::MAX],
            booster_pid: vec![77],
        };

        snap.set_venue_meta(vec![
            PoolVenueMeta {
                protocol_id: ProtocolId::AeroMetaDex,
                version: ProtocolVersion::MetaDex,
                wire_abi: SwapWireAbi::AeroMetaRouter,
                venue_anchor: AddressBytes::from(address!(
                    "0x9CB220581b91b0C83223012FE69688b92aD07a76"
                )),
                base_gas_units: 118_000,
                per_step_gas_units: 30_000,
                singleton_group: 0,
            },
            PoolVenueMeta {
                protocol_id: ProtocolId::SushiSwapV2,
                version: ProtocolVersion::V2,
                wire_abi: SwapWireAbi::UniV2,
                venue_anchor: AddressBytes::from(address!(
                    "0x71524B4f93c58fcbF659783284E38825f0622859"
                )),
                base_gas_units: 105_000,
                per_step_gas_units: 0,
                singleton_group: 0,
            },
            PoolVenueMeta {
                protocol_id: ProtocolId::RamsesCl,
                version: ProtocolVersion::V2,
                wire_abi: SwapWireAbi::UniV3RouterV1,
                venue_anchor: AddressBytes::from(address!(
                    "0xAA2cd7477c451E703f3B9Ba5663334914763edF8"
                )),
                base_gas_units: 120_000,
                per_step_gas_units: 32_000,
                singleton_group: 0,
            },
            PoolVenueMeta {
                protocol_id: ProtocolId::BalancerV2,
                version: ProtocolVersion::V2,
                wire_abi: SwapWireAbi::BalancerV2Vault,
                venue_anchor: AddressBytes::from(bal2_vault),
                base_gas_units: 150_000,
                per_step_gas_units: 0,
                singleton_group: 2,
            },
            PoolVenueMeta {
                protocol_id: ProtocolId::CurveStableV1,
                version: ProtocolVersion::V1,
                wire_abi: SwapWireAbi::CurveUnderlying,
                venue_anchor: AddressBytes::from(address!(
                    "0xB9fC157394Af804a3578134A6585C0dc9cc990d4"
                )),
                base_gas_units: 230_000,
                per_step_gas_units: 0,
                singleton_group: 0,
            },
            PoolVenueMeta {
                protocol_id: ProtocolId::TraderJoeLb,
                version: ProtocolVersion::V2_2,
                wire_abi: SwapWireAbi::LiquidityBook,
                venue_anchor: AddressBytes::from(address!(
                    "0xb43120c4745967fa9b93E79C149E66B0f2D6Fe0c"
                )),
                base_gas_units: 135_000,
                per_step_gas_units: 24_000,
                singleton_group: 0,
            },
            PoolVenueMeta {
                protocol_id: ProtocolId::WooFi,
                version: ProtocolVersion::Spmm,
                wire_abi: SwapWireAbi::WooFiRouter,
                venue_anchor: AddressBytes::from(address!(
                    "0x5520385bFcf07Ec87C4c53A7d8d65595Dff69FA4"
                )),
                base_gas_units: 120_000,
                per_step_gas_units: 0,
                singleton_group: 0,
            },
            PoolVenueMeta {
                protocol_id: ProtocolId::FluidDex,
                version: ProtocolVersion::V1,
                wire_abi: SwapWireAbi::FluidDex,
                venue_anchor: AddressBytes::from(address!(
                    "0x91716C4EDA1Fb55e84Bf8b4c7085f84285c19085"
                )),
                base_gas_units: 135_000,
                per_step_gas_units: 0,
                singleton_group: 0,
            },
            PoolVenueMeta {
                protocol_id: ProtocolId::Convex,
                version: ProtocolVersion::V1,
                wire_abi: SwapWireAbi::ConvexBooster,
                venue_anchor: AddressBytes::from(cvx_booster),
                base_gas_units: 160_000,
                per_step_gas_units: 0,
                singleton_group: 0,
            },
        ])
        .expect("venue_meta length matches CSR");

        let router_lookup = |_c: Chain, p: ProtocolId, _a: Address| match p {
            ProtocolId::RamsesCl => Some(ramses_router),
            ProtocolId::TraderJoeLb => Some(lb_router),
            ProtocolId::WooFi => Some(woofi_router),
            _ => None,
        };

        // 0. AeroMetaDex CL resolves manifest-pinned Aero MetaRouter with `is_cl: true`
        let aero = resolve_swap_leg_venue_with(
            &make_leg(
                0,
                pool_aero,
                PoolKindTag::AeroCl,
                ProtocolId::AeroMetaDex,
                token_in,
                token_out,
            ),
            &snap,
            &contracts,
            chain,
            router_lookup,
        )
        .expect("AeroMetaRouter CL");
        assert_eq!(
            aero,
            SwapVenueEncoding::AeroMetaRouter {
                router: address!("0x0fEf9e88A7b76BCDBF451780C6774FE32965Ee98"),
                pool: pool_aero,
                is_cl: true,
            }
        );

        // The registry now authenticates the exact Base SushiSwapV2 deployment.
        let sushi = resolve_swap_leg_venue_with(
            &make_leg(
                1,
                pool_sushi,
                PoolKindTag::UniV2,
                ProtocolId::SushiSwapV2,
                token_in,
                token_out,
            ),
            &snap,
            &contracts,
            chain,
            router_lookup,
        )
        .expect("verified Base SushiSwapV2 router");
        assert_eq!(
            sushi,
            SwapVenueEncoding::UniV2 {
                router: address!("0x6BdEd42c6DA8FBf0d2bA55B2fa120C5e0c8D7891"),
            },
            "SushiSwapV2 must use its own registered router"
        );

        // 2. RamsesCL v2 resolves UniV3 { has_deadline: true, fee_ppm: 2500 }
        let ramses = resolve_swap_leg_venue_with(
            &make_leg(
                2,
                pool_ramses,
                PoolKindTag::UniV3,
                ProtocolId::RamsesCl,
                token_in,
                token_out,
            ),
            &snap,
            &contracts,
            chain,
            router_lookup,
        )
        .expect("RamsesCL v2");
        assert_eq!(
            ramses,
            SwapVenueEncoding::UniV3 {
                router: ramses_router,
                fee_ppm: 2_500,
                has_deadline: true,
            }
        );

        // 3. BalancerV2Vault resolves vault + bytes32 pool_id
        let bal2 = resolve_swap_leg_venue_with(
            &make_leg(
                3,
                pool_bal2,
                PoolKindTag::Balancer,
                ProtocolId::BalancerV2,
                token_in,
                token_out,
            ),
            &snap,
            &contracts,
            chain,
            router_lookup,
        )
        .expect("BalancerV2Vault");
        assert_eq!(
            bal2,
            SwapVenueEncoding::BalancerV2Vault {
                vault: bal2_vault,
                pool_id: bal2_id,
            }
        );

        // 4. Curve v1 Underlying resolves CurveExchange { Underlying, i: 0, j: 1 }
        let curve = resolve_swap_leg_venue_with(
            &make_leg(
                4,
                pool_curve,
                PoolKindTag::CurveNg,
                ProtocolId::CurveStableV1,
                token_in,
                token_out,
            ),
            &snap,
            &contracts,
            chain,
            router_lookup,
        )
        .expect("CurveUnderlying");
        assert_eq!(
            curve,
            SwapVenueEncoding::CurveExchange {
                pool: pool_curve,
                selector_kind: CurveSelectorKind::Underlying,
                i: 0,
                j: 1,
            }
        );

        // 5. LiquidityBook v2.2 resolves version = 3, bin_step = 15
        let lb = resolve_swap_leg_venue_with(
            &make_leg(
                5,
                pool_lb,
                PoolKindTag::DiscreteBin,
                ProtocolId::TraderJoeLb,
                token_in,
                token_out,
            ),
            &snap,
            &contracts,
            chain,
            router_lookup,
        )
        .expect("LiquidityBook v2.2");
        assert_eq!(
            lb,
            SwapVenueEncoding::LiquidityBook {
                router: lb_router,
                bin_step: 15,
                version: 3,
            }
        );

        // 6. WOOFi resolves WooFiRouter
        let woofi = resolve_swap_leg_venue_with(
            &make_leg(
                6,
                pool_woofi,
                PoolKindTag::ProactivePmm,
                ProtocolId::WooFi,
                token_in,
                token_out,
            ),
            &snap,
            &contracts,
            chain,
            router_lookup,
        )
        .expect("WooFiRouter");
        assert_eq!(
            woofi,
            SwapVenueEncoding::WooFiRouter {
                router: woofi_router
            }
        );

        // 7. FluidDex resolves directly to pool
        let fluid = resolve_swap_leg_venue_with(
            &make_leg(
                7,
                pool_fluid,
                PoolKindTag::ShiftedCp,
                ProtocolId::FluidDex,
                token_in,
                token_out,
            ),
            &snap,
            &contracts,
            chain,
            router_lookup,
        )
        .expect("FluidDex");
        assert_eq!(fluid, SwapVenueEncoding::FluidDex { pool: pool_fluid });

        // 8. ConvexBooster resolves booster, pid = 77, is_deposit = true
        let cvx = resolve_swap_leg_venue_with(
            &make_leg(
                8,
                pool_cvx,
                PoolKindTag::Erc4626,
                ProtocolId::Convex,
                token_in,
                token_out,
            ),
            &snap,
            &contracts,
            chain,
            router_lookup,
        )
        .expect("ConvexBooster");
        assert_eq!(
            cvx,
            SwapVenueEncoding::ConvexBooster {
                booster: cvx_booster,
                pid: 77,
                is_deposit: true,
            }
        );

        let convex_leg = make_leg(
            8,
            pool_cvx,
            PoolKindTag::Erc4626,
            ProtocolId::Convex,
            token_in,
            token_out,
        );
        for bad_pid_column in [Vec::new(), vec![u32::MAX]] {
            snap.erc4626.booster_pid = bad_pid_column;
            assert!(
                resolve_swap_leg_venue_with(&convex_leg, &snap, &contracts, chain, router_lookup)
                    .is_err()
            );
        }
        snap.erc4626.booster_pid = vec![0];
        assert_eq!(
            resolve_swap_leg_venue_with(&convex_leg, &snap, &contracts, chain, router_lookup).ok(),
            Some(SwapVenueEncoding::ConvexBooster {
                booster: cvx_booster,
                pid: 0,
                is_deposit: true
            })
        );

        // 9. CowAmmPool maps to ShiftedDirect { router: pool, CowAmm }
        snap.set_pool_venue_meta(
            PoolId(3),
            PoolVenueMeta {
                protocol_id: ProtocolId::CowAmm,
                version: ProtocolVersion::V1,
                wire_abi: SwapWireAbi::CowAmmPool,
                venue_anchor: AddressBytes::from(address!(
                    "0x03362f847B4fAbC12e1Ce98b6b59F94401E4588e"
                )),
                base_gas_units: 115_000,
                per_step_gas_units: 0,
                singleton_group: 0,
            },
        )
        .expect("override venue meta");
        let cow = resolve_swap_leg_venue_with(
            &make_leg(
                3,
                pool_bal2,
                PoolKindTag::Balancer,
                ProtocolId::CowAmm,
                token_in,
                token_out,
            ),
            &snap,
            &contracts,
            chain,
            router_lookup,
        )
        .expect("CowAmmPool");
        assert_eq!(
            cow,
            SwapVenueEncoding::ShiftedDirect {
                router: pool_bal2,
                wire_kind: ShiftedWireKind::CowAmm,
            }
        );
    }

    #[test]
    fn build_live_fork_db_caches_and_reuses_dedicated_erpc_client() {
        use std::path::Path;
        use std::sync::Arc;
        use std::time::Duration;

        use super::{ErpcClient, ErpcConfig, HpmRuntime, RuntimeConfig, RuntimeError};

        let base = AssetId::native(Chain::Base);
        let config = RuntimeConfig::strict_defaults(base).expect("runtime config");
        let contracts_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        let registry = Arc::new(ContractRegistry::load_from_dir(&contracts_dir).expect("registry"));
        let connect_timeout = Duration::from_secs(7);
        let request_timeout = Duration::from_secs(19);
        let erpc_cfg = ErpcConfig::from_base_url("http://127.0.0.1:4000", &[Chain::Base])
            .expect("erpc config")
            .with_timeouts(connect_timeout, request_timeout);
        let erpc = Arc::new(ErpcClient::new(erpc_cfg).expect("erpc client"));
        let runtime = HpmRuntime::new(config, registry).with_erpc(Arc::clone(&erpc));

        let first = runtime
            .resolve_fork_erpc(Chain::Base)
            .expect("first fork erpc");
        let second = runtime
            .resolve_fork_erpc(Chain::Base)
            .expect("second fork erpc");
        assert!(
            Arc::ptr_eq(&first, &second),
            "subsequent fork DB constructions must reuse the cached dedicated ErpcClient"
        );
        assert!(
            !Arc::ptr_eq(&first, &erpc),
            "fork ErpcClient must stay isolated from self.erpc to avoid single-threaded reactor deadlocks"
        );
        assert_eq!(
            first.config().connect_timeout(),
            connect_timeout,
            "cached fork ErpcClient must preserve connect_timeout"
        );
        assert_eq!(
            first.config().request_timeout(),
            request_timeout,
            "cached fork ErpcClient must preserve request_timeout"
        );
        assert!(
            matches!(
                runtime.resolve_fork_erpc(Chain::EthereumMainnet),
                Err(RuntimeError::InvalidRequest(_))
            ),
            "unconfigured chain must fail closed"
        );
    }

    async fn spawn_mock_fork_rpc(
        block_number: u64,
        block_hash: B256,
        parent_hash: B256,
        timestamp: u64,
    ) -> (
        String,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use axum::Json;
        use axum::routing::post;
        use serde_json::{Value, json};
        use tokio::net::TcpListener;

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_cl = Arc::clone(&hits);
        let hash_hex = format!("{block_hash:#x}");
        let parent_hex = format!("{parent_hash:#x}");
        let number_hex = format!("{block_number:#x}");
        let ts_hex = format!("{timestamp:#x}");
        let app = axum::Router::new().fallback(post(move |Json(req): Json<Value>| {
            let hits = Arc::clone(&hits_cl);
            let hash_hex = hash_hex.clone();
            let parent_hex = parent_hex.clone();
            let number_hex = number_hex.clone();
            let ts_hex = ts_hex.clone();
            async move {
                let _ = hits.fetch_add(1, Ordering::SeqCst);
                let id = req.get("id").cloned().unwrap_or_else(|| Value::from(1));
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "number": number_hex,
                        "hash": hash_hex,
                        "parentHash": parent_hex,
                        "nonce": "0x0000000000000000",
                        "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                        "logsBloom": format!("0x{}", "00".repeat(256)),
                        "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                        "stateRoot": "0x0000000000000000000000000000000000000000000000000000000000000000",
                        "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                        "miner": "0x0000000000000000000000000000000000000000",
                        "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
                        "difficulty": "0x0",
                        "extraData": "0x",
                        "gasLimit": "0x1c9c380",
                        "gasUsed": "0x5208",
                        "timestamp": ts_hex,
                        "baseFeePerGas": "0x3b9aca00",
                        "transactions": [],
                        "uncles": []
                    }
                }))
            }
        }));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback mock rpc");
        let addr = listener.local_addr().expect("local addr");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), hits, handle)
    }

    #[tokio::test]
    async fn with_erpc_invalidates_derived_fork_client_cache_for_subsequent_fork_reads() {
        use std::path::Path;
        use std::sync::Arc;
        use std::sync::atomic::Ordering;

        use alloy_primitives::B256;
        use hpm_rpc::SnapshotHeader;
        use hpm_sim::SimBackendDb;

        use super::{ErpcClient, ErpcConfig, HpmRuntime, RuntimeConfig};

        let hash_a = B256::repeat_byte(0xAA);
        let parent_a = B256::repeat_byte(0x11);
        let hash_b = B256::repeat_byte(0xBB);
        let parent_b = B256::repeat_byte(0x22);
        let (url_a, hits_a, srv_a) =
            spawn_mock_fork_rpc(100, hash_a, parent_a, 1_700_000_100).await;
        let (url_b, hits_b, srv_b) =
            spawn_mock_fork_rpc(200, hash_b, parent_b, 1_700_000_200).await;

        let base = AssetId::native(Chain::Base);
        let config = RuntimeConfig::strict_defaults(base).expect("runtime config");
        let contracts_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        let registry = Arc::new(ContractRegistry::load_from_dir(&contracts_dir).expect("registry"));

        let erpc_a = Arc::new(
            ErpcClient::new(
                ErpcConfig::from_base_url(&url_a, &[Chain::Base]).expect("erpc config A"),
            )
            .expect("erpc client A"),
        );
        let erpc_b = Arc::new(
            ErpcClient::new(
                ErpcConfig::from_base_url(&url_b, &[Chain::Base]).expect("erpc config B"),
            )
            .expect("erpc client B"),
        );

        let runtime =
            HpmRuntime::new(config.clone(), Arc::clone(&registry)).with_erpc(Arc::clone(&erpc_a));
        let first_fork_client = runtime
            .resolve_fork_erpc(Chain::Base)
            .expect("first derived fork client");

        let mk_header = |block_number, block_hash, parent_hash, timestamp| SnapshotHeader {
            chain: Chain::Base,
            block_number,
            block_hash,
            parent_hash,
            state_root: B256::ZERO,
            timestamp,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: None,
            prevrandao: None,
        };
        let fork_a = match runtime
            .build_live_fork_db(mk_header(100, hash_a, parent_a, 1_700_000_100))
            .expect("build fork DB against A")
        {
            SimBackendDb::ErpcFork(db) => Some(db),
            SimBackendDb::OfflineWitness(_) => None,
        }
        .expect("expected ErpcFork backend for A");
        tokio::task::spawn_blocking(move || fork_a.verify_header_canonical())
            .await
            .expect("join fork A check")
            .expect("fork read against server A must succeed");
        assert!(hits_a.load(Ordering::SeqCst) >= 1);
        assert_eq!(hits_b.load(Ordering::SeqCst), 0);
        let hits_a_before_replace = hits_a.load(Ordering::SeqCst);

        // Replace eRPC client via `with_erpc`: derived fork cache MUST be invalidated!
        let runtime = runtime.with_erpc(Arc::clone(&erpc_b));
        let second_fork_client = runtime
            .resolve_fork_erpc(Chain::Base)
            .expect("rebuilt derived fork client");
        assert!(
            !Arc::ptr_eq(&first_fork_client, &second_fork_client),
            "with_erpc must invalidate the previously derived fork client cache"
        );

        let fork_b = match runtime
            .build_live_fork_db(mk_header(200, hash_b, parent_b, 1_700_000_200))
            .expect("build fork DB against B")
        {
            SimBackendDb::ErpcFork(db) => Some(db),
            SimBackendDb::OfflineWitness(_) => None,
        }
        .expect("expected ErpcFork backend for B");
        tokio::task::spawn_blocking(move || fork_b.verify_header_canonical())
            .await
            .expect("join fork B check")
            .expect("subsequent fork read after with_erpc must succeed against server B");
        assert!(hits_b.load(Ordering::SeqCst) >= 1);
        assert_eq!(hits_a.load(Ordering::SeqCst), hits_a_before_replace);

        // Explicit `with_fork_erpc` override remains respected regardless of builder call order.
        let explicit_runtime = HpmRuntime::new(config, registry)
            .with_fork_erpc(Arc::clone(&erpc_b))
            .with_erpc(Arc::clone(&erpc_a));
        let resolved_explicit = explicit_runtime
            .resolve_fork_erpc(Chain::Base)
            .expect("explicit fork client");
        assert!(Arc::ptr_eq(&resolved_explicit, &erpc_b));

        srv_a.abort();
        srv_b.abort();
    }

    struct ForkMockCounters {
        block_hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        code_hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        reorg_hash: std::sync::Arc<parking_lot::Mutex<Option<B256>>>,
    }

    async fn spawn_stateful_fork_rpc(
        canonical_hash: B256,
        parent_hash: B256,
        code_hex: &'static str,
    ) -> (String, ForkMockCounters, tokio::task::JoinHandle<()>) {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use axum::Json;
        use axum::routing::post;
        use serde_json::{Value, json};
        use tokio::net::TcpListener;

        let block_hits = Arc::new(AtomicUsize::new(0));
        let code_hits = Arc::new(AtomicUsize::new(0));
        let reorg_hash: Arc<parking_lot::Mutex<Option<B256>>> =
            Arc::new(parking_lot::Mutex::new(None));
        let bh = Arc::clone(&block_hits);
        let ch = Arc::clone(&code_hits);
        let rh = Arc::clone(&reorg_hash);
        let parent_hex = format!("{parent_hash:#x}");

        let app = axum::Router::new().fallback(post(move |Json(req): Json<Value>| {
            let bh = Arc::clone(&bh);
            let ch = Arc::clone(&ch);
            let rh = Arc::clone(&rh);
            let parent_hex = parent_hex.clone();
            async move {
                let handle_one = |item: &Value| -> Value {
                    let id = item.get("id").cloned().unwrap_or_else(|| Value::from(1));
                    let method = item.get("method").and_then(Value::as_str).unwrap_or("");
                    match method {
                        "eth_getCode" => {
                            let _ = ch.fetch_add(1, Ordering::SeqCst);
                            json!({ "jsonrpc": "2.0", "id": id, "result": code_hex })
                        }
                        "eth_getBlockByNumber" => {
                            let _ = bh.fetch_add(1, Ordering::SeqCst);
                            let effective_hash = rh.lock().unwrap_or(canonical_hash);
                            let req_num = item
                                .get("params")
                                .and_then(Value::as_array)
                                .and_then(|arr| arr.first())
                                .and_then(Value::as_str)
                                .unwrap_or("0x64");
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "number": req_num,
                                    "hash": format!("{effective_hash:#x}"),
                                    "parentHash": parent_hex,
                                    "nonce": "0x0000000000000000",
                                    "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                                    "logsBloom": format!("0x{}", "00".repeat(256)),
                                    "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                                    "stateRoot": "0x0000000000000000000000000000000000000000000000000000000000000000",
                                    "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                                    "miner": "0x0000000000000000000000000000000000000000",
                                    "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
                                    "difficulty": "0x0",
                                    "extraData": "0x",
                                    "gasLimit": "0x1c9c380",
                                    "gasUsed": "0x5208",
                                    "timestamp": "0x6553f100",
                                    "baseFeePerGas": "0x3b9aca00",
                                    "transactions": [],
                                    "uncles": []
                                }
                            })
                        }
                        _ => json!({ "jsonrpc": "2.0", "id": id, "result": "0x0" }),
                    }
                };
                req.as_array().map_or_else(
                    || Json(handle_one(&req)),
                    |batch| Json(Value::Array(batch.iter().map(handle_one).collect())),
                )
            }
        }));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stateful fork rpc");
        let addr = listener.local_addr().expect("local addr");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (
            format!("http://{addr}"),
            ForkMockCounters {
                block_hits,
                code_hits,
                reorg_hash,
            },
            handle,
        )
    }

    fn mk_fork_header(
        block_number: u64,
        block_hash: B256,
        parent_hash: B256,
    ) -> hpm_rpc::SnapshotHeader {
        hpm_rpc::SnapshotHeader {
            chain: Chain::Base,
            block_number,
            block_hash,
            parent_hash,
            state_root: B256::ZERO,
            timestamp: 1_700_000_000,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: None,
            prevrandao: None,
        }
    }

    #[tokio::test]
    async fn fork_db_lru_shares_warm_state_enforces_live_m15_and_evicts_lru() {
        use std::path::Path;
        use std::sync::Arc;
        use std::sync::atomic::Ordering;

        use super::{ErpcClient, ErpcConfig, HpmRuntime, RuntimeConfig};

        let hash0 = B256::repeat_byte(0x10);
        let parent = B256::repeat_byte(0x01);
        let (url, counters, srv) = spawn_stateful_fork_rpc(hash0, parent, "0x6001600052").await;

        let base = AssetId::native(Chain::Base);
        let config = RuntimeConfig::strict_defaults(base).expect("runtime config");
        let contracts_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        let registry = Arc::new(ContractRegistry::load_from_dir(&contracts_dir).expect("registry"));
        let erpc = Arc::new(
            ErpcClient::new(ErpcConfig::from_base_url(&url, &[Chain::Base]).expect("erpc cfg"))
                .expect("erpc client"),
        );
        let runtime = HpmRuntime::new(config, registry).with_erpc(erpc);
        let contract = Address::repeat_byte(0x42);

        let h0 = mk_fork_header(100, hash0, parent);
        let b0_first = runtime.build_live_fork_db(h0).expect("build h0 first");
        let b0_second = runtime.build_live_fork_db(h0).expect("build h0 cached");

        // 1. Same SnapshotHeader shares warm ForkStateCache (code read hits RPC ONCE, not twice).
        let (c1, c2) = tokio::task::spawn_blocking(move || {
            let r1 = b0_first.runtime_codehash(contract).expect("code 1");
            let r2 = b0_second.runtime_codehash(contract).expect("code 2");
            // 2. Live M15 canonicality MUST STILL execute on EVERY cached hit!
            b0_first
                .verify_canonical_before_certification()
                .expect("m15 check 1");
            b0_second
                .verify_canonical_before_certification()
                .expect("m15 check 2");
            (r1, r2)
        })
        .await
        .expect("join warm check");
        assert!(c1.is_some());
        assert_eq!(c1, c2);
        assert_eq!(
            counters.code_hits.load(Ordering::SeqCst),
            1,
            "cached ErpcForkDb must share warm bytecode cache across calls"
        );
        assert_eq!(
            counters.block_hits.load(Ordering::SeqCst),
            2,
            "M15 live canonicality check must NEVER be cached or skipped"
        );

        // Simulated reorg: cached fork DB MUST detect post-cache reorg immediately!
        *counters.reorg_hash.lock() = Some(B256::repeat_byte(0xEE));
        let b0_reorg = runtime.build_live_fork_db(h0).expect("cached h0");
        let reorg_res =
            tokio::task::spawn_blocking(move || b0_reorg.verify_canonical_before_certification())
                .await
                .expect("join reorg check");
        assert!(
            reorg_res.is_err(),
            "cached ErpcForkDb must fail closed on live M15 reorg"
        );
        *counters.reorg_hash.lock() = None;

        // 3. LRU eviction beyond MAX_CACHED_FORK_DBS (4): insert h1, h2, h3 -> cache=[h0,h1,h2,h3].
        let h1 = mk_fork_header(101, B256::repeat_byte(0x11), parent);
        let h2 = mk_fork_header(102, B256::repeat_byte(0x12), parent);
        let h3 = mk_fork_header(103, B256::repeat_byte(0x13), parent);
        let h4 = mk_fork_header(104, B256::repeat_byte(0x14), parent);
        let _ = runtime.build_live_fork_db(h1).expect("h1");
        let _ = runtime.build_live_fork_db(h2).expect("h2");
        let _ = runtime.build_live_fork_db(h3).expect("h3");
        assert_eq!(
            runtime.fork_db_cache.lock().len(),
            super::MAX_CACHED_FORK_DBS
        );

        // Touch h0 -> promotes h0 to MRU so h1 becomes the LRU victim.
        let _ = runtime.build_live_fork_db(h0).expect("touch h0");
        // Insert h4 -> evicts h1 while keeping h0, h2, h3, h4.
        let _ = runtime.build_live_fork_db(h4).expect("h4");
        {
            let guard = runtime.fork_db_cache.lock();
            assert_eq!(guard.len(), super::MAX_CACHED_FORK_DBS);
            let cached_blocks: Vec<u64> = guard.iter().map(|(h, _)| h.block_number).collect();
            assert_eq!(cached_blocks, vec![102, 103, 100, 104]);
        }

        // h0 is still resident and still serves warm bytecode with 0 extra RPCs.
        let b0_still_warm = runtime.build_live_fork_db(h0).expect("h0 still warm");
        let _ = tokio::task::spawn_blocking(move || b0_still_warm.runtime_codehash(contract))
            .await
            .expect("join h0 warm")
            .expect("h0 code ok");
        assert_eq!(counters.code_hits.load(Ordering::SeqCst), 1);

        srv.abort();
    }

    #[tokio::test]
    async fn with_erpc_and_with_fork_erpc_invalidate_fork_db_cache_immediately() {
        use std::path::Path;
        use std::sync::Arc;
        use std::sync::atomic::Ordering;

        use super::{ErpcClient, ErpcConfig, HpmRuntime, RuntimeConfig};

        let hash_x = B256::repeat_byte(0x77);
        let parent = B256::repeat_byte(0x02);
        let (url_a, cnt_a, srv_a) = spawn_stateful_fork_rpc(hash_x, parent, "0x6001").await;
        let (url_b, cnt_b, srv_b) = spawn_stateful_fork_rpc(hash_x, parent, "0x6002").await;

        let base = AssetId::native(Chain::Base);
        let config = RuntimeConfig::strict_defaults(base).expect("runtime config");
        let contracts_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        let registry = Arc::new(ContractRegistry::load_from_dir(&contracts_dir).expect("registry"));
        let erpc_a = Arc::new(
            ErpcClient::new(ErpcConfig::from_base_url(&url_a, &[Chain::Base]).expect("cfg A"))
                .expect("client A"),
        );
        let erpc_b = Arc::new(
            ErpcClient::new(ErpcConfig::from_base_url(&url_b, &[Chain::Base]).expect("cfg B"))
                .expect("client B"),
        );

        let header = mk_fork_header(300, hash_x, parent);
        let contract = Address::repeat_byte(0x55);

        // Warm cache on server A.
        let runtime = HpmRuntime::new(config, registry).with_erpc(Arc::clone(&erpc_a));
        let db_a = runtime.build_live_fork_db(header).expect("db A");
        let code_a = tokio::task::spawn_blocking(move || db_a.runtime_codehash(contract))
            .await
            .expect("join A")
            .expect("code A");
        assert_eq!(cnt_a.code_hits.load(Ordering::SeqCst), 1);
        assert_eq!(runtime.fork_db_cache.lock().len(), 1);

        // Swapping `with_erpc` (Derived mode) MUST clear `fork_db_cache` and hit server B.
        let runtime = runtime.with_erpc(Arc::clone(&erpc_b));
        assert!(runtime.fork_db_cache.lock().is_empty());
        let db_b = runtime.build_live_fork_db(header).expect("db B");
        let code_b = tokio::task::spawn_blocking(move || db_b.runtime_codehash(contract))
            .await
            .expect("join B")
            .expect("code B");
        assert_eq!(cnt_b.code_hits.load(Ordering::SeqCst), 1);
        assert_ne!(
            code_a, code_b,
            "must observe server B bytecode after with_erpc"
        );

        // Swapping `with_fork_erpc` MUST unconditionally clear `fork_db_cache` and hit server A.
        let runtime = runtime.with_fork_erpc(Arc::clone(&erpc_a));
        assert!(runtime.fork_db_cache.lock().is_empty());
        let db_a2 = runtime.build_live_fork_db(header).expect("db A2");
        let code_a2 = tokio::task::spawn_blocking(move || db_a2.runtime_codehash(contract))
            .await
            .expect("join A2")
            .expect("code A2");
        assert_eq!(cnt_a.code_hits.load(Ordering::SeqCst), 2);
        assert_eq!(
            code_a2, code_a,
            "must observe server A bytecode after with_fork_erpc"
        );

        srv_a.abort();
        srv_b.abort();
    }

    #[test]
    fn format_erc20_position_key_matches_lower_hex_format_exactly() {
        for addr in [
            Address::ZERO,
            Address::repeat_byte(0x01),
            Address::repeat_byte(0xab),
            Address::repeat_byte(0xff),
            Address::new([
                0x00, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b,
                0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5,
            ]),
        ] {
            assert_eq!(
                super::format_erc20_position_key(addr),
                format!("wallet_erc20_{addr:x}")
            );
        }
    }
}
