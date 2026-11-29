//! Zero-`dyn` End-to-End Runtime Orchestrator (`SPEC-02`, `SPEC-03`, `SPEC-07`, `SPEC-08`).
//!
//! Wires together every HPM subsystem with strict static dispatch and fail-closed security gates:
//! 1. `compile_hcl` (`hpm-hcl` + `hpm-registry`)
//! 2. `plan_and_route` (`hpm-flow` 5-pass DAG planner + `hpm-routing` convex optimizer over
//!    `hpm-indexer` active `Arc<PoolSnapshot>`)
//! 3. `lower_and_simulate` (`hpm-lowering` + `hpm-sim` local REVM 42 + `hpm-accounting` dual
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
use std::sync::Arc;

use alloy_primitives::{Address, B256, U256};
use bytes::Bytes;
use hpm_accounting::{
    ClaimGraph, DeduplicatedNavSummary, DualValuationPolicy, LotLedger, UnwindValuationInput,
    build_historical_analytics_export, compute_dual_valuation, export_historical_csv,
    export_historical_json,
};
use hpm_bridge::{
    AcquireSubmissionClaimRequest, ApprovePostAsyncRequest, ArrivalCheckOutcome, ArrivalScanWindow,
    ArrivalVerificationRequest, ArrivalVerifier, BoundaryProofEnvelope, BoundarySubmissionClaim,
    CrossChainSagaStore, ObservedDestFill, ReservationCasOutcome, ReservationGrant, SagaRecord,
    SagaState,
    validate_arrival_request_against_saga as bridge_validate_arrival_request_against_saga,
};
use hpm_domain::{
    AssetId, AssetKind, BundleSimulationRef, Chain, CostBasisMethod, Diagnostic, DualValuation,
    ExecutionId, ExecutionTarget, HistoricalAnalyticsExport, Known, PlanId, RiskMandate,
    SimulationCertificate, SimulationReport,
};
use hpm_exec::{
    BroadcastAuthorization, BroadcastReceipt, BroadcastedTx, Broadcaster, ExecutionMode,
    ExecutionSigner, ReconciliationOutcome,
};
use hpm_execution_ir::LoweredBundle;
use hpm_flow::{
    FlowDagArena, FlowPlanOutput, FlowPlanner, FlowPlannerConfig, VerifiedBundleAttestation,
    recompute_plan_output_approval_eligibility,
};
use hpm_hcl::{CompileOptions, CompileOutcome, CompiledProgram, compile_str};
use hpm_indexer::{
    DeltaSyncEngine, DeltaSyncReport, IndexerStore, WalletDiscoveryReport, WalletDiscoveryRequest,
    WalletHistoryReport, WalletHistoryRequest, discover_wallet_positions,
    reconstruct_wallet_history,
};
use hpm_lowering::{
    LoweringPolicy, LoweringRequest, SealedBundle, attach_sealed_to_atomic_bundle, lower_bundle,
};
use hpm_pool_state::PoolSnapshot;
use hpm_registry::ContractRegistry;
use hpm_routing::{
    ConvexRouter, ExternalQuoteComparison, ExternalQuoteOptIn, ExternalQuoteSimulationEvidence,
    ExternalQuoteSubmission, RouteCandidate, RouteRequest, RoutingError, RoutingResult,
    VerifiedExternalQuoteReceipt, compare_local_vs_external_quote, compute_external_calldata_hash,
};
use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, SnapshotHeader};
use hpm_sim::{
    AssetBasePrice, BaseL1FeeConfig, ContractVerificationSpec, ErpcForkDb, ExpectedOutputCheck,
    HealthReading, PostConditionEnforcement, ProtocolHealthProbe, RegistryEnforcement,
    SimBackendDb, SimulationBlockMode, SimulationOutcomeEvidence, SimulationOutput,
    SimulationRequest, Simulator, TrackedAllowanceQuery, TrackedBalanceQuery,
    verify_report_matches_certificate,
};
use parking_lot::Mutex;
use url::Url;

use crate::config::RuntimeConfig;
use crate::error::RuntimeError;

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
    /// Complete local REVM 42 simulation report, call frames, access list, and receipts.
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
/// Runs actual local REVM 42 simulation over the external quote's concrete `(target, calldata)`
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
    /// Local REVM 42 state backend pinned at `external_submission.snapshot_block_hash`.
    pub backend: SimBackendDb,
    /// Local REVM 42 simulation context pinned at `external_submission.snapshot_block_hash`.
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
    /// Bound local REVM 42 verification receipt proving `(target, calldata_hash, snapshot_block_hash)`.
    pub receipt: VerifiedExternalQuoteReceipt,
    /// Full local REVM 42 simulation output for the external quote transaction.
    pub simulation: LowerAndSimulateOutput,
}

/// Explicit caller-supplied approval authorization passed to [`HpmRuntime::execute_approved`].
///
/// Forces the caller to pass both `execution_id` and `expected_approval_digest` explicitly out of
/// band (NEVER synthesized internally from `SimulationCertificate`).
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
/// [`HpmRuntime::execute_approved`] NEVER accepts detached caller-supplied boundary proofs: it
/// reads live `PostAsyncApproved` records directly from [`CrossChainSagaStore`] and checks the
/// bundle's actual destination spend debit derived from `bundle` + `simulation_report` (`B1`).
#[derive(Debug)]
pub struct ExecuteApprovedRequest<'a> {
    /// Concrete lowered bundle to verify byte-for-byte and broadcast.
    pub bundle: &'a LoweredBundle,
    /// Concrete REVM [`SimulationCertificate`] (`None` is rejected fail-closed!).
    pub certificate: Option<&'a SimulationCertificate>,
    /// Certified REVM [`SimulationReport`] corresponding to `certificate` (mandatory for Wave 1+
    /// bundles so `execute_approved` verifies actual destination asset spend debit against live
    /// `CrossChainSagaStore` approvals, `B1` / `R2-B2`).
    pub simulation_report: Option<&'a SimulationReport>,
    /// Sealed REVM [`SimulationOutcomeEvidence`] emitted by `Simulator::simulate_bundle`
    /// cryptographically binding `simulation_report`'s live `token_deltas` to `certificate`
    /// (mandatory for Wave 1+, `R2-B2`).
    pub simulation_outcome_evidence: Option<&'a SimulationOutcomeEvidence>,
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
    /// [`HpmRuntime::execute_approved`].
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
    /// Initialized tax-lot ledger configured with the active [`CostBasisMethod`].
    pub lot_ledger: LotLedger,
    /// Canonical `hpm-accounting` historical analytics export (TWR, MWR, max drawdown, rows).
    pub export: HistoricalAnalyticsExport,
    /// Deterministic RFC 4180 CSV export string.
    pub csv: String,
    /// Canonical pretty-printed JSON export string.
    pub json: String,
}

/// Zero-`dyn` end-to-end runtime orchestrator (`SPEC-02`, `SPEC-03`, `SPEC-07`, `SPEC-08`).
///
/// Ties together compilation, 5-pass DAG planning, convex CFMM routing, concrete lowering, local
/// REVM 42 simulation, dual-valuation / `ClaimGraph` accounting, `ExecutionId`-gated broadcasting,
/// cross-chain saga progression, and generalized arbitrary-wallet historical analytics.
pub struct HpmRuntime {
    config: RuntimeConfig,
    registry: Arc<ContractRegistry>,
    erpc: Option<Arc<ErpcClient>>,
    fork_erpc: Option<Arc<ErpcClient>>,
    indexer_store: Option<Arc<IndexerStore>>,
    saga_store: Option<Arc<CrossChainSagaStore>>,
    broadcaster: Option<Arc<Broadcaster>>,
    router: Mutex<ConvexRouter>,
}

impl fmt::Debug for HpmRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HpmRuntime")
            .field("config", &self.config)
            .field("has_erpc", &self.erpc.is_some())
            .field("has_fork_erpc", &self.fork_erpc.is_some())
            .field("has_indexer_store", &self.indexer_store.is_some())
            .field("has_saga_store", &self.saga_store.is_some())
            .field("has_broadcaster", &self.broadcaster.is_some())
            .finish_non_exhaustive()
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
            fork_erpc: None,
            indexer_store: None,
            saga_store: None,
            broadcaster: None,
            router: Mutex::new(ConvexRouter::new()),
        }
    }

    /// Attaches a strictly RPC-only [`ErpcClient`].
    #[must_use]
    pub fn with_erpc(mut self, erpc: Arc<ErpcClient>) -> Self {
        self.erpc = Some(erpc);
        self
    }

    /// Attaches an independent dedicated [`ErpcClient`] pool for `ErpcForkDb`'s OS-thread Tokio
    /// runtime so live REVM fork DBs reuse a single isolated HTTP client without cloning config.
    #[must_use]
    pub fn with_fork_erpc(mut self, fork_erpc: Arc<ErpcClient>) -> Self {
        self.fork_erpc = Some(fork_erpc);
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
    #[must_use]
    pub fn broadcaster(&self) -> Option<&Broadcaster> {
        self.broadcaster.as_deref()
    }

    /// Constructs a live EIP-1898 block-hash-pinned [`SimBackendDb::ErpcFork`] backed by this
    /// runtime's [`ErpcClient`] with ZERO caller nonce overrides (`FC-08` compliant).
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::MissingComponent`] if `erpc` is not attached, or
    /// [`RuntimeError::Sim`] if spawning the fork DB bridge fails.
    pub fn build_live_fork_db(&self, header: SnapshotHeader) -> Result<SimBackendDb, RuntimeError> {
        let dedicated_erpc = if let Some(ref fork_erpc) = self.fork_erpc {
            Arc::clone(fork_erpc)
        } else {
            let erpc = self
                .erpc
                .as_deref()
                .ok_or(RuntimeError::MissingComponent("erpc"))?;
            // Build a single-chain dedicated `ErpcClient` for `header.chain` so `ErpcForkDb`'s
            // OS-thread Tokio runtime owns an independent `reqwest` HTTP pool (`SPEC-03 §2.2`).
            let cfg = erpc.config();
            let raw_url =
                cfg.endpoints()
                    .get(&header.chain)
                    .ok_or(RuntimeError::InvalidRequest(Cow::Borrowed(
                        "no configured eRPC endpoint for requested fork header chain",
                    )))?;
            let parsed_url = Url::parse(raw_url.as_str()).map_err(|_| {
                RuntimeError::InvalidRequest(Cow::Borrowed(
                    "failed parsing configured eRPC endpoint URL for fork DB",
                ))
            })?;
            let mut single_endpoint = BTreeMap::new();
            single_endpoint.insert(header.chain, parsed_url);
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
            let single_cfg = ErpcConfig::from_endpoints(single_endpoint, policy, cfg.path_mode())?;
            Arc::new(ErpcClient::new(single_cfg)?)
        };
        let fork_db = ErpcForkDb::new(dedicated_erpc, header, BTreeMap::new())?;
        Ok(SimBackendDb::ErpcFork(fork_db))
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
            let snapshot = if let Some(snap) = req.pool_snapshot {
                snap
            } else {
                let store = self
                    .indexer_store
                    .as_deref()
                    .ok_or(RuntimeError::MissingComponent("indexer_store"))?;
                store
                    .active_snapshot(route_req.snapshot_block.chain)
                    .ok_or(RuntimeError::InvalidRequest(Cow::Borrowed(
                        "no active PoolSnapshot published in IndexerStore for route chain",
                    )))?
            };
            let mut router_guard = self.router.lock();
            Some(router_guard.route(snapshot.as_ref(), route_req)?)
        } else {
            None
        };

        Ok(PlanAndRouteOutput { plan, route })
    }

    /// Lowers a concrete [`LoweredBundle`] via `hpm-lowering` (enforcing mandatory terminal
    /// `HpmPostConditionGuard`), executes local REVM 42 via `hpm-sim`, computes `hpm-accounting`
    /// dual-valuation and optional `ClaimGraph` deduplicated NAV, and binds the result into
    /// [`hpm_flow::recompute_plan_output_approval_eligibility`] without EVER self-approving!
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Lowering`], [`RuntimeError::Sim`], or [`RuntimeError::Accounting`].
    pub fn lower_and_simulate(
        &self,
        req: LowerAndSimulateRequest<'_>,
    ) -> Result<LowerAndSimulateOutput, RuntimeError> {
        let policy = req.lowering_policy.unwrap_or(&self.config.lowering_policy);
        let sealed = lower_bundle(req.lowering_request, policy)?;

        let sim_ctx = req.sim_context;
        let base_currency = sim_ctx.base_currency.unwrap_or(self.config.base_currency);
        let mandate = sim_ctx.mandate;
        let postcondition_enforcement = sim_ctx
            .postcondition_enforcement
            .unwrap_or(self.config.postcondition_enforcement);
        let registry_enforcement = sim_ctx
            .registry_enforcement
            .unwrap_or(self.config.registry_enforcement);
        let max_call_frames = sim_ctx
            .max_call_frames
            .unwrap_or(self.config.max_call_frames);

        let sim_req = SimulationRequest {
            plan_id: sim_ctx.plan_id,
            header: sim_ctx.header,
            block_mode: sim_ctx.block_mode,
            beneficiary: sim_ctx.beneficiary,
            prevrandao: sim_ctx.prevrandao,
            base_l1_fee_config: sim_ctx.base_l1_fee_config,
            mandate,
            base_currency,
            expected_execution_id: Some(sealed.execution_id),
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
        };

        let simulation = Simulator::new(req.backend).simulate_bundle(&sealed.bundle, &sim_req)?;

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

    /// Simulates a single external swap quote `(target, calldata)` in local REVM 42 against the
    /// pinned `snapshot_block_hash`, verifies exact single-call attribution (rejecting multi-call
    /// bundles that could inflate output balances), authenticates `SimulationReport` deltas
    /// against `SimulationCertificate`, mints a sealed [`VerifiedExternalQuoteReceipt`], and
    /// compares apples-to-apples against `local_candidate` via [`compare_local_vs_external_quote`]
    /// (`M18` / `R2-M7` / `SPEC-06 §5.5`).
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Routing`], [`RuntimeError::Lowering`], [`RuntimeError::Sim`], or
    /// [`RuntimeError::InvalidRequest`] if external quotes are disabled (`E4021`), calldata or
    /// snapshot bindings diverge, the bundle contains extra non-quote calls, REVM simulation
    /// fails/reverts/omits the exact external call frame, or certificate/delta verification fails.
    #[expect(
        clippy::too_many_lines,
        reason = "sequentially enforces opt-in, single-call bundle constraints, snapshot pin, REVM certificate verification, call-frame attribution, and sealed Stage-5 comparison"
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

        // R2-M7: Enforce strictly ONE quoted swap call in the lowering request so no caller can
        // attach unrelated mint/transfer/airdrop calls that inflate `recipient` output deltas!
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

        let guard_address = req
            .external_lowering_request
            .post_condition_guard
            .as_ref()
            .map(|g| g.guard_address);
        let sender = req.external_lowering_request.sender;
        let executor = req.external_lowering_request.executor;
        let exec_target = req.external_lowering_request.target;

        let simulation = self.lower_and_simulate(LowerAndSimulateRequest {
            lowering_request: req.external_lowering_request,
            lowering_policy: req.lowering_policy,
            backend: req.backend,
            sim_context: req.sim_context,
            accounting: None,
            plan_output: None,
            expected_approval_digest: None,
            now_unix_secs: req.now_unix_secs,
        })?;

        if simulation.sealed.bundle.transactions.len() != 1 {
            return Err(RuntimeError::Routing(
                RoutingError::ExternalQuoteUnverified(
                    "external quote lowered bundle must be a single atomic transaction",
                ),
            ));
        }

        let report = &simulation.simulation.report;
        let cert = report.certificate.as_ref().ok_or(RuntimeError::Routing(
            RoutingError::ExternalQuoteUnverified(
                "external quote REVM simulation did not issue a valid SimulationCertificate",
            ),
        ))?;
        verify_report_matches_certificate(report, cert, &simulation.simulation.outcome_evidence)
            .map_err(|_| {
                RuntimeError::Routing(RoutingError::ExternalQuoteUnverified(
                    "external quote SimulationReport failed cryptographic certificate verification",
                ))
            })?;

        verify_single_quote_call_frame_attribution(
            &simulation.simulation.call_frames,
            exec_target,
            executor,
            req.external_submission.target,
            req.external_calldata,
            guard_address,
        )?;

        let total_native_fee_wei =
            U256::from_str_radix(&report.gas_breakdown.total_native_fee_wei, 10).map_err(|_| {
                RuntimeError::Routing(RoutingError::ExternalQuoteUnverified(
                    "invalid total_native_fee_wei emitted by REVM gas breakdown",
                ))
            })?;
        let call_attributed_input_debited = extract_quote_input_debit(
            report,
            sender,
            req.external_submission.token_in,
            total_native_fee_wei,
        )?;
        let call_attributed_output_credited = extract_quote_output_credit(
            report,
            sender,
            req.recipient,
            req.external_submission.token_out,
            total_native_fee_wei,
        )?;

        let receipt = VerifiedExternalQuoteReceipt::from_verified_simulation(
            ExternalQuoteSimulationEvidence {
                snapshot: req.pool_snapshot,
                report,
                expected_execution_id: simulation.sealed.execution_id.0,
                quoted_target: req.external_submission.target,
                quoted_calldata: req.external_calldata,
                sender,
                recipient: req.recipient,
                input_token: req.external_submission.token_in,
                output_token: req.external_submission.token_out,
                call_attributed_input_debited,
                call_attributed_output_credited,
            },
        )?;
        let comparison = compare_local_vs_external_quote(
            req.local_candidate,
            req.external_submission,
            Some(&receipt),
            req.opt_in,
        )?;

        Ok(ExternalQuoteCompareOutput {
            comparison,
            receipt,
            simulation,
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
            req.simulation_report,
            req.simulation_outcome_evidence,
            recomputed_exec_id,
            live_now,
        )?;

        let auth = BroadcastAuthorization {
            bundle: req.bundle,
            certificate: req.certificate,
            expected_approval_digest: req.grant.expected_approval_digest,
            now_unix_secs: live_now,
            saga_store: self.saga_store.as_deref(),
            boundary_claims: &boundary_claims,
            mode: req.grant.mode,
        };

        let result = match req.signing {
            ExecutionSigningInput::Signer(signer) => {
                broadcaster.broadcast_bundle(&auth, signer).await
            }
            ExecutionSigningInput::ExternallySignedRawTxs(raw_txs) => {
                broadcaster
                    .broadcast_externally_signed_bundle(&auth, raw_txs)
                    .await
            }
        };
        match result {
            Ok(receipt) => Ok(receipt),
            Err(err) => {
                // If pre-broadcast validation failed BEFORE journaling tx 0, release the newly
                // acquired submission claims so custody holds or re-approvals are not blocked.
                if !boundary_claims.is_empty()
                    && matches!(
                        broadcaster.journal().load_entry(recomputed_exec_id, 0),
                        Ok(None)
                    )
                    && let Some(saga_store) = self.saga_store.as_deref()
                {
                    for claim in &boundary_claims {
                        let _ =
                            saga_store.release_submission_claim(claim.saga_id(), claim.claim_id());
                    }
                }
                Err(RuntimeError::Exec(err))
            }
        }
    }

    /// Resumes an interrupted `ReservedPendingBroadcast` journal entry strictly enforcing the
    /// durably persisted `(bundle_expires_at_unix_secs, approval_expires_at_unix_secs)` deadlines
    /// and live `CrossChainSagaStore` submission claims (`R2-B1` / `M1` / `M3`).
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::MissingComponent`] or [`RuntimeError::Exec`] if the broadcaster is
    /// missing, the journal entry is absent/unresumable, any persisted deadline expired, or live
    /// saga authorization is no longer active.
    pub async fn resume_pending_execution(
        &self,
        execution_id: ExecutionId,
        tx_index: u32,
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
                now_unix_secs,
            )
            .await?)
    }

    fn resolve_live_submission_claims(
        &self,
        bundle: &LoweredBundle,
        certificate: Option<&SimulationCertificate>,
        simulation_report: Option<&SimulationReport>,
        simulation_outcome_evidence: Option<&SimulationOutcomeEvidence>,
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
        let report = simulation_report.ok_or(RuntimeError::ApprovalRejected {
            detail: Cow::Borrowed(
                "R2-B2/FC-07: Wave 1+ execution requires certified SimulationReport to verify actual bundle spend debit",
            ),
        })?;
        let evidence = simulation_outcome_evidence.ok_or(RuntimeError::ApprovalRejected {
            detail: Cow::Borrowed(
                "R2-B2/FC-07: Wave 1+ execution requires sealed SimulationOutcomeEvidence authenticating SimulationReport token_deltas",
            ),
        })?;
        if report.block_ref != bundle.block_ref {
            return Err(RuntimeError::ApprovalRejected {
                detail: Cow::Borrowed(
                    "R2-B2/FC-07: SimulationReport block_ref disagrees with Wave 1+ bundle",
                ),
            });
        }
        if cert.execution_id != exec_id.0 {
            return Err(RuntimeError::ApprovalRejected {
                detail: Cow::Borrowed(
                    "R2-B2/FC-07: SimulationCertificate execution_id disagrees with Wave 1+ bundle",
                ),
            });
        }
        verify_report_matches_certificate(report, cert, evidence).map_err(|_| {
            RuntimeError::ApprovalRejected {
                detail: Cow::Borrowed(
                    "R2-B2/FC-07: SimulationReport token_deltas failed cryptographic verification against SimulationCertificate",
                ),
            }
        })?;

        let active_sagas = saga_store.list_active_sagas()?;
        let mut claims: Vec<BoundarySubmissionClaim> =
            Vec::with_capacity(bundle.required_boundaries.len());
        let acquire_res: Result<(), RuntimeError> = (|| {
            for &boundary_id in &bundle.required_boundaries {
                let saga = find_unique_approved_saga(&active_sagas, boundary_id)?;
                let actual_spend = derive_actual_bundle_spend(
                    bundle,
                    report,
                    saga.expected_dst_asset,
                    saga.recipient,
                )?;
                let claim = saga_store.acquire_submission_claim(AcquireSubmissionClaimRequest {
                    boundary_id,
                    expected_exec_id: exec_id,
                    expected_dst_chain: bundle.chain,
                    certified_debit_amount: actual_spend,
                    simulation_outcome_digest: cert.simulation_outcome_digest,
                    now_unix_secs: live_now,
                })?;
                claims.push(claim);
            }
            Ok(())
        })();
        if let Err(err) = acquire_res {
            for acquired in &claims {
                let _ =
                    saga_store.release_submission_claim(acquired.saga_id(), acquired.claim_id());
            }
            return Err(err);
        }
        Ok(claims)
    }

    /// Reconciles a durable journal entry against live canonical chain state via
    /// [`Broadcaster::reconcile_journal_entry`].
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::MissingComponent`] or [`RuntimeError::Exec`].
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
    ///   [`SimulationCertificate`], and explicit caller [`PostAsyncReapproval`].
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

        let outcome = verifier
            .verify_arrival(&req.arrival_request, &req.scan_window)
            .await?;

        match outcome {
            ArrivalCheckOutcome::Pending => {
                self.handle_pending_arrival(saga_store, saga, req.now_unix_secs)
            }
            ArrivalCheckOutcome::ObservedUnfinalized {
                source_bridge_id,
                dst_asset,
                dst_emitter,
                dst_block_hash,
                dst_block_number,
                receipt_key,
                ..
            } => {
                let updated = if saga.state == SagaState::DestFillObserved
                    && saga.observed_dst_block_hash == Some(dst_block_hash)
                {
                    saga
                } else {
                    saga_store.record_dest_fill_observed(
                        req.saga_id,
                        ObservedDestFill {
                            receipt_key,
                            source_bridge_id,
                            dst_asset,
                            dst_emitter,
                            dst_block_hash,
                            dst_block_number,
                            now_unix_secs: req.now_unix_secs,
                        },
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
        let lot_ledger = LotLedger::new(req.history.base_currency, cost_basis_method);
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
        let lowered_and_simulated = self.lower_and_simulate(LowerAndSimulateRequest {
            lowering_request: resim.lowering_request,
            lowering_policy: resim.lowering_policy,
            backend: resim.backend,
            sim_context: resim.sim_context,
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

fn verify_single_quote_call_frame_attribution(
    frames: &[hpm_sim::CallFrame],
    exec_target: ExecutionTarget,
    executor: Address,
    quoted_target: Address,
    quoted_calldata: &[u8],
    guard_address: Option<Address>,
) -> Result<(), RuntimeError> {
    let mut depth0_count: usize = 0;
    let mut matched_quote_calls: usize = 0;

    match exec_target {
        ExecutionTarget::RawCalldata => {
            for frame in frames {
                if frame.depth == 0 {
                    depth0_count = depth0_count.saturating_add(1);
                    if frame.succeeded
                        && frame.committed
                        && frame.target == quoted_target
                        && frame.input.as_ref() == quoted_calldata
                    {
                        matched_quote_calls = matched_quote_calls.saturating_add(1);
                    } else {
                        return Err(RuntimeError::Routing(
                            RoutingError::ExternalQuoteUnverified(
                                "direct external quote top-level call frame diverged from submitted (target, calldata)",
                            ),
                        ));
                    }
                }
            }
            if depth0_count != 1 || matched_quote_calls != 1 {
                return Err(RuntimeError::Routing(
                    RoutingError::ExternalQuoteUnverified(
                        "direct external quote MUST commit exactly one top-level call matching (target, calldata)",
                    ),
                ));
            }
        }
        ExecutionTarget::Multicall3 | ExecutionTarget::Weiroll | ExecutionTarget::Makina { .. } => {
            let mut non_guard_depth1_count: usize = 0;
            for frame in frames {
                if frame.depth == 0 {
                    depth0_count = depth0_count.saturating_add(1);
                    if !frame.succeeded || !frame.committed || frame.target != executor {
                        return Err(RuntimeError::Routing(
                            RoutingError::ExternalQuoteUnverified(
                                "external quote wrapper top-level call did not succeed against executor",
                            ),
                        ));
                    }
                } else if frame.depth == 1 {
                    if guard_address == Some(frame.target) {
                        if !frame.succeeded || !frame.committed {
                            return Err(RuntimeError::Routing(
                                RoutingError::ExternalQuoteUnverified(
                                    "external quote HpmPostConditionGuard frame did not succeed",
                                ),
                            ));
                        }
                        continue;
                    }
                    non_guard_depth1_count = non_guard_depth1_count.saturating_add(1);
                    if frame.succeeded
                        && frame.committed
                        && frame.target == quoted_target
                        && frame.input.as_ref() == quoted_calldata
                    {
                        matched_quote_calls = matched_quote_calls.saturating_add(1);
                    } else {
                        return Err(RuntimeError::Routing(
                            RoutingError::ExternalQuoteUnverified(
                                "external quote wrapper executed an unrelated non-guard subcall (multi-call inflation rejected)",
                            ),
                        ));
                    }
                }
            }
            if depth0_count != 1 || non_guard_depth1_count != 1 || matched_quote_calls != 1 {
                return Err(RuntimeError::Routing(
                    RoutingError::ExternalQuoteUnverified(
                        "external quote wrapper MUST execute strictly one non-guard subcall matching (target, calldata)",
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn parse_signed_token_delta(raw: &str) -> Result<(bool, U256), RuntimeError> {
    if let Some(neg) = raw.strip_prefix('-') {
        let mag = U256::from_str_radix(neg, 10).map_err(|_| {
            RuntimeError::Routing(RoutingError::ExternalQuoteUnverified(
                "invalid negative token delta in REVM report",
            ))
        })?;
        Ok((true, mag))
    } else {
        let pos = raw.strip_prefix('+').unwrap_or(raw);
        let mag = U256::from_str_radix(pos, 10).map_err(|_| {
            RuntimeError::Routing(RoutingError::ExternalQuoteUnverified(
                "invalid positive token delta in REVM report",
            ))
        })?;
        Ok((false, mag))
    }
}

fn extract_quote_input_debit(
    report: &SimulationReport,
    sender: Address,
    input_token: AssetId,
    total_native_fee_wei: U256,
) -> Result<U256, RuntimeError> {
    let delta = report
        .token_deltas
        .iter()
        .find(|d| d.account == sender && d.asset == input_token)
        .ok_or(RuntimeError::Routing(
            RoutingError::ExternalQuoteUnverified(
                "REVM report missing sender input_token delta for external quote",
            ),
        ))?;
    let (is_neg, mag) = parse_signed_token_delta(delta.delta_raw_signed.as_str())?;
    if !is_neg {
        return Err(RuntimeError::Routing(
            RoutingError::ExternalQuoteUnverified(
                "external quote sender input_token delta was not a debit",
            ),
        ));
    }
    let debited = match input_token.kind {
        AssetKind::Native => mag
            .checked_sub(total_native_fee_wei)
            .ok_or(RuntimeError::Routing(
                RoutingError::ExternalQuoteUnverified(
                    "external quote sender native debit smaller than REVM tx fee",
                ),
            ))?,
        AssetKind::Erc20(_) => mag,
    };
    if debited.is_zero() {
        return Err(RuntimeError::Routing(
            RoutingError::ExternalQuoteUnverified(
                "external quote REVM simulation produced zero sender input_token debit",
            ),
        ));
    }
    Ok(debited)
}

fn extract_quote_output_credit(
    report: &SimulationReport,
    sender: Address,
    recipient: Address,
    output_token: AssetId,
    total_native_fee_wei: U256,
) -> Result<U256, RuntimeError> {
    let delta = report
        .token_deltas
        .iter()
        .find(|d| d.account == recipient && d.asset == output_token)
        .ok_or(RuntimeError::Routing(
            RoutingError::ExternalQuoteUnverified(
                "REVM report missing recipient output_token delta for external quote",
            ),
        ))?;
    let (is_neg, mag) = parse_signed_token_delta(delta.delta_raw_signed.as_str())?;
    let credited = match output_token.kind {
        AssetKind::Native if recipient == sender => {
            if is_neg {
                total_native_fee_wei
                    .checked_sub(mag)
                    .ok_or(RuntimeError::Routing(
                        RoutingError::ExternalQuoteUnverified(
                            "external quote produced net negative native output for sender",
                        ),
                    ))?
            } else {
                mag.checked_add(total_native_fee_wei)
                    .ok_or(RuntimeError::Routing(
                        RoutingError::ExternalQuoteUnverified(
                            "external quote native output credit overflowed U256",
                        ),
                    ))?
            }
        }
        AssetKind::Native | AssetKind::Erc20(_) => {
            if is_neg {
                return Err(RuntimeError::Routing(
                    RoutingError::ExternalQuoteUnverified(
                        "external quote REVM simulation produced negative recipient output_token delta",
                    ),
                ));
            }
            mag
        }
    };
    if credited.is_zero() {
        return Err(RuntimeError::Routing(
            RoutingError::ExternalQuoteUnverified(
                "external quote REVM simulation produced zero recipient output_token credit",
            ),
        ));
    }
    Ok(credited)
}

fn find_unique_approved_saga(
    active_sagas: &[SagaRecord],
    boundary_id: hpm_domain::BoundaryId,
) -> Result<&SagaRecord, RuntimeError> {
    let mut matched: Option<&SagaRecord> = None;
    for saga in active_sagas {
        if saga.boundary_id == boundary_id && saga.state == SagaState::PostAsyncApproved {
            if matched.is_some() {
                return Err(RuntimeError::ApprovalRejected {
                    detail: Cow::Borrowed(
                        "R2-B2/FC-07: multiple live PostAsyncApproved sagas found for required boundary",
                    ),
                });
            }
            matched = Some(saga);
        }
    }
    matched.ok_or(RuntimeError::ApprovalRejected {
        detail: Cow::Borrowed(
            "R2-B2/FC-07: no live PostAsyncApproved saga in CrossChainSagaStore for required boundary",
        ),
    })
}

fn derive_actual_bundle_spend(
    bundle: &LoweredBundle,
    report: &SimulationReport,
    dst_asset: AssetId,
    saga_recipient: Address,
) -> Result<U256, RuntimeError> {
    match dst_asset.kind {
        AssetKind::Native => {
            let mut tx_value_sum = U256::ZERO;
            for tx in &bundle.transactions {
                tx_value_sum =
                    tx_value_sum
                        .checked_add(tx.value)
                        .ok_or(RuntimeError::ApprovalRejected {
                            detail: Cow::Borrowed(
                                "B1: Wave 1+ native transaction value sum overflowed U256",
                            ),
                        })?;
            }
            let gas_fee_wei = U256::from_str_radix(&report.gas_breakdown.total_native_fee_wei, 10)
                .map_err(|_| RuntimeError::ApprovalRejected {
                    detail: Cow::Borrowed("B1: invalid total_fee_wei in SimulationReport"),
                })?;
            let sim_debit =
                negative_token_debit(report, bundle.sender, dst_asset)?.saturating_sub(gas_fee_wei);
            let actual = tx_value_sum.max(sim_debit);
            if actual.is_zero() {
                return Err(RuntimeError::ApprovalRejected {
                    detail: Cow::Borrowed(
                        "B1: Wave 1+ bundle has zero verified native destination spend debit",
                    ),
                });
            }
            Ok(actual)
        }
        AssetKind::Erc20(_) => {
            let sender_debit = negative_token_debit(report, bundle.sender, dst_asset)?;
            let recipient_debit = if saga_recipient == bundle.sender {
                U256::ZERO
            } else {
                negative_token_debit(report, saga_recipient, dst_asset)?
            };
            let actual = sender_debit.checked_add(recipient_debit).ok_or(
                RuntimeError::ApprovalRejected {
                    detail: Cow::Borrowed("B1: Wave 1+ ERC-20 spend debit sum overflowed U256"),
                },
            )?;
            if actual.is_zero() {
                return Err(RuntimeError::ApprovalRejected {
                    detail: Cow::Borrowed(
                        "B1: Wave 1+ bundle has zero verified ERC-20 destination spend debit in REVM SimulationReport",
                    ),
                });
            }
            Ok(actual)
        }
    }
}

fn negative_token_debit(
    report: &SimulationReport,
    account: Address,
    asset: AssetId,
) -> Result<U256, RuntimeError> {
    let Some(delta) = report
        .token_deltas
        .iter()
        .find(|d| d.account == account && d.asset == asset)
    else {
        return Ok(U256::ZERO);
    };
    let raw = delta.delta_raw_signed.as_str();
    let Some(neg) = raw.strip_prefix('-') else {
        return Ok(U256::ZERO);
    };
    U256::from_str_radix(neg, 10).map_err(|_| RuntimeError::ApprovalRejected {
        detail: Cow::Borrowed("B1: invalid negative token_delta in SimulationReport"),
    })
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
