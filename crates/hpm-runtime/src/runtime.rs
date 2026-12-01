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
use std::sync::Arc;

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
    ReservationGrant, SagaRecord, SagaState,
    validate_arrival_request_against_saga as bridge_validate_arrival_request_against_saga,
};
#[cfg(feature = "execution")]
use hpm_domain::SimulationCertificate;
use hpm_domain::{
    AssetId, AssetKind, BundleSimulationRef, Chain, CostBasisMethod, Diagnostic, DualValuation,
    ExecutionId, ExecutionTarget, HistoricalAnalyticsExport, Known, PlanId, PositionId,
    RiskMandate,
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
    CashflowDirection, DeltaSyncEngine, DeltaSyncReport, IndexerStore, WalletDiscoveryReport,
    WalletDiscoveryRequest, WalletHistoryReport, WalletHistoryRequest, discover_wallet_positions,
    reconstruct_wallet_history,
};
use hpm_lowering::{
    LoweringPolicy, LoweringRequest, SealedBundle, attach_sealed_to_atomic_bundle, lower_bundle,
};
use hpm_pool_state::PoolSnapshot;
use hpm_registry::ContractRegistry;
use hpm_routing::{
    ConvexRouter, ExternalQuoteComparison, ExternalQuoteOptIn, ExternalQuoteSubmission,
    RouteCandidate, RouteRequest, RoutingError, RoutingResult, compute_external_calldata_hash,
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

/// Zero-`dyn` end-to-end runtime orchestrator (`SPEC-02`, `SPEC-03`, `SPEC-07`, `SPEC-08`).
///
/// Ties together compilation, 5-pass DAG planning, convex CFMM routing, concrete lowering, local
/// REVM 43 simulation, dual-valuation / `ClaimGraph` accounting, `ExecutionId`-gated broadcasting,
/// cross-chain saga progression, and generalized arbitrary-wallet historical analytics.
pub struct HpmRuntime {
    config: RuntimeConfig,
    registry: Arc<ContractRegistry>,
    erpc: Option<Arc<ErpcClient>>,
    fork_erpc: Option<Arc<ErpcClient>>,
    indexer_store: Option<Arc<IndexerStore>>,
    saga_store: Option<Arc<CrossChainSagaStore>>,
    #[cfg(feature = "execution")]
    broadcaster: Option<Arc<Broadcaster>>,
    router: Mutex<ConvexRouter>,
}

impl fmt::Debug for HpmRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut dbg = f.debug_struct("HpmRuntime");
        dbg.field("config", &self.config)
            .field("has_erpc", &self.erpc.is_some())
            .field("has_fork_erpc", &self.fork_erpc.is_some())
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
            fork_erpc: None,
            indexer_store: None,
            saga_store: None,
            #[cfg(feature = "execution")]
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
        let policy = req.lowering_policy.unwrap_or(&self.config.lowering_policy);
        let sealed = lower_bundle(req.lowering_request, policy)?;
        let base_currency = req
            .sim_context
            .base_currency
            .unwrap_or(self.config.base_currency);
        let sim_req = self.build_simulation_request(req.sim_context, sealed.execution_id);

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
                    for claim in boundary_claims {
                        if !newly_persisted_claim_ids.contains(&claim.claim_id()) {
                            let _ = saga_store.release_submission_claim(claim);
                        }
                    }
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

        let active_sagas = saga_store.list_active_sagas()?;
        let mut claims: Vec<BoundarySubmissionClaim> =
            Vec::with_capacity(bundle.required_boundaries.len());
        let acquire_res: Result<(), RuntimeError> = (|| {
            for &boundary_id in &bundle.required_boundaries {
                let saga = find_unique_approved_saga(&active_sagas, boundary_id)?;
                let attestation = sim_output
                    .certify_wave_spend_for_recipient(
                        bundle,
                        saga.expected_dst_asset,
                        saga.recipient,
                    )
                    .map_err(|_| RuntimeError::ApprovalRejected {
                        detail: Cow::Borrowed(
                            "R3-B2/FC-07: SimulationOutput failed sealed CertifiedWaveSpendAttestation verification",
                        ),
                    })?;
                let claim =
                    saga_store.acquire_submission_claim(boundary_id, &attestation, live_now)?;
                claims.push(claim);
            }
            Ok(())
        })();
        if let Err(err) = acquire_res {
            for acquired in claims {
                let _ = saga_store.release_submission_claim(acquired);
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

        let outcome = verifier
            .verify_arrival(&req.arrival_request, &req.scan_window)
            .await?;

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

#[cfg(feature = "execution")]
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
                if let Ok(pos_id) = PositionId::new(format!("wallet_erc20_{:x}", bal.contract))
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
                format!("wallet_erc20_{:x}", cf.asset),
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
