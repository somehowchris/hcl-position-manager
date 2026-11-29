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
    ApprovePostAsyncRequest, ArrivalCheckOutcome, ArrivalScanWindow, ArrivalVerificationRequest,
    ArrivalVerifier, BoundaryProofEnvelope, CrossChainSagaStore, ReservationCasOutcome,
    ReservationGrant, SagaRecord, SagaState,
};
use hpm_domain::{
    AssetId, BundleSimulationRef, Chain, CostBasisMethod, Diagnostic, DualValuation, ExecutionId,
    ExecutionTarget, HistoricalAnalyticsExport, Known, PlanId, RiskMandate, SimulationCertificate,
};
use hpm_exec::{
    BoundaryReservationParams, BoundaryReservationProof, BroadcastAuthorization, BroadcastReceipt,
    Broadcaster, ExecutionMode, ExecutionSigner, ReconciliationOutcome,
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
use hpm_routing::{ConvexRouter, RouteRequest, RoutingResult};
use hpm_rpc::{ErpcClient, SnapshotHeader};
use hpm_sim::{
    AssetBasePrice, BaseL1FeeConfig, ContractVerificationSpec, ErpcForkDb, ExpectedOutputCheck,
    HealthReading, PostConditionEnforcement, ProtocolHealthProbe, RegistryEnforcement,
    SimBackendDb, SimulationBlockMode, SimulationOutput, SimulationRequest, Simulator,
    TrackedAllowanceQuery, TrackedBalanceQuery,
};
use parking_lot::Mutex;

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
    /// Optional governing [`RiskMandate`] override (defaults to `config.mandate`).
    pub mandate: Option<RiskMandate>,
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
    /// `hpm-accounting` dual valuation (from explicit [`AccountingEvaluationInput`] when supplied,
    /// otherwise the simulation's canonical [`DualValuation`]).
    pub dual_valuation: DualValuation,
    /// Optional deduplicated [`ClaimGraph`] NAV summary (`FC-09`).
    pub nav_summary: Option<DeduplicatedNavSummary>,
    /// Result of [`recompute_plan_output_approval_eligibility`] when `plan_output` was provided
    /// (`false` whenever no external `expected_approval_digest` was supplied!).
    pub approval_eligible: bool,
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
#[derive(Debug)]
pub struct ExecuteApprovedRequest<'a> {
    /// Concrete lowered bundle to verify byte-for-byte and broadcast.
    pub bundle: &'a LoweredBundle,
    /// Concrete REVM [`SimulationCertificate`] (`None` is rejected fail-closed!).
    pub certificate: Option<&'a SimulationCertificate>,
    /// Explicit caller-supplied approval grant (`expected_approval_digest` + `now_unix_secs`).
    pub grant: ApprovalGrant,
    /// Verified upstream cross-chain [`BoundaryProofEnvelope`]s (mandatory for Wave 1+!).
    pub boundary_envelopes: &'a [BoundaryProofEnvelope],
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
    reason = "closed cross-chain saga advancement ontology enforcing FC-07 post-async re-simulation"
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
        let erpc = self
            .erpc
            .as_deref()
            .ok_or(RuntimeError::MissingComponent("erpc"))?;
        // Build a dedicated `ErpcClient` so `ErpcForkDb`'s OS-thread Tokio runtime owns an
        // independent `reqwest` HTTP connection pool and can NEVER deadlock against a caller's
        // single-threaded Tokio reactor (`SPEC-03 §2.2`).
        let dedicated_erpc = Arc::new(ErpcClient::new(hpm_rpc::ErpcConfig::clone(erpc.config()))?);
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
        let mandate = sim_ctx
            .mandate
            .unwrap_or_else(|| RiskMandate::clone(&self.config.mandate));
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

        let (dual_valuation, nav_summary) = match req.accounting {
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
                (dv, nav)
            }
            None => (
                DualValuation::clone(&simulation.report.dual_valuation),
                None,
            ),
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
            dual_valuation,
            nav_summary,
            approval_eligible,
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
    /// (`FC-01`), and verified cross-chain [`BoundaryProofEnvelope`]s (for Wave 1+, `FC-07`), then
    /// broadcasts strictly through [`Broadcaster`] (`redb` Journal-Before-Broadcast, zero private
    /// key handling outside `hpm-exec`).
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::MissingComponent`], [`RuntimeError::ApprovalRejected`], or
    /// [`RuntimeError::Exec`] on any gate, tampering, expiry, custody, or RPC broadcast failure.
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

        let boundary_proofs = convert_boundary_envelopes(req.boundary_envelopes)?;
        let auth = BroadcastAuthorization {
            bundle: req.bundle,
            certificate: req.certificate,
            expected_approval_digest: req.grant.expected_approval_digest,
            now_unix_secs: req.grant.now_unix_secs,
            boundary_proofs: &boundary_proofs,
            mode: req.grant.mode,
        };

        let receipt = match req.signing {
            ExecutionSigningInput::Signer(signer) => {
                broadcaster.broadcast_bundle(&auth, signer).await?
            }
            ExecutionSigningInput::ExternallySignedRawTxs(raw_txs) => {
                broadcaster
                    .broadcast_externally_signed_bundle(&auth, raw_txs)
                    .await?
            }
        };
        Ok(receipt)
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

        validate_arrival_request_against_saga(&req.arrival_request, &saga)?;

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
                        receipt_key,
                        dst_block_hash,
                        dst_block_number,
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

    /// Commits post-async destination settlement in [`CrossChainSagaStore`] after Wave 1+ execution
    /// succeeds onchain.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::MissingComponent`] or [`RuntimeError::Bridge`].
    pub fn commit_post_async_settlement(
        &self,
        saga_id: B256,
        broadcast_exec_id: ExecutionId,
        broadcast_spend_amt: U256,
        dst_tx_hash: B256,
        now_unix_secs: u64,
    ) -> Result<SagaRecord, RuntimeError> {
        let saga_store = self
            .saga_store
            .as_deref()
            .ok_or(RuntimeError::MissingComponent("saga_store"))?;
        Ok(saga_store.commit_post_async_settled(
            saga_id,
            broadcast_exec_id,
            broadcast_spend_amt,
            dst_tx_hash,
            now_unix_secs,
        )?)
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

/// Converts authenticated `hpm-bridge` [`BoundaryProofEnvelope`]s into `hpm-exec`
/// [`BoundaryReservationProof`]s while verifying each BLAKE3 digest fail-closed.
///
/// # Errors
///
/// Returns [`RuntimeError::ApprovalRejected`] if any boundary envelope digest is zero or
/// tampered.
pub fn convert_boundary_envelopes(
    envelopes: &[BoundaryProofEnvelope],
) -> Result<Vec<BoundaryReservationProof>, RuntimeError> {
    let mut proofs = Vec::with_capacity(envelopes.len());
    for env in envelopes {
        let recomputed = env.compute_digest();
        if env.reservation_digest.is_zero() || recomputed != env.reservation_digest {
            return Err(RuntimeError::ApprovalRejected {
                detail: Cow::Borrowed(
                    "FC-07: BoundaryProofEnvelope failed BLAKE3 digest verification",
                ),
            });
        }
        let proof = BoundaryReservationProof::new_authenticated(BoundaryReservationParams {
            boundary_id: env.boundary_id,
            saga_id: env.saga_id,
            receipt_key: env.receipt_key,
            reserved_for_execution_id: env.reserved_for_execution_id,
            verified_delivered_amount: env.verified_delivered_amount,
            approved_spend_amount: env.approved_spend_amount,
            dst_block_hash: env.dst_block_hash,
            dst_block_number: env.dst_block_number,
        });
        if proof.reservation_digest != env.reservation_digest {
            return Err(RuntimeError::ApprovalRejected {
                detail: Cow::Borrowed(
                    "FC-07: hpm-exec BoundaryReservationProof digest diverged from bridge envelope",
                ),
            });
        }
        proofs.push(proof);
    }
    Ok(proofs)
}

fn validate_arrival_request_against_saga(
    arrival: &ArrivalVerificationRequest,
    saga: &SagaRecord,
) -> Result<(), RuntimeError> {
    if arrival.src_chain != saga.src_chain {
        return Err(RuntimeError::InvalidRequest(Cow::Borrowed(
            "arrival_request.src_chain does not match saga.src_chain",
        )));
    }
    if arrival.dst_chain != saga.dst_chain {
        return Err(RuntimeError::InvalidRequest(Cow::Borrowed(
            "arrival_request.dst_chain does not match saga.dst_chain",
        )));
    }
    if arrival.recipient != saga.recipient {
        return Err(RuntimeError::InvalidRequest(Cow::Borrowed(
            "arrival_request.recipient does not match saga.recipient",
        )));
    }
    if arrival.probe.protocol() != saga.protocol {
        return Err(RuntimeError::InvalidRequest(Cow::Borrowed(
            "arrival_request.probe protocol does not match saga.protocol",
        )));
    }
    if arrival.min_amount_out < saga.min_amount_out {
        return Err(RuntimeError::InvalidRequest(Cow::Borrowed(
            "arrival_request.min_amount_out is below saga.min_amount_out",
        )));
    }
    Ok(())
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
