//! 7-Step Local REVM Simulation Pipeline executing exact concrete [`LoweredBundle`] artifacts
//! without re-lowering (`SPEC-03 §3.1`, `FC-01`/`FC-02`/`FC-08`/`FC-10`).

use std::collections::{BTreeMap, BTreeSet};

use alloy_eips::eip2930::AccessList;
use alloy_evm::{EthEvmFactory, Evm, EvmFactory};
use alloy_primitives::{Address, B256, Bytes as AlloyBytes, Log, TxKind, U256, keccak256};
use alloy_sol_types::{SolCall, sol};
use base_common_evm::{BaseEvmFactory, BaseHaltReason};
use hpm_domain::{
    AnomalyAlert, ApprovalDeltaDto, AssetId, CanonicalWriter, Chain, DiagCode, DualValuation,
    ExecutionId, FrictionBreakdown, GasBreakdown, InefficiencyStatus, PlanId, RiskMandate,
    SCHEMA_VERSION, SimulationCertificate, SimulationReport, StateDiffSummary, TokenDeltaDto,
    ValuationCompleteness, ValuationOutcome,
};
use hpm_execution_ir::{LoweredBundle, LoweredPayload, Multicall3Call};
use hpm_kernel::{
    ApprovalCheckResult, BPS_DENOMINATOR, ReceiptGate, Rounding, checked_mul_div_u256,
    evaluate_approval_gate, inefficiency_gap_bps_u128,
};
use hpm_registry::{
    COMPOUND_UNITROLLER_IMPL_SLOT, ContractRegistry, EIP1967_BEACON_SLOT,
    EIP1967_IMPLEMENTATION_SLOT, FACET_ADDRESS_SELECTOR, IMPLEMENTATION_SELECTOR,
    LiveContractObservation, LiveVerificationReceipt, MutableProxyPolicy, ObservedDiamondFacet,
    ProxyVerificationMode, extract_eip7702_delegate, verify_live_contract,
};
use hpm_rpc::SnapshotHeader;
use revm::context::TxEnv;
use revm::context::result::{ExecutionResult, Output};
use revm::database::CacheDB;
use revm::state::EvmState;
use revm::{DatabaseCommit, DatabaseRef};
use revm_inspectors::access_list::AccessListInspector;

use crate::chain_rules::{
    BaseL1FeeConfig, ChainSimulator, EnvelopeFeeInput, SimulationBlockMode, build_base_transaction,
    encode_placeholder_eip1559_envelope,
};
use crate::db::SimBackendDb;
use crate::decode::{
    decode_log_event, decode_revert_data, extract_erc20_approvals, extract_erc20_transfers,
};
use crate::error::SimError;
use crate::guards::{
    BalanceReconciliationEntry, ExpectedOutputCheck, GuardEvalContext, HealthReading,
    evaluate_all_guards,
};
use crate::inspector::{CallFrame, HpmInspector, SafeModuleFailure, SelfDestructRecord};

sol! {
    function balanceOf(address account) external view returns (uint256);
    function allowance(address owner, address spender) external view returns (uint256);

    struct Call3 {
        address target;
        bool allowFailure;
        bytes callData;
    }

    struct Call3Value {
        address target;
        bool allowFailure;
        uint256 value;
        bytes callData;
    }

    struct Multicall3Result {
        bool success;
        bytes returnData;
    }

    function aggregate3(Call3[] calldata calls)
        external
        payable
        returns (Multicall3Result[] memory returnData);

    function aggregate3Value(Call3Value[] calldata calls)
        external
        payable
        returns (Multicall3Result[] memory returnData);

    function execute(bytes32[] calldata commands, bytes[] memory state)
        external
        payable
        returns (bytes[] memory);

    function executeAndReturnData11818653(
        bytes32[] calldata commands,
        bytes[] memory state,
        uint128 bitmap,
        bytes32[] calldata proof
    ) external payable returns (bool, bytes memory);
}

/// Pre-state contract/proxy verification descriptor executed in Step 1 (`FC-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractVerificationSpec {
    /// Target contract (or declared EIP-7702 EOA) address.
    pub address: Address,
    /// Expected runtime codehash at `address`.
    pub expected_codehash: B256,
    /// Proxy/EIP-7702 verification mode covering all 6 proxy kinds.
    pub mode: ProxyVerificationMode,
    /// Mutable proxy drift policy (`PinImplementationStrict` by default).
    pub proxy_policy: MutableProxyPolicy,
}

/// Tracked `(account, token)` pair observed before and after REVM execution via `balanceOf`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrackedBalanceQuery {
    /// Holder account address.
    pub account: Address,
    /// ERC-20 token contract address.
    pub token: Address,
}

/// Tracked `(owner, token, spender)` tuple observed before and after REVM execution via
/// `allowance`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrackedAllowanceQuery {
    /// Token owner address.
    pub owner: Address,
    /// ERC-20 token contract address.
    pub token: Address,
    /// Approved spender address.
    pub spender: Address,
}

/// Rational price converting 1 unit of an asset into `base_currency` (`price_num / price_den`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssetBasePrice {
    /// Numerator in smallest units of `base_currency`.
    pub num: U256,
    /// Strictly positive denominator in smallest units of the priced asset.
    pub den: U256,
}

impl AssetBasePrice {
    /// Identity 1:1 price (for `base_currency` itself).
    #[must_use]
    pub const fn one() -> Self {
        Self {
            num: U256::from_limbs([1, 0, 0, 0]),
            den: U256::from_limbs([1, 0, 0, 0]),
        }
    }

    /// Converts `amount` into smallest units of `base_currency` with explicit [`Rounding`].
    ///
    /// # Errors
    ///
    /// Returns [`SimError::Math`] on zero denominator or 256-bit overflow.
    pub fn convert(&self, amount: U256, rounding: Rounding) -> Result<U256, SimError> {
        let limbs = checked_mul_div_u256(
            *amount.as_limbs(),
            *self.num.as_limbs(),
            *self.den.as_limbs(),
            rounding,
        )?;
        Ok(U256::from_limbs(limbs))
    }
}

/// Complete configuration for running the 7-step local REVM simulation pipeline on a
/// [`LoweredBundle`].
#[derive(Clone, Debug)]
pub struct SimulationRequest<'a> {
    /// Owning execution plan identifier.
    pub plan_id: PlanId,
    /// Pinned block header matching `bundle.block_ref`.
    pub header: SnapshotHeader,
    /// Hypothetical child block vs. historical pre-tx replay mode.
    pub block_mode: SimulationBlockMode,
    /// Block beneficiary / coinbase address.
    pub beneficiary: Address,
    /// Base L1 data fee & operator fee source (ignored on Ethereum Mainnet).
    pub base_l1_fee_config: BaseL1FeeConfig,
    /// Governing operator [`RiskMandate`].
    pub mandate: RiskMandate,
    /// Accounting denominator currency for gas fees and net-drain valuation.
    pub base_currency: AssetId,
    /// Optional approved [`ExecutionId`] to assert byte-identity (`FC-01`).
    pub expected_execution_id: Option<ExecutionId>,
    /// Optional exact sealed top-level transaction calldata envelope from `hpm-lowering`
    /// (`Caliber.json`, Safe module, Multicall3, or Weiroll). Executed verbatim and committed into
    /// `approval_digest` (`FC-01`). Required for `MakinaCoreV2` and `MakinaX` payloads.
    pub encoded_envelope: Option<bytes::Bytes>,
    /// Optional verified contract registry for rich ABI revert & event decoding.
    pub registry: Option<&'a ContractRegistry>,
    /// Pre-state contract/proxy verification specs (`FC-02`, `E3031`..`E3034`).
    pub contract_checks: Vec<ContractVerificationSpec>,
    /// Tracked `(account, token)` ERC-20 pairs observed pre/post via `balanceOf`.
    pub tracked_balances: Vec<TrackedBalanceQuery>,
    /// Tracked `(owner, token, spender)` ERC-20 tuples observed pre/post via `allowance`.
    pub tracked_allowances: Vec<TrackedAllowanceQuery>,
    /// Spenders allowed to retain non-zero bounded allowances.
    pub allowed_spenders: BTreeSet<Address>,
    /// Recipients allowed to receive positive token/ETH transfers.
    pub allowed_recipients: BTreeSet<Address>,
    /// Asset -> `base_currency` conversion prices for net base-value drain & gas valuation.
    pub asset_prices: BTreeMap<AssetId, AssetBasePrice>,
    /// Optional override for post-simulation realizable unwind value (for exit-trap detection).
    pub realizable_unwind_override_base: Option<u128>,
    /// Optional post-simulation lending health readings.
    pub health_readings: Vec<HealthReading>,
    /// Optional expected output checks (slippage / post-condition deltas).
    pub expected_outputs: Vec<ExpectedOutputCheck>,
    /// Maximum call frames permitted before tripping [`SimError::ResourceBudgetExceeded`].
    pub max_call_frames: usize,
}

/// Rich simulation output combining the canonical [`SimulationReport`] DTO with local inspection
/// artifacts (call frames, EIP-2930 access list, and live contract verification receipts).
#[derive(Clone, Debug)]
pub struct SimulationOutput {
    /// Canonical JSON-serializable [`SimulationReport`] DTO (`SPEC-03 §3.3`).
    pub report: SimulationReport,
    /// Captured internal call frames across all transactions in the bundle.
    pub call_frames: Vec<CallFrame>,
    /// EIP-2930 access list recorded by `revm_inspectors::access_list::AccessListInspector`.
    pub access_list: AccessList,
    /// Pre-state contract & proxy verification receipts (`FC-02`).
    pub verification_receipts: Vec<LiveVerificationReceipt>,
}

/// Concrete transaction call derived directly from a [`LoweredPayload`] without re-lowering.
struct ConcreteCall {
    to: Address,
    value: U256,
    data: AlloyBytes,
}

/// Aggregated execution telemetry across 1..=N transactions in a [`LoweredBundle`].
struct ExecutedBundle {
    top_level_success: bool,
    reverted_target: Address,
    revert_bytes: AlloyBytes,
    total_gas_used: u64,
    total_l1_data_fee: U256,
    total_operator_fee: U256,
    committed_logs: Vec<Log>,
    call_frames: Vec<CallFrame>,
    safe_module_failures: Vec<SafeModuleFailure>,
    selfdestructs: Vec<SelfDestructRecord>,
    touched_accounts: BTreeSet<Address>,
    storage_writes: u32,
    access_list: AccessList,
}

/// 100% local REVM simulation engine executing concrete [`LoweredBundle`] bytes over a static-
/// dispatch [`SimBackendDb`].
#[derive(Clone, Debug)]
pub struct Simulator {
    backend: SimBackendDb,
}

impl Simulator {
    /// Creates a new [`Simulator`] backed by `backend` (`OfflineWitness` or `ErpcFork`).
    #[must_use]
    pub const fn new(backend: SimBackendDb) -> Self {
        Self { backend }
    }

    /// Borrows the underlying [`SimBackendDb`].
    #[must_use]
    pub const fn backend(&self) -> &SimBackendDb {
        &self.backend
    }

    /// Runs the full 7-step local REVM simulation pipeline against `bundle` and `req`.
    ///
    /// Executes the exact lowered bytes inside an isolated per-candidate [`CacheDB`] write overlay
    /// without mutating the base witness/fork snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`SimError`] on `ExecutionId` mismatch (`FC-01`), block/reorg mismatch, unsupported
    /// chain or hardfork (`FC-08`), pre-state contract/proxy verification failure (`FC-02`,
    /// `E3031`..`E3034`), missing witness / RPC unavailability, or resource budget exhaustion.
    pub fn simulate_bundle(
        &self,
        bundle: &LoweredBundle,
        req: &SimulationRequest<'_>,
    ) -> Result<SimulationOutput, SimError> {
        // Step 1: Context pinning, ExecutionId check (FC-01), Chain rules (FC-08), & Codehash/Proxy verification (FC-02).
        validate_bundle_context(bundle, req)?;
        let chain_sim = ChainSimulator::for_header(
            req.header,
            req.block_mode,
            req.beneficiary,
            req.base_l1_fee_config.clone(),
        )?;

        let mut overlay = self.backend.into_candidate_overlay();
        let verification_receipts = verify_pre_state_contracts(&chain_sim, &overlay, bundle, req)?;

        // Step 2: Pre-state observation (native ETH, ERC-20 balanceOf & allowance via REVM eth_call).
        let tracked_accounts = collect_tracked_accounts(bundle, req);
        let pre = observe_state_snapshot(&chain_sim, &overlay, &tracked_accounts, req)?;
        let pre_overlay = overlay.clone();

        // Step 3: Execute exact concrete lowered bytes with (HpmInspector, AccessListInspector).
        let concrete_calls =
            materialize_exact_lowered_calls(bundle, req.encoded_envelope.as_ref())?;
        let executed = execute_calls_on_overlay(
            &chain_sim,
            &mut overlay,
            bundle,
            &concrete_calls,
            req.max_call_frames,
        )?;

        // Step 4-7: Post-state diffing, revert/event decoding, scam/drain guards, & cryptographic certificate.
        let post = observe_state_snapshot(&chain_sim, &overlay, &tracked_accounts, req)?;
        assemble_simulation_output(
            AssembleContext {
                bundle,
                req,
                chain_sim: &chain_sim,
                pre_overlay: &pre_overlay,
                post_overlay: &overlay,
                concrete_calls: &concrete_calls,
                observed: &ObservedStates { pre, post },
            },
            executed,
            verification_receipts,
        )
    }
}

#[derive(Clone, Copy)]
struct AssembleContext<'a> {
    bundle: &'a LoweredBundle,
    req: &'a SimulationRequest<'a>,
    chain_sim: &'a ChainSimulator,
    pre_overlay: &'a CacheDB<SimBackendDb>,
    post_overlay: &'a CacheDB<SimBackendDb>,
    concrete_calls: &'a [ConcreteCall],
    observed: &'a ObservedStates,
}

struct ObservedState {
    eth: BTreeMap<Address, U256>,
    erc20: BTreeMap<TrackedBalanceQuery, U256>,
    allowances: BTreeMap<TrackedAllowanceQuery, U256>,
}

struct ObservedStates {
    pre: ObservedState,
    post: ObservedState,
}

fn observe_state_snapshot(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    tracked_accounts: &BTreeSet<Address>,
    req: &SimulationRequest<'_>,
) -> Result<ObservedState, SimError> {
    Ok(ObservedState {
        eth: observe_eth_balances(overlay, tracked_accounts)?,
        erc20: observe_erc20_balances(chain_sim, overlay, &req.tracked_balances)?,
        allowances: observe_erc20_allowances(chain_sim, overlay, &req.tracked_allowances)?,
    })
}

fn build_revert_reason(
    effective_outcome: EffectiveOutcome,
    bundle: &LoweredBundle,
    executed: &ExecutedBundle,
    safe_failures: &[SafeModuleFailure],
    registry: Option<&ContractRegistry>,
) -> Option<hpm_domain::DecodedRevert> {
    if effective_outcome == EffectiveOutcome::Succeeded {
        return None;
    }
    if !executed.top_level_success {
        return Some(decode_revert_data(
            executed.reverted_target,
            &executed.revert_bytes,
            registry,
            bundle.chain.chain_id(),
            None,
        ));
    }
    let first_safe = safe_failures
        .first()
        .map_or(bundle.target_address, |f| f.safe_address);
    Some(hpm_domain::DecodedRevert {
        target: first_safe,
        selector: None,
        reason: "Gnosis Safe ExecutionFromModuleFailure emitted despite top-level success"
            .to_owned(),
        raw_data_hex: "0x".to_owned(),
        source_span: None,
    })
}

fn merge_verified_codehashes(
    bundle: &LoweredBundle,
    verification_receipts: &[LiveVerificationReceipt],
) -> BTreeMap<Address, B256> {
    let mut verified = bundle.verified_codehashes.clone();
    for (&addr, &hash) in &bundle.verified_impl_codehashes {
        verified.insert(addr, hash);
    }
    for receipt in verification_receipts {
        verified.insert(receipt.address, receipt.verified_codehash);
        if let (Some(impl_addr), Some(impl_hash)) = (
            receipt.verified_implementation,
            receipt.verified_impl_codehash,
        ) {
            verified.insert(impl_addr, impl_hash);
        }
    }
    verified
}

struct EvaluatedEconomics {
    dual_valuation: DualValuation,
    risk_alerts: Vec<AnomalyAlert>,
    effective_outcome: EffectiveOutcome,
}

struct EconomicsInput<'a> {
    bundle: &'a LoweredBundle,
    req: &'a SimulationRequest<'a>,
    observed: &'a ObservedStates,
    executed: &'a ExecutedBundle,
    safe_failures: &'a [SafeModuleFailure],
    gas_breakdown: &'a GasBreakdown,
    approval_deltas: &'a [ApprovalDeltaDto],
    verification_receipts: &'a [LiveVerificationReceipt],
}

fn evaluate_economics_and_guards(
    input: &EconomicsInput<'_>,
) -> Result<EvaluatedEconomics, SimError> {
    let effective_outcome = if input.executed.top_level_success && input.safe_failures.is_empty() {
        EffectiveOutcome::Succeeded
    } else {
        EffectiveOutcome::Failed
    };
    let erc20_transfers = extract_erc20_transfers(&input.executed.committed_logs);
    let reconciliations = build_reconciliations(
        input.bundle.chain,
        &input.observed.pre.erc20,
        &input.observed.post.erc20,
        &erc20_transfers,
    );
    let pre_base_u128 = compute_portfolio_base_u128(
        input.bundle.chain,
        input.bundle.sender,
        &input.observed.pre.eth,
        &input.observed.pre.erc20,
        &input.req.asset_prices,
    )?;
    let post_base_u128 = compute_portfolio_base_u128(
        input.bundle.chain,
        input.bundle.sender,
        &input.observed.post.eth,
        &input.observed.post.erc20,
        &input.req.asset_prices,
    )?;
    let dual_valuation = build_sim_dual_valuation(
        input.req.base_currency,
        post_base_u128,
        input.req.realizable_unwind_override_base,
        input.gas_breakdown,
        effective_outcome,
        input.req.mandate.max_drain_bps.raw(),
    )?;
    let effective_verified_codehashes =
        merge_verified_codehashes(input.bundle, input.verification_receipts);
    let guard_ctx = GuardEvalContext {
        mandate: &input.req.mandate,
        pre_base_value: pre_base_u128,
        post_base_value: post_base_u128,
        dual_valuation: &dual_valuation,
        approval_deltas: input.approval_deltas,
        allowed_spenders: &input.req.allowed_spenders,
        allowed_recipients: &input.req.allowed_recipients,
        verified_codehashes: &effective_verified_codehashes,
        call_frames: &input.executed.call_frames,
        safe_module_failures: input.safe_failures,
        selfdestructs: &input.executed.selfdestructs,
        erc20_transfers: &erc20_transfers,
        reconciliations: &reconciliations,
        health_readings: &input.req.health_readings,
        expected_outputs: &input.req.expected_outputs,
        chain: input.bundle.chain,
        sender: input.bundle.sender,
        executor: input.bundle.executor,
    };
    let risk_alerts = evaluate_all_guards(&guard_ctx)?;
    Ok(EvaluatedEconomics {
        dual_valuation,
        risk_alerts,
        effective_outcome,
    })
}

fn assemble_simulation_output(
    ctx: AssembleContext<'_>,
    executed: ExecutedBundle,
    verification_receipts: Vec<LiveVerificationReceipt>,
) -> Result<SimulationOutput, SimError> {
    let mut safe_failures = HpmInspector::detect_safe_failures_in_logs(&executed.committed_logs);
    if safe_failures.is_empty() && !executed.safe_module_failures.is_empty() {
        safe_failures.clone_from(&executed.safe_module_failures);
    }

    let token_deltas = build_token_deltas(
        ctx.bundle.chain,
        &ctx.observed.pre.eth,
        &ctx.observed.post.eth,
        &ctx.observed.pre.erc20,
        &ctx.observed.post.erc20,
    );
    let erc20_approvals = extract_erc20_approvals(&executed.committed_logs);
    let approval_deltas = reconcile_approval_deltas(
        ctx.bundle.chain,
        ctx.chain_sim,
        ctx.pre_overlay,
        ctx.post_overlay,
        ctx.observed,
        &erc20_approvals,
    );
    let gas_breakdown = build_gas_breakdown(ctx.chain_sim, ctx.bundle, &executed, ctx.req)?;
    let econ = evaluate_economics_and_guards(&EconomicsInput {
        bundle: ctx.bundle,
        req: ctx.req,
        observed: ctx.observed,
        executed: &executed,
        safe_failures: &safe_failures,
        gas_breakdown: &gas_breakdown,
        approval_deltas: &approval_deltas,
        verification_receipts: &verification_receipts,
    })?;
    let effective_outcome = econ.effective_outcome;
    let effective_success = effective_outcome == EffectiveOutcome::Succeeded;

    let revert_reason = build_revert_reason(
        effective_outcome,
        ctx.bundle,
        &executed,
        &safe_failures,
        ctx.req.registry,
    );
    let decoded_events = executed
        .committed_logs
        .iter()
        .map(|log| decode_log_event(log, ctx.req.registry, ctx.bundle.chain.chain_id()))
        .collect();
    let state_diff_summary = StateDiffSummary {
        touched_accounts: u32::try_from(executed.touched_accounts.len()).unwrap_or(u32::MAX),
        storage_writes: executed.storage_writes,
        emitted_logs: u32::try_from(executed.committed_logs.len()).unwrap_or(u32::MAX),
    };

    let execution_id = ctx.bundle.compute_execution_id();
    let approval_digest = compute_approval_digest(&ApprovalDigestInput {
        execution_id,
        bundle: ctx.bundle,
        concrete_calls: ctx.concrete_calls,
        verification_receipts: &verification_receipts,
        outcome: effective_outcome,
        tx_gas_used: gas_breakdown.tx_gas_used,
        token_deltas: &token_deltas,
        approval_deltas: &approval_deltas,
        alerts: &econ.risk_alerts,
    });
    let has_blocking_alert = econ.risk_alerts.iter().any(|a| a.blocks_approval);
    let certificate = (effective_success && !has_blocking_alert).then_some(SimulationCertificate {
        execution_id: execution_id.0,
        approval_digest,
        block_ref: ctx.bundle.block_ref,
        mandate_hash: ctx.bundle.mandate_hash,
        expires_at_unix_secs: ctx.bundle.expires_at_unix_secs,
    });

    let report = SimulationReport {
        schema_version: SCHEMA_VERSION.to_owned(),
        plan_id: ctx.req.plan_id,
        bundle_id: ctx.bundle.bundle_id,
        block_ref: ctx.bundle.block_ref,
        success: effective_success,
        revert_reason,
        token_deltas,
        approval_deltas,
        dual_valuation: econ.dual_valuation,
        gas_breakdown,
        decoded_events,
        state_diff_summary,
        risk_alerts: econ.risk_alerts,
        approval_digest,
        certificate,
    };

    Ok(SimulationOutput {
        report,
        call_frames: executed.call_frames,
        access_list: executed.access_list,
        verification_receipts,
    })
}

/// Cryptographically verifies a [`SimulationCertificate`] against a candidate [`LoweredBundle`],
/// wall-clock time, and [`ReceiptGate`] using `hpm-kernel::evaluate_approval_gate` (`FC-01`/`FC-07`).
#[must_use]
pub fn verify_certificate_against_bundle(
    cert: &SimulationCertificate,
    candidate_bundle: &LoweredBundle,
    now_unix_secs: u64,
    receipt_gate: ReceiptGate,
) -> ApprovalCheckResult {
    // Reject zero approval_digest or certificate metadata tampering (spoofed expiry, block_ref,
    // or mandate_hash) even if `cert.execution_id` itself was copied verbatim.
    if cert.approval_digest == B256::ZERO
        || cert.block_ref != candidate_bundle.block_ref
        || cert.mandate_hash != candidate_bundle.mandate_hash
        || cert.expires_at_unix_secs != candidate_bundle.expires_at_unix_secs
    {
        return ApprovalCheckResult::DigestMismatch;
    }
    let candidate_exec_id = candidate_bundle.compute_execution_id();
    evaluate_approval_gate(
        candidate_exec_id.0.0,
        cert.execution_id.0,
        now_unix_secs,
        cert.expires_at_unix_secs,
        receipt_gate,
    )
}

fn validate_bundle_context(
    bundle: &LoweredBundle,
    req: &SimulationRequest<'_>,
) -> Result<(), SimError> {
    if bundle.chain != req.header.chain {
        return Err(SimError::ContextMismatch(format!(
            "bundle chain {} != header chain {}",
            bundle.chain, req.header.chain
        )));
    }
    if bundle.block_ref.hash != req.header.block_hash {
        return Err(SimError::ReorgDetected {
            expected: bundle.block_ref.hash,
            observed: req.header.block_hash,
        });
    }
    let expected_mandate_hash = req.mandate.canonical_hash();
    if bundle.mandate_hash != expected_mandate_hash {
        return Err(SimError::ContextMismatch(format!(
            "bundle mandate_hash {} != request mandate hash {expected_mandate_hash}",
            bundle.mandate_hash
        )));
    }
    if let Some(expected_exec_id) = req.expected_execution_id {
        bundle.verify_byte_identity(expected_exec_id)?;
    }
    Ok(())
}

fn verify_pre_state_contracts(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    bundle: &LoweredBundle,
    req: &SimulationRequest<'_>,
) -> Result<Vec<LiveVerificationReceipt>, SimError> {
    // Guard against unexpected EIP-7702 delegation on sender, executor, target, and allowed
    // recipients (`E3034`), reading bytecode via `read_account_bytecode` (including `code_by_hash`
    // lookups) and propagating DB/missing-witness errors cleanly (fail closed).
    let declared_7702: BTreeSet<Address> = req
        .contract_checks
        .iter()
        .filter(|c| matches!(c.mode, ProxyVerificationMode::Eip7702DelegatedEoa { .. }))
        .map(|c| c.address)
        .collect();
    let mut eip7702_watch = BTreeSet::new();
    eip7702_watch.insert(bundle.sender);
    eip7702_watch.insert(bundle.executor);
    eip7702_watch.insert(bundle.target_address);
    for &recip in &req.allowed_recipients {
        eip7702_watch.insert(recip);
    }
    for addr in eip7702_watch {
        if declared_7702.contains(&addr) {
            continue;
        }
        let raw = read_account_bytecode(overlay, addr)?;
        if let Some(delegate) = extract_eip7702_delegate(&raw) {
            return Err(SimError::VerificationFailed {
                code: DiagCode::E3034,
                address: addr,
                detail: format!("unexpected EIP-7702 delegation to {delegate} on account {addr}"),
            });
        }
    }

    let mut receipts = Vec::new();
    let mut explicitly_checked = BTreeSet::new();

    for spec in &req.contract_checks {
        explicitly_checked.insert(spec.address);
        let receipt = run_single_contract_verification(chain_sim, overlay, spec, req)?;
        receipts.push(receipt);
    }

    // Also verify all direct and implementation codehash pins recorded in `bundle`.
    for (&addr, &expected_hash) in bundle
        .verified_codehashes
        .iter()
        .chain(bundle.verified_impl_codehashes.iter())
    {
        if !explicitly_checked.insert(addr) {
            continue;
        }
        let spec = ContractVerificationSpec {
            address: addr,
            expected_codehash: expected_hash,
            mode: ProxyVerificationMode::None,
            proxy_policy: MutableProxyPolicy::PinImplementationStrict,
        };
        let receipt = run_single_contract_verification(chain_sim, overlay, &spec, req)?;
        receipts.push(receipt);
    }

    Ok(receipts)
}

struct ProxyProbeResult {
    observed_impl: Option<Address>,
    impl_bytes: Option<Vec<u8>>,
    unitroller_slot2: Option<Address>,
    diamond_facets: Vec<ObservedDiamondFacet>,
}

fn probe_proxy_state(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    spec: &ContractVerificationSpec,
    runtime_bytes: &[u8],
) -> Result<ProxyProbeResult, SimError> {
    let mut res = ProxyProbeResult {
        observed_impl: None,
        impl_bytes: None,
        unitroller_slot2: None,
        diamond_facets: Vec::new(),
    };
    match &spec.mode {
        ProxyVerificationMode::None => {}
        ProxyVerificationMode::Eip1967 { .. } => {
            let slot_u256 = U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0);
            let slot_val = overlay.storage_ref(spec.address, slot_u256)?;
            let impl_addr = Address::from_word(B256::from(slot_val.to_be_bytes::<32>()));
            res.observed_impl = Some(impl_addr);
            if !impl_addr.is_zero() {
                res.impl_bytes = Some(read_account_bytecode(overlay, impl_addr)?);
            }
        }
        ProxyVerificationMode::Eip1967Beacon { .. } => {
            let beacon_slot = U256::from_be_bytes(EIP1967_BEACON_SLOT.0);
            let beacon_val = overlay.storage_ref(spec.address, beacon_slot)?;
            let beacon_addr = Address::from_word(B256::from(beacon_val.to_be_bytes::<32>()));
            if !beacon_addr.is_zero() {
                let impl_addr =
                    static_view_address(chain_sim, overlay, beacon_addr, &IMPLEMENTATION_SELECTOR)?;
                res.observed_impl = Some(impl_addr);
                if !impl_addr.is_zero() {
                    res.impl_bytes = Some(read_account_bytecode(overlay, impl_addr)?);
                }
            }
        }
        ProxyVerificationMode::Eip1167Clone { .. } => {
            if let Some(target) = hpm_registry::extract_eip1167_clone_target(runtime_bytes) {
                res.observed_impl = Some(target);
                res.impl_bytes = Some(read_account_bytecode(overlay, target)?);
            }
        }
        ProxyVerificationMode::CompoundMTokenDelegator { .. } => {
            let impl_addr =
                static_view_address(chain_sim, overlay, spec.address, &IMPLEMENTATION_SELECTOR)?;
            res.observed_impl = Some(impl_addr);
            if !impl_addr.is_zero() {
                res.impl_bytes = Some(read_account_bytecode(overlay, impl_addr)?);
            }
        }
        ProxyVerificationMode::CompoundUnitroller { .. } => {
            let slot2 = U256::from_be_bytes(COMPOUND_UNITROLLER_IMPL_SLOT.0);
            let slot2_val = overlay.storage_ref(spec.address, slot2)?;
            let slot2_addr = Address::from_word(B256::from(slot2_val.to_be_bytes::<32>()));
            res.unitroller_slot2 = Some(slot2_addr);
            let call_addr = static_view_address(
                chain_sim,
                overlay,
                spec.address,
                &hpm_registry::COMPTROLLER_IMPL_SELECTOR,
            )?;
            res.observed_impl = Some(call_addr);
            if !call_addr.is_zero() {
                res.impl_bytes = Some(read_account_bytecode(overlay, call_addr)?);
            }
        }
        ProxyVerificationMode::Eip2535Diamond { selector_facets } => {
            for pin in selector_facets {
                let mut calldata = Vec::with_capacity(36);
                calldata.extend_from_slice(&FACET_ADDRESS_SELECTOR);
                calldata.extend_from_slice(&pin.selector);
                calldata.extend_from_slice(&[0u8; 28]);
                let facet_addr = static_view_address(chain_sim, overlay, spec.address, &calldata)?;
                let facet_code = read_account_bytecode(overlay, facet_addr)?;
                res.diamond_facets.push(ObservedDiamondFacet {
                    selector: pin.selector,
                    facet_address: facet_addr,
                    facet_runtime_bytecode: facet_code,
                });
            }
        }
        ProxyVerificationMode::Eip7702DelegatedEoa { .. } => {
            if let Some(delegate) = extract_eip7702_delegate(runtime_bytes) {
                res.observed_impl = Some(delegate);
                res.impl_bytes = Some(read_account_bytecode(overlay, delegate)?);
            }
        }
    }
    Ok(res)
}

fn run_single_contract_verification(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    spec: &ContractVerificationSpec,
    req: &SimulationRequest<'_>,
) -> Result<LiveVerificationReceipt, SimError> {
    let runtime_bytes = read_account_bytecode(overlay, spec.address)?;
    let probe = probe_proxy_state(chain_sim, overlay, spec, &runtime_bytes)?;

    let obs = LiveContractObservation {
        address: spec.address,
        expected_codehash: spec.expected_codehash,
        runtime_bytecode: &runtime_bytes,
        observed_implementation: probe.observed_impl,
        implementation_runtime_bytecode: probe.impl_bytes.as_deref(),
        unitroller_slot2_address: probe.unitroller_slot2,
        diamond_facets: &probe.diamond_facets,
    };

    verify_live_contract(&spec.mode, &obs, req.mandate.metamorphic, spec.proxy_policy).map_err(
        |err| match err {
            hpm_registry::RegistryError::VerificationFailed {
                code,
                address,
                detail,
            } => SimError::VerificationFailed {
                code,
                address,
                detail,
            },
            other => SimError::VerificationFailed {
                code: DiagCode::E3031,
                address: spec.address,
                detail: other.to_string(),
            },
        },
    )
}

fn read_account_bytecode(
    overlay: &CacheDB<SimBackendDb>,
    address: Address,
) -> Result<Vec<u8>, SimError> {
    let Some(info) = overlay.basic_ref(address)? else {
        return Ok(Vec::new());
    };
    if let Some(code) = info.code {
        return Ok(code.original_byte_slice().to_vec());
    }
    if info.code_hash == revm::primitives::KECCAK_EMPTY || info.code_hash == B256::ZERO {
        return Ok(Vec::new());
    }
    let code = overlay.code_by_hash_ref(info.code_hash)?;
    Ok(code.original_byte_slice().to_vec())
}

fn static_view_call(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    target: Address,
    calldata: &[u8],
) -> Result<AlloyBytes, SimError> {
    let view_caller = Address::repeat_byte(0xFE);
    let mut scratch = overlay.clone();
    // Ensure scratch view caller has ample native ETH for view gas (never committed back!).
    scratch.insert_account_info(
        view_caller,
        revm::state::AccountInfo::from_balance(U256::from(10_000_000_000_000_000_000u128)),
    );

    let tx = TxEnv::builder()
        .caller(view_caller)
        .kind(TxKind::Call(target))
        .data(AlloyBytes::copy_from_slice(calldata))
        .value(U256::ZERO)
        .gas_limit(2_000_000)
        .gas_price(u128::from(chain_sim.base_fee()))
        .max_fee_per_gas(u128::from(chain_sim.base_fee()).saturating_add(1))
        .gas_priority_fee(Some(0))
        .nonce(0)
        .chain_id(Some(chain_sim.chain().chain_id().0))
        .build()
        .map_err(|e| SimError::InvalidTxEnv(format!("view tx build failed: {e:?}")))?;

    match chain_sim {
        ChainSimulator::EthereumMainnet(ctx) => {
            let mut env = ctx.build_evm_env();
            env.block_env.basefee = 0;
            let mut evm = EthEvmFactory::default().create_evm(scratch, env);
            let res = evm
                .transact(tx)
                .map_err(|e| SimError::EvmExecutionError(format!("view call failed: {e}")))?;
            extract_output_bytes(res.result)
        }
        ChainSimulator::BaseMainnet(ctx) => {
            let mut env = ctx.build_evm_env();
            env.block_env.basefee = 0;
            let mut evm = BaseEvmFactory::default().create_evm(scratch, env);
            if let BaseL1FeeConfig::Explicit(ref l1_info) = ctx.l1_fee_config {
                evm.ctx_mut().chain = l1_info.as_ref().clone();
            }
            let envelope = encode_placeholder_eip1559_envelope(EnvelopeFeeInput {
                chain_id: Chain::Base.chain_id().0,
                nonce: 0,
                gas_limit: 2_000_000,
                max_fee_per_gas: u128::from(ctx.base_fee).saturating_add(1),
                max_priority_fee_per_gas: 0,
                to: target,
                value: U256::ZERO,
                input: AlloyBytes::copy_from_slice(calldata),
            });
            let base_tx = build_base_transaction(tx, envelope)?;
            let res = evm
                .transact(base_tx)
                .map_err(|e| SimError::EvmExecutionError(format!("base view call failed: {e}")))?;
            extract_output_bytes(res.result)
        }
    }
}

fn extract_output_bytes<H: core::fmt::Debug>(
    result: ExecutionResult<H>,
) -> Result<AlloyBytes, SimError> {
    match result {
        ExecutionResult::Success {
            output: Output::Call(bytes) | Output::Create(bytes, _),
            ..
        } => Ok(bytes),
        ExecutionResult::Revert { output, .. } => Err(SimError::EvmExecutionError(format!(
            "view call reverted: 0x{}",
            hex::encode(output)
        ))),
        ExecutionResult::Halt { reason, .. } => Err(SimError::EvmExecutionError(format!(
            "view call halted: {reason:?}"
        ))),
    }
}

fn static_view_address(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    target: Address,
    calldata: &[u8],
) -> Result<Address, SimError> {
    let out = static_view_call(chain_sim, overlay, target, calldata)?;
    let slice = out
        .get(12..32)
        .ok_or_else(|| SimError::EvmExecutionError("view call returned < 32 bytes".to_owned()))?;
    Ok(Address::from_slice(slice))
}

fn static_view_u256(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    target: Address,
    calldata: &[u8],
) -> Result<U256, SimError> {
    let out = static_view_call(chain_sim, overlay, target, calldata)?;
    let slice = out
        .get(0..32)
        .ok_or_else(|| SimError::EvmExecutionError("view call returned < 32 bytes".to_owned()))?;
    Ok(U256::from_be_slice(slice))
}

fn collect_tracked_accounts(
    bundle: &LoweredBundle,
    req: &SimulationRequest<'_>,
) -> BTreeSet<Address> {
    let mut set = BTreeSet::new();
    set.insert(bundle.sender);
    set.insert(bundle.executor);
    set.insert(bundle.target_address);
    for &addr in &req.allowed_recipients {
        set.insert(addr);
    }
    for q in &req.tracked_balances {
        set.insert(q.account);
    }
    set
}

fn observe_eth_balances(
    overlay: &CacheDB<SimBackendDb>,
    accounts: &BTreeSet<Address>,
) -> Result<BTreeMap<Address, U256>, SimError> {
    let mut out = BTreeMap::new();
    for &addr in accounts {
        let bal = overlay
            .basic_ref(addr)?
            .map_or(U256::ZERO, |info| info.balance);
        out.insert(addr, bal);
    }
    Ok(out)
}

fn observe_erc20_balances(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    queries: &[TrackedBalanceQuery],
) -> Result<BTreeMap<TrackedBalanceQuery, U256>, SimError> {
    let mut out = BTreeMap::new();
    for &q in queries {
        let calldata = balanceOfCall { account: q.account }.abi_encode();
        let bal = static_view_u256(chain_sim, overlay, q.token, &calldata)?;
        out.insert(q, bal);
    }
    Ok(out)
}

fn observe_erc20_allowances(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    queries: &[TrackedAllowanceQuery],
) -> Result<BTreeMap<TrackedAllowanceQuery, U256>, SimError> {
    let mut out = BTreeMap::new();
    for &q in queries {
        let calldata = allowanceCall {
            owner: q.owner,
            spender: q.spender,
        }
        .abi_encode();
        let allow = static_view_u256(chain_sim, overlay, q.token, &calldata)?;
        out.insert(q, allow);
    }
    Ok(out)
}

fn materialize_exact_lowered_calls(
    bundle: &LoweredBundle,
    encoded_envelope: Option<&bytes::Bytes>,
) -> Result<Vec<ConcreteCall>, SimError> {
    if let Some(envelope) = encoded_envelope {
        if matches!(&bundle.payload, LoweredPayload::RawCalldata { txs } if txs.len() > 1) {
            return Err(SimError::InvalidTxEnv(
                "encoded_envelope override cannot be combined with multi-tx RawCalldata bundle"
                    .to_owned(),
            ));
        }
        return Ok(vec![ConcreteCall {
            to: bundle.target_address,
            value: bundle.native_value,
            data: AlloyBytes::copy_from_slice(envelope),
        }]);
    }

    match &bundle.payload {
        LoweredPayload::RawCalldata { txs } => {
            if txs.is_empty() {
                return Err(SimError::InvalidTxEnv(
                    "RawCalldata bundle contains zero transactions".to_owned(),
                ));
            }
            Ok(txs
                .iter()
                .map(|tx| ConcreteCall {
                    to: tx.to,
                    value: tx.value,
                    data: AlloyBytes::copy_from_slice(&tx.call_data),
                })
                .collect())
        }
        LoweredPayload::Multicall3 { calls } => {
            if calls.is_empty() {
                return Err(SimError::InvalidTxEnv(
                    "Multicall3 bundle contains zero calls".to_owned(),
                ));
            }
            let encoded = encode_multicall3_calldata(calls);
            Ok(vec![ConcreteCall {
                to: bundle.target_address,
                value: bundle.native_value,
                data: encoded,
            }])
        }
        LoweredPayload::Weiroll { commands, state } => {
            if commands.is_empty() {
                return Err(SimError::InvalidTxEnv(
                    "Weiroll bundle contains zero commands".to_owned(),
                ));
            }
            let state_alloy: Vec<AlloyBytes> = state
                .iter()
                .map(|b| AlloyBytes::copy_from_slice(b))
                .collect();
            let encoded = executeCall {
                commands: commands.clone(),
                state: state_alloy,
            }
            .abi_encode();
            Ok(vec![ConcreteCall {
                to: bundle.target_address,
                value: bundle.native_value,
                data: AlloyBytes::from(encoded),
            }])
        }
        LoweredPayload::Makina {
            dialect,
            commands,
            state,
            checked_bitmap,
            merkle_proof,
            ..
        } => {
            if commands.is_empty() {
                return Err(SimError::InvalidTxEnv(
                    "Makina bundle contains zero commands".to_owned(),
                ));
            }
            let encoded =
                encode_makina_calldata(*dialect, commands, state, *checked_bitmap, merkle_proof)?;
            Ok(vec![ConcreteCall {
                to: bundle.target_address,
                value: bundle.native_value,
                data: AlloyBytes::from(encoded),
            }])
        }
    }
}

fn encode_makina_calldata(
    dialect: hpm_domain::MakinaDialect,
    commands: &[B256],
    state: &[bytes::Bytes],
    checked_bitmap: u128,
    merkle_proof: &[B256],
) -> Result<Vec<u8>, SimError> {
    match dialect {
        hpm_domain::MakinaDialect::MediciV1 => {
            let state_alloy: Vec<AlloyBytes> = state
                .iter()
                .map(|b| AlloyBytes::copy_from_slice(b))
                .collect();
            Ok(executeAndReturnData11818653Call {
                commands: commands.to_vec(),
                state: state_alloy,
                bitmap: checked_bitmap,
                proof: merkle_proof.to_vec(),
            }
            .abi_encode())
        }
        hpm_domain::MakinaDialect::MakinaCoreV2 | hpm_domain::MakinaDialect::MakinaX => {
            Err(SimError::InvalidTxEnv(
                "MakinaCoreV2/MakinaX simulation requires exact sealed encoded_envelope bytes from hpm-lowering (Caliber.json / Safe-module calldata)"
                    .to_owned(),
            ))
        }
    }
}

fn encode_multicall3_calldata(calls: &[Multicall3Call]) -> AlloyBytes {
    if calls.iter().all(|c| c.value.is_zero()) {
        let encoded_calls: Vec<Call3> = calls
            .iter()
            .map(|c| Call3 {
                target: c.target,
                allowFailure: c.allow_failure,
                callData: AlloyBytes::copy_from_slice(&c.call_data),
            })
            .collect();
        AlloyBytes::from(
            aggregate3Call {
                calls: encoded_calls,
            }
            .abi_encode(),
        )
    } else {
        let encoded_calls: Vec<Call3Value> = calls
            .iter()
            .map(|c| Call3Value {
                target: c.target,
                allowFailure: c.allow_failure,
                value: c.value,
                callData: AlloyBytes::copy_from_slice(&c.call_data),
            })
            .collect();
        AlloyBytes::from(
            aggregate3ValueCall {
                calls: encoded_calls,
            }
            .abi_encode(),
        )
    }
}

struct SingleTxExec {
    outcome: TxOutcome,
    state: EvmState,
    hpm_insp: HpmInspector,
    al_insp: AccessListInspector,
    l1_fee: U256,
    op_fee: U256,
}

fn execute_single_tx(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    bundle: &LoweredBundle,
    call: &ConcreteCall,
    tx_nonce: u64,
    max_call_frames: usize,
) -> Result<SingleTxExec, SimError> {
    let tx_env = TxEnv::builder()
        .caller(bundle.sender)
        .kind(TxKind::Call(call.to))
        .value(call.value)
        .data(call.data.clone())
        .gas_limit(bundle.gas_limit)
        .max_fee_per_gas(bundle.max_fee_per_gas)
        .gas_priority_fee(Some(bundle.max_priority_fee_per_gas))
        .nonce(tx_nonce)
        .chain_id(Some(chain_sim.chain().chain_id().0))
        .build()
        .map_err(|e| SimError::InvalidTxEnv(format!("failed building TxEnv: {e:?}")))?;

    let inspector = (
        HpmInspector::new(max_call_frames),
        AccessListInspector::default(),
    );

    match chain_sim {
        ChainSimulator::EthereumMainnet(ctx) => {
            let env = ctx.build_evm_env();
            let mut evm =
                EthEvmFactory::default().create_evm_with_inspector(overlay.clone(), env, inspector);
            let result_and_state = evm
                .transact(tx_env)
                .map_err(|e| SimError::EvmExecutionError(format!("Mainnet REVM error: {e}")))?;
            let (hpm_insp, al_insp) = evm.inspector().clone_parts();
            Ok(SingleTxExec {
                outcome: classify_eth_result(result_and_state.result),
                state: result_and_state.state,
                hpm_insp,
                al_insp,
                l1_fee: U256::ZERO,
                op_fee: U256::ZERO,
            })
        }
        ChainSimulator::BaseMainnet(ctx) => {
            let env = ctx.build_evm_env();
            let mut evm = BaseEvmFactory::default().create_evm_with_inspector(
                overlay.clone(),
                env,
                inspector,
            );
            if let BaseL1FeeConfig::Explicit(ref l1_info) = ctx.l1_fee_config {
                evm.ctx_mut().chain = l1_info.as_ref().clone();
            }
            let envelope = encode_placeholder_eip1559_envelope(EnvelopeFeeInput {
                chain_id: Chain::Base.chain_id().0,
                nonce: tx_nonce,
                gas_limit: bundle.gas_limit,
                max_fee_per_gas: bundle.max_fee_per_gas,
                max_priority_fee_per_gas: bundle.max_priority_fee_per_gas,
                to: call.to,
                value: call.value,
                input: call.data.clone(),
            });
            let base_tx = build_base_transaction(tx_env, envelope.clone())?;
            let result_and_state = evm
                .transact(base_tx)
                .map_err(|e| SimError::EvmExecutionError(format!("Base REVM error: {e}")))?;
            let active_l1_info = evm.ctx().chain.clone();
            let (hpm_insp, al_insp) = evm.inspector().clone_parts();
            let outcome = classify_base_result(result_and_state.result);
            let (l1_fee, op_fee) =
                ctx.compute_l1_and_operator_fees(&active_l1_info, &envelope, outcome.gas_used);
            Ok(SingleTxExec {
                outcome,
                state: result_and_state.state,
                hpm_insp,
                al_insp,
                l1_fee,
                op_fee,
            })
        }
    }
}

fn execute_calls_on_overlay(
    chain_sim: &ChainSimulator,
    overlay: &mut CacheDB<SimBackendDb>,
    bundle: &LoweredBundle,
    calls: &[ConcreteCall],
    max_call_frames: usize,
) -> Result<ExecutedBundle, SimError> {
    let mut total_gas_used: u64 = 0;
    let mut total_l1_data_fee = U256::ZERO;
    let mut total_operator_fee = U256::ZERO;
    let mut committed_logs = Vec::new();
    let mut all_frames = Vec::new();
    let mut all_safe_failures = Vec::new();
    let mut all_selfdestructs = Vec::new();
    let mut touched_accounts = BTreeSet::new();
    let mut storage_writes: u32 = 0;
    let mut merged_access_items = Vec::new();

    for (idx, call) in calls.iter().enumerate() {
        let tx_nonce = bundle
            .nonce
            .checked_add(u64::try_from(idx).unwrap_or(u64::MAX))
            .ok_or_else(|| {
                SimError::InvalidTxEnv("nonce overflow in sequential bundle".to_owned())
            })?;

        let exec = execute_single_tx(chain_sim, overlay, bundle, call, tx_nonce, max_call_frames)?;
        if exec.hpm_insp.budget_exceeded() {
            return Err(SimError::ResourceBudgetExceeded);
        }

        total_gas_used = total_gas_used.saturating_add(exec.outcome.gas_used);
        total_l1_data_fee = total_l1_data_fee.saturating_add(exec.l1_fee);
        total_operator_fee = total_operator_fee.saturating_add(exec.op_fee);
        accumulate_state_diff(&exec.state, &mut touched_accounts, &mut storage_writes);
        overlay.commit(exec.state);

        let mut al = exec.al_insp.into_access_list();
        merged_access_items.append(&mut al.0);
        all_frames.extend_from_slice(exec.hpm_insp.frames());
        all_safe_failures.extend_from_slice(exec.hpm_insp.safe_module_failures());
        all_selfdestructs.extend_from_slice(exec.hpm_insp.selfdestructs());
        committed_logs.extend(exec.outcome.logs);

        if !exec.outcome.succeeded {
            let reverted_target = exec
                .hpm_insp
                .deepest_failed_frame()
                .map_or(call.to, |f| f.target);
            return Ok(ExecutedBundle {
                top_level_success: false,
                reverted_target,
                revert_bytes: exec.outcome.revert_bytes,
                total_gas_used,
                total_l1_data_fee,
                total_operator_fee,
                committed_logs,
                call_frames: all_frames,
                safe_module_failures: all_safe_failures,
                selfdestructs: all_selfdestructs,
                touched_accounts,
                storage_writes,
                access_list: AccessList(merged_access_items),
            });
        }
    }

    Ok(ExecutedBundle {
        top_level_success: true,
        reverted_target: Address::ZERO,
        revert_bytes: AlloyBytes::new(),
        total_gas_used,
        total_l1_data_fee,
        total_operator_fee,
        committed_logs,
        call_frames: all_frames,
        safe_module_failures: all_safe_failures,
        selfdestructs: all_selfdestructs,
        touched_accounts,
        storage_writes,
        access_list: AccessList(merged_access_items),
    })
}

/// Helper trait extracting our static `(HpmInspector, AccessListInspector)` tuple cleanly.
trait InspectorPairExtract {
    fn clone_parts(&self) -> (HpmInspector, AccessListInspector);
}

impl InspectorPairExtract for (HpmInspector, AccessListInspector) {
    fn clone_parts(&self) -> (HpmInspector, AccessListInspector) {
        (
            self.0.clone(),
            AccessListInspector::new(self.1.access_list()),
        )
    }
}

struct TxOutcome {
    succeeded: bool,
    gas_used: u64,
    logs: Vec<Log>,
    revert_bytes: AlloyBytes,
}

fn classify_eth_result(res: ExecutionResult<revm::context::result::HaltReason>) -> TxOutcome {
    let gas_used = res.tx_gas_used();
    match res {
        ExecutionResult::Success { logs, .. } => TxOutcome {
            succeeded: true,
            gas_used,
            logs,
            revert_bytes: AlloyBytes::new(),
        },
        ExecutionResult::Revert { output, .. } => TxOutcome {
            succeeded: false,
            gas_used,
            logs: Vec::new(),
            revert_bytes: output,
        },
        ExecutionResult::Halt { reason, .. } => TxOutcome {
            succeeded: false,
            gas_used,
            logs: Vec::new(),
            revert_bytes: AlloyBytes::from(format!("HALT:{reason:?}").into_bytes()),
        },
    }
}

fn classify_base_result(res: ExecutionResult<BaseHaltReason>) -> TxOutcome {
    let gas_used = res.tx_gas_used();
    match res {
        ExecutionResult::Success { logs, .. } => TxOutcome {
            succeeded: true,
            gas_used,
            logs,
            revert_bytes: AlloyBytes::new(),
        },
        ExecutionResult::Revert { output, .. } => TxOutcome {
            succeeded: false,
            gas_used,
            logs: Vec::new(),
            revert_bytes: output,
        },
        ExecutionResult::Halt { reason, .. } => TxOutcome {
            succeeded: false,
            gas_used,
            logs: Vec::new(),
            revert_bytes: AlloyBytes::from(format!("HALT:{reason:?}").into_bytes()),
        },
    }
}

fn accumulate_state_diff(
    state: &EvmState,
    touched_accounts: &mut BTreeSet<Address>,
    storage_writes: &mut u32,
) {
    for (&addr, account) in state {
        if account.is_touched() {
            touched_accounts.insert(addr);
        }
        for slot in account.storage.values() {
            if slot.is_changed() {
                *storage_writes = storage_writes.saturating_add(1);
            }
        }
    }
}

fn build_token_deltas(
    chain: Chain,
    pre_eth: &BTreeMap<Address, U256>,
    post_eth: &BTreeMap<Address, U256>,
    pre_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
    post_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
) -> Vec<TokenDeltaDto> {
    let mut deltas = Vec::new();

    for (&addr, &pre) in pre_eth {
        let post = post_eth.get(&addr).copied().unwrap_or(U256::ZERO);
        if pre != post {
            let signed = format_u256_diff(pre, post);
            deltas.push(TokenDeltaDto {
                account: addr,
                asset: AssetId::native(chain),
                display: format!("{signed} wei"),
                delta_raw_signed: signed,
            });
        }
    }

    for (&q, &pre) in pre_erc20 {
        let post = post_erc20.get(&q).copied().unwrap_or(U256::ZERO);
        if pre != post {
            let signed = format_u256_diff(pre, post);
            deltas.push(TokenDeltaDto {
                account: q.account,
                asset: AssetId::erc20(chain, q.token),
                display: format!("{signed} raw"),
                delta_raw_signed: signed,
            });
        }
    }

    deltas
}

fn reconcile_approval_deltas(
    chain: Chain,
    chain_sim: &ChainSimulator,
    pre_overlay: &CacheDB<SimBackendDb>,
    post_overlay: &CacheDB<SimBackendDb>,
    observed: &ObservedStates,
    committed_approvals: &[crate::decode::DecodedErc20Approval],
) -> Vec<ApprovalDeltaDto> {
    let mut reconciled: BTreeMap<TrackedAllowanceQuery, (U256, U256)> = BTreeMap::new();
    for (&q, &before) in &observed.pre.allowances {
        let after = observed
            .post
            .allowances
            .get(&q)
            .copied()
            .unwrap_or(U256::ZERO);
        reconciled.insert(q, (before, after));
    }

    // Reconcile every committed ERC-20 `Approval(owner, spender, amount)` log even when the
    // `(owner, token, spender)` triple was NOT pre-declared in `req.tracked_allowances`!
    let mut untracked_last_logged: BTreeMap<TrackedAllowanceQuery, U256> = BTreeMap::new();
    for ev in committed_approvals {
        let q = TrackedAllowanceQuery {
            owner: ev.owner,
            token: ev.token,
            spender: ev.spender,
        };
        if !reconciled.contains_key(&q) {
            untracked_last_logged.insert(q, ev.amount);
        }
    }

    for (q, last_logged) in untracked_last_logged {
        let calldata = allowanceCall {
            owner: q.owner,
            spender: q.spender,
        }
        .abi_encode();
        let before =
            static_view_u256(chain_sim, pre_overlay, q.token, &calldata).unwrap_or(U256::ZERO);
        let after =
            static_view_u256(chain_sim, post_overlay, q.token, &calldata).unwrap_or(last_logged);
        reconciled.insert(q, (before, after));
    }

    let mut out = Vec::new();
    for (q, (before, after)) in reconciled {
        if before != after || !after.is_zero() {
            out.push(ApprovalDeltaDto {
                token: AssetId::erc20(chain, q.token),
                owner: q.owner,
                spender: q.spender,
                previous_raw: before.to_string(),
                next_raw: after.to_string(),
            });
        }
    }
    out
}

fn build_reconciliations(
    chain: Chain,
    pre_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
    post_erc20: &BTreeMap<TrackedBalanceQuery, U256>,
    transfers: &[crate::decode::DecodedErc20Transfer],
) -> Vec<BalanceReconciliationEntry> {
    let mut logged_in: BTreeMap<TrackedBalanceQuery, U256> = BTreeMap::new();
    let mut logged_out: BTreeMap<TrackedBalanceQuery, U256> = BTreeMap::new();
    for xfer in transfers {
        let to_key = TrackedBalanceQuery {
            account: xfer.to,
            token: xfer.token,
        };
        let entry_in = logged_in.entry(to_key).or_insert(U256::ZERO);
        *entry_in = entry_in.saturating_add(xfer.amount);

        let from_key = TrackedBalanceQuery {
            account: xfer.from,
            token: xfer.token,
        };
        let entry_out = logged_out.entry(from_key).or_insert(U256::ZERO);
        *entry_out = entry_out.saturating_add(xfer.amount);
    }

    let mut out = Vec::new();
    for (&q, &pre) in pre_erc20 {
        let post = post_erc20.get(&q).copied().unwrap_or(U256::ZERO);
        let l_in = logged_in.get(&q).copied().unwrap_or(U256::ZERO);
        let l_out = logged_out.get(&q).copied().unwrap_or(U256::ZERO);
        if l_in > l_out {
            let logged_net_in = l_in.saturating_sub(l_out);
            let actual_net_in = post.saturating_sub(pre);
            out.push(BalanceReconciliationEntry {
                account: q.account,
                asset: AssetId::erc20(chain, q.token),
                logged_net_in,
                actual_net_in,
            });
        }
    }
    out
}

fn build_gas_breakdown(
    chain_sim: &ChainSimulator,
    bundle: &LoweredBundle,
    executed: &ExecutedBundle,
    req: &SimulationRequest<'_>,
) -> Result<GasBreakdown, SimError> {
    let base_fee = u128::from(chain_sim.base_fee());
    let effective_gas_price = bundle
        .max_fee_per_gas
        .min(base_fee.saturating_add(bundle.max_priority_fee_per_gas));
    let priority_fee = effective_gas_price.saturating_sub(base_fee);
    let execution_fee =
        U256::from(executed.total_gas_used).saturating_mul(U256::from(effective_gas_price));
    let total_native_fee = execution_fee
        .saturating_add(executed.total_l1_data_fee)
        .saturating_add(executed.total_operator_fee);

    let native_asset = AssetId::native(bundle.chain);
    let total_fee_base = if req.base_currency == native_asset {
        total_native_fee
    } else if let Some(price) = req.asset_prices.get(&native_asset) {
        price.convert(total_native_fee, Rounding::Up)?
    } else {
        U256::ZERO
    };

    Ok(GasBreakdown {
        chain: bundle.chain,
        tx_gas_used: executed.total_gas_used,
        gas_limit: bundle.gas_limit,
        base_fee_wei: base_fee.to_string(),
        priority_fee_wei: priority_fee.to_string(),
        effective_gas_price_wei: effective_gas_price.to_string(),
        execution_fee_wei: execution_fee.to_string(),
        l1_data_fee_wei: executed.total_l1_data_fee.to_string(),
        operator_fee_wei: executed.total_operator_fee.to_string(),
        total_native_fee_wei: total_native_fee.to_string(),
        total_fee_base_raw: total_fee_base.to_string(),
    })
}

fn compute_portfolio_base_u128(
    chain: Chain,
    sender: Address,
    eth_bals: &BTreeMap<Address, U256>,
    erc20_bals: &BTreeMap<TrackedBalanceQuery, U256>,
    prices: &BTreeMap<AssetId, AssetBasePrice>,
) -> Result<u128, SimError> {
    let mut total = U256::ZERO;

    let native_asset = AssetId::native(chain);
    if let Some(price) = prices.get(&native_asset)
        && let Some(&bal) = eth_bals.get(&sender)
    {
        let converted = price.convert(bal, Rounding::Down)?;
        total = total.saturating_add(converted);
    }

    for (&q, &bal) in erc20_bals {
        if q.account != sender {
            continue;
        }
        let asset = AssetId::erc20(chain, q.token);
        if let Some(price) = prices.get(&asset) {
            let converted = price.convert(bal, Rounding::Down)?;
            total = total.saturating_add(converted);
        }
    }

    u128::try_from(total).map_err(|_| SimError::Math(hpm_kernel::KernelMathError::Overflow))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EffectiveOutcome {
    Succeeded,
    Failed,
}

fn build_sim_dual_valuation(
    base_currency: AssetId,
    post_mark_base: u128,
    realizable_override: Option<u128>,
    gas: &GasBreakdown,
    outcome: EffectiveOutcome,
    max_drain_bps: u32,
) -> Result<DualValuation, SimError> {
    if outcome == EffectiveOutcome::Failed {
        return Ok(DualValuation {
            base_currency,
            mark_outcome: ValuationOutcome::Valued,
            unwind_outcome: ValuationOutcome::NoExecutableRoute,
            onchain_mark_base: Some(post_mark_base.to_string()),
            swap_realizable_base: None,
            joint_realizable_base: None,
            inefficiency_gap_base: None,
            inefficiency_gap_bps: Some(BPS_DENOMINATOR),
            friction_breakdown: FrictionBreakdown {
                slippage_base: "0".to_owned(),
                protocol_exit_fees_base: "0".to_owned(),
                gas_cost_base: gas.total_fee_base_raw.clone(),
                unexplained_leak_base: post_mark_base.to_string(),
            },
            status: InefficiencyStatus::CriticalAnomalyOrTrap,
            completeness: ValuationCompleteness::Partial,
        });
    }

    let realizable = realizable_override.unwrap_or(post_mark_base);
    let gap_bps = inefficiency_gap_bps_u128(post_mark_base, realizable)?;
    let gap_signed = format_u256_diff(U256::from(realizable), U256::from(post_mark_base));
    let gas_base_u128 = gas.total_fee_base_raw.parse::<u128>().unwrap_or(0);
    let raw_gap = post_mark_base.saturating_sub(realizable);
    let unexplained = raw_gap.saturating_sub(gas_base_u128);

    let status = if gap_bps > max_drain_bps || gap_bps > 500 {
        InefficiencyStatus::CriticalAnomalyOrTrap
    } else if gap_bps > 200 {
        InefficiencyStatus::HighIlliquidity
    } else if gap_bps > 50 {
        InefficiencyStatus::ElevatedFriction
    } else {
        InefficiencyStatus::Nominal
    };

    Ok(DualValuation {
        base_currency,
        mark_outcome: ValuationOutcome::Valued,
        unwind_outcome: ValuationOutcome::Valued,
        onchain_mark_base: Some(post_mark_base.to_string()),
        swap_realizable_base: Some(realizable.to_string()),
        joint_realizable_base: Some(realizable.to_string()),
        inefficiency_gap_base: Some(gap_signed),
        inefficiency_gap_bps: Some(gap_bps),
        friction_breakdown: FrictionBreakdown {
            slippage_base: "0".to_owned(),
            protocol_exit_fees_base: "0".to_owned(),
            gas_cost_base: gas.total_fee_base_raw.clone(),
            unexplained_leak_base: unexplained.to_string(),
        },
        status,
        completeness: ValuationCompleteness::Complete,
    })
}

struct ApprovalDigestInput<'a> {
    execution_id: ExecutionId,
    bundle: &'a LoweredBundle,
    concrete_calls: &'a [ConcreteCall],
    verification_receipts: &'a [LiveVerificationReceipt],
    outcome: EffectiveOutcome,
    tx_gas_used: u64,
    token_deltas: &'a [TokenDeltaDto],
    approval_deltas: &'a [ApprovalDeltaDto],
    alerts: &'a [AnomalyAlert],
}

fn compute_approval_digest(input: &ApprovalDigestInput<'_>) -> B256 {
    let mut w = CanonicalWriter::new("hpm.dev/v1/approval-digest");
    w.write_b256(input.execution_id.0)
        .write_u64(input.bundle.block_ref.chain.chain_id().0)
        .write_u64(input.bundle.block_ref.number)
        .write_b256(input.bundle.block_ref.hash)
        .write_b256(input.bundle.mandate_hash)
        .write_u64(input.bundle.expires_at_unix_secs)
        .write_u8(u8::from(input.outcome == EffectiveOutcome::Succeeded))
        .write_u64(input.tx_gas_used);

    // Commit the exact executed transaction envelopes verbatim (including any sealed
    // `encoded_envelope` bytes) and all pre-state contract/proxy verification receipts (`FC-01`).
    w.write_u32(u32::try_from(input.concrete_calls.len()).unwrap_or(u32::MAX));
    for call in input.concrete_calls {
        w.write_address(call.to)
            .write_u256(call.value)
            .write_bytes(call.data.as_ref());
    }

    w.write_u32(u32::try_from(input.verification_receipts.len()).unwrap_or(u32::MAX));
    for receipt in input.verification_receipts {
        w.write_address(receipt.address)
            .write_b256(receipt.verified_codehash)
            .write_u8(u8::from(receipt.verified_implementation.is_some()));
        if let Some(impl_addr) = receipt.verified_implementation {
            w.write_address(impl_addr);
        }
        w.write_u8(u8::from(receipt.verified_impl_codehash.is_some()));
        if let Some(impl_hash) = receipt.verified_impl_codehash {
            w.write_b256(impl_hash);
        }
    }

    w.write_u32(u32::try_from(input.token_deltas.len()).unwrap_or(u32::MAX));
    for d in input.token_deltas {
        w.write_address(d.account)
            .write_str(&d.asset.to_string())
            .write_str(&d.delta_raw_signed);
    }

    w.write_u32(u32::try_from(input.approval_deltas.len()).unwrap_or(u32::MAX));
    for a in input.approval_deltas {
        w.write_str(&a.token.to_string())
            .write_address(a.owner)
            .write_address(a.spender)
            .write_str(&a.next_raw);
    }

    w.write_u32(u32::try_from(input.alerts.len()).unwrap_or(u32::MAX));
    for al in input.alerts {
        w.write_str(&al.alert_id)
            .write_u8(u8::from(al.blocks_approval))
            .write_str(&al.summary);
    }

    w.finalize()
}

fn format_u256_diff(pre: U256, post: U256) -> String {
    if post >= pre {
        post.saturating_sub(pre).to_string()
    } else {
        format!("-{}", pre.saturating_sub(post))
    }
}

/// Computes `keccak256` over runtime bytecode (convenience helper for test fixtures & verification).
#[must_use]
pub fn runtime_codehash(bytecode: &[u8]) -> B256 {
    keccak256(bytecode)
}
