//! `hpm plan` — Compiles HCL, plans Flow DAGs, and routes swaps (`SPEC-09 §3.2 #4`).
//!
//! Renders an ASCII/Unicode Flow DAG and supports strictly opt-in REVM-verified `--compare-1inch`
//! quotes (`INV-CLI-05`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::str::FromStr as _;
use std::sync::Arc;
use std::time::Duration;

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, U256, keccak256};
use clap::Args;
use hpm_domain::{
    AssetId, AssetKind, Chain, ExecutionTarget, FileId, Known, PlanResponse, RawCalldataPolicy,
    SourceFile,
};
use hpm_execution_ir::{IrOp, SealedCodePin, SealedProxyExpectation};
use hpm_hcl::{CompileMode, CompiledProgram, compile_source, render_envelope};
use hpm_indexer::IndexerStore;
use hpm_indexer::history::fetch_canonical_block_pricing;
use hpm_lowering::{
    AtomicityRequirement, CallFailureMode, CallKind, CallerContextRequirement, LoweringCall,
    LoweringPolicy, LoweringRequest, PostConditionGuardPolicy, ReturnCaptureMode,
    SafeErc20ReturnPolicy,
};
#[cfg(test)]
use hpm_lowering::{
    EncodedSwapBatch, MAINNET_USDT_ADDRESS, SwapBatchLeg, SwapBatchLowering, SwapBatchPlan,
    SwapOutputFloor, SwapVenueEncoding,
};
use hpm_pool_state::PoolSnapshot;

use hpm_routing::{
    ExternalQuoteComparison, ExternalQuoteOptIn, ExternalQuoteSubmission, RevmVerificationState,
    RouteRequest, RoutingResult, TokenDemand, compute_external_calldata_hash,
};
#[cfg(test)]
use hpm_routing::{RouteCandidate, SwapLeg, convert_wei_fee_to_token_units_ceil};
use hpm_runtime::{
    ExternalQuoteCompareRequest, HpmRuntime, PlanAndRouteRequest, PlanInput, RuntimeConfig,
    SimulationContextInput,
};
#[cfg(test)]
use hpm_sim::CallFrameKind;
use hpm_sim::{
    AssetBasePrice, BaseL1FeeConfig, CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
    PostConditionEnforcement, RegistryEnforcement, SimulationBlockMode, TrackedBalanceQuery,
};
use serde::{Deserialize, Serialize};

use crate::error::CliError;
use crate::lowering_bridge::{
    CANONICAL_MULTICALL3, DEFAULT_PREVIEW_SENDER, build_simulation_mandate, current_unix_secs,
    infer_primary_chain, weth_for_chain,
};
use crate::output::{
    EvaluatedOutputJson, JsonMode, OutputFormat, TerminalStyle, build_evaluated_outputs_json,
    effective_output_format, glyphs, render_evaluated_outputs_human, write_stderr_line,
    write_stdout_json, write_stdout_line,
};
use crate::render_dag::render_plan_dag;
use crate::rpc_bridge::{ManagedErpcClient, connect_chain_rpc};
use crate::workspace::{
    WorkspaceRegistries, parse_async_strategy_arg, parse_backend_arg, parse_var_bindings,
    resolve_base_currency,
};

/// Arguments for `hpm plan`.
#[derive(Args, Debug)]
pub struct PlanArgs {
    /// Path to the `.hcl` strategy file to plan.
    pub file: PathBuf,
    /// Optional execution backend override (`weiroll`, `makina`, `multicall3`, `raw_calldata`).
    #[arg(long)]
    pub backend: Option<String>,
    /// Backend deployment and route validation options.
    #[command(flatten)]
    pub execution: crate::lowering_bridge::ExecutionOptions,
    /// Optional cross-chain async strategy override (`parallel_pre_async` or `sequential_source_first`).
    #[arg(long)]
    pub async_mode: Option<String>,
    /// Input variable bindings (`KEY=VALUE`).
    #[arg(long = "var")]
    pub vars: Vec<String>,
    /// Opt-in external 1inch v6 swap quote comparison — strictly opt-in over HTTPS ONLY when
    /// passed, and ALWAYS locally REVM-simulated via `HpmRuntime::simulate_and_compare_external_quote`!
    #[arg(long)]
    pub compare_1inch: bool,
    /// Optional custom 1inch v6 swap quote endpoint override (used ONLY when `--compare-1inch` is set).
    #[arg(long)]
    pub one_inch_url: Option<String>,
    /// Optional `0400` file containing a 1inch API Bearer token (never passed as CLI arg).
    #[arg(long)]
    pub one_inch_api_key_file: Option<PathBuf>,
    /// Input token address for `--compare-1inch` / convex routing quote.
    #[arg(long)]
    pub swap_in: Option<String>,
    /// Output token address for `--compare-1inch` / convex routing quote.
    #[arg(long)]
    pub swap_out: Option<String>,
    /// Exact raw integer swap input amount for `--compare-1inch` / convex routing quote.
    #[arg(long)]
    pub swap_amount: Option<String>,
    /// Optional explicit RPC URL for pinned swap hydration and live REVM verification.
    #[arg(long)]
    pub rpc_url: Option<String>,
    /// Deployed `HpmPostConditionGuard` contract address verified onchain for `--compare-1inch`.
    #[arg(long)]
    pub guard_address: Option<String>,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct PlanCliOutput {
    schema_version: &'static str,
    file: String,
    program_id: String,
    outputs: BTreeMap<String, EvaluatedOutputJson>,
    plan: PlanResponse,
    route: Option<RouteJsonSummary>,
    external_quote_comparison: Option<ExternalQuoteComparisonJson>,
}

#[derive(Debug, Serialize)]
struct RouteJsonSummary {
    finalists_count: usize,
    total_amount_out: String,
    net_amount_out_after_gas: String,
    price_impact_bps: u32,
    estimated_gas_units: u64,
    legs_count: usize,
}

#[derive(Debug, Serialize)]
struct ExternalQuoteComparisonJson {
    external_source: String,
    selected_winner: String,
    snapshot_block_hash: String,
    local_gross_out: String,
    local_gas_units: u64,
    local_net_out: String,
    external_gross_out: String,
    external_gas_units: u64,
    external_net_out: String,
    net_bps_delta: i64,
    external_target: String,
    external_calldata_hash: String,
    external_simulation_certificate_digest: String,
    external_receipt_digest: String,
}

impl ExternalQuoteComparisonJson {
    fn from_domain(cmp: &ExternalQuoteComparison) -> Self {
        Self {
            external_source: format!("{:?}", cmp.external_source),
            selected_winner: format!("{:?}", cmp.selected_winner),
            snapshot_block_hash: format!("{:#x}", cmp.snapshot_block_hash),
            local_gross_out: format!("{}", cmp.local_gross_out),
            local_gas_units: cmp.local_gas_units,
            local_net_out: format!("{}", cmp.local_net_out),
            external_gross_out: format!("{}", cmp.external_gross_out),
            external_gas_units: cmp.external_gas_units,
            external_net_out: format!("{}", cmp.external_net_out),
            net_bps_delta: cmp.net_bps_delta,
            external_target: format!("{:#x}", cmp.external_target),
            external_calldata_hash: format!("{:#x}", cmp.external_calldata_hash),
            external_simulation_certificate_digest: format!(
                "{:#x}",
                cmp.external_simulation_certificate_digest
            ),
            external_receipt_digest: format!("{:#x}", cmp.external_receipt_digest),
        }
    }
}

#[derive(Debug, Deserialize)]
struct OneInchSwapApiResponse {
    #[serde(rename = "dstAmount")]
    dst_amount: String,
    tx: OneInchSwapTx,
}

#[derive(Debug, Deserialize)]
struct OneInchSwapTx {
    to: String,
    data: String,
    #[serde(default)]
    gas: u64,
}

/// Executes `hpm plan`.
///
/// # Errors
///
/// Returns [`CliError`] on compilation, flow planning, convex routing, or opt-in external quote
/// REVM verification failure.
#[expect(
    clippy::too_many_lines,
    reason = "orchestrates HCL compile, 5-pass DAG planning, convex routing, and strictly opt-in REVM-verified 1inch comparison"
)]
pub async fn run(
    args: &PlanArgs,
    workspace_root: Option<&Path>,
    data_dir: &Path,
    erpc_base_url: &str,
    base_currency_raw: &str,
    global_format: OutputFormat,
    style: TerminalStyle,
) -> Result<(), CliError> {
    let source_text =
        fs::read_to_string(&args.file).map_err(|e| CliError::io("read HCL strategy file", e))?;
    let file_display = format!("{}", args.file.display());
    let source = SourceFile::new(FileId(0), file_display.as_str(), source_text.as_str())?;
    let input_bindings = parse_var_bindings(&args.vars)?;

    let regs = WorkspaceRegistries::load(workspace_root)?;
    let mut opts = regs.protocols.build_compile_options(CompileMode::Plan);
    opts.input_bindings = input_bindings;
    if args.compare_1inch {
        opts.external_quotes = hpm_hcl::ExternalQuotePolicy::Allowed;
    }

    let outcome = compile_source(&source, Some(regs.contracts.as_ref()), &opts);
    if outcome.diagnostics.has_errors() {
        let rendered = render_envelope(&outcome.diagnostics, &source, style.miette_theme());
        write_stderr_line(&rendered)?;
        return Err(CliError::Compile {
            detail: format!(
                "HCL compilation failed with {} diagnostic(s)",
                outcome.diagnostics.diagnostics.len()
            ),
        });
    }
    let Some(program) = outcome.program else {
        return Err(CliError::Compile {
            detail: String::from("compiler returned no CompiledProgram"),
        });
    };

    let chain = infer_primary_chain(&program);
    let base = resolve_base_currency(base_currency_raw, chain)?;
    let target = match &args.backend {
        Some(raw) => parse_backend_arg(raw)?,
        None => program.workspace.default_backend,
    };
    let async_strategy = match &args.async_mode {
        Some(raw) => parse_async_strategy_arg(raw)?,
        None => program.workspace.async_strategy,
    };
    let sender = program
        .workspace
        .default_owner
        .filter(|a| !a.is_zero())
        .unwrap_or(DEFAULT_PREVIEW_SENDER);

    let mut rt_cfg = RuntimeConfig::strict_defaults(base.asset_id)?;
    rt_cfg.default_target = target;
    rt_cfg.async_strategy = async_strategy;
    rt_cfg.lowering_policy.erc20_return_policy =
        SafeErc20ReturnPolicy::RecordManifestForPostVerification;

    // Opening the store recovers snapshots for every indexed chain. Only explicit
    // routing inputs or a compiled swap can use one, even with an RPC URL set.
    let may_route = args.compare_1inch
        || args.swap_in.is_some()
        || args.swap_out.is_some()
        || args.swap_amount.is_some()
        || program
            .ir
            .graph
            .nodes()
            .iter()
            .any(|node| matches!(node.op, IrOp::Swap { .. }));
    let indexer_dir = data_dir.join("indexer");
    let maybe_store = if may_route
        && (indexer_dir.join("index.redb").is_file()
            || indexer_dir.join("history_cache.redb").is_file()
            || indexer_dir.join("snapshots").is_dir())
    {
        IndexerStore::open(&indexer_dir).ok().map(Arc::new)
    } else {
        None
    };
    let active_snapshot = maybe_store
        .as_ref()
        .and_then(|st| st.active_snapshot(chain));

    let mut runtime = HpmRuntime::new(rt_cfg, Arc::clone(&regs.contracts));
    if let Some(ref st) = maybe_store {
        runtime = runtime.with_indexer_store(Arc::clone(st));
    }

    let route_request =
        build_optional_route_request(args, chain, base.asset_id, active_snapshot.as_deref())?;
    let mut planned = runtime.plan_and_route(PlanAndRouteRequest {
        input: if args.backend.is_some() {
            let executor = if target == ExecutionTarget::RawCalldata {
                sender
            } else {
                args.execution.executor.unwrap_or(CANONICAL_MULTICALL3)
            };
            PlanInput::for_backend(&program, target, sender, executor)?
        } else {
            PlanInput::Compiled {
                program: &program,
                default_target: Some(target),
                default_sender: sender,
                default_executor: args.execution.executor.unwrap_or(CANONICAL_MULTICALL3),
            }
        },
        planner_config: None,
        initial_diagnostics: outcome.diagnostics.diagnostics,
        route_request: None,
        pool_snapshot: None,
    })?;
    let mut routed_bundles = planned
        .plan
        .response
        .dag
        .atomic_bundles
        .iter()
        .filter(|bundle| {
            hpm_runtime::compiled_bundle_swaps(&program, bundle)
                .next()
                .is_some()
        });
    let routed_bundle = routed_bundles.next();
    if route_request.is_none()
        && (args.rpc_url.is_some() || active_snapshot.is_some())
        && (routed_bundles.next().is_some() || routed_bundle.is_some_and(|bundle| bundle.wave != 0))
    {
        return Err(CliError::policy_blocked(
            "live route validation requires one Wave 0 routed bundle with settled dependencies",
        ));
    }
    let managed_rpc = if route_request.is_some()
        || (routed_bundle.is_some() && (args.rpc_url.is_some() || active_snapshot.is_some()))
    {
        let managed = connect_chain_rpc(chain, args.rpc_url.as_deref(), erpc_base_url).await?;
        runtime = runtime.with_erpc(managed.client());
        Some(managed)
    } else {
        None
    };
    let validated = if let Some(managed) = &managed_rpc {
        let snapshot = active_snapshot.as_ref().map(Arc::clone);
        let erpc = managed.client();
        let header = if let Some(snapshot) = &snapshot {
            erpc.fetch_block_by_hash(chain, snapshot.header.block_hash.to_b256())
                .await?
        } else {
            erpc.fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
                .await?
        };
        let result = Box::pin(validate_plan_routes(ValidatePlanRoutes {
            args,
            program: &program,
            runtime: &runtime,
            header,
            erpc: &erpc,
            snapshot,
            route: route_request,
            bundle: routed_bundle,
            target,
            sender,
            base_currency: base.asset_id,
            base_decimals: base.decimals,
            plan_id: planned.plan.response.plan_id,
        }))
        .await?;
        if result.winner.is_none()
            && (result.cow_netting.is_empty() || !result.routing.trades.is_empty())
        {
            return Err(CliError::policy_blocked(format!(
                "all routed finalists failed validation: {:?}",
                result.validations
            )));
        }
        planned.route = result.legacy_route();
        Some(result)
    } else {
        None
    };
    // External quote HTTP requests are opt-in and always verified locally with REVM.
    let external_comparison = if args.compare_1inch {
        let cmp = run_opt_in_one_inch_revm_compare(OneInchCompareCtx {
            args,
            program: &program,
            runtime: &runtime,
            contracts: Arc::clone(&regs.contracts),
            chain,
            sender,
            base_currency: base.asset_id,
            base_decimals: base.decimals,
            snapshot: validated.as_ref().map(|v| v.snapshot.as_ref()),
            local_route: planned.route.as_ref(),
            program_id: planned.plan.program_id,
            plan_id: planned.plan.response.plan_id,
            rpc: managed_rpc.as_ref(),
        })
        .await?;
        Some(cmp)
    } else {
        None
    };

    let json_mode = if args.json {
        JsonMode::ForceJson
    } else {
        JsonMode::UseGlobal
    };
    let fmt = effective_output_format(global_format, json_mode);
    if matches!(fmt, OutputFormat::Json | OutputFormat::Ndjson) {
        let route_summary = planned.route.as_ref().map(|r| {
            let gross_out = r
                .best
                .net_out_by_token
                .first()
                .map_or(U256::ZERO, |(_, amt)| *amt);
            RouteJsonSummary {
                finalists_count: r.finalists.len(),
                total_amount_out: format!("{gross_out}"),
                net_amount_out_after_gas: format!("{}", r.best.net_output_after_gas),
                price_impact_bps: r.best.price_impact_bps,
                estimated_gas_units: r.best.expected_gas_units,
                legs_count: r.best.legs.len(),
            }
        });
        let output = PlanCliOutput {
            schema_version: hpm_domain::SCHEMA_VERSION,
            file: file_display,
            program_id: format!("{:#x}", program.program_id.0),
            outputs: build_evaluated_outputs_json(&program),
            plan: planned.plan.response,
            route: route_summary,
            external_quote_comparison: external_comparison
                .as_ref()
                .map(ExternalQuoteComparisonJson::from_domain),
        };
        return write_stdout_json(&output, fmt);
    }

    let dag_rendered = render_plan_dag(&planned.plan.response, planned.route.as_ref(), style);
    write_stdout_line(&dag_rendered)?;
    if let Some(outputs_block) = render_evaluated_outputs_human(&program, style) {
        write_stdout_line(&outputs_block)?;
    }
    if let Some(ref cmp) = external_comparison {
        write_stdout_line(&format!(
            "{} Opt-In 1inch v6 vs Local Convex (LOCAL REVM VERIFIED): winner={:?} · local_net={} · external_net={} · delta={} bps",
            style.signal(glyphs::PASS),
            cmp.selected_winner,
            cmp.local_net_out,
            cmp.external_net_out,
            cmp.net_bps_delta,
        ))?;
    }
    Ok(())
}

fn build_optional_route_request(
    args: &PlanArgs,
    chain: Chain,
    base_currency: AssetId,
    snapshot: Option<&PoolSnapshot>,
) -> Result<Option<RouteRequest>, CliError> {
    let (Some(raw_in), Some(raw_out), Some(raw_amt)) = (
        args.swap_in.as_deref(),
        args.swap_out.as_deref(),
        args.swap_amount.as_deref(),
    ) else {
        return Ok(None);
    };
    let Some(snap) = snapshot else {
        return Err(CliError::usage(
            "swap routing requested (--swap-in/--swap-out/--swap-amount) but no active PoolSnapshot exists in IndexerStore; run `hpm index` first",
        ));
    };
    let token_in = Address::from_str(raw_in.trim())
        .map_err(|_| CliError::usage(format!("invalid --swap-in address '{raw_in}'")))?;
    let token_out = Address::from_str(raw_out.trim())
        .map_err(|_| CliError::usage(format!("invalid --swap-out address '{raw_out}'")))?;
    let amount_in = U256::from_str(raw_amt.trim())
        .map_err(|_| CliError::usage(format!("invalid --swap-amount integer '{raw_amt}'")))?;

    let demand = TokenDemand::simple(
        AssetId::erc20(chain, token_in),
        AssetId::erc20(chain, token_out),
        amount_in,
        U256::ZERO,
    );
    let block = snap
        .header
        .to_block_ref()
        .map_err(|error| CliError::rpc_or_index(error.to_string()))?;
    let mut request = RouteRequest::single_swap(block, demand, base_currency, 0);
    request.max_slippage_bps = 100;
    Ok(Some(request))
}

struct ValidatePlanRoutes<'a> {
    args: &'a PlanArgs,
    program: &'a CompiledProgram,
    runtime: &'a HpmRuntime,
    header: hpm_rpc::SnapshotHeader,
    erpc: &'a hpm_rpc::ErpcClient,
    snapshot: Option<Arc<PoolSnapshot>>,
    route: Option<RouteRequest>,
    bundle: Option<&'a hpm_domain::AtomicBundle>,
    target: ExecutionTarget,
    sender: Address,
    base_currency: AssetId,
    base_decimals: u8,
    plan_id: hpm_domain::PlanId,
}

#[expect(
    clippy::too_many_lines,
    reason = "initializes pinned execution and routing metadata"
)]
async fn validate_plan_routes(
    ctx: ValidatePlanRoutes<'_>,
) -> Result<hpm_runtime::RouteValidationOutput, CliError> {
    let chain = ctx.header.chain;
    let executor = ctx.args.execution.executor.unwrap_or(ctx.sender);
    let guard = ctx
        .args
        .guard_address
        .as_deref()
        .map(|address| {
            Address::from_str(address).map_err(|_| CliError::usage("invalid --guard-address"))
        })
        .transpose()?;
    let mandate = build_simulation_mandate(chain, ctx.program)?;
    let translated = if ctx.route.is_none() {
        ctx.bundle
            .map(|bundle| crate::lowering_bridge::translate_compiled_calls(ctx.program, bundle))
            .transpose()?
    } else {
        None
    };
    let (calls, native_value) = translated.map_or_else(
        || (Vec::new(), U256::ZERO),
        |bundle| (bundle.calls, bundle.total_native_value),
    );
    let (nonce_res, asset_prices) = tokio::join!(
        ctx.erpc
            .get_transaction_count_pinned(&ctx.header, ctx.sender),
        fetch_pinned_block_asset_prices(
            ctx.erpc,
            ctx.runtime.registry(),
            ctx.header,
            ctx.base_currency,
            ctx.base_decimals,
        ),
    );
    let nonce = nonce_res?;
    let lowering = LoweringRequest {
        bundle_id: ctx.bundle.map_or(0, |bundle| bundle.bundle_id),
        program_id: ctx.program.program_id,
        wave: ctx.bundle.map_or(0, |bundle| bundle.wave),
        required_boundaries: ctx
            .bundle
            .into_iter()
            .flat_map(|bundle| bundle.required_boundaries.iter().copied())
            .collect(),
        chain,
        target: ctx.target,
        sender: ctx.sender,
        executor,
        target_address: executor,
        native_value,
        nonce,
        max_fee_per_gas: 0,
        max_priority_fee_per_gas: 0,
        gas_limit: 2_000_000,
        block_ref: ctx.header.to_block_ref(),
        verified_codehashes: BTreeMap::new(),
        verified_impl_codehashes: BTreeMap::new(),
        sealed_code_pins: Vec::new(),
        mandate_hash: mandate.canonical_hash(),
        expires_at_unix_secs: ctx.header.timestamp.saturating_add(600),
        atomicity: AtomicityRequirement::AtomicSingleTx,
        calls,
        post_condition_guard: None,
        makina: ctx.args.execution.load_makina_context()?,
    };
    let simulation = SimulationContextInput {
        plan_id: ctx.plan_id,
        header: ctx.header,
        block_mode: SimulationBlockMode::HypotheticalChildBlock {
            next_block_number: ctx.header.block_number.saturating_add(1),
            next_timestamp: ctx.header.timestamp.saturating_add(12),
            next_base_fee: None,
        },
        beneficiary: Address::ZERO,
        prevrandao: ctx
            .header
            .prevrandao
            .unwrap_or_else(|| B256::repeat_byte(0x42)),
        base_l1_fee_config: BaseL1FeeConfig::LoadFromPredeploy,
        mandate,
        base_currency: Some(ctx.base_currency),
        postcondition_enforcement: None,
        registry_enforcement: None,
        contract_checks: Vec::new(),
        tracked_balances: Vec::new(),
        tracked_allowances: Vec::new(),
        allowed_spenders: BTreeSet::new(),
        allowed_recipients: BTreeSet::new(),
        managed_accounts: BTreeSet::new(),
        void_return_erc20_allowlist: hpm_sim::default_void_return_erc20_allowlist(chain),
        expected_safe_module: None,
        asset_prices,
        realizable_unwind_override_base: None,
        health_readings: Vec::new(),
        health_probes: Vec::new(),
        expected_outputs: Vec::new(),
        max_call_frames: None,
    };
    Ok(ctx
        .runtime
        .validate_live_routes(hpm_runtime::LiveRouteRequest {
            program: ctx.program,
            bundle: ctx.bundle,
            route: ctx.route,
            snapshot: ctx.snapshot,
            rpc: ctx.erpc,
            backend: ctx.runtime.build_live_fork_db(ctx.header)?,
            lowering: &lowering,
            holder: ctx.sender,
            vm: guard.map(|guard| hpm_lowering::SwapVmConfig {
                guard,
                delta_math: ctx.args.execution.delta_math,
            }),
            simulation: &simulation,
            limit: ctx.args.execution.finalist_limit()?,
        })
        .await?)
}

struct OneInchCompareCtx<'a> {
    args: &'a PlanArgs,
    program: &'a CompiledProgram,
    runtime: &'a HpmRuntime,
    contracts: Arc<hpm_registry::ContractRegistry>,
    chain: Chain,
    sender: Address,
    base_currency: AssetId,
    base_decimals: u8,
    snapshot: Option<&'a PoolSnapshot>,
    local_route: Option<&'a RoutingResult>,
    program_id: hpm_domain::ProgramId,
    plan_id: hpm_domain::PlanId,
    rpc: Option<&'a ManagedErpcClient>,
}

#[expect(
    clippy::too_many_lines,
    reason = "self-contained opt-in 1inch quote fetch, validation, lowering, and local REVM Stage-5 comparison"
)]
async fn run_opt_in_one_inch_revm_compare(
    ctx: OneInchCompareCtx<'_>,
) -> Result<ExternalQuoteComparison, CliError> {
    let args = ctx.args;
    let chain = ctx.chain;
    let sender = ctx.sender;
    let base_currency = ctx.base_currency;

    let (Some(raw_in), Some(raw_out), Some(raw_amt)) = (
        args.swap_in.as_deref(),
        args.swap_out.as_deref(),
        args.swap_amount.as_deref(),
    ) else {
        return Err(CliError::usage(
            "--compare-1inch requires --swap-in <ADDR> --swap-out <ADDR> --swap-amount <RAW_UINT> and an active PoolSnapshot (`hpm index`)",
        ));
    };
    let Some(snap) = ctx.snapshot else {
        return Err(CliError::usage(
            "--compare-1inch requires an active PoolSnapshot in IndexerStore (`hpm index`) to pin snapshot_block_hash for local REVM verification",
        ));
    };
    let Some(local_cand) = ctx.local_route.and_then(|r| {
        r.finalists.iter().find(|candidate| {
            matches!(
                candidate.revm_verified,
                RevmVerificationState::Verified { .. }
            )
        })
    }) else {
        return Err(CliError::usage(
            "--compare-1inch requires a local convex route candidate for apples-to-apples Stage-5 REVM comparison",
        ));
    };
    let guard_address = resolve_explicit_guard_address(args.guard_address.as_deref())?;

    let token_in_addr = Address::from_str(raw_in.trim())
        .map_err(|_| CliError::usage(format!("invalid --swap-in address '{raw_in}'")))?;
    let token_out_addr = Address::from_str(raw_out.trim())
        .map_err(|_| CliError::usage(format!("invalid --swap-out address '{raw_out}'")))?;
    let amount_in = U256::from_str(raw_amt.trim())
        .map_err(|_| CliError::usage(format!("invalid --swap-amount '{raw_amt}'")))?;

    let token_in = AssetId::erc20(chain, token_in_addr);
    let token_out = AssetId::erc20(chain, token_out_addr);

    // Fetch offchain 1inch v6 quote ONLY because `--compare-1inch` was explicitly opted into.
    let endpoint = args.one_inch_url.as_deref().map_or_else(
        || {
            format!(
                "https://api.1inch.dev/swap/v6.0/{}/swap",
                chain.chain_id().0
            )
        },
        String::from,
    );
    let _validated_base = validate_external_quote_url(&endpoint)?;
    let sender_hex = format!("{sender:#x}");
    let quote_url = url::Url::parse_with_params(
        &endpoint,
        &[
            ("src", raw_in.trim()),
            ("dst", raw_out.trim()),
            ("amount", raw_amt.trim()),
            ("from", sender_hex.as_str()),
            ("slippage", "1"),
            ("disableEstimate", "true"),
        ],
    )
    .map_err(|_| CliError::rpc_or_index("invalid 1inch endpoint URL syntax (URL redacted)"))?;

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| CliError::rpc_or_index(format!("failed building 1inch HTTP client: {e}")))?;

    let mut req_builder = http.get(quote_url);

    if let Some(ref key_file) = args.one_inch_api_key_file {
        let token_secret = read_restricted_secret_file(key_file)?;
        let trimmed = token_secret.trim();
        if !trimmed.is_empty() {
            req_builder = req_builder.bearer_auth(trimmed);
        }
    }

    let quote_started = std::time::Instant::now();
    let resp = req_builder.send().await.map_err(|e| {
        CliError::rpc_or_index(format!("1inch v6 quote fetch failed: {}", e.without_url()))
    })?;
    let quote_latency_us = u64::try_from(quote_started.elapsed().as_micros()).unwrap_or(u64::MAX);
    if !resp.status().is_success() {
        return Err(CliError::rpc_or_index(format!(
            "1inch v6 quote endpoint returned HTTP {}",
            resp.status()
        )));
    }
    let quote: OneInchSwapApiResponse = resp.json().await.map_err(|e| CliError::Codec {
        detail: format!("failed parsing 1inch v6 quote JSON: {e}"),
    })?;

    let router_target = Address::from_str(quote.tx.to.trim())
        .map_err(|_| CliError::policy_blocked("1inch v6 quote returned invalid target address"))?;
    let calldata_hex = quote
        .tx
        .data
        .trim()
        .strip_prefix("0x")
        .or_else(|| quote.tx.data.trim().strip_prefix("0X"))
        .unwrap_or_else(|| quote.tx.data.trim());
    let calldata = hex::decode(calldata_hex)
        .map_err(|_| CliError::policy_blocked("1inch v6 quote returned invalid calldata hex"))?;
    if calldata.len() < 4 {
        return Err(CliError::policy_blocked(
            "INV-CLI-05: 1inch v6 quote calldata shorter than 4-byte selector",
        ));
    }
    let quoted_out = parse_external_quoted_out(&quote.dst_amount)?;
    let calldata_hash = compute_external_calldata_hash(&calldata);
    let pinned_block_hash = snap.header.block_hash.to_b256();

    let submission = ExternalQuoteSubmission {
        source: hpm_routing::SwapRouter::ExternalOneInchV6,
        snapshot_block_hash: pinned_block_hash,
        token_in,
        token_out,
        amount_in,
        target: router_target,
        calldata_hash,
        quoted_gross_out: quoted_out,
        quoted_gas_units: quote.tx.gas,
        quote_latency_us,
        block_delta: 0,
    };

    // Pin live EIP-1898 REVM fork DB at the exact `snapshot_block_hash` and simulate via
    // `HpmRuntime::simulate_and_compare_external_quote` (NEVER trusting offchain quote!).
    let managed = ctx
        .rpc
        .ok_or_else(|| CliError::rpc_or_index("no RPC client for pinned swap verification"))?;
    let erpc = managed.client();
    let CompareOneInchPinnedContext {
        header,
        router_codehash,
        nonce,
        gas_quote,
        asset_prices,
    } = fetch_compare_one_inch_pinned_context(
        erpc.as_ref(),
        ctx.contracts.as_ref(),
        chain,
        snap.header.block_number,
        guard_address,
        router_target,
        sender,
        base_currency,
        ctx.base_decimals,
    )
    .await?;

    let selector_arr: [u8; 4] = [
        *calldata.first().unwrap_or(&0),
        *calldata.get(1).unwrap_or(&0),
        *calldata.get(2).unwrap_or(&0),
        *calldata.get(3).unwrap_or(&0),
    ];
    let native_value = match token_in.kind {
        AssetKind::Native => amount_in,
        AssetKind::Erc20(_) => U256::ZERO,
    };
    let expires_at = header.timestamp.saturating_add(600);
    let mut verified_codehashes = BTreeMap::new();
    verified_codehashes.insert(router_target, router_codehash);

    // Bind `--compare-1inch` strictly to the governing strategy mandate (never runtime default).
    let sim_mandate = build_simulation_mandate(chain, ctx.program)?;
    let sim_mandate_hash = sim_mandate.canonical_hash();

    let live_rt = HpmRuntime::new(
        RuntimeConfig::strict_defaults(base_currency)?,
        Arc::clone(&ctx.contracts),
    )
    .with_erpc(Arc::clone(&erpc));

    // Lower external 1inch swap quote as a single raw-calldata EOA transaction (`ExecutionTarget::RawCalldata`)
    // because `Multicall3` forbids opaque `raw_calldata_override` (`E5005`), while preserving
    // strict `RegistryEnforcement::RequireManifestForCertification` and onchain guard verification above.
    let lowering_req = LoweringRequest {
        bundle_id: 999,
        program_id: ctx.program_id,
        wave: 0,
        required_boundaries: Vec::new(),
        chain,
        target: ExecutionTarget::RawCalldata,
        sender,
        executor: sender,
        target_address: router_target,
        native_value,
        nonce,
        max_fee_per_gas: gas_quote
            .base_fee_wei
            .saturating_mul(2)
            .saturating_add(gas_quote.priority_fee_wei),
        max_priority_fee_per_gas: gas_quote.priority_fee_wei,
        gas_limit: quote.tx.gas.max(500_000),
        block_ref: header.to_block_ref(),
        verified_codehashes,
        verified_impl_codehashes: BTreeMap::new(),
        sealed_code_pins: vec![SealedCodePin {
            address: router_target,
            expected_runtime_codehash: router_codehash,
            invoked_selectors: vec![selector_arr],
            proxy: SealedProxyExpectation::None,
        }],
        mandate_hash: sim_mandate_hash,
        expires_at_unix_secs: expires_at,
        atomicity: AtomicityRequirement::AtomicSingleTx,
        calls: vec![LoweringCall {
            target: router_target,
            selector: Some(selector_arr),
            raw_calldata_override: Some(bytes::Bytes::copy_from_slice(&calldata)),
            call_kind: if native_value > U256::ZERO {
                CallKind::CallWithValue
            } else {
                CallKind::Call
            },
            native_value,
            args: Vec::new(),
            return_mode: ReturnCaptureMode::Discard,
            caller_context: CallerContextRequirement::ContextAgnostic,
            failure_mode: CallFailureMode::MustSucceed,
        }],
        post_condition_guard: None,
        makina: None,
    };

    let ext_lowering_policy = LoweringPolicy {
        raw_calldata: RawCalldataPolicy::Allowed,
        post_condition_guard_policy: PostConditionGuardPolicy::AllowUnguardedSequential,
        erc20_return_policy: SafeErc20ReturnPolicy::RecordManifestForPostVerification,
        ..LoweringPolicy::default()
    };

    let fork_db = live_rt.build_live_fork_db(header)?;

    let mut allowed_recipients = BTreeSet::new();
    allowed_recipients.insert(sender);
    allowed_recipients.insert(router_target);

    let sim_ctx = SimulationContextInput {
        plan_id: ctx.plan_id,
        header,
        block_mode: SimulationBlockMode::HypotheticalChildBlock {
            next_block_number: header.block_number.saturating_add(1),
            next_timestamp: header.timestamp.saturating_add(12),
            next_base_fee: None,
        },
        beneficiary: Address::ZERO,
        prevrandao: header
            .prevrandao
            .filter(|p| !p.is_zero())
            .unwrap_or_else(|| B256::repeat_byte(0x42)),
        base_l1_fee_config: BaseL1FeeConfig::LoadFromPredeploy,
        mandate: sim_mandate,
        base_currency: Some(base_currency),
        postcondition_enforcement: Some(PostConditionEnforcement::AllowUnguardedDryRun),
        registry_enforcement: Some(RegistryEnforcement::RequireManifestForCertification),
        contract_checks: Vec::new(),
        tracked_balances: vec![
            TrackedBalanceQuery {
                account: sender,
                token: token_in_addr,
            },
            TrackedBalanceQuery {
                account: sender,
                token: token_out_addr,
            },
        ],
        tracked_allowances: Vec::new(),
        allowed_spenders: BTreeSet::new(),
        allowed_recipients,
        managed_accounts: BTreeSet::new(),
        void_return_erc20_allowlist: hpm_sim::default_void_return_erc20_allowlist(chain),
        expected_safe_module: None,
        asset_prices,
        realizable_unwind_override_base: None,
        health_readings: Vec::new(),
        health_probes: Vec::new(),
        expected_outputs: Vec::new(),
        max_call_frames: None,
    };

    let compared =
        ctx.runtime
            .simulate_and_compare_external_quote(ExternalQuoteCompareRequest {
                local_candidate: local_cand,
                external_submission: &submission,
                external_calldata: &calldata,
                external_lowering_request: &lowering_req,
                lowering_policy: Some(&ext_lowering_policy),
                backend: fork_db,
                sim_context: sim_ctx,
                recipient: sender,
                pool_snapshot: snap,
                opt_in: ExternalQuoteOptIn::AllowedOneInchV6,
                now_unix_secs: current_unix_secs(),
            })?;

    // Keep loopback relay alive until REVM 43 has completed all fork reads.

    Ok(compared.comparison)
}

#[derive(Debug)]
pub(crate) struct CompareOneInchPinnedContext {
    pub(crate) header: hpm_rpc::SnapshotHeader,
    pub(crate) router_codehash: B256,
    pub(crate) nonce: u64,
    pub(crate) gas_quote: hpm_rpc::PinnedGasQuote,
    pub(crate) asset_prices: BTreeMap<AssetId, AssetBasePrice>,
}

/// Fetches pinned block context for `--compare-1inch` in 2 concurrent RPC rounds:
/// Round 1 pins `header`; Round 2 concurrently fetches guard/router code, sender nonce,
/// pinned gas quote, and canonical `AaveV3Oracle` asset prices via `tokio::try_join!`.
#[expect(
    clippy::too_many_arguments,
    reason = "cohesive 2-round pinned RPC context loader for --compare-1inch REVM verification"
)]
pub(crate) async fn fetch_compare_one_inch_pinned_context(
    erpc: &hpm_rpc::ErpcClient,
    contracts: &hpm_registry::ContractRegistry,
    chain: Chain,
    block_number: u64,
    guard_address: Address,
    router_target: Address,
    sender: Address,
    base_currency: AssetId,
    base_decimals: u8,
) -> Result<CompareOneInchPinnedContext, CliError> {
    let header = erpc
        .fetch_snapshot_header(chain, BlockNumberOrTag::Number(block_number))
        .await?;

    let (guard_code, router_code, nonce, gas_quote, asset_prices) = tokio::try_join!(
        erpc.get_code_pinned(&header, guard_address),
        erpc.get_code_pinned(&header, router_target),
        erpc.get_transaction_count_pinned(&header, sender),
        erpc.fetch_pinned_gas_quote(&header),
        async {
            Ok::<BTreeMap<AssetId, AssetBasePrice>, hpm_rpc::RpcError>(
                fetch_pinned_block_asset_prices(
                    erpc,
                    contracts,
                    header,
                    base_currency,
                    base_decimals,
                )
                .await,
            )
        },
    )?;

    let guard_codehash = keccak256(guard_code.as_ref());
    if guard_code.is_empty() || guard_codehash != CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH {
        return Err(CliError::policy_blocked(format!(
            "FC-10: --guard-address {guard_address:#x} at block #{} does not match CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH ({CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH:#x})",
            header.block_number
        )));
    }
    let router_codehash = keccak256(router_code.as_ref());

    Ok(CompareOneInchPinnedContext {
        header,
        router_codehash,
        nonce,
        gas_quote,
        asset_prices,
    })
}

async fn fetch_pinned_block_asset_prices(
    erpc: &hpm_rpc::ErpcClient,
    registry: &hpm_registry::ContractRegistry,
    header: hpm_rpc::SnapshotHeader,
    base_currency: AssetId,
    base_decimals: u8,
) -> BTreeMap<AssetId, AssetBasePrice> {
    let report = match fetch_canonical_block_pricing(
        erpc,
        registry,
        &[header],
        base_currency,
        base_decimals,
    )
    .await
    {
        Ok(report) => report,
        Err(error) => {
            let error = error.to_string();
            tracing::warn!(block = header.block_number, error = %hpm_rpc::excerpt(&error), "simulating without oracle prices");
            return BTreeMap::new();
        }
    };
    let wad = U256::from(1_000_000_000_000_000_000u128);
    let mut prices = BTreeMap::new();
    for (&(blk, token_addr), price_known) in &report.table.by_block_and_token {
        if blk != header.block_number {
            continue;
        }
        let Known::Known(quote) = price_known else {
            continue;
        };
        let Some(token_unit) = U256::from(10u64).checked_pow(U256::from(quote.decimals)) else {
            continue;
        };
        let Some(den) = token_unit.checked_mul(wad) else {
            continue;
        };
        if !den.is_zero() && !quote.price_base_e18.is_zero() {
            let _ = prices.insert(
                AssetId::erc20(header.chain, token_addr),
                AssetBasePrice {
                    num: quote.price_base_e18,
                    den,
                },
            );
        }
    }
    if let Some(Known::Known(native_quote)) = report.table.native_by_block.get(&header.block_number)
        && let Some(native_unit) = U256::from(10u64).checked_pow(U256::from(native_quote.decimals))
        && let Some(den) = native_unit.checked_mul(wad)
        && !den.is_zero()
        && !native_quote.price_base_e18.is_zero()
    {
        let _ = prices.insert(
            AssetId::native(header.chain),
            AssetBasePrice {
                num: native_quote.price_base_e18,
                den,
            },
        );
    }
    let _ = prices.insert(base_currency, AssetBasePrice::one());
    let weth_asset = AssetId::erc20(header.chain, weth_for_chain(header.chain));
    let native_asset = AssetId::native(header.chain);
    if base_currency == native_asset {
        let _ = prices.entry(weth_asset).or_insert_with(AssetBasePrice::one);
    } else if base_currency == weth_asset {
        let _ = prices
            .entry(native_asset)
            .or_insert_with(AssetBasePrice::one);
    }
    prices
}

#[cfg(test)]
fn validate_local_candidate_plan_parity(
    local_cand: &RouteCandidate,
    snapshot: &PoolSnapshot,
    header_block_hash: B256,
    token_in: AssetId,
    token_out: AssetId,
    expected_amount_in: U256,
) -> Result<(), CliError> {
    if local_cand.plan.legs.is_empty() {
        return Err(CliError::policy_blocked(
            "INV-CLI-05: local route candidate has zero executable swap legs",
        ));
    }
    if local_cand.plan.snapshot_block_hash != header_block_hash
        || snapshot.header.block_hash.to_b256() != header_block_hash
    {
        return Err(CliError::policy_blocked(
            "INV-CLI-05: local route candidate snapshot_block_hash disagrees with pinned block header",
        ));
    }
    if expected_amount_in.is_zero() {
        return Err(CliError::policy_blocked(
            "INV-CLI-05: local route candidate expected_amount_in must be > 0",
        ));
    }
    let planned_in = local_cand
        .plan
        .net_in_by_token
        .iter()
        .find_map(|(a, v)| (*a == token_in).then_some(*v))
        .unwrap_or(U256::ZERO);
    if planned_in != expected_amount_in {
        return Err(CliError::policy_blocked(format!(
            "INV-CLI-05: local route candidate net_in_by_token ({planned_in}) disagrees with requested swap amount ({expected_amount_in})"
        )));
    }
    let planned_out = local_cand
        .plan
        .net_out_by_token
        .iter()
        .find_map(|(a, v)| (*a == token_out).then_some(*v))
        .unwrap_or(U256::ZERO);
    if planned_out.is_zero() {
        return Err(CliError::policy_blocked(
            "INV-CLI-05: local route candidate net_out_by_token has zero expected output",
        ));
    }
    Ok(())
}

#[cfg(test)]
struct LocalCandidateBuildInput<'a> {
    local_cand: &'a RouteCandidate,
    snapshot: &'a PoolSnapshot,
    contracts: &'a hpm_registry::ContractRegistry,
    chain: Chain,
    sender: Address,
    token_in: AssetId,
    token_out: AssetId,
    amount_in: U256,
    expires_at: u64,
}

/// Derives the local executable STRICTLY from `local_cand.plan.legs` via the shared canonical
/// [`SwapBatchLowering::encode_route_plan_calls`] encoder.
///
/// FAILS CLOSED whenever any leg's venue cannot be synthesized directly from `local_cand.plan.legs`
/// and the manifest — NEVER falls back to unrelated strategy `program.contract_calls`!
#[cfg(test)]
fn build_local_candidate_executable<F>(
    input: &LocalCandidateBuildInput<'_>,
    resolve_venue: F,
) -> Result<EncodedSwapBatch, CliError>
where
    F: Fn(
        &SwapLeg,
        &PoolSnapshot,
        &hpm_registry::ContractRegistry,
        Chain,
    ) -> Result<SwapVenueEncoding, CliError>,
{
    let legs = &input.local_cand.plan.legs;
    let mut batch_legs = Vec::with_capacity(legs.len());
    for leg in legs {
        let venue = resolve_venue(leg, input.snapshot, input.contracts, input.chain)?;
        batch_legs.push(SwapBatchLeg {
            pool_address: leg.pool_address,
            token_in: leg.token_in,
            token_out: leg.token_out,
            amount_in: leg.amount_in,
            min_amount_out: leg.min_amount_out,
            venue,
        });
    }

    let mut zero_reset_tokens = BTreeSet::new();
    zero_reset_tokens.insert((Chain::EthereumMainnet, MAINNET_USDT_ADDRESS));

    SwapBatchLowering::encode_route_plan_calls(&SwapBatchPlan {
        chain: input.chain,
        holder: input.sender,
        // Direct holder-originated EOA execution: ZERO allowance to permissionless public
        // Multicall3, and intermediate & final tokens stay strictly in `holder`'s custody!
        executor: input.sender,
        token_in: input.token_in,
        token_out: input.token_out,
        total_amount_in: input.amount_in,
        deadline: input.expires_at,
        legs: &batch_legs,
        zero_reset_tokens: &zero_reset_tokens,
    })
    .map_err(|err| {
        CliError::policy_blocked(format!(
            "INV-CLI-05: failed synthesizing local candidate swap batch from RoutePlan legs (refusing fallback to unrelated strategy contract_calls): {err}"
        ))
    })
}

#[cfg(test)]
fn parse_signed_delta_u256(raw: &str) -> Result<(bool, U256), CliError> {
    let trimmed = raw.trim();
    if let Some(neg) = trimmed.strip_prefix('-') {
        let mag = U256::from_str_radix(neg, 10).map_err(|_| {
            CliError::policy_blocked(format!(
                "INV-CLI-05: malformed negative REVM token delta '{trimmed}'"
            ))
        })?;
        Ok((true, mag))
    } else {
        let pos = trimmed.strip_prefix('+').unwrap_or(trimmed);
        let mag = U256::from_str_radix(pos, 10).map_err(|_| {
            CliError::policy_blocked(format!(
                "INV-CLI-05: malformed positive REVM token delta '{trimmed}'"
            ))
        })?;
        Ok((false, mag))
    }
}

#[cfg(test)]
fn extract_local_input_debit(
    report: &hpm_domain::SimulationReport,
    sender: Address,
    token_in: AssetId,
    revm_total_native_fee_wei: U256,
) -> Result<U256, CliError> {
    let in_delta = report
        .token_deltas
        .iter()
        .find(|d| d.account == sender && d.asset == token_in)
        .ok_or_else(|| {
            CliError::policy_blocked(
                "INV-CLI-05: local REVM simulation missing sender input_token delta",
            )
        })?;
    let (in_is_neg, in_mag) = parse_signed_delta_u256(&in_delta.delta_raw_signed)?;
    if !in_is_neg {
        return Err(CliError::policy_blocked(
            "INV-CLI-05: local REVM simulation sender input_token delta was not a debit",
        ));
    }
    match token_in.kind {
        AssetKind::Native => in_mag
            .checked_sub(revm_total_native_fee_wei)
            .ok_or_else(|| {
                CliError::policy_blocked(
                    "INV-CLI-05: local REVM sender native debit smaller than total native fee",
                )
            }),
        AssetKind::Erc20(_) => Ok(in_mag),
    }
}

#[cfg(test)]
fn extract_local_output_credit(
    report: &hpm_domain::SimulationReport,
    sender: Address,
    token_out: AssetId,
    revm_total_native_fee_wei: U256,
) -> Result<U256, CliError> {
    let out_delta = report
        .token_deltas
        .iter()
        .find(|d| d.account == sender && d.asset == token_out)
        .ok_or_else(|| {
            CliError::policy_blocked(
                "INV-CLI-05: local REVM simulation missing sender output_token delta",
            )
        })?;
    let (out_is_neg, out_mag) = parse_signed_delta_u256(&out_delta.delta_raw_signed)?;
    let observed_gross_out = match token_out.kind {
        AssetKind::Native => {
            if out_is_neg {
                revm_total_native_fee_wei
                    .checked_sub(out_mag)
                    .ok_or_else(|| {
                        CliError::policy_blocked(
                            "INV-CLI-05: local REVM produced net negative native output",
                        )
                    })?
            } else {
                out_mag
                    .checked_add(revm_total_native_fee_wei)
                    .ok_or_else(|| {
                        CliError::policy_blocked(
                            "INV-CLI-05: local REVM native output overflowed U256",
                        )
                    })?
            }
        }
        AssetKind::Erc20(_) => {
            if out_is_neg {
                return Err(CliError::policy_blocked(
                    "INV-CLI-05: local REVM simulation produced negative sender output_token delta",
                ));
            }
            out_mag
        }
    };
    if observed_gross_out.is_zero() {
        return Err(CliError::policy_blocked(
            "INV-CLI-05: local REVM simulation produced zero sender output_token credit",
        ));
    }
    Ok(observed_gross_out)
}

#[cfg(test)]
struct LocalReconcileInput<'a> {
    local_cand: &'a RouteCandidate,
    snapshot: &'a PoolSnapshot,
    header_block_hash: B256,
    sender: Address,
    token_in: AssetId,
    token_out: AssetId,
    expected_amount_in: U256,
    output_floors: &'a [SwapOutputFloor],
    report: &'a hpm_domain::SimulationReport,
    call_frames: &'a [hpm_sim::CallFrame],
}

#[cfg(test)]
fn verify_candidate_pool_frames(
    legs: &[SwapLeg],
    call_frames: &[hpm_sim::CallFrame],
) -> Result<(), CliError> {
    for leg in legs {
        let pool_addr = leg.pool_address;
        let leg_executed = call_frames.iter().any(|f| {
            f.target == pool_addr
                && f.committed
                && f.succeeded
                && matches!(f.kind, CallFrameKind::Call | CallFrameKind::DelegateCall)
        });
        if !leg_executed {
            return Err(CliError::policy_blocked(format!(
                "INV-CLI-05: local REVM simulation never committed a state-changing call to candidate route pool {:#x} (StaticCall/reverted frames are rejected)",
                leg.pool_address
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
fn verify_swap_output_floors(
    output_floors: &[SwapOutputFloor],
    report: &hpm_domain::SimulationReport,
    revm_total_native_fee_wei: U256,
) -> Result<(), CliError> {
    for floor in output_floors {
        let observed = extract_local_output_credit(
            report,
            floor.recipient,
            floor.token,
            revm_total_native_fee_wei,
        )?;
        if observed < floor.min_amount_out {
            return Err(CliError::policy_blocked(format!(
                "INV-CLI-05: local REVM realized output ({observed}) for {} on {:#x} fell below required SwapOutputFloor min_amount_out ({})",
                floor.token, floor.recipient, floor.min_amount_out
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
fn ensure_atomic_output_floor_enforcement(executable: &EncodedSwapBatch) -> Result<(), CliError> {
    if executable.requires_output_floor_guard()
        && !matches!(executable, EncodedSwapBatch::PrivateExecutorBatch { .. })
    {
        return Err(CliError::policy_blocked(
            "INV-CLI-05 / ADR-029: route requires an atomic post-condition output floor guard (e.g. ERC-4626 deposit/redeem lacks a native min_amount_out parameter), which cannot be enforced atomically on a non-atomic EOA RawCalldata path; configure a private atomic single-tx executor (Weiroll / Safe / PrivateExecutorBatch) instead of emitting an unguarded or separate post-tx EOA call",
        ));
    }
    Ok(())
}

/// Fail-closed local-candidate REVM reconciliation (`#613` #2 & #3, `#633` P1 #9):
/// 1. Proves pinned snapshot block & route-plan input/output parity.
/// 2. Proves every `SwapLeg::pool_address` of `local_cand.plan.legs` executed a state-changing
///    call (`Call` / `DelegateCall`, NEVER read-only `StaticCall`) and committed inside the REVM
///    `call_frames` trace.
/// 3. Proves sender's `token_in` debit strictly equals `expected_amount_in` and sender's
///    `token_out` gross credit is strictly positive and meets every terminal leg's `min_amount_out`.
/// 4. Deducts REVM's native gas fee converted into `token_out` units via
///    `convert_wei_fee_to_token_units_ceil` (identical pricing basis as external 1inch receipts)
///    so both sides are ranked fairly after gas!
#[cfg(test)]
fn reconcile_local_candidate_simulation(
    input: &LocalReconcileInput<'_>,
) -> Result<RevmVerificationState, CliError> {
    validate_local_candidate_plan_parity(
        input.local_cand,
        input.snapshot,
        input.header_block_hash,
        input.token_in,
        input.token_out,
        input.expected_amount_in,
    )?;

    if !input.report.success || input.report.certificate.is_none() {
        return Err(CliError::policy_blocked(
            "INV-CLI-05: local route candidate REVM simulation failed or lacked a SimulationCertificate",
        ));
    }
    let observed_gas_used = input.report.gas_breakdown.tx_gas_used;
    if observed_gas_used == 0 {
        return Err(CliError::policy_blocked(
            "INV-CLI-05: local route candidate REVM gas_breakdown.tx_gas_used must be > 0",
        ));
    }
    let revm_total_native_fee_wei =
        U256::from_str_radix(input.report.gas_breakdown.total_native_fee_wei.trim(), 10).map_err(
            |_| {
                CliError::policy_blocked(
                    "INV-CLI-05: malformed total_native_fee_wei in local REVM gas breakdown",
                )
            },
        )?;

    verify_candidate_pool_frames(&input.local_cand.plan.legs, input.call_frames)?;

    // 2. Prove sender's input token debit strictly matches `expected_amount_in`.
    let observed_input_debited = extract_local_input_debit(
        input.report,
        input.sender,
        input.token_in,
        revm_total_native_fee_wei,
    )?;
    if observed_input_debited != input.expected_amount_in {
        return Err(CliError::policy_blocked(format!(
            "INV-CLI-05: local REVM sender input debit ({observed_input_debited}) disagrees with local candidate amount_in ({})",
            input.expected_amount_in
        )));
    }

    // 3. Prove sender's output token gross credit is strictly positive and meets every terminal
    //    leg's `min_amount_out` floor.
    let observed_gross_out = extract_local_output_credit(
        input.report,
        input.sender,
        input.token_out,
        revm_total_native_fee_wei,
    )?;
    let mut terminal_min_out = U256::ZERO;
    for leg in &input.local_cand.plan.legs {
        if leg.token_out == input.token_out {
            terminal_min_out = terminal_min_out.saturating_add(leg.min_amount_out);
        }
    }
    if observed_gross_out < terminal_min_out {
        return Err(CliError::policy_blocked(format!(
            "INV-CLI-05: local REVM sender output credit ({observed_gross_out}) fell below terminal route min_amount_out ({terminal_min_out})"
        )));
    }
    verify_swap_output_floors(input.output_floors, input.report, revm_total_native_fee_wei)?;

    // 4. Convert local REVM native gas fee into output-token units using the IDENTICAL pinned
    //    `PoolSnapshot` pricing basis used by `hpm-sim::simulate_verified_external_quote`, and
    //    deduct it ONCE so both local and external candidates are compared fairly after gas!
    let out_token_addr = match input.token_out.kind {
        AssetKind::Native => Address::ZERO,
        AssetKind::Erc20(addr) => addr,
    };
    let out_token_id = input.snapshot.token_id(out_token_addr).ok_or_else(|| {
        CliError::policy_blocked(
            "INV-CLI-05: output_token missing from pinned PoolSnapshot for local gas fee conversion",
        )
    })?;
    let local_fee_in_out_units = convert_wei_fee_to_token_units_ceil(
        input.snapshot,
        revm_total_native_fee_wei,
        out_token_id,
    )
    .map_err(|e| {
        CliError::policy_blocked(format!(
            "INV-CLI-05: failed converting local REVM native fee to output token units: {e}"
        ))
    })?;
    if revm_total_native_fee_wei > U256::ZERO && local_fee_in_out_units.is_zero() {
        return Err(CliError::policy_blocked(
            "INV-CLI-05: local REVM native fee conversion yielded zero output-token fee on non-zero native gas fee",
        ));
    }
    let observed_net_out = observed_gross_out.saturating_sub(local_fee_in_out_units);
    let observed_net_value_base = input
        .report
        .dual_valuation
        .swap_realizable_base
        .as_deref()
        .or(input.report.dual_valuation.onchain_mark_base.as_deref())
        .and_then(|s| U256::from_str(s.trim()).ok())
        .unwrap_or(U256::ZERO);

    Ok(RevmVerificationState::Verified {
        observed_net_out,
        observed_gas_used,
        observed_net_value_base,
    })
}

fn resolve_explicit_guard_address(raw: Option<&str>) -> Result<Address, CliError> {
    let Some(val) = raw else {
        return Err(CliError::policy_blocked(
            "FC-10: --compare-1inch requires an explicit deployed --guard-address verified onchain to match CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH (refusing to substitute offline witness guard)",
        ));
    };
    let parsed = Address::from_str(val.trim())
        .map_err(|_| CliError::usage(format!("invalid --guard-address '{val}'")))?;
    if parsed.is_zero() {
        return Err(CliError::usage("--guard-address must be non-zero"));
    }
    Ok(parsed)
}

fn validate_external_quote_url(raw: &str) -> Result<url::Url, CliError> {
    let parsed = crate::rpc_bridge::validate_rpc_url_not_banned(raw)?;
    let host_lower = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let is_loopback = matches!(
        host_lower.as_str(),
        "127.0.0.1" | "localhost" | "[::1]" | "::1"
    );
    if parsed.scheme() != "https" && !is_loopback {
        return Err(CliError::policy_blocked(
            "INV-CLI-05: --one-inch-url must use https:// (plain http:// is restricted strictly to loopback mocks)",
        ));
    }
    Ok(parsed)
}

fn read_restricted_secret_file(path: &Path) -> Result<zeroize::Zeroizing<String>, CliError> {
    let mut file = fs::File::open(path).map_err(|e| CliError::io("open 1inch API key file", e))?;
    let meta = file
        .metadata()
        .map_err(|e| CliError::io("fstat 1inch API key file", e))?;
    if !meta.is_file() {
        return Err(CliError::policy_blocked(format!(
            "INV-CLI-06: secret path '{}' must be a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let perm = meta.permissions().mode() & 0o777;
        if perm != 0o400 && perm != 0o600 {
            return Err(CliError::policy_blocked(format!(
                "INV-CLI-06: secret file '{}' has disallowed mode {:04o}; exact mode 0400 or 0600 required",
                path.display(),
                perm
            )));
        }
    }
    let mut raw = zeroize::Zeroizing::new(String::new());
    file.read_to_string(&mut raw)
        .map_err(|e| CliError::io("read 1inch API key file", e))?;
    Ok(raw)
}

fn parse_external_quoted_out(raw: &str) -> Result<U256, CliError> {
    U256::from_str(raw.trim()).map_err(|_| {
        CliError::policy_blocked("INV-CLI-05: 1inch v6 quote returned malformed dstAmount")
    })
}

#[cfg(test)]
mod tests {
    fn resolve_legacy_test_venue(
        leg: &hpm_routing::SwapLeg,
        snapshot: &PoolSnapshot,
        contracts: &hpm_registry::ContractRegistry,
        chain: Chain,
    ) -> Result<hpm_lowering::SwapVenueEncoding, CliError> {
        hpm_runtime::resolve_swap_leg_venue_with(
            leg,
            snapshot,
            contracts,
            chain,
            hpm_protocols::amm_registry::router_for_venue,
        )
        .map_err(|err| CliError::policy_blocked(format!("INV-CLI-05: {err}")))
    }

    use std::fs;
    use std::path::Path;

    use alloy_primitives::{Address, B256, U256};
    use hpm_domain::{AssetId, Chain};
    use hpm_pool_state::PoolSnapshot;

    use super::{
        parse_external_quoted_out, read_restricted_secret_file, resolve_explicit_guard_address,
        validate_external_quote_url,
    };
    use crate::error::CliError;

    #[test]
    fn external_quote_url_enforces_https_or_loopback_and_blocks_banned_vendors()
    -> Result<(), String> {
        match validate_external_quote_url("http://untrusted.example.com/swap") {
            Err(CliError::PolicyBlocked { .. }) => {}
            other => {
                return Err(format!(
                    "non-HTTPS non-loopback URL must be PolicyBlocked, got {other:?}"
                ));
            }
        }
        if validate_external_quote_url("https://etherscan.example/api").is_ok() {
            return Err(String::from("banned vendor URL must be rejected"));
        }
        validate_external_quote_url("http://127.0.0.1:9999/swap")
            .map_err(|e| format!("loopback mock URL should succeed: {e}"))?;
        validate_external_quote_url("https://api.1inch.dev/swap/v6.0/8453/swap")
            .map_err(|e| format!("https 1inch URL should succeed: {e}"))?;
        Ok(())
    }

    #[tokio::test]
    async fn plan_fails_fast_on_missing_file_and_bad_var_without_touching_workspace()
    -> Result<(), String> {
        use super::{PlanArgs, run};
        use crate::lowering_bridge::ExecutionOptions;
        use crate::output::{CliTheme, ColorMode, OutputFormat, TerminalStyle};

        let broken_workspace = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
        let contracts_dir = broken_workspace.path().join("contracts");
        fs::create_dir_all(&contracts_dir).map_err(|e| format!("mkdir contracts: {e}"))?;
        fs::write(contracts_dir.join("manifest.toml"), "not valid toml {{{")
            .map_err(|e| format!("write corrupt manifest: {e}"))?;
        let data_dir = broken_workspace.path().join(".hpm");
        let style = TerminalStyle::resolve(ColorMode::Never, CliTheme::GlacierDark);
        let default_exec = || ExecutionOptions {
            finalists: 5,
            executor: None,
            makina_context: None,
            delta_math: None,
        };

        // Missing file fails with CliError::Io (exit 7) before workspace loading (even with bad --var).
        let missing_args = PlanArgs {
            file: broken_workspace.path().join("does-not-exist.hcl"),
            backend: None,
            execution: default_exec(),
            async_mode: None,
            vars: vec![String::from("BAD")],
            compare_1inch: false,
            one_inch_url: None,
            one_inch_api_key_file: None,
            swap_in: None,
            swap_out: None,
            swap_amount: None,
            rpc_url: None,
            guard_address: None,
            json: false,
        };
        let Err(missing_err) = Box::pin(run(
            &missing_args,
            Some(broken_workspace.path()),
            data_dir.as_path(),
            "http://127.0.0.1:4000",
            "USDC",
            OutputFormat::Human,
            style,
        ))
        .await
        else {
            return Err(String::from("missing file must fail fast"));
        };
        if !matches!(missing_err, CliError::Io { .. }) || missing_err.exit_code_u8() != 7 {
            return Err(format!(
                "expected CliError::Io (exit 7), got {missing_err:?} (exit {})",
                missing_err.exit_code_u8()
            ));
        }

        // Invalid --var fails with CliError::Usage (exit 7) before workspace loading.
        let existing_file = broken_workspace.path().join("minimal.hcl");
        fs::write(&existing_file, "# empty\n").map_err(|e| format!("write minimal.hcl: {e}"))?;
        let bad_var_args = PlanArgs {
            file: existing_file,
            backend: None,
            execution: default_exec(),
            async_mode: None,
            vars: vec![String::from("BAD")],
            compare_1inch: false,
            one_inch_url: None,
            one_inch_api_key_file: None,
            swap_in: None,
            swap_out: None,
            swap_amount: None,
            rpc_url: None,
            guard_address: None,
            json: false,
        };
        let Err(bad_var_err) = Box::pin(run(
            &bad_var_args,
            Some(broken_workspace.path()),
            data_dir.as_path(),
            "http://127.0.0.1:4000",
            "USDC",
            OutputFormat::Human,
            style,
        ))
        .await
        else {
            return Err(String::from("invalid --var must fail fast"));
        };
        if !matches!(
            bad_var_err,
            CliError::Usage { ref detail } if detail.contains("invalid --var 'BAD'")
        ) || bad_var_err.exit_code_u8() != 7
        {
            return Err(format!(
                "expected CliError::Usage for BAD (exit 7), got {bad_var_err:?} (exit {})",
                bad_var_err.exit_code_u8()
            ));
        }
        Ok(())
    }

    #[test]
    fn compare_1inch_requires_explicit_non_zero_guard_address() -> Result<(), String> {
        match resolve_explicit_guard_address(None) {
            Err(CliError::PolicyBlocked { .. }) => {}
            other => {
                return Err(format!(
                    "missing --guard-address must fail closed with PolicyBlocked, got {other:?}"
                ));
            }
        }
        if resolve_explicit_guard_address(Some("0x0000000000000000000000000000000000000000"))
            .is_ok()
        {
            return Err(String::from("zero --guard-address must fail"));
        }
        let parsed =
            resolve_explicit_guard_address(Some("0x1111111111111111111111111111111111111111"))
                .map_err(|e| format!("valid guard address failed: {e}"))?;
        if parsed.is_zero() {
            return Err(String::from("parsed guard address unexpectedly zero"));
        }
        Ok(())
    }

    #[test]
    fn malformed_dst_amount_fails_closed() -> Result<(), String> {
        match parse_external_quoted_out("not-a-uint") {
            Err(CliError::PolicyBlocked { .. }) => {}
            other => {
                return Err(format!(
                    "malformed dstAmount must fail closed with PolicyBlocked, got {other:?}"
                ));
            }
        }
        let parsed = parse_external_quoted_out(" 123456789 ")
            .map_err(|e| format!("valid dstAmount failed: {e}"))?;
        if parsed != U256::from(123_456_789u64) {
            return Err(format!("unexpected parsed U256: {parsed}"));
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn secret_key_file_enforces_fstat_regular_file_and_exact_0400_or_0600() -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
        match read_restricted_secret_file(dir.path()) {
            Err(CliError::PolicyBlocked { .. }) => {}
            other => {
                return Err(format!(
                    "directory secret path must fail closed with PolicyBlocked, got {other:?}"
                ));
            }
        }

        let path = dir.path().join("api.key");
        fs::write(&path, "top-secret-token\n").map_err(|e| format!("write key: {e}"))?;

        for disallowed_mode in [0o644u32, 0o700, 0o640, 0o666] {
            fs::set_permissions(&path, fs::Permissions::from_mode(disallowed_mode))
                .map_err(|e| format!("chmod {disallowed_mode:o}: {e}"))?;
            match read_restricted_secret_file(&path) {
                Err(CliError::PolicyBlocked { .. }) => {}
                other => {
                    return Err(format!(
                        "mode {disallowed_mode:04o} key file must fail closed with PolicyBlocked, got {other:?}"
                    ));
                }
            }
        }

        for allowed_mode in [0o600u32, 0o400] {
            fs::set_permissions(&path, fs::Permissions::from_mode(allowed_mode))
                .map_err(|e| format!("chmod {allowed_mode:o}: {e}"))?;
            let secret = read_restricted_secret_file(&path)
                .map_err(|e| format!("mode {allowed_mode:04o} key file should succeed: {e}"))?;
            if secret.trim() != "top-secret-token" {
                return Err(format!("unexpected secret contents: {}", secret.trim()));
            }
        }
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        Ok(())
    }

    fn build_test_snapshot_with_uni_v2_and_v3(
        chain: Chain,
        block_hash: B256,
        token0_addr: Address,
        token1_addr: Address,
        uni_v2_pool: Address,
        uni_v3_pool: Address,
    ) -> PoolSnapshot {
        use hpm_domain::BlockRef;
        use hpm_pool_state::{
            AddressBytes, ClmmSoA, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId,
            PoolKindTag, PoolLocator, PoolSnapshotHeader, RangeU32, TickPageStore,
            TickWordCoverage, TokenFlags, TokenId, TokenMeta, U256Bytes, UniV2SoA,
        };

        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain,
            number: 22_000_000,
            hash: block_hash,
            parent_hash: B256::repeat_byte(0xAA),
            state_root: B256::repeat_byte(0xBB),
            timestamp: 1_740_000_000,
        });
        let tokens = vec![
            TokenMeta {
                address: AddressBytes::from(token0_addr),
                decimals: 18,
                flags: TokenFlags::new(0),
                custody_kind: if token0_addr.is_zero() {
                    CustodyKind::Native
                } else {
                    CustodyKind::FungibleErc20
                },
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
            TokenMeta {
                address: AddressBytes::from(token1_addr),
                decimals: 18,
                flags: TokenFlags::new(0),
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
        ];
        let locators = vec![
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags: PoolFlags::new(
                    PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
                ),
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV3,
                flags: PoolFlags::new(
                    PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
                ),
                row_index: 0,
            },
        ];
        let pair_tokens: [&[TokenId]; 2] = [&[TokenId(0), TokenId(1)], &[TokenId(0), TokenId(1)]];
        let csr = PoolGraphCsr::build(2, &pair_tokens, locators).expect("build csr");
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        bitmaps.liquid_tier_pools.insert(0);
        bitmaps.liquid_tier_pools.insert(1);
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
        snap.uni_v2 = UniV2SoA {
            pool_ids: vec![PoolId(0)],
            addresses: vec![AddressBytes::from(uni_v2_pool)],
            reserve0: vec![1_000_000_000_000_000_000_000u128],
            reserve1: vec![1_000_000_000_000_000_000_000u128],
            fee_bps: vec![30],
            gas_overhead: vec![110_000],
            ..UniV2SoA::default()
        };
        snap.uni_v3 = ClmmSoA {
            pool_ids: vec![PoolId(1)],
            addresses: vec![AddressBytes::from(uni_v3_pool)],
            sqrt_price_x96: vec![U256Bytes::from(U256::from(1u128 << 96))],
            tick: vec![0],
            liquidity: vec![1_000_000_000_000_000_000_000u128],
            fee_ppm: vec![500],
            fee_cap_ppm: vec![500],
            tick_spacing: vec![10],
            tick_page_range: vec![RangeU32 { start: 0, len: 0 }],
            hydrated_word_bounds: vec![TickWordCoverage::default()],
            ticks: TickPageStore::default(),
            ..ClmmSoA::default()
        };
        snap
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test fixture builder for SimulationReport"
    )]
    fn build_test_sim_report(
        chain: Chain,
        block_hash: B256,
        sender: Address,
        token_in: AssetId,
        token_out: AssetId,
        in_delta_signed: &str,
        out_delta_signed: &str,
        tx_gas_used: u64,
        total_native_fee_wei: U256,
    ) -> hpm_domain::SimulationReport {
        use hpm_domain::{
            BlockRef, DualValuation, FrictionBreakdown, GasBreakdown, InefficiencyStatus, PlanId,
            SCHEMA_VERSION, SimulationCertificate, SimulationReport, StateDiffSummary,
            TokenDeltaDto, ValuationCompleteness, ValuationOutcome,
        };

        let block_ref = BlockRef {
            chain,
            number: 22_000_000,
            hash: block_hash,
            parent_hash: B256::repeat_byte(0xAA),
            state_root: B256::repeat_byte(0xBB),
            timestamp: 1_740_000_000,
        };
        SimulationReport {
            schema_version: String::from(SCHEMA_VERSION),
            plan_id: PlanId(B256::repeat_byte(0xAA)),
            bundle_id: 0,
            block_ref,
            success: true,
            revert_reason: None,
            token_deltas: vec![
                TokenDeltaDto {
                    account: sender,
                    asset: token_in,
                    delta_raw_signed: String::from(in_delta_signed),
                    display: String::from("in"),
                },
                TokenDeltaDto {
                    account: sender,
                    asset: token_out,
                    delta_raw_signed: String::from(out_delta_signed),
                    display: String::from("out"),
                },
            ],
            approval_deltas: Vec::new(),
            dual_valuation: DualValuation {
                base_currency: token_out,
                mark_outcome: ValuationOutcome::Valued,
                unwind_outcome: ValuationOutcome::Valued,
                onchain_mark_base: Some(String::from("1000000000000000000")),
                swap_realizable_base: Some(String::from("1000000000000000000")),
                joint_realizable_base: Some(String::from("1000000000000000000")),
                inefficiency_gap_base: Some(String::from("0")),
                inefficiency_gap_bps: Some(0),
                friction_breakdown: FrictionBreakdown {
                    slippage_base: String::from("0"),
                    protocol_exit_fees_base: String::from("0"),
                    gas_cost_base: total_native_fee_wei.to_string(),
                    unexplained_leak_base: String::from("0"),
                },
                status: InefficiencyStatus::Nominal,
                completeness: ValuationCompleteness::Complete,
            },
            gas_breakdown: GasBreakdown {
                chain,
                tx_gas_used,
                gas_limit: tx_gas_used.saturating_mul(2),
                base_fee_wei: String::from("1000000000"),
                priority_fee_wei: String::from("0"),
                effective_gas_price_wei: String::from("1000000000"),
                execution_fee_wei: total_native_fee_wei.to_string(),
                l1_data_fee_wei: String::from("0"),
                operator_fee_wei: String::from("0"),
                total_native_fee_wei: total_native_fee_wei.to_string(),
                total_fee_base_raw: total_native_fee_wei.to_string(),
            },
            decoded_events: Vec::new(),
            state_diff_summary: StateDiffSummary {
                touched_accounts: 2,
                storage_writes: 2,
                emitted_logs: 2,
            },
            risk_alerts: Vec::new(),
            approval_digest: B256::repeat_byte(0x11),
            certificate: Some(SimulationCertificate {
                execution_id: B256::repeat_byte(0x22),
                approval_digest: B256::repeat_byte(0x11),
                simulation_outcome_digest: B256::repeat_byte(0x33),
                block_ref,
                mandate_hash: B256::repeat_byte(0x44),
                expires_at_unix_secs: 1_740_000_600,
            }),
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end fixture setup verifying direct local-candidate call synthesis across UniV3 and UniV2"
    )]
    fn local_candidate_builder_derives_calls_directly_from_candidate_legs() -> Result<(), String> {
        use alloy_primitives::address;
        use hpm_domain::ProtocolId;
        use hpm_lowering::{
            EncodedSwapBatch, UNIV2_SWAP_EXACT_TOKENS_SELECTOR, UNIV3_EXACT_INPUT_SINGLE_SELECTOR,
        };
        use hpm_pool_state::{PoolId, PoolKindTag};
        use hpm_registry::ContractRegistry;
        use hpm_routing::{
            RevmVerificationState, RouteCandidate, RoutePlan, SolverTelemetry, SwapLeg, SwapRouter,
        };
        use smallvec::smallvec;

        use super::{LocalCandidateBuildInput, build_local_candidate_executable};

        let manifest_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| String::from("missing workspace root"))?;
        let contracts = ContractRegistry::load_from_dir(&manifest_root.join("contracts"))
            .map_err(|e| format!("load contracts: {e}"))?;

        let block_hash = B256::repeat_byte(0x77);
        let weth = address!("0x4200000000000000000000000000000000000006");
        let usdc = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
        let v2_pool = address!("0x1000000000000000000000000000000000000001");
        let v3_pool = address!("0x2000000000000000000000000000000000000002");
        let sender = address!("0x3333333333333333333333333333333333333333");
        let snap = build_test_snapshot_with_uni_v2_and_v3(
            Chain::Base,
            block_hash,
            weth,
            usdc,
            v2_pool,
            v3_pool,
        );

        let token_in = AssetId::erc20(Chain::Base, weth);
        let token_out = AssetId::erc20(Chain::Base, usdc);
        let amount_in = U256::from(1_000_000_000_000_000_000u128);
        let min_out = U256::from(2_500_000_000u128);

        let local_cand = RouteCandidate {
            rank: 1,
            plan: RoutePlan {
                source: SwapRouter::LocalConvex,
                snapshot_block_hash: block_hash,
                legs: vec![SwapLeg {
                    pool_id: PoolId(1),
                    pool_address: v3_pool,
                    protocol_tag: PoolKindTag::UniV3,
                    protocol_id: ProtocolId::UniswapV3,
                    token_in,
                    token_out,
                    amount_in,
                    expected_amount_out: U256::from(2_600_000_000u128),
                    min_amount_out: min_out,
                    estimated_gas: 130_000,
                    crossed_ticks: 0,
                    split_index: 0,
                }],
                cow_netting: Vec::new(),
                position_allocations: Vec::new(),
                net_in_by_token: smallvec![(token_in, amount_in)],
                net_out_by_token: smallvec![(token_out, U256::from(2_600_000_000u128))],
                expected_gas_units: 130_000,
                gas_cost_base: U256::ZERO,
                gas_cost_out_token: U256::from(100_000u64),
                net_output_after_gas: U256::from(2_599_900_000u128),
                price_impact_bps: 5,
                telemetry: SolverTelemetry::default(),
            },
            revm_verified: RevmVerificationState::PendingSimulation,
        };

        let built = build_local_candidate_executable(
            &LocalCandidateBuildInput {
                local_cand: &local_cand,
                snapshot: &snap,
                contracts: &contracts,
                chain: Chain::Base,
                sender,
                token_in,
                token_out,
                amount_in,
                expires_at: 1_740_000_600,
            },
            resolve_legacy_test_venue,
        )
        .map_err(|e| format!("build_local_candidate_executable failed: {e}"))?;

        match built {
            EncodedSwapBatch::DirectRawCall {
                target,
                selector,
                calldata,
                native_value,
                ..
            } => {
                let expected_router = address!("0x2626664c2603336E57B271c5C0b26F421741e481");
                if target != expected_router {
                    return Err(format!(
                        "expected Base UniswapV3SwapRouter02 {expected_router:#x}, got {target:#x}"
                    ));
                }
                if selector != UNIV3_EXACT_INPUT_SINGLE_SELECTOR {
                    return Err(format!("unexpected selector: {selector:x?}"));
                }
                if calldata.len() != 4 + 7 * 32 {
                    return Err(format!("unexpected calldata len: {}", calldata.len()));
                }
                if native_value != U256::ZERO {
                    return Err(format!("expected zero native value, got {native_value}"));
                }
            }
            EncodedSwapBatch::DirectHolderSequence { .. }
            | EncodedSwapBatch::PrivateExecutorBatch { .. } => {
                return Err(String::from(
                    "single-leg UniV3 candidate should synthesize DirectRawCall",
                ));
            }
        }

        // UniV2 leg also synthesizes directly via shared `SwapBatchLowering`!
        let v2_cand = RouteCandidate {
            rank: 1,
            plan: RoutePlan {
                source: SwapRouter::LocalConvex,
                snapshot_block_hash: block_hash,
                legs: vec![SwapLeg {
                    pool_id: PoolId(0),
                    pool_address: v2_pool,
                    protocol_tag: PoolKindTag::UniV2,
                    protocol_id: ProtocolId::UniswapV2,
                    token_in,
                    token_out,
                    amount_in,
                    expected_amount_out: U256::from(2_550_000_000u128),
                    min_amount_out: min_out,
                    estimated_gas: 120_000,
                    crossed_ticks: 0,
                    split_index: 0,
                }],
                cow_netting: Vec::new(),
                position_allocations: Vec::new(),
                net_in_by_token: smallvec![(token_in, amount_in)],
                net_out_by_token: smallvec![(token_out, U256::from(2_550_000_000u128))],
                expected_gas_units: 120_000,
                gas_cost_base: U256::ZERO,
                gas_cost_out_token: U256::from(90_000u64),
                net_output_after_gas: U256::from(2_549_910_000u128),
                price_impact_bps: 8,
                telemetry: SolverTelemetry::default(),
            },
            revm_verified: RevmVerificationState::PendingSimulation,
        };
        let built_v2 = build_local_candidate_executable(
            &LocalCandidateBuildInput {
                local_cand: &v2_cand,
                snapshot: &snap,
                contracts: &contracts,
                chain: Chain::Base,
                sender,
                token_in,
                token_out,
                amount_in,
                expires_at: 1_740_000_600,
            },
            resolve_legacy_test_venue,
        )
        .map_err(|e| format!("UniV2 synthesis failed: {e}"))?;
        match built_v2 {
            EncodedSwapBatch::DirectRawCall {
                target, selector, ..
            } => {
                let expected_v2_router = address!("0x4752ba5DBc23f44D87826276BF6Fd6b1C372aD24");
                if target != expected_v2_router {
                    return Err(format!(
                        "expected Base UniswapV2Router02 {expected_v2_router:#x}, got {target:#x}"
                    ));
                }
                if selector != UNIV2_SWAP_EXACT_TOKENS_SELECTOR {
                    return Err(format!("unexpected UniV2 selector: {selector:x?}"));
                }
            }
            EncodedSwapBatch::DirectHolderSequence { .. }
            | EncodedSwapBatch::PrivateExecutorBatch { .. } => {
                return Err(String::from(
                    "single-leg UniV2 candidate should synthesize DirectRawCall",
                ));
            }
        }
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "P1 regression proving unsupported venues fail closed and Curve NG multi-leg uses 5-arg exchange with receiver = sender"
    )]
    fn p1_regressions_unsupported_venue_fails_closed_and_curve_ng_delivers_to_sender()
    -> Result<(), String> {
        use alloy_primitives::address;
        use hpm_domain::{BlockRef, ProtocolId};
        use hpm_lowering::{
            ArgMutability, CURVE_NG_EXCHANGE_5ARG_SELECTOR, CallArg, CallArgRole, EncodedSwapBatch,
        };
        use hpm_pool_state::{
            AddressBytes, BalancerSoA, ClmmSoA, CurveNgSoA, CustodyKind, PoolBitmaps, PoolFlags,
            PoolGraphCsr, PoolId, PoolKindTag, PoolLocator, PoolSnapshotHeader, RangeU32,
            TickPageStore, TickWordCoverage, TokenFlags, TokenId, TokenMeta, U256Bytes,
        };
        use hpm_registry::ContractRegistry;
        use hpm_routing::{
            RevmVerificationState, RouteCandidate, RoutePlan, SolverTelemetry, SwapLeg, SwapRouter,
        };
        use smallvec::smallvec;

        use super::{LocalCandidateBuildInput, build_local_candidate_executable};
        use crate::lowering_bridge::CANONICAL_MULTICALL3;

        let manifest_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| String::from("missing workspace root"))?;
        let contracts = ContractRegistry::load_from_dir(&manifest_root.join("contracts"))
            .map_err(|e| format!("load contracts: {e}"))?;

        let chain = Chain::Base;
        let block_hash = B256::repeat_byte(0x88);
        let weth = address!("0x4200000000000000000000000000000000000006");
        let usdc = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
        let v3_pool = address!("0x2000000000000000000000000000000000000002");
        let curve_pool = address!("0x36DfE783603522566C046Ba1Fa403C8c6F569220");
        let bal_pool = address!("0x9999999999999999999999999999999999999999");
        let sender = address!("0x3333333333333333333333333333333333333333");

        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain,
            number: 22_000_000,
            hash: block_hash,
            parent_hash: B256::repeat_byte(0xAA),
            state_root: B256::repeat_byte(0xBB),
            timestamp: 1_740_000_000,
        });
        let tokens = vec![
            TokenMeta {
                address: AddressBytes::from(weth),
                decimals: 18,
                flags: TokenFlags::new(0),
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
            TokenMeta {
                address: AddressBytes::from(usdc),
                decimals: 6,
                flags: TokenFlags::new(0),
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
        ];
        // Pool 0 = UniV3, Pool 1 = CurveNg, Pool 2 = Balancer
        let active =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let locators = vec![
            PoolLocator {
                protocol_tag: PoolKindTag::UniV3,
                flags: active,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::CurveNg,
                flags: active,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::Balancer,
                flags: active,
                row_index: 0,
            },
        ];
        let pair_tokens: [&[TokenId]; 3] = [
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1)],
        ];
        let csr = PoolGraphCsr::build(2, &pair_tokens, locators)
            .map_err(|e| format!("build csr: {e}"))?;
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
        snap.uni_v3 = ClmmSoA {
            pool_ids: vec![PoolId(0)],
            addresses: vec![AddressBytes::from(v3_pool)],
            sqrt_price_x96: vec![U256Bytes::from(U256::from(1u128 << 96))],
            tick: vec![0],
            liquidity: vec![1_000_000_000_000_000_000u128],
            fee_ppm: vec![500],
            fee_cap_ppm: vec![500],
            tick_spacing: vec![10],
            tick_page_range: vec![RangeU32 { start: 0, len: 0 }],
            hydrated_word_bounds: vec![TickWordCoverage::default()],
            ticks: TickPageStore::default(),
            ..ClmmSoA::default()
        };
        snap.curve_ng = CurveNgSoA {
            pool_ids: vec![PoolId(1)],
            addresses: vec![AddressBytes::from(curve_pool)],
            coin_range: vec![RangeU32 { start: 0, len: 2 }],
            balances: vec![
                U256Bytes::from(U256::from(1_000_000u64)),
                U256Bytes::from(U256::from(1_000_000u64)),
            ],
            stored_rates: vec![
                U256Bytes::from(U256::from(1_000_000_000_000_000_000u128)),
                U256Bytes::from(U256::from(1_000_000_000_000_000_000u128)),
            ],
            initial_a: vec![10_000],
            future_a: vec![10_000],
            initial_a_time: vec![0],
            future_a_time: vec![0],
            fee: vec![4_000_000],
            offpeg_fee_multiplier: vec![20_000_000_000],
            admin_fee: vec![5_000_000_000],
            ..CurveNgSoA::default()
        };
        snap.balancer = BalancerSoA {
            pool_ids: vec![PoolId(2)],
            addresses: vec![AddressBytes::from(bal_pool)],
            token_range: vec![RangeU32 { start: 0, len: 2 }],
            balances: vec![
                U256Bytes::from(U256::from(1_000_000u64)),
                U256Bytes::from(U256::from(1_000_000u64)),
            ],
            weights_wad: vec![
                U256Bytes::from(U256::from(500_000_000_000_000_000u128)),
                U256Bytes::from(U256::from(500_000_000_000_000_000u128)),
            ],
            scaling_factors: vec![
                U256Bytes::from(U256::from(1_000_000_000_000_000_000u128)),
                U256Bytes::from(U256::from(1_000_000_000_000_000_000u128)),
            ],
            swap_fee_wad: vec![3_000_000_000_000_000],
            amplification: vec![0],
            ..BalancerSoA::default()
        };

        let token_in = AssetId::erc20(chain, weth);
        let token_out = AssetId::erc20(chain, usdc);

        // Regression 1 [P1 #9]: Unsupported venue (Balancer without manifest router) MUST fail
        // closed rather than EVER falling back to unrelated `program.contract_calls`!
        let unsupported_cand = RouteCandidate {
            rank: 1,
            plan: RoutePlan {
                source: SwapRouter::LocalConvex,
                snapshot_block_hash: block_hash,
                legs: vec![SwapLeg {
                    pool_id: PoolId(2),
                    pool_address: bal_pool,
                    protocol_tag: PoolKindTag::Balancer,
                    protocol_id: ProtocolId::BalancerV3,
                    token_in,
                    token_out,
                    amount_in: U256::from(1_000u64),
                    expected_amount_out: U256::from(990u64),
                    min_amount_out: U256::from(980u64),
                    estimated_gas: 160_000,
                    crossed_ticks: 0,
                    split_index: 0,
                }],
                cow_netting: Vec::new(),
                position_allocations: Vec::new(),
                net_in_by_token: smallvec![(token_in, U256::from(1_000u64))],
                net_out_by_token: smallvec![(token_out, U256::from(990u64))],
                expected_gas_units: 160_000,
                gas_cost_base: U256::ZERO,
                gas_cost_out_token: U256::ZERO,
                net_output_after_gas: U256::from(990u64),
                price_impact_bps: 10,
                telemetry: SolverTelemetry::default(),
            },
            revm_verified: RevmVerificationState::PendingSimulation,
        };
        if build_local_candidate_executable(
            &LocalCandidateBuildInput {
                local_cand: &unsupported_cand,
                snapshot: &snap,
                contracts: &contracts,
                chain,
                sender,
                token_in,
                token_out,
                amount_in: U256::from(1_000u64),
                expires_at: 1_740_000_600,
            },
            resolve_legacy_test_venue,
        )
        .is_ok()
        {
            return Err(String::from(
                "P1 #9 violation: unsupported venue MUST fail closed instead of falling back",
            ));
        }

        // Regression 2 [P1 Curve NG]: Multi-leg route (UniV3 + CurveNg) inside Multicall3 MUST
        // encode 5-arg `exchange(int128,int128,uint256,uint256,address)` with `_receiver = sender`
        // so Curve NG output is NEVER trapped inside `Multicall3`!
        let split_curve_cand = RouteCandidate {
            rank: 1,
            plan: RoutePlan {
                source: SwapRouter::LocalConvex,
                snapshot_block_hash: block_hash,
                legs: vec![
                    SwapLeg {
                        pool_id: PoolId(0),
                        pool_address: v3_pool,
                        protocol_tag: PoolKindTag::UniV3,
                        protocol_id: ProtocolId::UniswapV3,
                        token_in,
                        token_out,
                        amount_in: U256::from(600u64),
                        expected_amount_out: U256::from(595u64),
                        min_amount_out: U256::from(590u64),
                        estimated_gas: 120_000,
                        crossed_ticks: 0,
                        split_index: 0,
                    },
                    SwapLeg {
                        pool_id: PoolId(1),
                        pool_address: curve_pool,
                        protocol_tag: PoolKindTag::CurveNg,
                        protocol_id: ProtocolId::CurveStableSwapNg,
                        token_in,
                        token_out,
                        amount_in: U256::from(400u64),
                        expected_amount_out: U256::from(398u64),
                        min_amount_out: U256::from(395u64),
                        estimated_gas: 140_000,
                        crossed_ticks: 0,
                        split_index: 1,
                    },
                ],
                cow_netting: Vec::new(),
                position_allocations: Vec::new(),
                net_in_by_token: smallvec![(token_in, U256::from(1_000u64))],
                net_out_by_token: smallvec![(token_out, U256::from(993u64))],
                expected_gas_units: 260_000,
                gas_cost_base: U256::ZERO,
                gas_cost_out_token: U256::ZERO,
                net_output_after_gas: U256::from(993u64),
                price_impact_bps: 7,
                telemetry: SolverTelemetry::default(),
            },
            revm_verified: RevmVerificationState::PendingSimulation,
        };
        let built_split = build_local_candidate_executable(
            &LocalCandidateBuildInput {
                local_cand: &split_curve_cand,
                snapshot: &snap,
                contracts: &contracts,
                chain,
                sender,
                token_in,
                token_out,
                amount_in: U256::from(1_000u64),
                expires_at: 1_740_000_600,
            },
            resolve_legacy_test_venue,
        )
        .map_err(|e| format!("multi-leg UniV3 + CurveNg synthesis failed: {e}"))?;

        let EncodedSwapBatch::DirectHolderSequence {
            direct_calls,
            approvals,
            ..
        } = built_split
        else {
            return Err(String::from(
                "2-leg UniV3 + CurveNg EOA split must lower to DirectHolderSequence (ZERO Multicall3 allowance)",
            ));
        };
        if approvals.iter().any(|a| a.spender == CANONICAL_MULTICALL3) {
            return Err(String::from(
                "P0 violation: EOA multi-leg route MUST NEVER approve permissionless public Multicall3",
            ));
        }
        if direct_calls.iter().any(|c| {
            c.target == CANONICAL_MULTICALL3 || c.selector == Some([0x23, 0xb8, 0x72, 0xdd])
        }) {
            return Err(String::from(
                "P0 violation: DirectHolderSequence must emit zero transferFrom and zero calls targeting Multicall3",
            ));
        }
        let curve_call = direct_calls
            .iter()
            .find(|c| c.target == curve_pool)
            .ok_or_else(|| String::from("missing Curve NG call in DirectHolderSequence"))?;
        if curve_call.selector != Some(CURVE_NG_EXCHANGE_5ARG_SELECTOR) {
            return Err(format!(
                "Curve NG leg MUST use 5-arg exchange selector {CURVE_NG_EXCHANGE_5ARG_SELECTOR:x?}, got {:x?}",
                curve_call.selector
            ));
        }
        let expected_receiver = CallArg::StaticWord {
            word: B256::left_padding_from(sender.as_slice()),
            role: CallArgRole::Recipient,
            mutability: ArgMutability::Pinned,
        };
        if curve_call.args.len() != 5 || curve_call.args.get(4) != Some(&expected_receiver) {
            return Err(format!(
                "Curve NG 5-arg exchange MUST deliver directly to sender (arg[4] = {sender:#x}), got {:?}",
                curve_call.args.get(4)
            ));
        }
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "multi-case regression test covering pool-frame, input-debit, output-credit, and gas checks"
    )]
    fn local_candidate_reconciliation_enforces_pool_frames_input_debit_and_output_credit()
    -> Result<(), String> {
        use alloy_primitives::{Address, B256, Bytes as AlloyBytes, address};
        use hpm_domain::{AssetId, Chain, ProtocolId};
        use hpm_pool_state::{PoolId, PoolKindTag};
        use hpm_routing::{
            RevmVerificationState, RouteCandidate, RoutePlan, SolverTelemetry, SwapLeg, SwapRouter,
        };
        use hpm_sim::{CallFrame, CallFrameKind};
        use smallvec::smallvec;

        use super::{LocalReconcileInput, reconcile_local_candidate_simulation};

        let block_hash = B256::repeat_byte(0x55);
        let token_out_addr = address!("0x2222222222222222222222222222222222222222");
        let pool_addr = address!("0x4444444444444444444444444444444444444444");
        let unrelated_addr = address!("0x5555555555555555555555555555555555555555");
        let sender = address!("0x1111111111111111111111111111111111111111");
        let snap = build_test_snapshot_with_uni_v2_and_v3(
            Chain::EthereumMainnet,
            block_hash,
            Address::ZERO,
            token_out_addr,
            pool_addr,
            address!("0x6666666666666666666666666666666666666666"),
        );

        let token_in = AssetId::native(Chain::EthereumMainnet);
        let token_out = AssetId::erc20(Chain::EthereumMainnet, token_out_addr);
        let amount_in = U256::from(1_000_000_000_000_000_000u128);
        let gross_out = U256::from(1_000_000_000_000_000_000u128);
        let gas_fee_wei = U256::from(50_000_000_000_000_000u128);
        let native_debit_total = amount_in.saturating_add(gas_fee_wei);

        let local_cand = RouteCandidate {
            rank: 1,
            plan: RoutePlan {
                source: SwapRouter::LocalConvex,
                snapshot_block_hash: block_hash,
                legs: vec![SwapLeg {
                    pool_id: PoolId(0),
                    pool_address: pool_addr,
                    protocol_tag: PoolKindTag::UniV2,
                    protocol_id: ProtocolId::UniswapV2,
                    token_in,
                    token_out,
                    amount_in,
                    expected_amount_out: gross_out,
                    min_amount_out: U256::from(900_000_000_000_000_000u128),
                    estimated_gas: 150_000,
                    crossed_ticks: 0,
                    split_index: 0,
                }],
                cow_netting: Vec::new(),
                position_allocations: Vec::new(),
                net_in_by_token: smallvec![(token_in, amount_in)],
                net_out_by_token: smallvec![(token_out, gross_out)],
                expected_gas_units: 150_000,
                gas_cost_base: gas_fee_wei,
                gas_cost_out_token: gas_fee_wei,
                net_output_after_gas: gross_out.saturating_sub(gas_fee_wei),
                price_impact_bps: 10,
                telemetry: SolverTelemetry::default(),
            },
            revm_verified: RevmVerificationState::PendingSimulation,
        };

        let make_frame = |target: Address, committed: bool| CallFrame {
            depth: 1,
            kind: CallFrameKind::Call,
            caller: sender,
            target,
            bytecode_address: target,
            codehash: B256::repeat_byte(0x99),
            value: U256::ZERO,
            gas_limit: 200_000,
            gas_used: 80_000,
            input: AlloyBytes::new(),
            output: AlloyBytes::new(),
            succeeded: committed,
            committed,
        };

        let valid_report = build_test_sim_report(
            Chain::EthereumMainnet,
            block_hash,
            sender,
            token_in,
            token_out,
            &format!("-{native_debit_total}"),
            &format!("+{gross_out}"),
            150_000,
            gas_fee_wei,
        );

        // 1. Unrelated strategy call frame (never calls `pool_addr`) MUST be rejected!
        let err_missing_pool = reconcile_local_candidate_simulation(&LocalReconcileInput {
            local_cand: &local_cand,
            snapshot: &snap,
            header_block_hash: block_hash,
            sender,
            token_in,
            token_out,
            expected_amount_in: amount_in,
            output_floors: &[],
            report: &valid_report,
            call_frames: &[make_frame(unrelated_addr, true)],
        });
        if err_missing_pool.is_ok() {
            return Err(String::from(
                "unrelated strategy calls that never invoke candidate pool_address MUST be rejected",
            ));
        }

        // 2. Reverted / uncommitted pool call frame MUST be rejected!
        let err_reverted_pool = reconcile_local_candidate_simulation(&LocalReconcileInput {
            local_cand: &local_cand,
            snapshot: &snap,
            header_block_hash: block_hash,
            sender,
            token_in,
            token_out,
            expected_amount_in: amount_in,
            output_floors: &[],
            report: &valid_report,
            call_frames: &[make_frame(pool_addr, false)],
        });
        if err_reverted_pool.is_ok() {
            return Err(String::from(
                "uncommitted candidate pool call frame MUST be rejected",
            ));
        }

        // 2b. [P1 #9] Read-only `StaticCall` to candidate `pool_address` MUST be rejected!
        let mut static_frame = make_frame(pool_addr, true);
        static_frame.kind = CallFrameKind::StaticCall;
        let err_static_pool = reconcile_local_candidate_simulation(&LocalReconcileInput {
            local_cand: &local_cand,
            snapshot: &snap,
            header_block_hash: block_hash,
            sender,
            token_in,
            token_out,
            expected_amount_in: amount_in,
            output_floors: &[],
            report: &valid_report,
            call_frames: &[static_frame],
        });
        if err_static_pool.is_ok() {
            return Err(String::from(
                "P1 #9 violation: read-only StaticCall frame targeting candidate pool_address MUST be rejected",
            ));
        }

        // 3. Mismatched sender input debit (half of `amount_in`) MUST be rejected!
        let half_debit = amount_in
            .checked_div(U256::from(2u64))
            .unwrap_or(U256::ZERO)
            .saturating_add(gas_fee_wei);
        let wrong_in_report = build_test_sim_report(
            Chain::EthereumMainnet,
            block_hash,
            sender,
            token_in,
            token_out,
            &format!("-{half_debit}"),
            &format!("+{gross_out}"),
            150_000,
            gas_fee_wei,
        );
        let err_wrong_in = reconcile_local_candidate_simulation(&LocalReconcileInput {
            local_cand: &local_cand,
            snapshot: &snap,
            header_block_hash: block_hash,
            sender,
            token_in,
            token_out,
            expected_amount_in: amount_in,
            output_floors: &[],
            report: &wrong_in_report,
            call_frames: &[make_frame(pool_addr, true)],
        });
        if err_wrong_in.is_ok() {
            return Err(String::from(
                "mismatched sender input debit MUST be rejected",
            ));
        }

        // 4. Zero output credit MUST be rejected!
        let zero_out_report = build_test_sim_report(
            Chain::EthereumMainnet,
            block_hash,
            sender,
            token_in,
            token_out,
            &format!("-{native_debit_total}"),
            "0",
            150_000,
            gas_fee_wei,
        );
        let err_zero_out = reconcile_local_candidate_simulation(&LocalReconcileInput {
            local_cand: &local_cand,
            snapshot: &snap,
            header_block_hash: block_hash,
            sender,
            token_in,
            token_out,
            expected_amount_in: amount_in,
            output_floors: &[],
            report: &zero_out_report,
            call_frames: &[make_frame(pool_addr, true)],
        });
        if err_zero_out.is_ok() {
            return Err(String::from("zero sender output credit MUST be rejected"));
        }

        // 5. Matching pool frame + exact input debit + positive output credit -> Verified with
        //    after-gas `observed_net_out < gross_out`!
        let verified = reconcile_local_candidate_simulation(&LocalReconcileInput {
            local_cand: &local_cand,
            snapshot: &snap,
            header_block_hash: block_hash,
            sender,
            token_in,
            token_out,
            expected_amount_in: amount_in,
            output_floors: &[],
            report: &valid_report,
            call_frames: &[make_frame(pool_addr, true)],
        })
        .map_err(|e| format!("valid local candidate verification failed: {e}"))?;
        match verified {
            RevmVerificationState::Verified {
                observed_net_out,
                observed_gas_used,
                ..
            } => {
                if observed_gas_used != 150_000 {
                    return Err(format!("unexpected gas used: {observed_gas_used}"));
                }
                if observed_net_out >= gross_out {
                    return Err(format!(
                        "observed_net_out ({observed_net_out}) MUST be strictly below gross_out ({gross_out}) after deducting local REVM gas fee"
                    ));
                }
            }
            other => {
                return Err(format!("expected Verified state, got {other:?}"));
            }
        }
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end REVM external-quote receipt + local gas-fairness comparison test"
    )]
    fn local_vs_external_quote_charges_gas_fairly_to_both_candidates() -> Result<(), String> {
        use std::collections::{BTreeMap, BTreeSet};

        use alloy_primitives::{Bytes as AlloyBytes, address, keccak256};
        use bytes::Bytes;
        use hpm_domain::{
            BorrowAuthority, Bps, ExecutionTarget, HealthBand, MandateMode, MetamorphicPolicy,
            PlanId, ProgramId, ProtocolId, RawCalldataPolicy, RiskMandate,
        };
        use hpm_execution_ir::{
            LoweredBundle, LoweredPayload, RawCallTx, SealedCodePin, SealedProxyExpectation,
            SealedTxEnvelope,
        };
        use hpm_pool_state::{PoolId, PoolKindTag};
        use hpm_routing::{
            ExternalQuoteOptIn, ExternalQuoteSubmission, RevmVerificationState, RouteCandidate,
            RoutePlan, SolverTelemetry, SwapLeg, SwapRouter, compute_external_calldata_hash,
        };
        use hpm_rpc::SnapshotHeader;
        use hpm_sim::{
            AssetBasePrice, BaseL1FeeConfig, CallFrame, CallFrameKind, OfflineWitnessDb,
            OfflineWitnessSnapshot, PostConditionEnforcement, RegistryEnforcement, SimBackendDb,
            SimulationBlockMode, SimulationRequest, TrackedBalanceQuery,
            VerifiedExternalQuoteRequest, WitnessMissPolicy, compare_local_vs_external_quote,
            simulate_verified_external_quote,
        };
        use smallvec::smallvec;

        use super::{LocalReconcileInput, reconcile_local_candidate_simulation};

        let block_hash = B256::repeat_byte(0xAB);
        let sender = address!("0x1111111111111111111111111111111111111111");
        let coinbase = address!("0x9999999999999999999999999999999999999999");
        let token_out_addr = address!("0x2222222222222222222222222222222222222222");
        let pool_addr = address!("0x4444444444444444444444444444444444444444");

        let hdr = SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 22_000_000,
            block_hash,
            parent_hash: B256::repeat_byte(0xAA),
            state_root: B256::repeat_byte(0xBB),
            timestamp: 1_740_000_000,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0x42)),
        };

        // 1:1 deep ETH/TOKEN pool so native wei fee converts ~1:1 into output token units.
        let pool_snap = build_test_snapshot_with_uni_v2_and_v3(
            Chain::EthereumMainnet,
            block_hash,
            Address::ZERO,
            token_out_addr,
            pool_addr,
            address!("0x6666666666666666666666666666666666666666"),
        );

        let token_in = AssetId::native(Chain::EthereumMainnet);
        let token_out = AssetId::erc20(Chain::EthereumMainnet, token_out_addr);
        let amount_in = U256::from(1_000_000_000_000_000_000u128);

        // Local route: slightly HIGHER gross ERC-20 out (1.000 token) but MUCH higher REVM gas fee
        // (0.200 ETH -> net 0.800 token).
        let local_gross = U256::from(1_000_000_000_000_000_000u128);
        let local_high_gas_fee_wei = U256::from(200_000_000_000_000_000u128);
        let mut local_cand = RouteCandidate {
            rank: 1,
            plan: RoutePlan {
                source: SwapRouter::LocalConvex,
                snapshot_block_hash: block_hash,
                legs: vec![SwapLeg {
                    pool_id: PoolId(0),
                    pool_address: pool_addr,
                    protocol_tag: PoolKindTag::UniV2,
                    protocol_id: ProtocolId::UniswapV2,
                    token_in,
                    token_out,
                    amount_in,
                    expected_amount_out: local_gross,
                    min_amount_out: U256::from(700_000_000_000_000_000u128),
                    estimated_gas: 800_000,
                    crossed_ticks: 0,
                    split_index: 0,
                }],
                cow_netting: Vec::new(),
                position_allocations: Vec::new(),
                net_in_by_token: smallvec![(token_in, amount_in)],
                net_out_by_token: smallvec![(token_out, local_gross)],
                expected_gas_units: 800_000,
                gas_cost_base: local_high_gas_fee_wei,
                gas_cost_out_token: local_high_gas_fee_wei,
                net_output_after_gas: local_gross.saturating_sub(local_high_gas_fee_wei),
                price_impact_bps: 10,
                telemetry: SolverTelemetry::default(),
            },
            revm_verified: RevmVerificationState::PendingSimulation,
        };

        let local_report = build_test_sim_report(
            Chain::EthereumMainnet,
            block_hash,
            sender,
            token_in,
            token_out,
            &format!("-{}", amount_in.saturating_add(local_high_gas_fee_wei)),
            &format!("+{local_gross}"),
            800_000,
            local_high_gas_fee_wei,
        );
        let local_frames = [CallFrame {
            depth: 1,
            kind: CallFrameKind::Call,
            caller: sender,
            target: pool_addr,
            bytecode_address: pool_addr,
            codehash: B256::repeat_byte(0x77),
            value: U256::ZERO,
            gas_limit: 900_000,
            gas_used: 750_000,
            input: AlloyBytes::new(),
            output: AlloyBytes::new(),
            succeeded: true,
            committed: true,
        }];
        local_cand.revm_verified = reconcile_local_candidate_simulation(&LocalReconcileInput {
            local_cand: &local_cand,
            snapshot: &pool_snap,
            header_block_hash: block_hash,
            sender,
            token_in,
            token_out,
            expected_amount_in: amount_in,
            output_floors: &[],
            report: &local_report,
            call_frames: &local_frames,
        })
        .map_err(|e| format!("reconcile local failed: {e}"))?;

        // External 1inch route: LOWER gross ERC-20 out (0.900 token < local's 1.000 gross!)
        // but MUCH lower REVM gas (~45k gas at 1 gwei = ~0.000045 ETH -> net ~0.899955 token > local's 0.800 net!).
        let ext_gross = U256::from(900_000_000_000_000_000u128);
        let payable_erc20_bytes: Vec<u8> = vec![
            0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x63, 0x70, 0xa0, 0x82, 0x31, 0x14, 0x60, 0x17,
            0x57, 0x60, 0x24, 0x35, 0x60, 0x04, 0x35, 0x55, 0x00, 0x5b, 0x60, 0x04, 0x35, 0x54,
            0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];
        let set_bal_sel: [u8; 4] = [0xe3, 0x04, 0x43, 0xbc];
        let mut ext_cd = Vec::with_capacity(68);
        ext_cd.extend_from_slice(&set_bal_sel);
        ext_cd.extend_from_slice(&[0u8; 12]);
        ext_cd.extend_from_slice(sender.as_slice());
        ext_cd.extend_from_slice(&ext_gross.to_be_bytes::<32>());
        let token_codehash = keccak256(&payable_erc20_bytes);

        let mut witness = OfflineWitnessSnapshot::pinned_to(hdr);
        witness.insert_eoa(sender, U256::from(10_000_000_000_000_000_000u128), 0);
        witness.insert_empty_account(coinbase);
        witness.insert_contract(token_out_addr, &payable_erc20_bytes, U256::ZERO, 1);

        let mut chains = BTreeSet::new();
        chains.insert(Chain::EthereumMainnet);
        let mut protocols = BTreeSet::new();
        protocols.insert(ProtocolId::UniswapV2);
        let health = HealthBand::new(15_000, 500, 12_000, BorrowAuthority::Forbidden)
            .map_err(|e| format!("health: {e}"))?;
        let mandate = RiskMandate {
            name: String::from("fair-gas-compare-mandate"),
            chains,
            protocols,
            max_slippage_bps: Bps::new(2_500).map_err(|e| format!("bps: {e}"))?,
            max_drain_bps: Bps::new(2_500).map_err(|e| format!("bps: {e}"))?,
            health,
            mode: MandateMode::Passive,
            raw_calldata: RawCalldataPolicy::Allowed,
            metamorphic: MetamorphicPolicy::RejectSelfDestruct,
        };
        let mut verified_codehashes = BTreeMap::new();
        verified_codehashes.insert(token_out_addr, token_codehash);
        let ext_raw_tx = RawCallTx {
            to: token_out_addr,
            value: amount_in,
            call_data: Bytes::from(ext_cd.clone()),
        };
        let ext_sealed_tx = SealedTxEnvelope {
            to: token_out_addr,
            value: amount_in,
            nonce: 0,
            data: Bytes::from(ext_cd.clone()),
        };
        let ext_bundle = LoweredBundle {
            bundle_id: 999,
            program_id: ProgramId(B256::repeat_byte(0x10)),
            wave: 0,
            required_boundaries: Vec::new(),
            chain: Chain::EthereumMainnet,
            target: ExecutionTarget::RawCalldata,
            sender,
            executor: sender,
            target_address: token_out_addr,
            native_value: amount_in,
            nonce: 0,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            gas_limit: 200_000,
            block_ref: hdr.to_block_ref(),
            verified_codehashes,
            verified_impl_codehashes: BTreeMap::new(),
            sealed_code_pins: vec![SealedCodePin {
                address: token_out_addr,
                expected_runtime_codehash: token_codehash,
                invoked_selectors: vec![set_bal_sel],
                proxy: SealedProxyExpectation::None,
            }],
            mandate_hash: mandate.canonical_hash(),
            expires_at_unix_secs: hdr.timestamp.saturating_add(600),
            transactions: vec![ext_sealed_tx],
            postcondition_commitment: None,
            payload: LoweredPayload::RawCalldata {
                txs: vec![ext_raw_tx],
            },
        };

        let mut allowed_recipients = BTreeSet::new();
        allowed_recipients.insert(sender);
        allowed_recipients.insert(token_out_addr);
        let mut asset_prices = BTreeMap::new();
        asset_prices.insert(token_in, AssetBasePrice::one());
        asset_prices.insert(token_out, AssetBasePrice::one());

        let manifest_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| String::from("missing workspace root"))?;
        let contracts =
            hpm_registry::ContractRegistry::load_from_dir(&manifest_root.join("contracts"))
                .map_err(|e| format!("load contracts: {e}"))?;

        let sim_req = SimulationRequest {
            plan_id: PlanId(B256::repeat_byte(0x20)),
            header: hdr,
            block_mode: SimulationBlockMode::HistoricalReplay,
            beneficiary: coinbase,
            prevrandao: B256::repeat_byte(0x42),
            base_l1_fee_config: BaseL1FeeConfig::LoadFromPredeploy,
            mandate,
            base_currency: token_in,
            expected_execution_id: None,
            postcondition_enforcement: PostConditionEnforcement::AllowUnguardedDryRun,
            registry_enforcement: RegistryEnforcement::RequireManifestForCertification,
            registry: Some(&contracts),
            contract_checks: Vec::new(),
            tracked_balances: vec![TrackedBalanceQuery {
                account: sender,
                token: token_out_addr,
            }],
            tracked_allowances: Vec::new(),
            allowed_spenders: BTreeSet::new(),
            allowed_recipients,
            managed_accounts: BTreeSet::new(),
            void_return_erc20_allowlist: BTreeSet::new(),
            expected_safe_module: None,
            asset_prices,
            realizable_unwind_override_base: None,
            health_readings: Vec::new(),
            health_probes: Vec::new(),
            expected_outputs: Vec::new(),
            max_call_frames: 128,
        };

        let verified_ext = simulate_verified_external_quote(VerifiedExternalQuoteRequest {
            bundle: &ext_bundle,
            sim_request: &sim_req,
            backend: SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
                witness,
                WitnessMissPolicy::AllowEmptyAccountLookup,
            )),
            snapshot: &pool_snap,
            quoted_target: token_out_addr,
            quoted_calldata: &ext_cd,
            recipient: sender,
            input_token: token_in,
            output_token: token_out,
            expected_input_amount: amount_in,
        })
        .map_err(|e| format!("simulate_verified_external_quote failed: {e}"))?;

        let submission = ExternalQuoteSubmission {
            source: SwapRouter::ExternalOneInchV6,
            snapshot_block_hash: block_hash,
            token_in,
            token_out,
            amount_in,
            target: token_out_addr,
            calldata_hash: compute_external_calldata_hash(&ext_cd),
            quoted_gross_out: ext_gross,
            quoted_gas_units: 60_000,
            quote_latency_us: 15_000,
            block_delta: 0,
        };

        let cmp = compare_local_vs_external_quote(
            &local_cand,
            &submission,
            Some(&verified_ext.receipt),
            ExternalQuoteOptIn::AllowedOneInchV6,
        )
        .map_err(|e| format!("compare_local_vs_external_quote failed: {e}"))?;

        if cmp.selected_winner != SwapRouter::ExternalOneInchV6 {
            return Err(format!(
                "local route with higher gross out ({local_gross}) but much higher REVM gas ({local_high_gas_fee_wei}) MUST lose fairly to lower-gas ExternalOneInchV6 (local_net={}, ext_net={})",
                cmp.local_net_out, cmp.external_net_out
            ));
        }
        if cmp.local_net_out >= local_gross {
            return Err(format!(
                "local_net_out ({}) must deduct local REVM gas from local_gross ({local_gross})",
                cmp.local_net_out
            ));
        }
        if cmp.external_net_out <= cmp.local_net_out {
            return Err(format!(
                "expected external_net_out ({}) > local_net_out ({})",
                cmp.external_net_out, cmp.local_net_out
            ));
        }
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "P1 regression testing ERC-4626 output-floor tagging, guard call wiring, and fail-closed rejection below min_amount_out"
    )]
    fn p1_erc4626_output_floor_below_min_amount_out_is_rejected_fail_closed() -> Result<(), String>
    {
        use alloy_primitives::{Bytes as AlloyBytes, address};
        use hpm_domain::{BlockRef, ProtocolId};
        use hpm_lowering::{
            BalanceFloorCheck, CodehashCheck, SwapOutputFloor, decode_and_verify_guard_details,
            encode_lowering_call_calldata,
        };
        use hpm_pool_state::{
            AddressBytes, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId, PoolKindTag,
            PoolLocator, PoolSnapshotHeader, TokenFlags, TokenId, TokenMeta, U256Bytes,
            VaultPauseState,
        };
        use hpm_registry::ContractRegistry;
        use hpm_routing::{
            RevmVerificationState, RouteCandidate, RoutePlan, SolverTelemetry, SwapLeg, SwapRouter,
        };
        use hpm_sim::{CallFrame, CallFrameKind};
        use smallvec::smallvec;

        use super::{
            LocalCandidateBuildInput, LocalReconcileInput, build_local_candidate_executable,
            ensure_atomic_output_floor_enforcement, reconcile_local_candidate_simulation,
        };

        let manifest_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| String::from("missing workspace root"))?;
        let contracts = ContractRegistry::load_from_dir(&manifest_root.join("contracts"))
            .map_err(|e| format!("load contracts: {e}"))?;

        let chain = Chain::Base;
        let block_hash = B256::repeat_byte(0x91);
        let asset_addr = address!("0x4200000000000000000000000000000000000006");
        let vault_addr = address!("0x7777777777777777777777777777777777777777");
        let guard_addr = address!("0x8888888888888888888888888888888888888888");
        let sender = address!("0x3333333333333333333333333333333333333333");

        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain,
            number: 22_000_000,
            hash: block_hash,
            parent_hash: B256::repeat_byte(0xAA),
            state_root: B256::repeat_byte(0xBB),
            timestamp: 1_740_000_000,
        });
        let tokens = vec![
            TokenMeta {
                address: AddressBytes::from(asset_addr),
                decimals: 18,
                flags: TokenFlags::new(0),
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
            TokenMeta {
                address: AddressBytes::from(vault_addr),
                decimals: 18,
                flags: TokenFlags::new(0),
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
            TokenMeta {
                address: AddressBytes::from(Address::ZERO),
                decimals: 18,
                flags: TokenFlags::new(0),
                custody_kind: CustodyKind::Native,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
        ];
        let active =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let csr = PoolGraphCsr::build(
            3,
            &[&[TokenId(0), TokenId(1)]],
            vec![PoolLocator {
                protocol_tag: PoolKindTag::Erc4626,
                flags: active,
                row_index: 0,
            }],
        )
        .map_err(|e| format!("csr: {e}"))?;
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
        snap.erc4626.pool_ids.push(PoolId(0));
        snap.erc4626
            .vault_addresses
            .push(AddressBytes::from(vault_addr));
        snap.erc4626.asset_token.push(TokenId(0));
        snap.erc4626.share_token.push(TokenId(1));
        snap.erc4626.total_assets.push(U256Bytes::from(U256::from(
            10_000_000_000_000_000_000_000u128,
        )));
        snap.erc4626.total_supply.push(U256Bytes::from(U256::from(
            10_000_000_000_000_000_000_000u128,
        )));
        snap.erc4626.max_deposit.push(U256Bytes::from(U256::from(
            5_000_000_000_000_000_000_000u128,
        )));
        snap.erc4626.max_redeem.push(U256Bytes::from(U256::from(
            5_000_000_000_000_000_000_000u128,
        )));
        snap.erc4626.entry_fee_bps.push(0);
        snap.erc4626.exit_fee_bps.push(0);
        snap.erc4626.pause_state.push(VaultPauseState::Active);

        let token_in = AssetId::erc20(chain, asset_addr);
        let token_out = AssetId::erc20(chain, vault_addr);
        let amount_in = U256::from(1_000_000_000_000_000_000u128);
        let min_out = U256::from(950_000_000_000_000_000u128);
        let gas_fee_wei = U256::from(10_000_000_000_000u128);

        let vault_cand = RouteCandidate {
            rank: 1,
            plan: RoutePlan {
                source: SwapRouter::LocalConvex,
                snapshot_block_hash: block_hash,
                legs: vec![SwapLeg {
                    pool_id: PoolId(0),
                    pool_address: vault_addr,
                    protocol_tag: PoolKindTag::Erc4626,
                    protocol_id: ProtocolId::MorphoBlue,
                    token_in,
                    token_out,
                    amount_in,
                    expected_amount_out: U256::from(980_000_000_000_000_000u128),
                    min_amount_out: min_out,
                    estimated_gas: 120_000,
                    crossed_ticks: 0,
                    split_index: 0,
                }],
                cow_netting: Vec::new(),
                position_allocations: Vec::new(),
                net_in_by_token: smallvec![(token_in, amount_in)],
                net_out_by_token: smallvec![(token_out, U256::from(980_000_000_000_000_000u128))],
                expected_gas_units: 120_000,
                gas_cost_base: gas_fee_wei,
                gas_cost_out_token: gas_fee_wei,
                net_output_after_gas: U256::from(979_990_000_000_000_000u128),
                price_impact_bps: 0,
                telemetry: SolverTelemetry::default(),
            },
            revm_verified: RevmVerificationState::PendingSimulation,
        };

        let built = build_local_candidate_executable(
            &LocalCandidateBuildInput {
                local_cand: &vault_cand,
                snapshot: &snap,
                contracts: &contracts,
                chain,
                sender,
                token_in,
                token_out,
                amount_in,
                expires_at: 1_740_000_600,
            },
            resolve_legacy_test_venue,
        )
        .map_err(|e| format!("ERC-4626 synthesis failed: {e}"))?;

        if !built.requires_output_floor_guard() {
            return Err(String::from(
                "ERC-4626 route MUST set requires_output_floor_guard = true",
            ));
        }
        let expected_floor = SwapOutputFloor {
            recipient: sender,
            token: token_out,
            min_amount_out: min_out,
            requires_external_guard: true,
        };
        if built.output_floors() != [expected_floor] {
            return Err(format!(
                "expected ERC-4626 output floor [{expected_floor:?}], got {:?}",
                built.output_floors()
            ));
        }

        // Wave-7b (Astra #8): non-atomic EOA RawCalldata lowering (`DirectRawCall` /
        // `DirectHolderSequence`) MUST fail closed whenever `requires_output_floor_guard() == true`
        // (NEVER emit a misleading separate follow-up EOA guard tx that would leave the ERC-4626
        // deposit committed if tx 2 reverted!).
        if ensure_atomic_output_floor_enforcement(&built).is_ok() {
            return Err(String::from(
                "Wave-7b violation: non-atomic EOA ERC-4626 lowering MUST fail closed",
            ));
        }
        let atomic_batch = hpm_lowering::EncodedSwapBatch::PrivateExecutorBatch {
            executor: address!("7777777777777777777777777777777777777777"),
            calls: Vec::new(),
            target_selectors: std::collections::BTreeMap::new(),
            total_native_value: U256::ZERO,
            approvals: Vec::new(),
            permit2_approvals: Vec::new(),
            output_floors: vec![expected_floor],
            intermediate_checks: Vec::new(),
            requires_output_floor_guard: true,
        };
        ensure_atomic_output_floor_enforcement(&atomic_batch)
            .map_err(|e| format!("atomic single-tx executor MUST accept ERC-4626 guard: {e}"))?;

        // Verify the atomic single-tx PostConditionGuardSpec carries the exact BalanceFloorCheck
        // (`pre_bal + min_amount_out`) so a shortfall reverts the vault call atomically!
        let pre_bal = U256::from(200_000_000_000_000_000u128);
        let atomic_guard_bundle = hpm_lowering::PostConditionBundle {
            deadline: U256::from(1_740_000_600u64),
            codeChecks: vec![CodehashCheck {
                target: vault_addr,
                expectedHash: B256::repeat_byte(0x44),
            }],
            balanceFloors: vec![BalanceFloorCheck {
                token: vault_addr,
                account: sender,
                minPostBal: pre_bal.saturating_add(min_out),
            }],
            ..hpm_lowering::PostConditionBundle::default()
        };
        let guard_spec =
            hpm_lowering::build_post_condition_guard_spec(guard_addr, &atomic_guard_bundle);
        if guard_spec.guard_address != guard_addr || guard_spec.min_output_check_count != 1 {
            return Err(format!("unexpected atomic guard spec: {guard_spec:?}"));
        }
        let guard_bytes = encode_lowering_call_calldata(&guard_spec.guard_call)
            .map_err(|e| format!("encode atomic guard call: {e}"))?;
        let decoded_guard = decode_and_verify_guard_details(&guard_bytes)
            .map_err(|e| format!("decode atomic guard call: {e}"))?;
        if decoded_guard.balance_floors
            != vec![BalanceFloorCheck {
                token: vault_addr,
                account: sender,
                minPostBal: pre_bal.saturating_add(min_out),
            }]
        {
            return Err(format!(
                "atomic guard BalanceFloorCheck mismatch: {:?}",
                decoded_guard.balance_floors
            ));
        }

        let frames = [CallFrame {
            depth: 1,
            kind: CallFrameKind::Call,
            caller: sender,
            target: vault_addr,
            bytecode_address: vault_addr,
            codehash: B256::repeat_byte(0x44),
            value: U256::ZERO,
            gas_limit: 200_000,
            gas_used: 90_000,
            input: AlloyBytes::new(),
            output: AlloyBytes::new(),
            succeeded: true,
            committed: true,
        }];

        // Realized output 900e15 < min_amount_out 950e15 MUST fail closed!
        let under_floor_report = build_test_sim_report(
            chain,
            block_hash,
            sender,
            token_in,
            token_out,
            &format!("-{amount_in}"),
            "+900000000000000000",
            120_000,
            gas_fee_wei,
        );
        if reconcile_local_candidate_simulation(&LocalReconcileInput {
            local_cand: &vault_cand,
            snapshot: &snap,
            header_block_hash: block_hash,
            sender,
            token_in,
            token_out,
            expected_amount_in: amount_in,
            output_floors: built.output_floors(),
            report: &under_floor_report,
            call_frames: &frames,
        })
        .is_ok()
        {
            return Err(String::from(
                "P1 violation: ERC-4626 route with realized output below min_amount_out MUST fail closed",
            ));
        }

        // Realized output 960e15 >= min_amount_out 950e15 passes cleanly!
        let above_floor_report = build_test_sim_report(
            chain,
            block_hash,
            sender,
            token_in,
            token_out,
            &format!("-{amount_in}"),
            "+960000000000000000",
            120_000,
            gas_fee_wei,
        );
        let ok_res = reconcile_local_candidate_simulation(&LocalReconcileInput {
            local_cand: &vault_cand,
            snapshot: &snap,
            header_block_hash: block_hash,
            sender,
            token_in,
            token_out,
            expected_amount_in: amount_in,
            output_floors: built.output_floors(),
            report: &above_floor_report,
            call_frames: &frames,
        })
        .map_err(|e| format!("valid ERC-4626 route above floor should pass: {e}"))?;
        if !matches!(ok_res, RevmVerificationState::Verified { .. }) {
            return Err(format!("expected Verified, got {ok_res:?}"));
        }
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies end-to-end CLI build_local_candidate_executable driven by PoolVenueMeta + amm_registry::router_for_venue"
    )]
    fn pool_venue_meta_drives_cli_local_candidate_without_brand_guessing() -> Result<(), String> {
        use alloy_primitives::address;
        use hpm_domain::{BlockRef, ProtocolId, ProtocolVersion, SwapWireAbi};
        use hpm_lowering::{
            AERO_METAROUTER_EXECUTE_SELECTOR, BALANCER_V3_SWAP_SINGLE_EXACT_IN_SELECTOR,
            EncodedSwapBatch, PERMIT2_APPROVE_SELECTOR, WOOFI_ROUTER_SWAP_SELECTOR,
        };
        use hpm_pool_state::{
            AddressBytes, BalancerSoA, ClmmSoA, CustodyKind, PmmFlavor, PoolBitmaps, PoolFlags,
            PoolGraphCsr, PoolId, PoolKindTag, PoolLocator, PoolSnapshotHeader, PoolVenueMeta,
            ProactivePmmSoA, RangeU32, TickPageStore, TickWordCoverage, TokenFlags, TokenId,
            TokenMeta, U256Bytes,
        };
        use hpm_protocols::amm_registry::{
            AERO_META_ROUTER_BASE, BALANCER_V3_ROUTER_BASE, BALANCER_V3_VAULT, WOOFI_ROUTER_V2,
            WOOFI_WOO_PP_V2,
        };
        use hpm_registry::ContractRegistry;
        use hpm_routing::{
            RevmVerificationState, RouteCandidate, RoutePlan, SolverTelemetry, SwapLeg, SwapRouter,
        };
        use smallvec::smallvec;

        use super::{LocalCandidateBuildInput, build_local_candidate_executable};

        let manifest_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| String::from("missing workspace root"))?;
        let contracts = ContractRegistry::load_from_dir(&manifest_root.join("contracts"))
            .map_err(|e| format!("load contracts: {e}"))?;

        let chain = Chain::Base;
        let block_hash = B256::repeat_byte(0x77);
        let weth = address!("0x4200000000000000000000000000000000000006");
        let usdc = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
        let sender = address!("0x3333333333333333333333333333333333333333");
        let aero_cl_pool = address!("0x422df9aa896e883c9cdcbad309c0785b7364a1cf");
        let bal_v3_pool = address!("0x9999999999999999999999999999999999999999");

        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain,
            number: 64_184_800,
            hash: block_hash,
            parent_hash: B256::repeat_byte(0x76),
            state_root: B256::repeat_byte(0x78),
            timestamp: 1_795_000_000,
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
            PoolLocator {
                protocol_tag: PoolKindTag::AeroCl,
                flags: active,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::Balancer,
                flags: active,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::ProactivePmm,
                flags: active,
                row_index: 0,
            },
        ];
        let pair_tokens: [&[TokenId]; 3] = [&[TokenId(0), TokenId(1)]; 3];
        let csr = PoolGraphCsr::build(2, &pair_tokens, locators)
            .map_err(|e| format!("build csr: {e}"))?;
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
        snap.aero_cl = ClmmSoA {
            pool_ids: vec![PoolId(0)],
            addresses: vec![AddressBytes::from(aero_cl_pool)],
            sqrt_price_x96: vec![U256Bytes::from(U256::from(1u128 << 96))],
            tick: vec![0],
            liquidity: vec![1_000_000_000_000u128],
            fee_ppm: vec![500],
            tick_spacing: vec![100],
            tick_page_range: vec![RangeU32 { start: 0, len: 0 }],
            hydrated_word_bounds: vec![TickWordCoverage::None],
            ticks: TickPageStore::default(),
            ..ClmmSoA::default()
        };
        snap.balancer = BalancerSoA {
            pool_ids: vec![PoolId(1)],
            addresses: vec![AddressBytes::from(bal_v3_pool)],
            token_range: vec![RangeU32 { start: 0, len: 2 }],
            balances: vec![U256Bytes::from(U256::from(1_000_000u64)); 2],
            weights_wad: vec![U256Bytes::from(U256::from(500_000_000_000_000_000u128)); 2],
            scaling_factors: vec![U256Bytes::from(U256::from(1_000_000_000_000_000_000u128)); 2],
            swap_fee_wad: vec![3_000_000_000_000_000],
            amplification: vec![0],
            ..BalancerSoA::default()
        };
        snap.proactive_pmm = ProactivePmmSoA {
            pool_ids: vec![PoolId(2)],
            addresses: vec![AddressBytes::from(WOOFI_WOO_PP_V2)],
            flavor: vec![PmmFlavor::WooFiSpmm],
            reserve0: vec![U256Bytes::from(U256::from(1_000_000u64))],
            reserve1: vec![U256Bytes::from(U256::from(1_000_000u64))],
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
                protocol_id: ProtocolId::BalancerV3,
                version: ProtocolVersion::V3,
                wire_abi: SwapWireAbi::BalancerV3Router,
                venue_anchor: AddressBytes::from(BALANCER_V3_VAULT),
                base_gas_units: 145_000,
                per_step_gas_units: 0,
                singleton_group: 3,
            },
            PoolVenueMeta {
                protocol_id: ProtocolId::WooFi,
                version: ProtocolVersion::Spmm,
                wire_abi: SwapWireAbi::WooFiRouter,
                venue_anchor: AddressBytes::from(WOOFI_WOO_PP_V2),
                base_gas_units: 120_000,
                per_step_gas_units: 0,
                singleton_group: 0,
            },
        ])
        .map_err(|e| format!("set_venue_meta: {e}"))?;

        let token_in = AssetId::erc20(chain, weth);
        let token_out = AssetId::erc20(chain, usdc);
        let multi_cand = RouteCandidate {
            rank: 1,
            plan: RoutePlan {
                source: SwapRouter::LocalConvex,
                snapshot_block_hash: block_hash,
                legs: vec![
                    SwapLeg {
                        pool_id: PoolId(0),
                        pool_address: aero_cl_pool,
                        protocol_tag: PoolKindTag::AeroCl,
                        protocol_id: ProtocolId::AeroMetaDex,
                        token_in,
                        token_out,
                        amount_in: U256::from(400u64),
                        expected_amount_out: U256::from(396u64),
                        min_amount_out: U256::from(390u64),
                        estimated_gas: 118_000,
                        crossed_ticks: 0,
                        split_index: 0,
                    },
                    SwapLeg {
                        pool_id: PoolId(1),
                        pool_address: bal_v3_pool,
                        protocol_tag: PoolKindTag::Balancer,
                        protocol_id: ProtocolId::BalancerV3,
                        token_in,
                        token_out,
                        amount_in: U256::from(300u64),
                        expected_amount_out: U256::from(297u64),
                        min_amount_out: U256::from(294u64),
                        estimated_gas: 145_000,
                        crossed_ticks: 0,
                        split_index: 1,
                    },
                    SwapLeg {
                        pool_id: PoolId(2),
                        pool_address: WOOFI_WOO_PP_V2,
                        protocol_tag: PoolKindTag::ProactivePmm,
                        protocol_id: ProtocolId::WooFi,
                        token_in,
                        token_out,
                        amount_in: U256::from(300u64),
                        expected_amount_out: U256::from(298u64),
                        min_amount_out: U256::from(295u64),
                        estimated_gas: 120_000,
                        crossed_ticks: 0,
                        split_index: 2,
                    },
                ],
                cow_netting: Vec::new(),
                position_allocations: Vec::new(),
                net_in_by_token: smallvec![(token_in, U256::from(1_000u64))],
                net_out_by_token: smallvec![(token_out, U256::from(991u64))],
                expected_gas_units: 383_000,
                gas_cost_base: U256::ZERO,
                gas_cost_out_token: U256::ZERO,
                net_output_after_gas: U256::from(991u64),
                price_impact_bps: 9,
                telemetry: SolverTelemetry::default(),
            },
            revm_verified: RevmVerificationState::PendingSimulation,
        };

        let built = build_local_candidate_executable(
            &LocalCandidateBuildInput {
                local_cand: &multi_cand,
                snapshot: &snap,
                contracts: &contracts,
                chain,
                sender,
                token_in,
                token_out,
                amount_in: U256::from(1_000u64),
                expires_at: 1_795_000_600,
            },
            resolve_legacy_test_venue,
        )
        .map_err(|e| format!("PoolVenueMeta multi-venue build failed: {e}"))?;

        let EncodedSwapBatch::DirectHolderSequence {
            direct_calls,
            permit2_approvals,
            ..
        } = built
        else {
            return Err(String::from(
                "expected DirectHolderSequence for 3-venue split route",
            ));
        };

        if !direct_calls.iter().any(|c| {
            c.target == AERO_META_ROUTER_BASE
                && c.selector == Some(AERO_METAROUTER_EXECUTE_SELECTOR)
        }) {
            return Err(String::from("missing AeroMetaRouter execute call"));
        }
        if !direct_calls.iter().any(|c| {
            c.target == BALANCER_V3_ROUTER_BASE
                && c.selector == Some(BALANCER_V3_SWAP_SINGLE_EXACT_IN_SELECTOR)
        }) {
            return Err(String::from(
                "missing Balancer V3 swap call via amm_registry",
            ));
        }
        if !direct_calls
            .iter()
            .any(|c| c.selector == Some(PERMIT2_APPROVE_SELECTOR))
            || permit2_approvals.len() != 1
        {
            return Err(String::from(
                "missing canonical Permit2 approval for Balancer V3",
            ));
        }
        if !direct_calls
            .iter()
            .any(|c| c.target == WOOFI_ROUTER_V2 && c.selector == Some(WOOFI_ROUTER_SWAP_SELECTOR))
        {
            return Err(String::from("missing WOOFi WooRouterV2 swap call"));
        }
        Ok(())
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end mock RPC test verifying 2-round concurrent compare-1inch pinned context and FC-10 guard enforcement"
    )]
    async fn fetch_compare_one_inch_pinned_context_runs_concurrently_and_enforces_guard_pin()
    -> Result<(), String> {
        use std::collections::BTreeMap;
        use std::path::{Path, PathBuf};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use alloy_primitives::{address, keccak256};
        use hpm_execution_ir::guard_artifact::HPM_POST_CONDITION_GUARD_RUNTIME_CODE;
        use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;
        use tokio::sync::oneshot;

        use crate::workspace::WorkspaceRegistries;

        let guard_addr = address!("0x0000000000000000000000000000000000009002");
        let bad_guard_addr = address!("0x0000000000000000000000000000000000009003");
        let router_addr = address!("0x111111125421ca6dc452d289314280a0f8842a65");
        let sender = address!("0x1111111111111111111111111111111111111111");
        let guard_hex = format!("0x{}", hex::encode(HPM_POST_CONDITION_GUARD_RUNTIME_CODE));
        let router_hex = String::from("0x608060405200");
        let calls = Arc::new(AtomicUsize::new(0));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind mock rpc: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("local_addr: {e}"))?
            .port();
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let calls_srv = Arc::clone(&calls);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut stream, _)) = accepted else { break; };
                        let _ = stream.set_nodelay(true);
                        let counter = Arc::clone(&calls_srv);
                        let g_hex = String::from(guard_hex.as_str());
                        let r_hex = String::from(router_hex.as_str());
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 32 * 1024];
                            let Ok(n) = stream.read(&mut buf).await else { return; };
                            let raw = buf.get(..n).unwrap_or(&[]);
                            let body = raw
                                .windows(4)
                                .position(|w| w == b"\r\n\r\n")
                                .and_then(|pos| raw.get(pos.saturating_add(4)..))
                                .unwrap_or(&[]);
                            let _ = counter.fetch_add(1, Ordering::Relaxed);
                            let req: serde_json::Value =
                                serde_json::from_slice(body).unwrap_or(serde_json::Value::Null);
                            let id = req.get("id").and_then(serde_json::Value::as_u64).unwrap_or(1);
                            let method = req
                                .get("method")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("");
                            let params = req.get("params").and_then(serde_json::Value::as_array);
                            let zero32 = format!("0x{:064x}", 0u64);
                            let zero_bloom = format!("0x{}", "00".repeat(256));
                            let result = match method {
                                "eth_getBlockByNumber" | "eth_getBlockByHash" => serde_json::json!({
                                    "number": "0x16e3600",
                                    "hash": format!("0x{:064x}", 0xAA01u64),
                                    "parentHash": format!("0x{:064x}", 0xAA00u64),
                                    "nonce": "0x0000000000000000",
                                    "sha3Uncles": zero32,
                                    "logsBloom": zero_bloom,
                                    "transactionsRoot": zero32,
                                    "stateRoot": format!("0x{:064x}", 0x55u64),
                                    "receiptsRoot": zero32,
                                    "miner": "0x0000000000000000000000000000000000000000",
                                    "difficulty": "0x0",
                                    "totalDifficulty": "0x0",
                                    "extraData": "0x",
                                    "size": "0x100",
                                    "gasLimit": "0x1c9c380",
                                    "gasUsed": "0x5208",
                                    "timestamp": "0x69200000",
                                    "baseFeePerGas": "0x3b9aca00",
                                    "blobGasUsed": "0x0",
                                    "excessBlobGas": "0x0",
                                    "mixHash": format!("0x{:064x}", 0x42u64),
                                    "transactions": [],
                                    "uncles": []
                                }),
                                "eth_getTransactionCount" => serde_json::json!("0x9"),
                                "eth_maxPriorityFeePerGas" => serde_json::json!("0x3b9aca00"),
                                "eth_getCode" => {
                                    let addr = params
                                        .and_then(|p| p.first())
                                        .and_then(serde_json::Value::as_str)
                                        .unwrap_or("");
                                    if addr.eq_ignore_ascii_case(&format!("{guard_addr:#x}")) {
                                        serde_json::Value::String(g_hex)
                                    } else if addr.eq_ignore_ascii_case(&format!("{router_addr:#x}")) {
                                        serde_json::Value::String(r_hex)
                                    } else {
                                        serde_json::json!("0x6000")
                                    }
                                }
                                _ => serde_json::json!("0x"),
                            };
                            let resp_body = serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": result,
                            })
                            .to_string();
                            let wire = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                                resp_body.len()
                            );
                            let _ = stream.write_all(wire.as_bytes()).await;
                        });
                    }
                }
            }
        });

        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .map(Path::to_path_buf)
            .ok_or_else(|| String::from("resolve repo root"))?;
        let regs =
            WorkspaceRegistries::load(Some(&root)).map_err(|e| format!("load registries: {e}"))?;
        let url = url::Url::parse(&format!("http://127.0.0.1:{port}"))
            .map_err(|e| format!("parse url: {e}"))?;
        let erpc = ErpcClient::new(
            ErpcConfig::from_endpoints(
                BTreeMap::from([(Chain::EthereumMainnet, url)]),
                ErpcEndpointPolicy::LoopbackOrClusterInternal,
                PathValidationMode::AllowLocalForkPath,
            )
            .map_err(|e| format!("erpc cfg: {e}"))?,
        )
        .map_err(|e| format!("erpc client: {e}"))?;

        let ctx = super::fetch_compare_one_inch_pinned_context(
            &erpc,
            regs.contracts.as_ref(),
            Chain::EthereumMainnet,
            24_000_000,
            guard_addr,
            router_addr,
            sender,
            AssetId::native(Chain::EthereumMainnet),
            18,
        )
        .await
        .map_err(|e| format!("valid compare-1inch pinned context failed: {e}"))?;

        if ctx.nonce != 9 {
            return Err(format!("expected nonce 9, got {}", ctx.nonce));
        }
        if ctx.router_codehash != keccak256([0x60u8, 0x80, 0x60, 0x40, 0x52, 0x00]) {
            return Err(format!(
                "unexpected router_codehash: {:#x}",
                ctx.router_codehash
            ));
        }
        if ctx.gas_quote.priority_fee_wei != 1_000_000_000 {
            return Err(format!(
                "unexpected priority_fee_wei: {}",
                ctx.gas_quote.priority_fee_wei
            ));
        }

        // Mismatched guard bytecode must still fail closed with FC-10 PolicyBlocked.
        let bad_res = super::fetch_compare_one_inch_pinned_context(
            &erpc,
            regs.contracts.as_ref(),
            Chain::EthereumMainnet,
            24_000_000,
            bad_guard_addr,
            router_addr,
            sender,
            AssetId::native(Chain::EthereumMainnet),
            18,
        )
        .await;
        let _ = stop_tx.send(());
        match bad_res {
            Err(CliError::PolicyBlocked { detail }) if detail.contains("FC-10") => Ok(()),
            other => Err(format!(
                "expected FC-10 PolicyBlocked for mismatched guard bytecode, got {other:?}"
            )),
        }
    }
}
