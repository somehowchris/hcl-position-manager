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
    AssetId, AssetKind, Chain, DiagCode, ExecutionTarget, FileId, Known, PlanResponse,
    RawCalldataPolicy, SourceFile,
};
use hpm_execution_ir::{SealedCodePin, SealedProxyExpectation};
use hpm_hcl::{CompileMode, CompiledProgram, compile_source, render_envelope};
use hpm_indexer::IndexerStore;
use hpm_indexer::history::fetch_canonical_block_pricing;
use hpm_lowering::{
    AtomicityRequirement, BalanceFloorCheck, CallFailureMode, CallKind, CallerContextRequirement,
    CodehashCheck, EncodedSwapBatch, LoweringCall, LoweringPolicy, LoweringRequest,
    MAINNET_USDT_ADDRESS, PostConditionBundle, PostConditionGuardPolicy, ReturnCaptureMode,
    SafeErc20ReturnPolicy, SwapBatchLeg, SwapBatchLowering, SwapBatchPlan, SwapOutputFloor,
    SwapVenueEncoding, build_assert_post_conditions_call, build_post_condition_guard_spec,
    resolve_manifest_router,
};
use hpm_pool_state::{
    HookPolicy, PoolKindTag, PoolSnapshot, SolidlyCurveKind, SubgraphFilterFlags,
};
use hpm_routing::{
    ExternalQuoteComparison, ExternalQuoteOptIn, ExternalQuoteSubmission, ProtocolMask,
    RevmVerificationState, RouteCandidate, RouteRequest, RoutingResult, SwapLeg, TokenDemand,
    compute_external_calldata_hash, convert_wei_fee_to_token_units_ceil,
};
use hpm_runtime::{
    ExternalQuoteCompareRequest, HpmRuntime, LowerAndSimulateRequest, PlanAndRouteRequest,
    PlanInput, RuntimeConfig, SimulationContextInput,
};
use hpm_sim::{
    AssetBasePrice, BaseL1FeeConfig, CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH, CallFrameKind,
    PostConditionEnforcement, RegistryEnforcement, SimulationBlockMode, TrackedBalanceQuery,
};
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

use crate::error::CliError;
use crate::lowering_bridge::{
    CANONICAL_MULTICALL3, DEFAULT_PREVIEW_SENDER, build_simulation_mandate, current_unix_secs,
    estimate_bundle_gas_limit, infer_primary_chain, weth_for_chain,
};
use crate::output::{
    EvaluatedOutputJson, JsonMode, OutputFormat, TerminalStyle, build_evaluated_outputs_json,
    effective_output_format, glyphs, render_evaluated_outputs_human, write_stderr_line,
    write_stdout_json, write_stdout_line,
};
use crate::render_dag::render_plan_dag;
use crate::rpc_bridge::connect_chain_rpc;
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
    /// Optional explicit RPC URL used for live REVM verification of `--compare-1inch`.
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
    let regs = WorkspaceRegistries::load(workspace_root)?;
    let source_text =
        fs::read_to_string(&args.file).map_err(|e| CliError::io("read HCL strategy file", e))?;
    let file_display = format!("{}", args.file.display());
    let source = SourceFile::new(FileId(0), file_display.as_str(), source_text.as_str())?;

    let mut opts = regs.protocols.build_compile_options(CompileMode::Plan);
    opts.input_bindings = parse_var_bindings(&args.vars)?;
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

    let indexer_dir = data_dir.join("indexer");
    let maybe_store = IndexerStore::open(&indexer_dir).ok().map(Arc::new);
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
        input: PlanInput::Compiled {
            program: &program,
            default_target: Some(target),
            default_sender: sender,
            default_executor: CANONICAL_MULTICALL3,
        },
        planner_config: None,
        initial_diagnostics: Vec::new(),
        route_request: route_request.as_ref(),
        pool_snapshot: active_snapshot.as_ref().map(Arc::clone),
    })?;

    // Strictly opt-in external quote comparison (`INV-CLI-05`):
    // ZERO HTTP calls unless `--compare-1inch` is explicitly set, and ALWAYS locally REVM-simulated!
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
            snapshot: active_snapshot.as_deref(),
            local_route: planned.route.as_mut(),
            program_id: planned.plan.program_id,
            plan_id: planned.plan.response.plan_id,
            erpc_base_url,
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

    let mut demands = SmallVec::new();
    demands.push(TokenDemand::simple(
        AssetId::erc20(chain, token_in),
        AssetId::erc20(chain, token_out),
        amount_in,
        U256::ZERO,
    ));

    Ok(Some(RouteRequest {
        chain_id: chain.chain_id(),
        snapshot_block: hpm_domain::BlockRef {
            chain,
            number: snap.header.block_number,
            hash: snap.header.block_hash.to_b256(),
            parent_hash: snap.header.parent_hash.to_b256(),
            state_root: B256::ZERO,
            timestamp: snap.header.timestamp,
        },
        demands,
        base_currency,
        max_hops: 3,
        max_splits: 4,
        max_slippage_bps: 100,
        gas_price_wei: 1_000_000_000,
        l1_base_fee_wei: None,
        exclude_protocols: ProtocolMask::NONE,
        budget: hpm_routing::SolveBudget::WallClock { ms: 500 },
        top_m_candidates: 3,
        filter_flags: SubgraphFilterFlags::DEFAULT_ROUTING,
        netting: hpm_routing::NettingMode::RouterCow,
        allowed_pools: None,
        path_families: hpm_routing::PathFamilies::Mixed,
    }))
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
    local_route: Option<&'a mut RoutingResult>,
    program_id: hpm_domain::ProgramId,
    plan_id: hpm_domain::PlanId,
    erpc_base_url: &'a str,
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
    let Some(local_cand): Option<&mut RouteCandidate> =
        ctx.local_route.and_then(|r| r.finalists.first_mut())
    else {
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
    let managed = connect_chain_rpc(chain, args.rpc_url.as_deref(), ctx.erpc_base_url).await?;
    let erpc = managed.client();
    let header = erpc
        .fetch_snapshot_header(chain, BlockNumberOrTag::Number(snap.header.block_number))
        .await?;
    let guard_code = erpc.get_code_pinned(&header, guard_address).await?;
    let guard_codehash = keccak256(guard_code.as_ref());
    if guard_code.is_empty() || guard_codehash != CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH {
        return Err(CliError::policy_blocked(format!(
            "FC-10: --guard-address {guard_address:#x} at block #{} does not match CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH ({CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH:#x})",
            header.block_number
        )));
    }
    let router_code = erpc.get_code_pinned(&header, router_target).await?;
    let router_codehash = keccak256(router_code.as_ref());
    let nonce = erpc.get_transaction_count_pinned(&header, sender).await?;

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

    // Fetch canonical AaveV3Oracle asset prices at the exact pinned snapshot block instead of
    // fabricating 1:1 prices for heterogeneous `token_in` / `token_out` pairs.
    let asset_prices = fetch_pinned_block_asset_prices(
        erpc.as_ref(),
        ctx.contracts.as_ref(),
        header,
        base_currency,
        ctx.base_decimals,
    )
    .await;

    // Stage-5 REVM verification of the local candidate at the exact pinned snapshot block BEFORE
    // comparing against the external 1inch quote (zero fabricated `Verified` status!).
    if matches!(
        local_cand.revm_verified,
        RevmVerificationState::PendingSimulation
    ) {
        let local_mandate = build_simulation_mandate(chain, ctx.program)?;
        verify_local_candidate_at_pinned_block(LocalVerifyCtx {
            program_id: ctx.program_id,
            plan_id: ctx.plan_id,
            chain,
            sender,
            nonce,
            base_currency,
            token_in,
            token_out,
            amount_in,
            guard_address,
            guard_codehash,
            header,
            expires_at,
            mandate: local_mandate,
            snapshot: snap,
            contracts: ctx.contracts.as_ref(),
            erpc: erpc.as_ref(),
            live_rt: &live_rt,
            asset_prices: &asset_prices,
            local_cand,
        })
        .await?;
    }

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
        max_fee_per_gas: header.base_fee_per_gas.saturating_mul(2).max(2_000_000_000),
        max_priority_fee_per_gas: 1_000_000_000,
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
    drop(managed);

    Ok(compared.comparison)
}

async fn fetch_pinned_block_asset_prices(
    erpc: &hpm_rpc::ErpcClient,
    registry: &hpm_registry::ContractRegistry,
    header: hpm_rpc::SnapshotHeader,
    base_currency: AssetId,
    base_decimals: u8,
) -> BTreeMap<AssetId, AssetBasePrice> {
    let report =
        fetch_canonical_block_pricing(erpc, registry, &[header], base_currency, base_decimals)
            .await;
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

struct LocalVerifyCtx<'a> {
    program_id: hpm_domain::ProgramId,
    plan_id: hpm_domain::PlanId,
    chain: Chain,
    sender: Address,
    nonce: u64,
    base_currency: AssetId,
    token_in: AssetId,
    token_out: AssetId,
    amount_in: U256,
    guard_address: Address,
    guard_codehash: B256,
    header: hpm_rpc::SnapshotHeader,
    expires_at: u64,
    mandate: hpm_domain::RiskMandate,
    snapshot: &'a PoolSnapshot,
    contracts: &'a hpm_registry::ContractRegistry,
    erpc: &'a hpm_rpc::ErpcClient,
    live_rt: &'a HpmRuntime,
    asset_prices: &'a BTreeMap<AssetId, AssetBasePrice>,
    local_cand: &'a mut RouteCandidate,
}

const fn asset_contract_addr(asset: AssetId) -> Option<Address> {
    match asset.kind {
        AssetKind::Erc20(addr) => Some(addr),
        AssetKind::Native => None,
    }
}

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

fn resolve_solidly_v2_venue(
    leg: &SwapLeg,
    row: usize,
    snapshot: &PoolSnapshot,
    contracts: &hpm_registry::ContractRegistry,
    chain: Chain,
) -> Result<SwapVenueEncoding, CliError> {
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
        CliError::policy_blocked(format!(
            "INV-CLI-05: AeroV2/Solidly leg for pool {:#x} on {chain} has no manifest-verified router ({router_abi})",
            leg.pool_address
        ))
    })?;
    let factory = resolve_manifest_router(contracts, chain, factory_abi).ok_or_else(|| {
        CliError::policy_blocked(format!(
            "INV-CLI-05: AeroV2/Solidly leg for pool {:#x} on {chain} has no manifest-verified factory ({factory_abi})",
            leg.pool_address
        ))
    })?;
    let curve = snapshot
        .aero_v2
        .curve_kind
        .get(row)
        .copied()
        .ok_or_else(|| {
            CliError::policy_blocked(format!(
                "INV-CLI-05: AeroV2 pool {:#x} missing curve_kind row {row} in pinned PoolSnapshot",
                leg.pool_address
            ))
        })?;
    Ok(SwapVenueEncoding::AeroV2 {
        router,
        factory,
        stable: curve == SolidlyCurveKind::Stable,
    })
}

fn resolve_univ4_venue(
    leg: &SwapLeg,
    row: usize,
    snapshot: &PoolSnapshot,
    contracts: &hpm_registry::ContractRegistry,
    chain: Chain,
) -> Result<SwapVenueEncoding, CliError> {
    let universal_router =
        resolve_manifest_router(contracts, chain, "abis/uniswap/UniversalRouter.json").ok_or_else(
            || {
                CliError::policy_blocked(format!(
                    "INV-CLI-05: UniV4 leg for pool {:#x} on {chain} has no manifest-verified UniversalRouter",
                    leg.pool_address
                ))
            },
        )?;
    let hook_policy = snapshot
        .uni_v4
        .hook_policy
        .get(row)
        .copied()
        .unwrap_or(HookPolicy::Denied);
    if matches!(hook_policy, HookPolicy::Denied) {
        return Err(CliError::policy_blocked(format!(
            "INV-CLI-05: UniV4 pool {:#x} has HookPolicy::Denied; refusing swap calldata synthesis",
            leg.pool_address
        )));
    }
    let key = snapshot.uni_v4.pool_keys.get(row).ok_or_else(|| {
        CliError::policy_blocked(format!(
            "INV-CLI-05: UniV4 pool {:#x} missing PoolKey row {row} in pinned PoolSnapshot",
            leg.pool_address
        ))
    })?;
    let currency0 = key.currency0.to_address();
    let currency1 = key.currency1.to_address();
    if currency0.is_zero() || currency1.is_zero() {
        return Err(CliError::policy_blocked(format!(
            "INV-CLI-05: UniV4 pool {:#x} uses native ETH currency0; refusing unverified native swap synthesis",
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

fn resolve_pendle_venue(
    leg: &SwapLeg,
    in_addr: Address,
    out_addr: Address,
    snapshot: &PoolSnapshot,
    contracts: &hpm_registry::ContractRegistry,
    chain: Chain,
) -> Result<SwapVenueEncoding, CliError> {
    let router = resolve_manifest_router(contracts, chain, "abis/pendle/PendleRouterV4.json")
        .ok_or_else(|| {
            CliError::policy_blocked(format!(
                "INV-CLI-05: Pendle leg for market {:#x} on {chain} has no manifest-verified PendleRouterV4",
                leg.pool_address
            ))
        })?;
    let pool_tokens = snapshot.csr.tokens_for_pool(leg.pool_id).ok_or_else(|| {
        CliError::policy_blocked(format!(
            "INV-CLI-05: Pendle market {:#x} missing CSR token incidence",
            leg.pool_address
        ))
    })?;
    let (Some(&pt_tok), Some(&sy_tok)) = (pool_tokens.first(), pool_tokens.get(1)) else {
        return Err(CliError::policy_blocked(format!(
            "INV-CLI-05: Pendle market {:#x} must expose exactly [PT, SY] tokens",
            leg.pool_address
        )));
    };
    let in_tok = snapshot.token_id(in_addr).ok_or_else(|| {
        CliError::policy_blocked("INV-CLI-05: Pendle leg token_in missing from snapshot")
    })?;
    let out_tok = snapshot.token_id(out_addr).ok_or_else(|| {
        CliError::policy_blocked("INV-CLI-05: Pendle leg token_out missing from snapshot")
    })?;
    let sy_to_pt = if in_tok == sy_tok && out_tok == pt_tok {
        true
    } else if in_tok == pt_tok && out_tok == sy_tok {
        false
    } else {
        return Err(CliError::policy_blocked(format!(
            "INV-CLI-05: Pendle market {:#x} leg tokens do not match [PT, SY] pair",
            leg.pool_address
        )));
    };
    Ok(SwapVenueEncoding::Pendle {
        router,
        market: leg.pool_address,
        sy_to_pt,
    })
}

fn resolve_curve_ng_venue(
    leg: &SwapLeg,
    in_addr: Address,
    out_addr: Address,
    snapshot: &PoolSnapshot,
) -> Result<SwapVenueEncoding, CliError> {
    let pool_tokens = snapshot.csr.tokens_for_pool(leg.pool_id).ok_or_else(|| {
        CliError::policy_blocked(format!(
            "INV-CLI-05: CurveNg pool {:#x} missing CSR token incidence",
            leg.pool_address
        ))
    })?;
    let in_tok = snapshot.token_id(in_addr).ok_or_else(|| {
        CliError::policy_blocked("INV-CLI-05: CurveNg leg token_in missing from snapshot")
    })?;
    let out_tok = snapshot.token_id(out_addr).ok_or_else(|| {
        CliError::policy_blocked("INV-CLI-05: CurveNg leg token_out missing from snapshot")
    })?;
    let i_idx = pool_tokens
        .iter()
        .position(|&t| t == in_tok)
        .ok_or_else(|| {
            CliError::policy_blocked("INV-CLI-05: CurveNg token_in absent from pool coins")
        })?;
    let j_idx = pool_tokens
        .iter()
        .position(|&t| t == out_tok)
        .ok_or_else(|| {
            CliError::policy_blocked("INV-CLI-05: CurveNg token_out absent from pool coins")
        })?;
    let i = i128::try_from(i_idx)
        .map_err(|_| CliError::policy_blocked("INV-CLI-05: CurveNg coin index i overflow"))?;
    let j = i128::try_from(j_idx)
        .map_err(|_| CliError::policy_blocked("INV-CLI-05: CurveNg coin index j overflow"))?;
    Ok(SwapVenueEncoding::CurveNg { i, j })
}

fn resolve_erc4626_venue(
    leg: &SwapLeg,
    row: usize,
    in_addr: Address,
    out_addr: Address,
    snapshot: &PoolSnapshot,
) -> Result<SwapVenueEncoding, CliError> {
    let asset_tok = snapshot
        .erc4626
        .asset_token
        .get(row)
        .copied()
        .ok_or_else(|| CliError::policy_blocked("INV-CLI-05: ERC-4626 missing asset_token row"))?;
    let share_tok = snapshot
        .erc4626
        .share_token
        .get(row)
        .copied()
        .ok_or_else(|| CliError::policy_blocked("INV-CLI-05: ERC-4626 missing share_token row"))?;
    let in_tok = snapshot.token_id(in_addr).ok_or_else(|| {
        CliError::policy_blocked("INV-CLI-05: ERC-4626 leg token_in missing from snapshot")
    })?;
    let out_tok = snapshot.token_id(out_addr).ok_or_else(|| {
        CliError::policy_blocked("INV-CLI-05: ERC-4626 leg token_out missing from snapshot")
    })?;
    if in_tok == asset_tok && out_tok == share_tok {
        Ok(SwapVenueEncoding::Erc4626 { is_deposit: true })
    } else if in_tok == share_tok && out_tok == asset_tok {
        Ok(SwapVenueEncoding::Erc4626 { is_deposit: false })
    } else {
        Err(CliError::policy_blocked(format!(
            "INV-CLI-05: ERC-4626 vault {:#x} leg tokens do not match (asset, share)",
            leg.pool_address
        )))
    }
}

fn resolve_balancer_venue(
    leg: &SwapLeg,
    contracts: &hpm_registry::ContractRegistry,
    chain: Chain,
) -> Result<SwapVenueEncoding, CliError> {
    let router = resolve_manifest_router(contracts, chain, "abis/tier2/BalancerV3Router.json")
        .ok_or_else(|| {
            CliError::policy_blocked(format!(
                "INV-CLI-05: Balancer pool {:#x} on {chain} has no manifest-verified BalancerV3Router; refusing unverified fallback to strategy contract_calls",
                leg.pool_address
            ))
        })?;
    let permit2 =
        resolve_manifest_router(contracts, chain, "abis/standards/Permit2.json").ok_or_else(
            || {
                CliError::policy_blocked(format!(
                    "INV-CLI-05: Balancer pool {:#x} on {chain} has no manifest-verified canonical Permit2 allowance router",
                    leg.pool_address
                ))
            },
        )?;
    Ok(SwapVenueEncoding::Balancer {
        router,
        pool: leg.pool_address,
        permit2,
    })
}

fn resolve_swap_leg_venue(
    leg: &SwapLeg,
    snapshot: &PoolSnapshot,
    contracts: &hpm_registry::ContractRegistry,
    chain: Chain,
) -> Result<SwapVenueEncoding, CliError> {
    let in_addr = asset_contract_addr(leg.token_in).ok_or_else(|| {
        CliError::policy_blocked(format!(
            "INV-CLI-05: local route leg for pool {:#x} uses native asset without ERC-20 wrapper; refusing unverified fallback",
            leg.pool_address
        ))
    })?;
    let out_addr = asset_contract_addr(leg.token_out).ok_or_else(|| {
        CliError::policy_blocked(format!(
            "INV-CLI-05: local route leg for pool {:#x} outputs native asset without ERC-20 wrapper; refusing unverified fallback",
            leg.pool_address
        ))
    })?;
    let loc = snapshot.csr.locator(leg.pool_id).ok_or_else(|| {
        CliError::policy_blocked(format!(
            "INV-CLI-05: local route leg pool {:?} ({:#x}) missing from pinned PoolSnapshot CSR",
            leg.pool_id, leg.pool_address
        ))
    })?;
    let row = usize::try_from(loc.row_index).map_err(|_| {
        CliError::policy_blocked("INV-CLI-05: pool snapshot row_index overflows usize")
    })?;

    match leg.protocol_tag {
        PoolKindTag::UniV2 => {
            let router =
                resolve_manifest_router(contracts, chain, "abis/uniswap/UniswapV2Router02.json")
                    .ok_or_else(|| {
                        CliError::policy_blocked(format!(
                            "INV-CLI-05: UniV2 leg for pool {:#x} on {chain} has no manifest-verified UniswapV2Router02",
                            leg.pool_address
                        ))
                    })?;
            Ok(SwapVenueEncoding::UniV2 { router })
        }
        PoolKindTag::AeroV2 => resolve_solidly_v2_venue(leg, row, snapshot, contracts, chain),
        PoolKindTag::UniV3 => {
            let router =
                resolve_manifest_router(contracts, chain, "abis/uniswap/UniswapV3SwapRouter02.json")
                    .ok_or_else(|| {
                        CliError::policy_blocked(format!(
                            "INV-CLI-05: UniV3 leg for pool {:#x} on {chain} has no manifest-verified UniswapV3SwapRouter02",
                            leg.pool_address
                        ))
                    })?;
            let fee_ppm = snapshot.uni_v3.fee_ppm.get(row).copied().ok_or_else(|| {
                CliError::policy_blocked(format!(
                    "INV-CLI-05: UniV3 pool {:#x} missing fee_ppm row {row}",
                    leg.pool_address
                ))
            })?;
            Ok(SwapVenueEncoding::UniV3 { router, fee_ppm })
        }
        PoolKindTag::AeroCl => {
            let router =
                resolve_manifest_router(contracts, chain, "abis/aerodrome/CLSwapRouter.json")
                    .ok_or_else(|| {
                        CliError::policy_blocked(format!(
                            "INV-CLI-05: AeroCl leg for pool {:#x} on {chain} has no manifest-verified CLSwapRouter",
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
                        CliError::policy_blocked(format!(
                            "INV-CLI-05: AeroCl pool {:#x} missing tick_spacing row {row}",
                            leg.pool_address
                        ))
                    })?;
            Ok(SwapVenueEncoding::AeroCl {
                router,
                tick_spacing,
            })
        }
        PoolKindTag::CurveNg => resolve_curve_ng_venue(leg, in_addr, out_addr, snapshot),
        PoolKindTag::Erc4626 => resolve_erc4626_venue(leg, row, in_addr, out_addr, snapshot),
        PoolKindTag::Pendle => {
            resolve_pendle_venue(leg, in_addr, out_addr, snapshot, contracts, chain)
        }
        PoolKindTag::UniV4 => resolve_univ4_venue(leg, row, snapshot, contracts, chain),
        PoolKindTag::Balancer => resolve_balancer_venue(leg, contracts, chain),
    }
}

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
fn build_local_candidate_executable(
    input: &LocalCandidateBuildInput<'_>,
) -> Result<EncodedSwapBatch, CliError> {
    let legs = &input.local_cand.plan.legs;
    let mut batch_legs = Vec::with_capacity(legs.len());
    for leg in legs {
        let venue = resolve_swap_leg_venue(leg, input.snapshot, input.contracts, input.chain)?;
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

fn encode_erc20_balance_of_calldata(account: Address) -> bytes::Bytes {
    // `balanceOf(address)` selector `0x70a08231` || 12 zero bytes || 20-byte account
    let mut buf = Vec::with_capacity(36);
    buf.extend_from_slice(&[0x70, 0xa0, 0x82, 0x31]);
    buf.extend_from_slice(&[0u8; 12]);
    buf.extend_from_slice(account.as_slice());
    bytes::Bytes::from(buf)
}

async fn build_balance_floor_checks_at_pinned_block(
    erpc: &hpm_rpc::ErpcClient,
    header: &hpm_rpc::SnapshotHeader,
    output_floors: &[SwapOutputFloor],
) -> Result<Vec<BalanceFloorCheck>, CliError> {
    let mut checks = Vec::with_capacity(output_floors.len());
    for floor in output_floors {
        let (token_addr, pre_bal) = match floor.token.kind {
            AssetKind::Native => {
                let bal = erpc.get_balance_pinned(header, floor.recipient).await?;
                (Address::ZERO, bal)
            }
            AssetKind::Erc20(addr) => {
                let raw = erpc
                    .eth_call_pinned(
                        header,
                        addr,
                        encode_erc20_balance_of_calldata(floor.recipient),
                    )
                    .await?;
                if raw.len() < 32 {
                    return Err(CliError::policy_blocked(format!(
                        "INV-CLI-05: pre-state balanceOf({:#x}) on token {addr:#x} returned fewer than 32 bytes",
                        floor.recipient
                    )));
                }
                let word = raw.get(..32).ok_or_else(|| {
                    CliError::policy_blocked("INV-CLI-05: missing balanceOf 32-byte word")
                })?;
                (addr, U256::from_be_slice(word))
            }
        };
        let min_post_bal = pre_bal.checked_add(floor.min_amount_out).ok_or_else(|| {
            CliError::policy_blocked(format!(
                "INV-CLI-05: BalanceFloorCheck pre_bal ({pre_bal}) + min_amount_out ({}) overflowed U256",
                floor.min_amount_out
            ))
        })?;
        checks.push(BalanceFloorCheck {
            token: token_addr,
            account: floor.recipient,
            minPostBal: min_post_bal,
        });
    }
    Ok(checks)
}

fn build_eoa_output_floor_guard_call(
    guard_address: Address,
    deadline: u64,
    code_checks: Vec<CodehashCheck>,
    balance_floors: Vec<BalanceFloorCheck>,
) -> LoweringCall {
    let guard_bundle = PostConditionBundle {
        deadline: U256::from(deadline),
        codeChecks: code_checks,
        balanceFloors: balance_floors,
        ..PostConditionBundle::default()
    };
    let mut call = build_assert_post_conditions_call(guard_address, &guard_bundle);
    // EOA sequential `RawCalldata` transactions invoke `HpmPostConditionGuard.assertPostConditions`
    // via a normal top-level `CALL` (reverting the sequence if any floor is breached).
    call.call_kind = CallKind::Call;
    call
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

struct PreparedLocalVerifyLowering {
    local_req: LoweringRequest,
    lowering_policy: LoweringPolicy,
    postcondition_enforcement: PostConditionEnforcement,
    allowed_recipients: BTreeSet<Address>,
    allowed_spenders: BTreeSet<Address>,
    output_floors: Vec<SwapOutputFloor>,
}

async fn pin_targets_for_batch(
    erpc: &hpm_rpc::ErpcClient,
    header: &hpm_rpc::SnapshotHeader,
    target_selectors: BTreeMap<Address, Vec<[u8; 4]>>,
    verified_codehashes: &mut BTreeMap<Address, B256>,
    allowed_recipients: &mut BTreeSet<Address>,
    sealed_code_pins: &mut Vec<SealedCodePin>,
) -> Result<Vec<CodehashCheck>, CliError> {
    let mut guard_code_checks = Vec::with_capacity(target_selectors.len());
    for (target, selectors) in target_selectors {
        let code = erpc.get_code_pinned(header, target).await?;
        let codehash = keccak256(code.as_ref());
        verified_codehashes.insert(target, codehash);
        allowed_recipients.insert(target);
        guard_code_checks.push(CodehashCheck {
            target,
            expectedHash: codehash,
        });
        sealed_code_pins.push(SealedCodePin {
            address: target,
            expected_runtime_codehash: codehash,
            invoked_selectors: selectors,
            proxy: SealedProxyExpectation::None,
        });
    }
    Ok(guard_code_checks)
}

#[expect(
    clippy::too_many_lines,
    reason = "closed 3-variant EncodedSwapBatch dispatch with mandatory output-floor guard wiring"
)]
async fn prepare_local_verify_lowering(
    ctx: &LocalVerifyCtx<'_>,
    executable: EncodedSwapBatch,
    mut verified_codehashes: BTreeMap<Address, B256>,
    mut sealed_code_pins: Vec<SealedCodePin>,
    mut allowed_recipients: BTreeSet<Address>,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
) -> Result<PreparedLocalVerifyLowering, CliError> {
    let mut allowed_spenders = BTreeSet::new();

    match executable {
        EncodedSwapBatch::DirectRawCall {
            target,
            selector,
            calldata,
            native_value,
            approvals,
            output_floors,
            requires_output_floor_guard,
            ..
        } => {
            for appr in &approvals {
                allowed_spenders.insert(appr.spender);
            }
            let code = ctx.erpc.get_code_pinned(&ctx.header, target).await?;
            let codehash = keccak256(code.as_ref());
            verified_codehashes.insert(target, codehash);
            allowed_recipients.insert(target);
            sealed_code_pins.push(SealedCodePin {
                address: target,
                expected_runtime_codehash: codehash,
                invoked_selectors: vec![selector],
                proxy: SealedProxyExpectation::None,
            });
            let mut calls = vec![LoweringCall {
                target,
                selector: Some(selector),
                raw_calldata_override: Some(bytes::Bytes::from(calldata)),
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
            }];
            let atomicity = if requires_output_floor_guard {
                let balance_floors = build_balance_floor_checks_at_pinned_block(
                    ctx.erpc,
                    &ctx.header,
                    &output_floors,
                )
                .await?;
                let guard_call = build_eoa_output_floor_guard_call(
                    ctx.guard_address,
                    ctx.expires_at,
                    vec![CodehashCheck {
                        target,
                        expectedHash: codehash,
                    }],
                    balance_floors,
                );
                verified_codehashes.insert(ctx.guard_address, ctx.guard_codehash);
                allowed_recipients.insert(ctx.guard_address);
                if let Some(guard_sel) = guard_call.selector {
                    sealed_code_pins.push(SealedCodePin {
                        address: ctx.guard_address,
                        expected_runtime_codehash: ctx.guard_codehash,
                        invoked_selectors: vec![guard_sel],
                        proxy: SealedProxyExpectation::None,
                    });
                }
                calls.push(guard_call);
                AtomicityRequirement::SequentialAllowed
            } else {
                AtomicityRequirement::AtomicSingleTx
            };
            let gas_limit = if calls.len() > 1 {
                estimate_bundle_gas_limit(&calls)
            } else {
                ctx.local_cand
                    .plan
                    .expected_gas_units
                    .saturating_mul(2)
                    .max(500_000)
            };
            let local_req = LoweringRequest {
                bundle_id: 0,
                program_id: ctx.program_id,
                wave: 0,
                required_boundaries: Vec::new(),
                chain: ctx.chain,
                target: ExecutionTarget::RawCalldata,
                sender: ctx.sender,
                executor: ctx.sender,
                target_address: target,
                native_value,
                nonce: ctx.nonce,
                max_fee_per_gas,
                max_priority_fee_per_gas,
                gas_limit,
                block_ref: ctx.header.to_block_ref(),
                verified_codehashes,
                verified_impl_codehashes: BTreeMap::new(),
                sealed_code_pins,
                mandate_hash: ctx.mandate.canonical_hash(),
                expires_at_unix_secs: ctx.expires_at,
                atomicity,
                calls,
                post_condition_guard: None,
                makina: None,
            };
            let lowering_policy = LoweringPolicy {
                raw_calldata: RawCalldataPolicy::Allowed,
                post_condition_guard_policy: PostConditionGuardPolicy::AllowUnguardedSequential,
                erc20_return_policy: SafeErc20ReturnPolicy::RecordManifestForPostVerification,
                ..LoweringPolicy::default()
            };
            Ok(PreparedLocalVerifyLowering {
                local_req,
                lowering_policy,
                postcondition_enforcement: PostConditionEnforcement::AllowUnguardedDryRun,
                allowed_recipients,
                allowed_spenders,
                output_floors,
            })
        }
        EncodedSwapBatch::DirectHolderSequence {
            mut direct_calls,
            target_selectors,
            total_native_value,
            approvals,
            permit2_approvals,
            output_floors,
            requires_output_floor_guard,
        } => {
            for appr in &approvals {
                allowed_spenders.insert(appr.spender);
            }
            for p2 in &permit2_approvals {
                allowed_spenders.insert(p2.permit2);
                allowed_spenders.insert(p2.spender);
            }
            let guard_code_checks = pin_targets_for_batch(
                ctx.erpc,
                &ctx.header,
                target_selectors,
                &mut verified_codehashes,
                &mut allowed_recipients,
                &mut sealed_code_pins,
            )
            .await?;
            if requires_output_floor_guard {
                let balance_floors = build_balance_floor_checks_at_pinned_block(
                    ctx.erpc,
                    &ctx.header,
                    &output_floors,
                )
                .await?;
                let guard_call = build_eoa_output_floor_guard_call(
                    ctx.guard_address,
                    ctx.expires_at,
                    guard_code_checks,
                    balance_floors,
                );
                verified_codehashes.insert(ctx.guard_address, ctx.guard_codehash);
                allowed_recipients.insert(ctx.guard_address);
                if let Some(guard_sel) = guard_call.selector {
                    sealed_code_pins.push(SealedCodePin {
                        address: ctx.guard_address,
                        expected_runtime_codehash: ctx.guard_codehash,
                        invoked_selectors: vec![guard_sel],
                        proxy: SealedProxyExpectation::None,
                    });
                }
                direct_calls.push(guard_call);
            }
            let first_target = direct_calls.first().map(|c| c.target).ok_or_else(|| {
                CliError::policy_blocked("INV-CLI-05: DirectHolderSequence contained zero calls")
            })?;
            let gas_limit = estimate_bundle_gas_limit(&direct_calls);
            let local_req = LoweringRequest {
                bundle_id: 0,
                program_id: ctx.program_id,
                wave: 0,
                required_boundaries: Vec::new(),
                chain: ctx.chain,
                target: ExecutionTarget::RawCalldata,
                sender: ctx.sender,
                executor: ctx.sender,
                target_address: first_target,
                native_value: total_native_value,
                nonce: ctx.nonce,
                max_fee_per_gas,
                max_priority_fee_per_gas,
                gas_limit,
                block_ref: ctx.header.to_block_ref(),
                verified_codehashes,
                verified_impl_codehashes: BTreeMap::new(),
                sealed_code_pins,
                mandate_hash: ctx.mandate.canonical_hash(),
                expires_at_unix_secs: ctx.expires_at,
                atomicity: AtomicityRequirement::SequentialAllowed,
                calls: direct_calls,
                post_condition_guard: None,
                makina: None,
            };
            let lowering_policy = LoweringPolicy {
                post_condition_guard_policy: PostConditionGuardPolicy::AllowUnguardedSequential,
                erc20_return_policy: SafeErc20ReturnPolicy::RecordManifestForPostVerification,
                ..LoweringPolicy::default()
            };
            Ok(PreparedLocalVerifyLowering {
                local_req,
                lowering_policy,
                postcondition_enforcement: PostConditionEnforcement::AllowUnguardedDryRun,
                allowed_recipients,
                allowed_spenders,
                output_floors,
            })
        }
        EncodedSwapBatch::PrivateExecutorBatch {
            executor,
            calls,
            target_selectors,
            total_native_value,
            approvals,
            permit2_approvals,
            output_floors,
            ..
        } => {
            for appr in &approvals {
                allowed_spenders.insert(appr.spender);
            }
            for p2 in &permit2_approvals {
                allowed_spenders.insert(p2.permit2);
                allowed_spenders.insert(p2.spender);
            }
            let exec_code = ctx.erpc.get_code_pinned(&ctx.header, executor).await?;
            let exec_codehash = keccak256(exec_code.as_ref());
            verified_codehashes.insert(executor, exec_codehash);
            verified_codehashes.insert(ctx.guard_address, ctx.guard_codehash);
            allowed_recipients.insert(executor);
            allowed_recipients.insert(ctx.guard_address);
            let guard_code_checks = pin_targets_for_batch(
                ctx.erpc,
                &ctx.header,
                target_selectors,
                &mut verified_codehashes,
                &mut allowed_recipients,
                &mut sealed_code_pins,
            )
            .await?;
            let balance_floors =
                build_balance_floor_checks_at_pinned_block(ctx.erpc, &ctx.header, &output_floors)
                    .await?;
            let guard_bundle = PostConditionBundle {
                deadline: U256::from(ctx.expires_at),
                codeChecks: guard_code_checks,
                balanceFloors: balance_floors,
                ..PostConditionBundle::default()
            };
            let gas_limit = estimate_bundle_gas_limit(&calls);
            let local_req = LoweringRequest {
                bundle_id: 0,
                program_id: ctx.program_id,
                wave: 0,
                required_boundaries: Vec::new(),
                chain: ctx.chain,
                target: ExecutionTarget::Multicall3,
                sender: ctx.sender,
                executor,
                target_address: executor,
                native_value: total_native_value,
                nonce: ctx.nonce,
                max_fee_per_gas,
                max_priority_fee_per_gas,
                gas_limit,
                block_ref: ctx.header.to_block_ref(),
                verified_codehashes,
                verified_impl_codehashes: BTreeMap::new(),
                sealed_code_pins,
                mandate_hash: ctx.mandate.canonical_hash(),
                expires_at_unix_secs: ctx.expires_at,
                atomicity: AtomicityRequirement::AtomicSingleTx,
                calls,
                post_condition_guard: Some(build_post_condition_guard_spec(
                    ctx.guard_address,
                    &guard_bundle,
                )),
                makina: None,
            };
            let lowering_policy = LoweringPolicy {
                erc20_return_policy: SafeErc20ReturnPolicy::RecordManifestForPostVerification,
                ..LoweringPolicy::default()
            };
            Ok(PreparedLocalVerifyLowering {
                local_req,
                lowering_policy,
                postcondition_enforcement: PostConditionEnforcement::MandatoryForStateChanging,
                allowed_recipients,
                allowed_spenders,
                output_floors,
            })
        }
    }
}

fn collect_tracked_balances_for_local_verify(
    sender: Address,
    token_in: AssetId,
    token_out: AssetId,
    output_floors: &[SwapOutputFloor],
) -> Vec<TrackedBalanceQuery> {
    let mut tracked_balances = Vec::new();
    if let Some(in_addr) = asset_contract_addr(token_in) {
        tracked_balances.push(TrackedBalanceQuery {
            account: sender,
            token: in_addr,
        });
    }
    if let Some(out_addr) = asset_contract_addr(token_out) {
        tracked_balances.push(TrackedBalanceQuery {
            account: sender,
            token: out_addr,
        });
    }
    for floor in output_floors {
        if let Some(floor_addr) = asset_contract_addr(floor.token) {
            let query = TrackedBalanceQuery {
                account: floor.recipient,
                token: floor_addr,
            };
            if !tracked_balances
                .iter()
                .any(|t| t.account == query.account && t.token == query.token)
            {
                tracked_balances.push(query);
            }
        }
    }
    tracked_balances
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit fields move RiskMandate by value without cloning"
)]
fn build_local_verify_sim_context(
    plan_id: hpm_domain::PlanId,
    header: hpm_rpc::SnapshotHeader,
    chain: Chain,
    sender: Address,
    token_in: AssetId,
    token_out: AssetId,
    base_currency: AssetId,
    asset_prices: &BTreeMap<AssetId, AssetBasePrice>,
    mandate: hpm_domain::RiskMandate,
    prepared: &mut PreparedLocalVerifyLowering,
) -> SimulationContextInput {
    let mut local_prices = BTreeMap::new();
    for (&k, &v) in asset_prices {
        let _ = local_prices.insert(k, v);
    }
    let tracked_balances = collect_tracked_balances_for_local_verify(
        sender,
        token_in,
        token_out,
        &prepared.output_floors,
    );
    SimulationContextInput {
        plan_id,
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
        mandate,
        base_currency: Some(base_currency),
        postcondition_enforcement: Some(prepared.postcondition_enforcement),
        registry_enforcement: Some(RegistryEnforcement::RequireManifestForCertification),
        contract_checks: Vec::new(),
        tracked_balances,
        tracked_allowances: Vec::new(),
        allowed_spenders: std::mem::take(&mut prepared.allowed_spenders),
        allowed_recipients: std::mem::take(&mut prepared.allowed_recipients),
        managed_accounts: BTreeSet::new(),
        void_return_erc20_allowlist: hpm_sim::default_void_return_erc20_allowlist(chain),
        expected_safe_module: None,
        asset_prices: local_prices,
        realizable_unwind_override_base: None,
        health_readings: Vec::new(),
        health_probes: Vec::new(),
        expected_outputs: Vec::new(),
        max_call_frames: None,
    }
}

async fn verify_local_candidate_at_pinned_block(ctx: LocalVerifyCtx<'_>) -> Result<(), CliError> {
    validate_local_candidate_plan_parity(
        ctx.local_cand,
        ctx.snapshot,
        ctx.header.block_hash,
        ctx.token_in,
        ctx.token_out,
        ctx.amount_in,
    )?;

    let executable = build_local_candidate_executable(&LocalCandidateBuildInput {
        local_cand: ctx.local_cand,
        snapshot: ctx.snapshot,
        contracts: ctx.contracts,
        chain: ctx.chain,
        sender: ctx.sender,
        token_in: ctx.token_in,
        token_out: ctx.token_out,
        amount_in: ctx.amount_in,
        expires_at: ctx.expires_at,
    })?;

    let mut verified_codehashes = BTreeMap::new();
    let sealed_code_pins = Vec::new();
    let mut allowed_recipients = BTreeSet::new();
    allowed_recipients.insert(ctx.sender);
    for leg in &ctx.local_cand.plan.legs {
        allowed_recipients.insert(leg.pool_address);
        let code = ctx
            .erpc
            .get_code_pinned(&ctx.header, leg.pool_address)
            .await?;
        verified_codehashes.insert(leg.pool_address, keccak256(code.as_ref()));
    }

    let max_fee_per_gas = ctx
        .header
        .base_fee_per_gas
        .saturating_mul(2)
        .max(2_000_000_000);
    let max_priority_fee_per_gas = 1_000_000_000u128;

    let mut prepared = Box::pin(prepare_local_verify_lowering(
        &ctx,
        executable,
        verified_codehashes,
        sealed_code_pins,
        allowed_recipients,
        max_fee_per_gas,
        max_priority_fee_per_gas,
    ))
    .await?;

    let sim_context = build_local_verify_sim_context(
        ctx.plan_id,
        ctx.header,
        ctx.chain,
        ctx.sender,
        ctx.token_in,
        ctx.token_out,
        ctx.base_currency,
        ctx.asset_prices,
        ctx.mandate,
        &mut prepared,
    );
    let fork_db = ctx.live_rt.build_live_fork_db(ctx.header)?;
    let sim_out = ctx.live_rt.lower_and_simulate(LowerAndSimulateRequest {
        lowering_request: &prepared.local_req,
        lowering_policy: Some(&prepared.lowering_policy),
        plan_output: None,
        accounting: None,
        backend: fork_db,
        sim_context,
        now_unix_secs: current_unix_secs(),
        expected_approval_digest: None,
    })?;

    match reconcile_local_candidate_simulation(&LocalReconcileInput {
        local_cand: ctx.local_cand,
        snapshot: ctx.snapshot,
        header_block_hash: ctx.header.block_hash,
        sender: ctx.sender,
        token_in: ctx.token_in,
        token_out: ctx.token_out,
        expected_amount_in: ctx.amount_in,
        output_floors: &prepared.output_floors,
        report: &sim_out.simulation.report,
        call_frames: &sim_out.simulation.call_frames,
    }) {
        Ok(verified) => {
            ctx.local_cand.revm_verified = verified;
            Ok(())
        }
        Err(err) => {
            ctx.local_cand.revm_verified = RevmVerificationState::Rejected {
                diag_code: DiagCode::E5010,
            };
            Err(err)
        }
    }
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

        let built = build_local_candidate_executable(&LocalCandidateBuildInput {
            local_cand: &local_cand,
            snapshot: &snap,
            contracts: &contracts,
            chain: Chain::Base,
            sender,
            token_in,
            token_out,
            amount_in,
            expires_at: 1_740_000_600,
        })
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
        let built_v2 = build_local_candidate_executable(&LocalCandidateBuildInput {
            local_cand: &v2_cand,
            snapshot: &snap,
            contracts: &contracts,
            chain: Chain::Base,
            sender,
            token_in,
            token_out,
            amount_in,
            expires_at: 1_740_000_600,
        })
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
        if build_local_candidate_executable(&LocalCandidateBuildInput {
            local_cand: &unsupported_cand,
            snapshot: &snap,
            contracts: &contracts,
            chain,
            sender,
            token_in,
            token_out,
            amount_in: U256::from(1_000u64),
            expires_at: 1_740_000_600,
        })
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
        let built_split = build_local_candidate_executable(&LocalCandidateBuildInput {
            local_cand: &split_curve_cand,
            snapshot: &snap,
            contracts: &contracts,
            chain,
            sender,
            token_in,
            token_out,
            amount_in: U256::from(1_000u64),
            expires_at: 1_740_000_600,
        })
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
            BalanceFloorCheck, CallKind, CodehashCheck, SwapOutputFloor,
            decode_and_verify_guard_details, encode_lowering_call_calldata,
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
            LocalCandidateBuildInput, LocalReconcileInput, build_eoa_output_floor_guard_call,
            build_local_candidate_executable, reconcile_local_candidate_simulation,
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

        let built = build_local_candidate_executable(&LocalCandidateBuildInput {
            local_cand: &vault_cand,
            snapshot: &snap,
            contracts: &contracts,
            chain,
            sender,
            token_in,
            token_out,
            amount_in,
            expires_at: 1_740_000_600,
        })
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

        // Verify EOA guard call encodes `BalanceFloorCheck` with exact `pre_bal + min_amount_out`!
        let pre_bal = U256::from(200_000_000_000_000_000u128);
        let guard_call = build_eoa_output_floor_guard_call(
            guard_addr,
            1_740_000_600,
            vec![CodehashCheck {
                target: vault_addr,
                expectedHash: B256::repeat_byte(0x44),
            }],
            vec![BalanceFloorCheck {
                token: vault_addr,
                account: sender,
                minPostBal: pre_bal.saturating_add(min_out),
            }],
        );
        if guard_call.call_kind != CallKind::Call || guard_call.target != guard_addr {
            return Err(format!("unexpected guard call metadata: {guard_call:?}"));
        }
        let guard_bytes = encode_lowering_call_calldata(&guard_call)
            .map_err(|e| format!("encode guard call: {e}"))?;
        let decoded_guard = decode_and_verify_guard_details(&guard_bytes)
            .map_err(|e| format!("decode guard call: {e}"))?;
        if decoded_guard.balance_floors
            != vec![BalanceFloorCheck {
                token: vault_addr,
                account: sender,
                minPostBal: pre_bal.saturating_add(min_out),
            }]
        {
            return Err(format!(
                "guard BalanceFloorCheck mismatch: {:?}",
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
}
