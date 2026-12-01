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
    AtomicityRequirement, CallFailureMode, CallKind, CallerContextRequirement, CodehashCheck,
    LoweringCall, LoweringPolicy, LoweringRequest, PostConditionBundle, PostConditionGuardPolicy,
    ReturnCaptureMode, SafeErc20ReturnPolicy, build_post_condition_guard_spec,
};
use hpm_pool_state::{PoolSnapshot, SubgraphFilterFlags};
use hpm_routing::{
    ExternalQuoteComparison, ExternalQuoteOptIn, ExternalQuoteSubmission, ProtocolMask,
    RevmVerificationState, RouteCandidate, RouteRequest, RoutingResult, TokenDemand,
    compute_external_calldata_hash,
};
use hpm_runtime::{
    ExternalQuoteCompareRequest, HpmRuntime, LowerAndSimulateRequest, PlanAndRouteRequest,
    PlanInput, RuntimeConfig, SimulationContextInput,
};
use hpm_sim::{
    AssetBasePrice, BaseL1FeeConfig, CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
    PostConditionEnforcement, RegistryEnforcement, SimulationBlockMode, TrackedBalanceQuery,
};
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

use crate::error::CliError;
use crate::lowering_bridge::{
    CANONICAL_MULTICALL3, DEFAULT_PREVIEW_SENDER, build_simulation_mandate, current_unix_secs,
    estimate_bundle_gas_limit, infer_primary_chain, translate_compiled_calls, weth_for_chain,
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
            program: ctx.program,
            program_id: ctx.program_id,
            plan_id: ctx.plan_id,
            chain,
            sender,
            nonce,
            base_currency,
            token_in_addr,
            token_out_addr,
            guard_address,
            guard_codehash,
            header,
            expires_at,
            mandate: local_mandate,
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
    program: &'a CompiledProgram,
    program_id: hpm_domain::ProgramId,
    plan_id: hpm_domain::PlanId,
    chain: Chain,
    sender: Address,
    nonce: u64,
    base_currency: AssetId,
    token_in_addr: Address,
    token_out_addr: Address,
    guard_address: Address,
    guard_codehash: B256,
    header: hpm_rpc::SnapshotHeader,
    expires_at: u64,
    mandate: hpm_domain::RiskMandate,
    erpc: &'a hpm_rpc::ErpcClient,
    live_rt: &'a HpmRuntime,
    asset_prices: &'a BTreeMap<AssetId, AssetBasePrice>,
    local_cand: &'a mut RouteCandidate,
}

#[expect(
    clippy::too_many_lines,
    reason = "cohesive pinned-block local REVM verification before comparing against external 1inch quote"
)]
async fn verify_local_candidate_at_pinned_block(ctx: LocalVerifyCtx<'_>) -> Result<(), CliError> {
    if ctx.program.contract_calls.is_empty() {
        return Err(CliError::policy_blocked(
            "INV-CLI-05: --compare-1inch requires locally REVM-verified local candidate, but strategy has zero executable contract_calls",
        ));
    }
    let translated = translate_compiled_calls(ctx.program, ctx.chain)?;
    let mc3_code = ctx
        .erpc
        .get_code_pinned(&ctx.header, CANONICAL_MULTICALL3)
        .await?;
    let mc3_codehash = keccak256(mc3_code.as_ref());

    let mut verified_codehashes = BTreeMap::new();
    verified_codehashes.insert(CANONICAL_MULTICALL3, mc3_codehash);
    verified_codehashes.insert(ctx.guard_address, ctx.guard_codehash);
    let mut sealed_code_pins = Vec::new();
    let mut guard_code_checks = Vec::new();
    let mut allowed_recipients = BTreeSet::new();
    allowed_recipients.insert(ctx.sender);
    allowed_recipients.insert(CANONICAL_MULTICALL3);
    allowed_recipients.insert(ctx.guard_address);
    for (target, selectors) in translated.target_selectors {
        let code = ctx.erpc.get_code_pinned(&ctx.header, target).await?;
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

    let guard_bundle = PostConditionBundle {
        deadline: U256::from(ctx.expires_at),
        codeChecks: guard_code_checks,
        ..PostConditionBundle::default()
    };
    let gas_limit = estimate_bundle_gas_limit(&translated.calls);
    let local_req = LoweringRequest {
        bundle_id: 0,
        program_id: ctx.program_id,
        wave: 0,
        required_boundaries: Vec::new(),
        chain: ctx.chain,
        target: ExecutionTarget::Multicall3,
        sender: ctx.sender,
        executor: CANONICAL_MULTICALL3,
        target_address: CANONICAL_MULTICALL3,
        native_value: translated.total_native_value,
        nonce: ctx.nonce,
        max_fee_per_gas: ctx
            .header
            .base_fee_per_gas
            .saturating_mul(2)
            .max(2_000_000_000),
        max_priority_fee_per_gas: 1_000_000_000,
        gas_limit,
        block_ref: ctx.header.to_block_ref(),
        verified_codehashes,
        verified_impl_codehashes: BTreeMap::new(),
        sealed_code_pins,
        mandate_hash: ctx.mandate.canonical_hash(),
        expires_at_unix_secs: ctx.expires_at,
        atomicity: AtomicityRequirement::AtomicSingleTx,
        calls: translated.calls,
        post_condition_guard: Some(build_post_condition_guard_spec(
            ctx.guard_address,
            &guard_bundle,
        )),
        makina: None,
    };
    let mut local_prices = BTreeMap::new();
    for (&k, &v) in ctx.asset_prices {
        let _ = local_prices.insert(k, v);
    }
    let fork_db = ctx.live_rt.build_live_fork_db(ctx.header)?;
    let sim_out = ctx.live_rt.lower_and_simulate(LowerAndSimulateRequest {
        lowering_request: &local_req,
        lowering_policy: None,
        plan_output: None,
        accounting: None,
        backend: fork_db,
        sim_context: SimulationContextInput {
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
                .filter(|p| !p.is_zero())
                .unwrap_or_else(|| B256::repeat_byte(0x42)),
            base_l1_fee_config: BaseL1FeeConfig::LoadFromPredeploy,
            mandate: ctx.mandate,
            base_currency: Some(ctx.base_currency),
            postcondition_enforcement: Some(PostConditionEnforcement::MandatoryForStateChanging),
            registry_enforcement: Some(RegistryEnforcement::RequireManifestForCertification),
            contract_checks: Vec::new(),
            tracked_balances: vec![
                TrackedBalanceQuery {
                    account: ctx.sender,
                    token: ctx.token_in_addr,
                },
                TrackedBalanceQuery {
                    account: ctx.sender,
                    token: ctx.token_out_addr,
                },
            ],
            tracked_allowances: Vec::new(),
            allowed_spenders: BTreeSet::new(),
            allowed_recipients,
            managed_accounts: BTreeSet::new(),
            void_return_erc20_allowlist: hpm_sim::default_void_return_erc20_allowlist(ctx.chain),
            expected_safe_module: None,
            asset_prices: local_prices,
            realizable_unwind_override_base: None,
            health_readings: Vec::new(),
            health_probes: Vec::new(),
            expected_outputs: Vec::new(),
            max_call_frames: None,
        },
        now_unix_secs: current_unix_secs(),
        expected_approval_digest: None,
    })?;

    let report = &sim_out.simulation.report;
    if report.success && report.certificate.is_some() {
        let out_asset_str = AssetId::erc20(ctx.chain, ctx.token_out_addr).to_string();
        let observed_net_out = report
            .token_deltas
            .iter()
            .filter(|d| d.account == ctx.sender && d.asset.to_string() == out_asset_str)
            .find_map(|d| U256::from_str(d.delta_raw_signed.trim().trim_start_matches('+')).ok())
            .unwrap_or(U256::ZERO);
        let observed_net_value_base = report
            .dual_valuation
            .onchain_mark_base
            .as_deref()
            .and_then(|s| U256::from_str(s.trim()).ok())
            .unwrap_or(U256::ZERO);
        ctx.local_cand.revm_verified = RevmVerificationState::Verified {
            observed_net_out,
            observed_gas_used: report.gas_breakdown.tx_gas_used,
            observed_net_value_base,
        };
    } else {
        ctx.local_cand.revm_verified = RevmVerificationState::Rejected {
            diag_code: DiagCode::E5010,
        };
    }
    Ok(())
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

    use alloy_primitives::U256;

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
}
