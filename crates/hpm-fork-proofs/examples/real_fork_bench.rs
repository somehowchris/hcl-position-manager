//! Real-data fork & live Reth mempool simulation performance benchmark harness.
//!
//! Strictly enforces every repository invariant (`AGENTS.md`):
//! - `ADR-001`: Strictly RPC-only data plane via local Reth / local `erpc` / real fork endpoints.
//! - `ADR-003`: Zero account impersonation and zero state cheats; fresh keys are funded strictly
//!   via real ECDSA-signed EIP-1559 transfers from dev genesis account #0.
//! - `ADR-010`: Zero hardcoded held-out benchmark addresses (canonical public protocol addresses
//!   and freshly generated ephemeral keys only).
//! - Zero `dyn`, zero `unsafe`, zero non-test `unwrap`/`expect`/`panic!`/`as` casts, and zero
//!   floating-point arithmetic (all latency statistics use exact integer nanoseconds).

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]
#![expect(
    clippy::too_many_lines,
    reason = "end-to-end real-fork benchmark workloads keep sequential setup and timing loops together"
)]

use core::fmt::Write as _;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_consensus::TxEip1559;
use alloy_eips::BlockNumberOrTag;
use alloy_eips::eip2930::AccessList;
use alloy_primitives::{Address, B256, Bytes as AlloyBytes, TxKind, U256, address};
use alloy_rpc_client::RpcClient;
use alloy_rpc_types_eth::TransactionReceipt;
use alloy_sol_types::SolCall;
use bytes::Bytes;
use hpm_domain::{
    AssetId, BorrowAuthority, Bps, Chain, ExecutionTarget, FileId, HealthBand, MandateMode,
    MetamorphicPolicy, PlanId, ProgramId, ProtocolId, RawCalldataPolicy, RiskMandate, SourceFile,
};
use hpm_exec::{ExecutionSigner, LocalPrivateKeySigner, sign_eoa_tx_to_raw_rlp};
use hpm_execution_ir::{LoweredBundle, LoweredPayload, RawCallTx, SealedTxEnvelope};
use hpm_exex_core::{
    CanonicalStateReader, GuardianCustodyTier, OverlayPin, StateOverlayStack, TierBInferenceRequest,
};
use hpm_exex_sentinel::{
    BidTierSpec, CandidateEvalContext, CandidateTxSummary, ChainFeeEnvironment,
    CounterfactualTxInput, FrontrunPreservation, GuardianDispatchTransport, HotExitCacheKey,
    HotExitCallStep, HotExitPlan, NativePriceQuote, OnnxCallOutcome, OnnxClientConfig,
    OnnxInferenceBackend, OnnxSidecarClient, PositionStateProbe, ProtectPolicySpec, SentinelEngine,
    SentinelStateStore, TierAFeatureInput, TierAFlags, WatchlistRegistry, encode_tier_a_request,
    parse_protect_policies_hcl,
};
use hpm_fork_proofs::abi::{balanceOfCall, deposit_0Call, transferCall};
use hpm_fork_proofs::fixtures::{WETH9_CREATION_HEX, decode_hex_bytecode};
use hpm_fork_proofs::{
    AnvilLaunchConfig, EphemeralAnvilHarness, FreshKey, PinnedForkBlock, ProofRole,
    workspace_root_dir,
};
use hpm_hcl::intel::{
    Utf16Mapper, complete_at_cursor_with_mapper, definition_at_cursor_with_mapper,
    extract_ast_fallback_graph_from_arena, hover_at_cursor_with_mapper, parse_best_effort,
};
use hpm_hcl::{CompileOptions, compile_source, parse_source};
use hpm_indexer::{
    BytecodeCheckPolicy, DEFAULT_ACTIVE_TICK_WINDOW_WORDS, HydrationConfig, HydrationRequest,
    HydrationStrictness, IndexerStore, PoolDiscoveryConfig, TickHydrationMode,
    discover_chain_pools, hydrate_pool_snapshot_with,
};
use hpm_kernel::ConfirmationTier;
use hpm_pool_state::{PoolBitmaps, PoolSnapshot};
use hpm_protocols::math::balancer::{WeightedSwapParams, quote_weighted_exact_in};
use hpm_protocols::math::clmm::{
    ClmmPoolView, SwapDirection, get_sqrt_ratio_at_tick, quote_clmm_exact_in,
};
use hpm_protocols::math::curve_ng::{CurveNgPoolView, quote_curve_ng_exchange};
use hpm_registry::ContractRegistry;
use hpm_routing::{ConvexRouter, NettingMode, RouteRequest, SolveBudget, TokenDemand};
use hpm_rpc::{
    ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode, build_strict_erpc_http_client,
};
use hpm_sim::{
    AssetBasePrice, BaseL1FeeConfig, ChainSimulator, DEFAULT_SIM_MEMORY_LIMIT_BYTES, ErpcForkDb,
    Evm2ReplaySession, PostConditionEnforcement, RegistryEnforcement, ReplayOptions,
    ReplayTxRequest, SimBackendDb, SimulationBlockMode, SimulationRequest, Simulator,
    TrackedBalanceQuery, derive_subblock_overlay,
};
use serde::Serialize;
use serde_json::{Value, json};
use tempfile::TempDir;
use url::Url;

/// Canonical public token addresses (zero held-out wallet addresses per ADR-010).
const MAINNET_WETH: Address = address!("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
const MAINNET_USDC: Address = address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
const BASE_WETH: Address = address!("0x4200000000000000000000000000000000000006");
const BASE_USDC: Address = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
const OP_WETH: Address = address!("0x4200000000000000000000000000000000000006");
const OP_USDC: Address = address!("0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85");
const ARB_WETH: Address = address!("0x82aF49447D8a07e3bd95BD0d56f35241523fBab1");
const ARB_USDC: Address = address!("0xaf88d065e77c8cC2239327C5EDb3A432268e5831");

/// Standard documented Foundry/Hardhat/Reth `--dev` genesis funder scalar (#0) used ONLY to send
/// real signed EIP-1559 ETH transfers funding freshly generated ephemeral keys (`ADR-003`).
const DEV_GENESIS_FUNDER_HEX: &str =
    "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

const ONE_ETH_WEI: u128 = 1_000_000_000_000_000_000;

#[derive(Debug)]
struct BenchConfig {
    reth_url: Option<String>,
    erpc_url: Option<String>,
    eth_fork_url: Option<String>,
    base_fork_url: Option<String>,
    op_url: Option<String>,
    arb_url: Option<String>,
    onnx_socket: Option<PathBuf>,
    onnx_manifest: PathBuf,
    fork_cache_dir: PathBuf,
    run_pinned_fork_cache_bench: bool,
    iterations: usize,
    hydration_iterations: usize,
    output_path: Option<PathBuf>,
}

fn resolve_repo_root() -> PathBuf {
    if let Ok(cwd) = std::env::current_dir()
        && cwd.join("contracts").join("manifest.toml").is_file()
    {
        return cwd;
    }
    workspace_root_dir()
}

impl Default for BenchConfig {
    fn default() -> Self {
        Self {
            reth_url: None,
            erpc_url: None,
            eth_fork_url: None,
            base_fork_url: None,
            op_url: None,
            arb_url: None,
            onnx_socket: None,
            onnx_manifest: resolve_repo_root().join("models/manifest.toml"),
            fork_cache_dir: PathBuf::from("/vol/md1/hpm/fork-cache"),
            run_pinned_fork_cache_bench: false,
            iterations: 25,
            hydration_iterations: 3,
            output_path: None,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
struct LatencyStats {
    samples: usize,
    min_ns: u64,
    p50_ns: u64,
    p95_ns: u64,
    p99_ns: u64,
    max_ns: u64,
    mean_ns: u64,
}

#[derive(Clone, Debug, Serialize)]
struct BenchmarkEntry {
    id: String,
    category: String,
    status: String,
    stats: Option<LatencyStats>,
    metadata: Value,
}

#[derive(Debug, Serialize)]
struct ProcessTelemetry {
    rss_kib: Option<u64>,
    hwm_kib: Option<u64>,
    disk_write_bytes: Option<u64>,
}

#[derive(Debug, Serialize)]
struct RealForkBenchReport {
    schema_version: &'static str,
    git_commit: String,
    iterations: usize,
    hydration_iterations: usize,
    process_telemetry: ProcessTelemetry,
    benchmarks: Vec<BenchmarkEntry>,
}

fn read_process_telemetry() -> ProcessTelemetry {
    let mut rss_kib = None;
    let mut hwm_kib = None;
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                rss_kib = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok());
            } else if let Some(rest) = line.strip_prefix("VmHWM:") {
                hwm_kib = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok());
            }
        }
    }
    let mut disk_write_bytes = None;
    if let Ok(io_stat) = std::fs::read_to_string("/proc/self/io") {
        for line in io_stat.lines() {
            if let Some(rest) = line.strip_prefix("write_bytes:") {
                disk_write_bytes = rest.trim().parse::<u64>().ok();
            }
        }
    }
    ProcessTelemetry {
        rss_kib,
        hwm_kib,
        disk_write_bytes,
    }
}

fn compute_stats(raw: &[u64]) -> Option<LatencyStats> {
    if raw.is_empty() {
        return None;
    }
    let mut sorted = raw.to_vec();
    sorted.sort_unstable();
    let count = sorted.len();
    let sum: u128 = sorted
        .iter()
        .fold(0_u128, |acc, &v| acc.saturating_add(u128::from(v)));
    let count_u128 = u128::try_from(count).unwrap_or(1);
    let mean_ns = u64::try_from(sum.checked_div(count_u128).unwrap_or(0)).unwrap_or(u64::MAX);
    let min_ns = sorted.first().copied().unwrap_or(0);
    let max_ns = sorted.last().copied().unwrap_or(0);
    let p50_ns = percentile_sorted(&sorted, 50);
    let p95_ns = percentile_sorted(&sorted, 95);
    let p99_ns = percentile_sorted(&sorted, 99);
    Some(LatencyStats {
        samples: count,
        min_ns,
        p50_ns,
        p95_ns,
        p99_ns,
        max_ns,
        mean_ns,
    })
}

fn percentile_sorted(sorted: &[u64], pct: usize) -> u64 {
    let len = sorted.len();
    if len == 0 {
        return 0;
    }
    let max_idx = len.saturating_sub(1);
    let idx = max_idx
        .saturating_mul(pct)
        .saturating_add(99)
        .checked_div(100)
        .unwrap_or(0)
        .min(max_idx);
    sorted.get(idx).copied().unwrap_or(0)
}

fn elapsed_ns(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

fn format_ns(ns: u64) -> String {
    if ns >= 1_000_000_000 {
        let secs = ns / 1_000_000_000;
        let ms = (ns % 1_000_000_000) / 1_000_000;
        format!("{secs}.{ms:03} s")
    } else if ns >= 1_000_000 {
        let ms = ns / 1_000_000;
        let us = (ns % 1_000_000) / 1_000;
        format!("{ms}.{us:03} ms")
    } else if ns >= 1_000 {
        let us = ns / 1_000;
        let rem = ns % 1_000;
        format!("{us}.{rem:03} us")
    } else {
        format!("{ns} ns")
    }
}

fn write_stdout_line(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
}

fn write_stderr_line(line: &str) {
    let mut err = std::io::stderr().lock();
    let _ = writeln!(err, "{line}");
}

fn parse_args() -> Result<BenchConfig, String> {
    let mut cfg = BenchConfig::default();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut idx = 0_usize;
    while idx < args.len() {
        let flag = args.get(idx).map_or("", String::as_str);
        let next_val = |i: usize| -> Result<String, String> {
            args.get(i.saturating_add(1))
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match flag {
            "--reth-url" => {
                cfg.reth_url = Some(next_val(idx)?);
                idx = idx.saturating_add(2);
            }
            "--erpc-url" => {
                cfg.erpc_url = Some(next_val(idx)?);
                idx = idx.saturating_add(2);
            }
            "--eth-fork-url" => {
                cfg.eth_fork_url = Some(next_val(idx)?);
                idx = idx.saturating_add(2);
            }
            "--base-fork-url" => {
                cfg.base_fork_url = Some(next_val(idx)?);
                idx = idx.saturating_add(2);
            }
            "--op-url" => {
                cfg.op_url = Some(next_val(idx)?);
                idx = idx.saturating_add(2);
            }
            "--arb-url" => {
                cfg.arb_url = Some(next_val(idx)?);
                idx = idx.saturating_add(2);
            }
            "--onnx-socket" => {
                cfg.onnx_socket = Some(PathBuf::from(next_val(idx)?));
                idx = idx.saturating_add(2);
            }
            "--onnx-manifest" => {
                cfg.onnx_manifest = PathBuf::from(next_val(idx)?);
                idx = idx.saturating_add(2);
            }
            "--fork-cache-dir" => {
                cfg.fork_cache_dir = PathBuf::from(next_val(idx)?);
                idx = idx.saturating_add(2);
            }
            "--pinned-fork-cache-bench" => {
                cfg.run_pinned_fork_cache_bench = true;
                idx = idx.saturating_add(1);
            }
            "--iterations" => {
                let raw = next_val(idx)?;
                cfg.iterations = raw
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --iterations '{raw}': {e}"))?
                    .max(1);
                idx = idx.saturating_add(2);
            }
            "--hydration-iterations" => {
                let raw = next_val(idx)?;
                cfg.hydration_iterations = raw
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --hydration-iterations '{raw}': {e}"))?
                    .max(1);
                idx = idx.saturating_add(2);
            }
            "--output" => {
                cfg.output_path = Some(PathBuf::from(next_val(idx)?));
                idx = idx.saturating_add(2);
            }
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
    }
    Ok(cfg)
}

fn build_loopback_erpc_client(chain: Chain, raw_url: &str) -> Result<Arc<ErpcClient>, String> {
    let url = Url::parse(raw_url).map_err(|e| format!("invalid RPC URL '{raw_url}': {e}"))?;
    let mut endpoints = BTreeMap::new();
    endpoints.insert(chain, url);
    let cfg = ErpcConfig::from_endpoints(
        endpoints,
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::AllowLocalForkPath,
    )
    .map_err(|e| format!("ErpcConfig rejected '{raw_url}': {e}"))?
    .with_timeouts(Duration::from_secs(10), Duration::from_secs(120));
    ErpcClient::new(cfg)
        .map(Arc::new)
        .map_err(|e| format!("ErpcClient build failed: {e}"))
}

fn build_raw_rpc_client(raw_url: &str) -> Result<RpcClient, String> {
    let url = Url::parse(raw_url).map_err(|e| format!("invalid URL '{raw_url}': {e}"))?;
    let http = build_strict_erpc_http_client().map_err(|e| format!("http client: {e}"))?;
    Ok(RpcClient::new_http_with_client(http, url))
}

fn dev_genesis_funder_signer() -> Result<ExecutionSigner, String> {
    let bytes = hex::decode(DEV_GENESIS_FUNDER_HEX).map_err(|e| format!("hex decode: {e}"))?;
    let mut raw = [0_u8; 32];
    if bytes.len() != 32 {
        return Err(String::from("genesis funder scalar length mismatch"));
    }
    raw.copy_from_slice(&bytes);
    let signer = LocalPrivateKeySigner::from_zeroized_bytes(&mut raw)
        .map_err(|e| format!("funder signer init: {e}"))?;
    Ok(ExecutionSigner::LocalPrivateKey(signer))
}

fn parse_hex_u64(raw: &str) -> Result<u64, String> {
    let trimmed = raw.strip_prefix("0x").unwrap_or(raw);
    u64::from_str_radix(trimmed, 16).map_err(|e| format!("parse hex u64 '{raw}': {e}"))
}

async fn wait_for_receipt(
    rpc: &RpcClient,
    tx_hash: B256,
    timeout: Duration,
) -> Result<TransactionReceipt, String> {
    let started = Instant::now();
    loop {
        let maybe: Option<TransactionReceipt> = rpc
            .request("eth_getTransactionReceipt", (tx_hash,))
            .await
            .map_err(|e| format!("eth_getTransactionReceipt: {e}"))?;
        if let Some(rcpt) = maybe {
            return Ok(rcpt);
        }
        if started.elapsed() >= timeout {
            return Err(format!("timed out waiting for receipt {tx_hash:#x}"));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

struct SignedTxParams {
    chain_id: u64,
    nonce: u64,
    to: TxKind,
    value: U256,
    input: AlloyBytes,
    gas_limit: u64,
}

fn create_ram_or_scratch_tempdir(fork_cache_dir: &Path) -> Result<TempDir, String> {
    if let Ok(dir) = TempDir::new() {
        return Ok(dir);
    }
    create_scratch_tempdir(fork_cache_dir)
}

fn create_scratch_tempdir(fork_cache_dir: &Path) -> Result<TempDir, String> {
    let bench_tmp = fork_cache_dir.join("bench-tmp");
    if std::fs::create_dir_all(&bench_tmp).is_ok()
        && let Ok(dir) = TempDir::new_in(&bench_tmp)
    {
        return Ok(dir);
    }
    TempDir::new().map_err(|e| format!("tempdir: {e}"))
}

async fn submit_signed_tx_and_wait(
    rpc: &RpcClient,
    signer: &ExecutionSigner,
    params: SignedTxParams,
) -> Result<(B256, TransactionReceipt, u64), String> {
    let mut max_fee: u128 = 40_000_000_000;
    let mut max_priority: u128 = 3_000_000_000;
    let mut last_err = String::new();
    for attempt in 0_u32..3 {
        let tx = TxEip1559 {
            chain_id: params.chain_id,
            nonce: params.nonce,
            gas_limit: params.gas_limit,
            max_fee_per_gas: max_fee,
            max_priority_fee_per_gas: max_priority,
            to: params.to,
            value: params.value,
            access_list: AccessList::default(),
            input: params.input.clone(),
        };
        let signed_tx = sign_eoa_tx_to_raw_rlp(signer, &tx).map_err(|e| format!("sign tx: {e}"))?;
        let raw_hex = format!("0x{}", hex::encode(&signed_tx.raw_eip2718));
        let started = Instant::now();
        let tx_hash: B256 = match rpc.request("eth_sendRawTransaction", (raw_hex,)).await {
            Ok(h) => h,
            Err(err) => {
                last_err = format!("eth_sendRawTransaction (attempt {attempt}): {err}");
                max_fee = max_fee.saturating_mul(2);
                max_priority = max_priority.saturating_mul(2);
                continue;
            }
        };
        let receipt = match wait_for_receipt(rpc, tx_hash, Duration::from_secs(12)).await {
            Ok(r) => r,
            Err(err) => {
                last_err = format!("{err} (attempt {attempt})");
                max_fee = max_fee.saturating_mul(2);
                max_priority = max_priority.saturating_mul(2);
                continue;
            }
        };
        let latency = elapsed_ns(started);
        if !receipt.status() {
            return Err(format!("signed tx {tx_hash:#x} reverted on-chain"));
        }
        return Ok((tx_hash, receipt, latency));
    }
    Err(last_err)
}

fn build_sentinel_policy() -> Result<ProtectPolicySpec, String> {
    let hcl = r#"
policy "protect" "real_reth_bench_policy" {
  version = "1.0.0"
  risk_mandate = risk_mandate.guard
  custody {
    tier = "tier2_eoa_guardian"
  }
  scope {
    positions = [position.live_weth_vault]
    base_currency = asset.usdc
    exit_sink_asset = asset.usdc
    exit_recipient = "holder"
  }
  triggers {
    pool_reserve_drain {
      max_reserve_drain_bps = bps(1500)
    }
  }
  economics {
    max_exit_cost_bps = bps(250)
    reentry_slippage_bps = bps(35)
    forgone_yield_horizon_secs = 86400
  }
  anti_griefing {
    cooldown_secs = 0
    hysteresis_reenter_margin_bps = bps(50)
    max_protection_cost_bps_per_24h = bps(300)
    require_atomic_l1_bundle_cond = true
    require_guard_v2_precondition = true
  }
}
"#;
    parse_protect_policies_hcl(hcl)
        .map_err(|e| format!("parse sentinel policy: {e}"))?
        .into_iter()
        .next()
        .ok_or_else(|| String::from("empty protect policy"))
}

// ============================================================================
// Workload 1: Live Reth Node RPC + Mempool txpool + evm2 Speculative Replay
// ============================================================================

async fn bench_live_reth_mempool(
    reth_url: &str,
    iterations: usize,
    fork_cache_dir: &Path,
) -> Result<Vec<BenchmarkEntry>, String> {
    let mut entries = Vec::new();
    let rpc = build_raw_rpc_client(reth_url)?;
    let erpc = build_loopback_erpc_client(Chain::EthereumMainnet, reth_url)?;

    let client_version: String = rpc
        .request("web3_clientVersion", ())
        .await
        .map_err(|e| format!("web3_clientVersion: {e}"))?;
    let chain_id_hex: String = rpc
        .request("eth_chainId", ())
        .await
        .map_err(|e| format!("eth_chainId: {e}"))?;
    let chain_id = parse_hex_u64(&chain_id_hex)?;

    // 1a. Pure Reth JSON-RPC block-number & txpool_status/txpool_content latency
    let mut block_num_samples = Vec::with_capacity(iterations);
    let mut txpool_status_samples = Vec::with_capacity(iterations);
    let mut txpool_content_samples = Vec::with_capacity(iterations);
    let mut last_block_hex = String::new();
    let mut last_txpool_status = Value::Null;
    for _ in 0..iterations {
        let t0 = Instant::now();
        let blk: String = rpc
            .request("eth_blockNumber", ())
            .await
            .map_err(|e| format!("eth_blockNumber: {e}"))?;
        block_num_samples.push(elapsed_ns(t0));
        last_block_hex = blk;

        let t1 = Instant::now();
        let st: Value = rpc
            .request("txpool_status", ())
            .await
            .map_err(|e| format!("txpool_status: {e}"))?;
        txpool_status_samples.push(elapsed_ns(t1));
        last_txpool_status = st;

        let t2 = Instant::now();
        let _content: Value = rpc
            .request("txpool_content", ())
            .await
            .map_err(|e| format!("txpool_content: {e}"))?;
        txpool_content_samples.push(elapsed_ns(t2));
    }

    entries.push(BenchmarkEntry {
        id: String::from("reth/rpc_eth_block_number"),
        category: String::from("reth_live"),
        status: String::from("ok"),
        stats: compute_stats(&block_num_samples),
        metadata: json!({
            "client_version": client_version,
            "chain_id": chain_id,
            "head_block_hex": last_block_hex,
        }),
    });
    entries.push(BenchmarkEntry {
        id: String::from("reth/rpc_txpool_status"),
        category: String::from("reth_live"),
        status: String::from("ok"),
        stats: compute_stats(&txpool_status_samples),
        metadata: json!({ "txpool_status": last_txpool_status }),
    });
    entries.push(BenchmarkEntry {
        id: String::from("reth/rpc_txpool_content"),
        category: String::from("reth_live"),
        status: String::from("ok"),
        stats: compute_stats(&txpool_content_samples),
        metadata: json!({ "chain_id": chain_id }),
    });

    // 1b. ADR-003 compliant real signed funding -> WETH9 deploy -> deposit -> signed transfers
    let funder = dev_genesis_funder_signer()?;
    let trader = FreshKey::generate(ProofRole::Trader).map_err(|e| format!("fresh trader: {e}"))?;
    let recipient =
        FreshKey::generate(ProofRole::Recipient).map_err(|e| format!("fresh recipient: {e}"))?;
    let funder_nonce_hex: String = rpc
        .request("eth_getTransactionCount", (funder.address(), "pending"))
        .await
        .map_err(|e| format!("funder nonce: {e}"))?;
    let funder_nonce = parse_hex_u64(&funder_nonce_hex)?;

    // Fund fresh trader EOA with 25 ETH via signed EIP-1559 transfer from dev genesis account #0
    let (_, _, _) = submit_signed_tx_and_wait(
        &rpc,
        &funder,
        SignedTxParams {
            chain_id,
            nonce: funder_nonce,
            to: TxKind::Call(trader.address()),
            value: U256::from(25_u128.saturating_mul(ONE_ETH_WEI)),
            input: AlloyBytes::new(),
            gas_limit: 21_000,
        },
    )
    .await?;

    // Deploy compiled WETH9 via real signed CREATE transaction from fresh trader key
    let weth_init =
        decode_hex_bytecode(WETH9_CREATION_HEX).map_err(|e| format!("weth hex: {e}"))?;
    let (_, deploy_rcpt, deploy_ns) = submit_signed_tx_and_wait(
        &rpc,
        trader.signer(),
        SignedTxParams {
            chain_id,
            nonce: 0,
            to: TxKind::Create,
            value: U256::ZERO,
            input: AlloyBytes::from(weth_init),
            gas_limit: 2_000_000,
        },
    )
    .await?;
    let weth_addr = deploy_rcpt
        .contract_address
        .ok_or_else(|| String::from("WETH9 CREATE receipt missing contract_address"))?;

    // Wrap 10 ETH into WETH9 via signed deposit()
    let (_, _, _) = submit_signed_tx_and_wait(
        &rpc,
        trader.signer(),
        SignedTxParams {
            chain_id,
            nonce: 1,
            to: TxKind::Call(weth_addr),
            value: U256::from(10_u128.saturating_mul(ONE_ETH_WEI)),
            input: AlloyBytes::from(deposit_0Call {}.abi_encode()),
            gas_limit: 100_000,
        },
    )
    .await?;

    // Benchmark real signed ERC-20 WETH9.transfer submission & mining on live Reth
    let tx_iters = iterations.min(10);
    let mut send_mine_samples = Vec::with_capacity(tx_iters);
    let mut trader_nonce = 2_u64;
    for _ in 0..tx_iters {
        let calldata = AlloyBytes::from(
            transferCall {
                to: recipient.address(),
                amount: U256::from(1_000_000_000_000_000_u64),
            }
            .abi_encode(),
        );
        let (_, _, lat_ns) = submit_signed_tx_and_wait(
            &rpc,
            trader.signer(),
            SignedTxParams {
                chain_id,
                nonce: trader_nonce,
                to: TxKind::Call(weth_addr),
                value: U256::ZERO,
                input: calldata,
                gas_limit: 100_000,
            },
        )
        .await?;
        send_mine_samples.push(lat_ns);
        trader_nonce = trader_nonce.saturating_add(1);
    }
    entries.push(BenchmarkEntry {
        id: String::from("reth/signed_eip1559_weth_transfer_mine"),
        category: String::from("reth_live"),
        status: String::from("ok"),
        stats: compute_stats(&send_mine_samples),
        metadata: json!({
            "weth_contract": format!("{weth_addr:#x}"),
            "deploy_weth_ms": deploy_ns / 1_000_000,
        }),
    });

    // 1c. Live Reth ErpcForkDb -> evm2 speculative mempool overlay (L1) + counterfactual replay (L2)
    //     + static_view_call(balanceOf) + Sentinel critical path
    let header = erpc
        .fetch_snapshot_header(Chain::EthereumMainnet, BlockNumberOrTag::Latest)
        .await
        .map_err(|e| format!("reth snapshot header: {e}"))?;

    // Sign 2 speculative mempool transactions against EthereumMainnet chain_id for L1 subblock derivation
    let mut mempool_raw_txs = Vec::with_capacity(2);
    for step in 0_u64..2 {
        let tx = TxEip1559 {
            chain_id: Chain::EthereumMainnet.chain_id().0,
            nonce: trader_nonce.saturating_add(step),
            gas_limit: 120_000,
            max_fee_per_gas: 25_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            to: TxKind::Call(weth_addr),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: AlloyBytes::from(
                transferCall {
                    to: recipient.address(),
                    amount: U256::from(500_000_000_000_000_000_u64),
                }
                .abi_encode(),
            ),
        };
        let signed =
            sign_eoa_tx_to_raw_rlp(trader.signer(), &tx).map_err(|e| format!("sign l1 tx: {e}"))?;
        mempool_raw_txs.push(AlloyBytes::from(signed.raw_eip2718));
    }

    let fork_db = ErpcForkDb::new(Arc::clone(&erpc), header, BTreeMap::new())
        .map_err(|e| format!("ErpcForkDb::new on live Reth: {e}"))?;
    let l0_backend = SimBackendDb::ErpcFork(fork_db.clone());
    let chain_sim = ChainSimulator::for_header(
        header,
        SimulationBlockMode::HistoricalReplay,
        Address::repeat_byte(0xfe),
        BaseL1FeeConfig::LoadFromPredeploy,
    )
    .map_err(|e| format!("ChainSimulator::for_header: {e}"))?;

    // Run blocking evm2 replays on tokio's blocking pool (ErpcForkDb uses a dedicated RPC bridge)
    let trader_addr = trader.address();
    let recipient_addr = recipient.address();
    let replay_out = tokio::task::spawn_blocking(
        move || -> Result<(Vec<BenchmarkEntry>, ErpcForkDb, ChainSimulator), String> {
            let mut local_entries = Vec::new();

            // Cold L1 subblock overlay derivation (pulls bytecode + slots from live Reth over RPC)
            let t_cold = Instant::now();
            let l1_cold = derive_subblock_overlay(
                &chain_sim,
                &l0_backend,
                &mempool_raw_txs,
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            )
            .map_err(|e| format!("derive_subblock_overlay cold: {e}"))?;
            let cold_ns = elapsed_ns(t_cold);

            // Warm L1 subblock overlay derivation (ErpcForkDb cache warm from live Reth)
            let mut l1_warm_samples = Vec::with_capacity(iterations);
            for _ in 0..iterations {
                let t0 = Instant::now();
                let _delta = derive_subblock_overlay(
                    &chain_sim,
                    &l0_backend,
                    &mempool_raw_txs,
                    DEFAULT_SIM_MEMORY_LIMIT_BYTES,
                )
                .map_err(|e| format!("derive_subblock_overlay warm: {e}"))?;
                l1_warm_samples.push(elapsed_ns(t0));
            }
            local_entries.push(BenchmarkEntry {
                id: String::from("reth/evm2_mempool_l1_subblock_derive_warm"),
                category: String::from("reth_evm2_mempool"),
                status: String::from("ok"),
                stats: compute_stats(&l1_warm_samples),
                metadata: json!({
                    "cold_first_ns": cold_ns,
                    "mempool_txs": mempool_raw_txs.len(),
                    "block_number": header.block_number,
                }),
            });

            // Counterfactual L2 speculative mempool tx replay + static_view_call over live Reth L0 + L1
            let cf_req = ReplayTxRequest::eip1559_call(
                trader_addr,
                weth_addr,
                U256::ZERO,
                AlloyBytes::from(
                    transferCall {
                        to: recipient_addr,
                        amount: U256::from(2_500_000_000_000_000_000_u128),
                    }
                    .abi_encode(),
                ),
                trader_nonce.saturating_add(2),
                120_000,
                25_000_000_000,
                1_000_000_000,
            );
            let cf_opts = ReplayOptions::counterfactual(64, DEFAULT_SIM_MEMORY_LIMIT_BYTES);
            let view_cd = AlloyBytes::from(
                balanceOfCall {
                    account: trader_addr,
                }
                .abi_encode(),
            );

            let mut session = Evm2ReplaySession::with_layers(
                chain_sim.clone(),
                &l0_backend,
                Some(&l1_cold),
                None,
            );
            let mut cf_samples = Vec::with_capacity(iterations);
            let mut view_samples = Vec::with_capacity(iterations);
            for _ in 0..iterations {
                let t0 = Instant::now();
                let out = session
                    .execute_tx(&cf_req, cf_opts)
                    .map_err(|e| format!("counterfactual replay: {e}"))?;
                cf_samples.push(elapsed_ns(t0));
                if !out.is_success() {
                    return Err(String::from("counterfactual WETH9 transfer failed"));
                }

                let t1 = Instant::now();
                let view = session
                    .static_view_call(weth_addr, view_cd.clone())
                    .map_err(|e| format!("static_view_call: {e}"))?;
                view_samples.push(elapsed_ns(t1));
                if view.output.len() != 32 {
                    return Err(String::from("unexpected balanceOf output length"));
                }
            }
            local_entries.push(BenchmarkEntry {
                id: String::from("reth/evm2_counterfactual_mempool_replay"),
                category: String::from("reth_evm2_mempool"),
                status: String::from("ok"),
                stats: compute_stats(&cf_samples),
                metadata: json!({ "block_number": header.block_number }),
            });
            local_entries.push(BenchmarkEntry {
                id: String::from("reth/evm2_static_view_call_warm"),
                category: String::from("reth_evm2_mempool"),
                status: String::from("ok"),
                stats: compute_stats(&view_samples),
                metadata: json!({ "block_number": header.block_number }),
            });
            Ok((local_entries, fork_db, chain_sim))
        },
    )
    .await
    .map_err(|e| format!("spawn_blocking join: {e}"))??;

    let (mut replay_entries, fork_db, chain_sim) = replay_out;
    entries.append(&mut replay_entries);

    // 1d. Production SentinelEngine::evaluate_candidate_tx over live Reth ErpcPinned state
    //     (measures both 1-position and 10-position evaluation for the same threat tx).
    let policy = build_sentinel_policy()?;
    let mut watchlist = WatchlistRegistry::new(Chain::EthereumMainnet);
    watchlist.watch_pool(weth_addr);
    let pin = OverlayPin::from_block_ref(
        header.to_block_ref(),
        header.base_fee_per_gas,
        header.prevrandao.unwrap_or(B256::ZERO),
        0,
    );
    let sent_dir = create_ram_or_scratch_tempdir(fork_cache_dir)?;
    let mut sentinel = SentinelEngine::new(
        StateOverlayStack::new(pin, CanonicalStateReader::ErpcPinned(fork_db)),
        SentinelStateStore::open(sent_dir.path().join("sentinel-bench.redb"))
            .map_err(|e| format!("SentinelStateStore::open: {e}"))?,
        policy,
        watchlist,
        OnnxInferenceBackend::Disabled,
        GuardianDispatchTransport::Tier0UnsignedOnly,
    )
    .map_err(|e| format!("SentinelEngine::new: {e}"))?;

    let probes = [PositionStateProbe::PoolTokenBalance {
        pool: trader_addr,
        token: weth_addr,
        fallback_storage_slot: None,
        position_share_bps: 10_000,
        unit_price_base_num: U256::from(3_000_u64),
        unit_price_base_den: U256::from(1_u64),
    }];
    let drain_cd = AlloyBytes::from(
        transferCall {
            to: recipient_addr,
            amount: U256::from(5_000_000_000_000_000_000_u128),
        }
        .abi_encode(),
    );
    let fee_env = ChainFeeEnvironment::EthereumMainnet {
        base_fee_wei: header.base_fee_per_gas.max(1_000_000_000),
    };
    let tiers = [
        BidTierSpec {
            label: "p50",
            priority_fee_per_gas_wei: 500_000_000,
            p_incl_bps: 8_200,
        },
        BidTierSpec {
            label: "p95",
            priority_fee_per_gas_wei: 2_000_000_000,
            p_incl_bps: 9_900,
        },
    ];
    let sent_iters = iterations.min(15);
    let mut touched_pools = PoolBitmaps::default().active_pools;
    touched_pools.insert(0);
    let exit_cd = AlloyBytes::from(
        transferCall {
            to: trader_addr,
            amount: U256::from(ONE_ETH_WEI),
        }
        .abi_encode(),
    );
    for key_byte in (1_u8..=u8::try_from(sent_iters).unwrap_or(15)).chain(100_u8..110_u8) {
        let hot_plan = HotExitPlan {
            key: HotExitCacheKey::new(B256::repeat_byte(key_byte), 10_000),
            chain: Chain::EthereumMainnet,
            holder: trader_addr,
            custody_tier: GuardianCustodyTier::Tier2EoaGuardian,
            pinned_block_number: header.block_number,
            pinned_block_hash: header.block_hash,
            snapshot_generation: 1,
            exit_sink_asset: weth_addr,
            expected_gas_units: 120_000,
            estimated_slippage_base: U256::from(1_000_000_u64),
            expected_net_output_base: U256::from(5_999_000_000_u64),
            min_amount_out_base: U256::from(5_900_000_000_u64),
            representative_tx_rlp: AlloyBytes::from_static(&[0x02, 0xf8, 0x01]),
            touched_pool_ids: touched_pools.clone(),
            has_native_arg_bounds: true,
            precondition_call: None,
            steps: vec![HotExitCallStep {
                target: weth_addr,
                selector: Some(transferCall::SELECTOR),
                calldata: exit_cd.clone(),
                native_value: U256::ZERO,
                is_static: false,
            }],
            plan_digest: B256::ZERO,
        };
        let _digest = sentinel
            .upsert_hot_exit_plan(hot_plan)
            .map_err(|e| format!("upsert_hot_exit_plan: {e}"))?;
    }
    let mut single_pos_samples = Vec::with_capacity(sent_iters);
    let mut multi_pos_samples = Vec::with_capacity(sent_iters);
    let mut multi_pos_no_trigger_samples = Vec::with_capacity(sent_iters);
    let benign_cd = AlloyBytes::from(
        transferCall {
            to: recipient_addr,
            amount: U256::from(1_u64),
        }
        .abi_encode(),
    );
    for iter_idx in 0..sent_iters {
        let iter_byte = u8::try_from(iter_idx % 200).unwrap_or(1).saturating_add(1);
        let pos_key = B256::repeat_byte(iter_byte);
        let iter_now_secs = header
            .timestamp
            .saturating_add(u64::try_from(iter_idx).unwrap_or(0).saturating_mul(86_401));
        let mut iter_tx_bytes = [0x88_u8; 32];
        if let Some(last) = iter_tx_bytes.last_mut() {
            *last = iter_byte;
        }
        let iter_tx_hash = B256::from(iter_tx_bytes);
        let eval_ctx = CandidateEvalContext {
            position_key: pos_key,
            holder: trader_addr,
            confirmation_tier: ConfirmationTier::Tier2CanonicalBlock,
            now_unix_secs: iter_now_secs,
            tx_summary: CandidateTxSummary {
                tx_hash: iter_tx_hash,
                from: trader_addr,
                to: Some(weth_addr),
                input: drain_cd.as_ref(),
                gas_limit: 120_000,
                access_list_addresses: &[],
                access_list_slots: &[],
                target_code_len: 1_500,
                target_age_blocks: 100,
                is_eip7702_delegated: false,
            },
            raw_calldata: drain_cd.as_ref(),
            target_code: &[],
            tx_input: CounterfactualTxInput::Structured {
                tx_hash: iter_tx_hash,
                request: Box::new(ReplayTxRequest::eip1559_call(
                    trader_addr,
                    weth_addr,
                    U256::ZERO,
                    drain_cd.clone(),
                    trader_nonce,
                    120_000,
                    25_000_000_000,
                    1_000_000_000,
                )),
            },
            chain_sim: chain_sim.clone(),
            probes: &probes,
            fee_env: &fee_env,
            native_price: NativePriceQuote::per_eth(U256::from(3_000_000_000_u64)),
            forgone_yield_base: U256::from(100_000_000_u64),
            reentry_gas_limit: 180_000,
            base_p_material_bps: 10_000,
            bid_tiers: &tiers,
            frontrun_preservation: FrontrunPreservation::DoesNotPreserve,
            standalone_credibility: None,
            guard_v2_address: None,
        };
        let t0 = Instant::now();
        let _outcome = sentinel
            .evaluate_candidate_tx(&eval_ctx)
            .await
            .map_err(|e| format!("SentinelEngine::evaluate_candidate_tx (1 pos): {e}"))?;
        single_pos_samples.push(elapsed_ns(t0));

        // 10 monitored positions evaluated against the same live Reth threat tx (fires + WAL)
        let t10 = Instant::now();
        for p_idx in 0_u8..10 {
            let mut multi_ctx = eval_ctx.clone();
            multi_ctx.position_key = B256::repeat_byte(p_idx.saturating_add(100));
            let _out = sentinel
                .evaluate_candidate_tx(&multi_ctx)
                .await
                .map_err(|e| format!("SentinelEngine::evaluate_candidate_tx (10 pos): {e}"))?;
        }
        multi_pos_samples.push(elapsed_ns(t10));

        // 10 monitored positions against a fresh benign watched-pool tx (Stage-2 EVM, zero WAL)
        let mut benign_tx_bytes = [0x9d_u8; 32];
        if let Some(last) = benign_tx_bytes.last_mut() {
            *last = iter_byte;
        }
        let benign_tx_hash = B256::from(benign_tx_bytes);
        let benign_base = CandidateEvalContext {
            position_key: B256::repeat_byte(100),
            holder: trader_addr,
            confirmation_tier: ConfirmationTier::Tier2CanonicalBlock,
            now_unix_secs: iter_now_secs,
            tx_summary: CandidateTxSummary {
                tx_hash: benign_tx_hash,
                from: trader_addr,
                to: Some(weth_addr),
                input: benign_cd.as_ref(),
                gas_limit: 120_000,
                access_list_addresses: &[],
                access_list_slots: &[],
                target_code_len: 1_500,
                target_age_blocks: 100,
                is_eip7702_delegated: false,
            },
            raw_calldata: benign_cd.as_ref(),
            target_code: &[],
            tx_input: CounterfactualTxInput::Structured {
                tx_hash: benign_tx_hash,
                request: Box::new(ReplayTxRequest::eip1559_call(
                    trader_addr,
                    weth_addr,
                    U256::ZERO,
                    benign_cd.clone(),
                    trader_nonce,
                    120_000,
                    25_000_000_000,
                    1_000_000_000,
                )),
            },
            chain_sim: chain_sim.clone(),
            probes: &probes,
            fee_env: &fee_env,
            native_price: NativePriceQuote::per_eth(U256::from(3_000_000_000_u64)),
            forgone_yield_base: U256::from(100_000_000_u64),
            reentry_gas_limit: 180_000,
            base_p_material_bps: 10_000,
            bid_tiers: &tiers,
            frontrun_preservation: FrontrunPreservation::DoesNotPreserve,
            standalone_credibility: None,
            guard_v2_address: None,
        };
        let t10_benign = Instant::now();
        for p_idx in 0_u8..10 {
            let mut multi_ctx = benign_base.clone();
            multi_ctx.position_key = B256::repeat_byte(p_idx.saturating_add(100));
            let _out = sentinel
                .evaluate_candidate_tx(&multi_ctx)
                .await
                .map_err(|e| {
                    format!("SentinelEngine::evaluate_candidate_tx (10 pos benign): {e}")
                })?;
        }
        multi_pos_no_trigger_samples.push(elapsed_ns(t10_benign));
    }
    entries.push(BenchmarkEntry {
        id: String::from("reth/sentinel_engine_eval_1_position_live_state"),
        category: String::from("reth_exex_sentinel"),
        status: String::from("ok"),
        stats: compute_stats(&single_pos_samples),
        metadata: json!({ "block_number": header.block_number, "positions": 1 }),
    });
    entries.push(BenchmarkEntry {
        id: String::from("reth/sentinel_engine_eval_10_positions_live_state"),
        category: String::from("reth_exex_sentinel"),
        status: String::from("ok"),
        stats: compute_stats(&multi_pos_samples),
        metadata: json!({ "block_number": header.block_number, "positions": 10 }),
    });
    entries.push(BenchmarkEntry {
        id: String::from("reth/sentinel_engine_eval_10_positions_no_trigger"),
        category: String::from("reth_exex_sentinel"),
        status: String::from("ok"),
        stats: compute_stats(&multi_pos_no_trigger_samples),
        metadata: json!({ "block_number": header.block_number, "positions": 10 }),
    });

    Ok(entries)
}

// ============================================================================
// Workload 2: Real Chain/Fork Pool Discovery, Multicall3 Hydration, Routing,
//             rkyv Access, Dual Valuation (Firn vs Ice), and evm2 Plan Sim
// ============================================================================

struct ChainBenchSpec {
    chain: Chain,
    slug: &'static str,
    rpc_url: String,
    hydration_url: Option<String>,
    weth: Address,
    usdc: Address,
    trade_sizes_weth_tenths: [u64; 3],
    is_writable_fork: bool,
}

const fn chain_pair(chain: Chain) -> (Address, Address) {
    match chain {
        Chain::EthereumMainnet => (MAINNET_WETH, MAINNET_USDC),
        Chain::Base => (BASE_WETH, BASE_USDC),
        Chain::Optimism => (OP_WETH, OP_USDC),
        Chain::ArbitrumOne => (ARB_WETH, ARB_USDC),
    }
}

async fn bench_live_chain_pipeline(
    spec: &ChainBenchSpec,
    registry: &ContractRegistry,
    iterations: usize,
    hydration_iterations: usize,
    fork_cache_dir: &Path,
) -> Result<Vec<BenchmarkEntry>, String> {
    let mut entries = Vec::new();
    let erpc = build_loopback_erpc_client(spec.chain, &spec.rpc_url)?;
    let hyd_erpc = match spec.hydration_url.as_deref() {
        Some(url) => build_loopback_erpc_client(spec.chain, url)?,
        None => Arc::clone(&erpc),
    };
    let funded_holder: Option<Result<(Address, _), String>> = if spec.is_writable_fork {
        Some(
            async {
                let fork_rpc = build_raw_rpc_client(&spec.rpc_url)?;
                let funder = dev_genesis_funder_signer()?;
                let fresh_holder = FreshKey::generate(ProofRole::Holder)
                    .map_err(|e| format!("fresh holder: {e}"))?;
                let funder_nonce_hex: String = fork_rpc
                    .request("eth_getTransactionCount", (funder.address(), "latest"))
                    .await
                    .map_err(|e| format!("{} funder nonce: {e}", spec.slug))?;
                let funder_nonce = parse_hex_u64(&funder_nonce_hex)?;
                let (_, _, _) = submit_signed_tx_and_wait(
                    &fork_rpc,
                    &funder,
                    SignedTxParams {
                        chain_id: spec.chain.chain_id().0,
                        nonce: funder_nonce,
                        to: TxKind::Call(fresh_holder.address()),
                        value: U256::from(2_u128.saturating_mul(ONE_ETH_WEI)),
                        input: AlloyBytes::new(),
                        gas_limit: 21_000,
                    },
                )
                .await?;
                let post_fund_header = erpc
                    .fetch_snapshot_header(spec.chain, BlockNumberOrTag::Latest)
                    .await
                    .map_err(|e| format!("{} post-fund header: {e}", spec.slug))?;
                Ok((fresh_holder.address(), post_fund_header))
            }
            .await,
        )
    } else {
        None
    };

    let header = match &funded_holder {
        Some(Ok((_, h))) => *h,
        _ => erpc
            .fetch_snapshot_header(spec.chain, BlockNumberOrTag::Latest)
            .await
            .map_err(|e| format!("{} fetch_snapshot_header: {e}", spec.slug))?,
    };
    let hyd_header = if spec.hydration_url.is_some() {
        let hyd_tag = if spec.chain == Chain::Base {
            BlockNumberOrTag::Safe
        } else {
            BlockNumberOrTag::Latest
        };
        hyd_erpc
            .fetch_snapshot_header(spec.chain, hyd_tag)
            .await
            .unwrap_or(header)
    } else {
        header
    };

    let tmp = create_scratch_tempdir(fork_cache_dir)?;
    let store = IndexerStore::open(tmp.path()).map_err(|e| format!("IndexerStore::open: {e}"))?;

    // 2a. Real on-chain pool discovery (`discover_chain_pools` via RPC/Multicall3)
    // On Base public RPCs (`5 req/s` Cloudflare limit on `eth_getLogs`), enumerate factories via
    // live Multicall3 without tripping public `eth_getLogs` rate limits.
    let disc_cfg = PoolDiscoveryConfig {
        from_block: (spec.chain == Chain::Base).then(|| hyd_header.block_number.saturating_add(1)),
        max_pools_per_factory: 4,
        default_log_lookback_blocks: 1,
        clmm_tick_window_words: DEFAULT_ACTIVE_TICK_WINDOW_WORDS,
        ..PoolDiscoveryConfig::new(spec.chain)
    };
    let mut best_realizable_usdc = U256::ZERO;
    let t_disc = Instant::now();
    match discover_chain_pools(&hyd_erpc, &hyd_header, registry, Some(&store), &disc_cfg).await {
        Ok(disc) => {
            let disc_ns = elapsed_ns(t_disc);
            let tel_after_disc = hyd_erpc.telemetry();
            entries.push(BenchmarkEntry {
                id: format!("chain/{}/pool_discovery_rpc", spec.slug),
                category: String::from("fork_hydration"),
                status: String::from("ok"),
                stats: compute_stats(&[disc_ns]),
                metadata: json!({
                    "block_number": hyd_header.block_number,
                    "factories_scanned": disc.factories_scanned,
                    "pools_discovered": disc.pools.len(),
                    "tokens_discovered": disc.tokens.len(),
                    "multicall_chunks": tel_after_disc.multicall_chunks_executed,
                    "multicall_calls": tel_after_disc.multicall_calls_executed,
                }),
            });

            if !disc.pools.is_empty() {
                // 2b. Real Multicall3 FailClosed pool hydration (cold vs warm bytecode cache)
                let hyd_req = HydrationRequest {
                    config: HydrationConfig {
                        bytecode_policy: BytecodeCheckPolicy::VerifyNonEmptyAndPinned,
                        tick_mode: TickHydrationMode::HydrateActiveWindow,
                        ..HydrationConfig::new(spec.chain)
                    },
                    strictness: HydrationStrictness::FailClosed,
                    tokens: &disc.tokens,
                    pools: &disc.pools,
                    fee_caps: &disc.fee_caps,
                    registry: None,
                };
                let mut hyd_samples = Vec::with_capacity(hydration_iterations);
                let mut last_hyd = None;
                let tel_pre_hyd = hyd_erpc.telemetry();
                for _ in 0..hydration_iterations {
                    let t0 = Instant::now();
                    if let Ok(hyd) =
                        hydrate_pool_snapshot_with(&hyd_erpc, &hyd_header, &hyd_req).await
                    {
                        hyd_samples.push(elapsed_ns(t0));
                        last_hyd = Some(hyd);
                    }
                }
                let tel_post_hyd = hyd_erpc.telemetry();
                if let Some(hyd) = last_hyd {
                    entries.push(BenchmarkEntry {
                        id: format!("chain/{}/multicall3_hydration_fail_closed", spec.slug),
                        category: String::from("fork_hydration"),
                        status: String::from("ok"),
                        stats: compute_stats(&hyd_samples),
                        metadata: json!({
                            "block_number": hyd_header.block_number,
                            "cold_first_ns": hyd_samples.first().copied().unwrap_or(0),
                            "hydrated_pools": hyd.hydrated_pools,
                            "rejected_pools": hyd.rejected_pools.len(),
                            "multicall_chunks_delta": tel_post_hyd.multicall_chunks_executed.saturating_sub(tel_pre_hyd.multicall_chunks_executed),
                            "multicall_calls_delta": tel_post_hyd.multicall_calls_executed.saturating_sub(tel_pre_hyd.multicall_calls_executed),
                            "code_cache_hits_delta": tel_post_hyd.code_cache_hits.saturating_sub(tel_pre_hyd.code_cache_hits),
                            "code_cache_misses_delta": tel_post_hyd.code_cache_misses.saturating_sub(tel_pre_hyd.code_cache_misses),
                        }),
                    });

                    // 2c. Real PoolSnapshot rkyv serialize + zero-copy validate + owned decode
                    let mut rkyv_ser_samples = Vec::with_capacity(iterations);
                    let mut rkyv_access_samples = Vec::with_capacity(iterations);
                    let mut rkyv_owned_samples = Vec::with_capacity(iterations);
                    let mut rkyv_len = 0_usize;
                    for _ in 0..iterations {
                        let t0 = Instant::now();
                        let buf = hyd
                            .snapshot
                            .to_rkyv_bytes()
                            .map_err(|e| format!("to_rkyv_bytes: {e}"))?;
                        rkyv_ser_samples.push(elapsed_ns(t0));
                        rkyv_len = buf.len();

                        let t1 = Instant::now();
                        let archived = PoolSnapshot::access_archived(&buf)
                            .map_err(|e| format!("PoolSnapshot::access_archived: {e}"))?;
                        let _pools_seen = archived.csr.pool_locator.len();
                        rkyv_access_samples.push(elapsed_ns(t1));

                        let t2 = Instant::now();
                        let owned = PoolSnapshot::from_rkyv_bytes(&buf)
                            .map_err(|e| format!("PoolSnapshot::from_rkyv_bytes: {e}"))?;
                        if owned.header.block_number != hyd_header.block_number {
                            return Err(String::from("from_rkyv_bytes block_number mismatch"));
                        }
                        rkyv_owned_samples.push(elapsed_ns(t2));
                    }
                    entries.push(BenchmarkEntry {
                        id: format!("chain/{}/pool_state_rkyv_serialize", spec.slug),
                        category: String::from("pool_state"),
                        status: String::from("ok"),
                        stats: compute_stats(&rkyv_ser_samples),
                        metadata: json!({ "bytes": rkyv_len, "hydrated_pools": hyd.hydrated_pools }),
                    });
                    entries.push(BenchmarkEntry {
                        id: format!("chain/{}/pool_state_rkyv_zero_copy_validate", spec.slug),
                        category: String::from("pool_state"),
                        status: String::from("ok"),
                        stats: compute_stats(&rkyv_access_samples),
                        metadata: json!({ "bytes": rkyv_len, "hydrated_pools": hyd.hydrated_pools }),
                    });
                    entries.push(BenchmarkEntry {
                        id: format!(
                            "chain/{}/pool_state_rkyv_from_bytes_owned_decode",
                            spec.slug
                        ),
                        category: String::from("pool_state"),
                        status: String::from("ok"),
                        stats: compute_stats(&rkyv_owned_samples),
                        metadata: json!({ "bytes": rkyv_len, "hydrated_pools": hyd.hydrated_pools }),
                    });

                    // 2d. ConvexRouter on real hydrated on-chain pools (multiple trade sizes)
                    let weth_asset = AssetId::erc20(spec.chain, spec.weth);
                    let usdc_asset = AssetId::erc20(spec.chain, spec.usdc);
                    let mut best_legs_count = 0_usize;
                    let mut route_samples = Vec::with_capacity(iterations);
                    let mut router = ConvexRouter::new();
                    let mut routed_ok = false;

                    for idx in 0..iterations {
                        let slot = idx
                            .checked_rem(spec.trade_sizes_weth_tenths.len())
                            .unwrap_or(0);
                        let tenths = spec.trade_sizes_weth_tenths.get(slot).copied().unwrap_or(1);
                        let amount_in =
                            U256::from(u128::from(tenths).saturating_mul(ONE_ETH_WEI / 10));
                        let mut req = RouteRequest::single_swap(
                            hyd_header.to_block_ref(),
                            TokenDemand::simple(
                                weth_asset,
                                usdc_asset,
                                amount_in,
                                U256::from(1_u64),
                            ),
                            usdc_asset,
                            hyd_header.base_fee_per_gas.max(1_000_000),
                        );
                        req.netting = NettingMode::FlowOnly;
                        req.budget = SolveBudget::DETERMINISTIC;

                        let t0 = Instant::now();
                        if let Ok(res) = router.route(&hyd.snapshot, &req) {
                            route_samples.push(elapsed_ns(t0));
                            routed_ok = true;
                            if idx == 0 {
                                best_realizable_usdc = res.best.net_output_after_gas;
                                best_legs_count = res.best.legs.len();
                            }
                        }
                    }
                    entries.push(BenchmarkEntry {
                        id: format!("chain/{}/convex_router_real_hydrated_pools", spec.slug),
                        category: String::from("routing"),
                        status: String::from(if routed_ok { "ok" } else { "no_pair_route" }),
                        stats: compute_stats(&route_samples),
                        metadata: json!({
                            "hydrated_pools": hyd.hydrated_pools,
                            "first_trade_legs": best_legs_count,
                            "first_trade_net_out_raw": best_realizable_usdc.to_string(),
                        }),
                    });
                }
            }
        }
        Err(err) => {
            entries.push(BenchmarkEntry {
                id: format!("chain/{}/pool_discovery_rpc", spec.slug),
                category: String::from("fork_hydration"),
                status: format!("error: {err}"),
                stats: None,
                metadata: json!({ "block_number": hyd_header.block_number }),
            });
        }
    }

    // 2e. Full evm2 1.0.0 plan simulation + Dual Valuation (Firn vs Ice) on real fork ErpcForkDb
    let sim_chain = spec.chain;
    let sim_weth = spec.weth;
    let sim_usdc = spec.usdc;
    let sim_erpc = Arc::clone(&erpc);
    let sim_iters = iterations.min(15);
    let sim_slug = spec.slug;
    if let Some(holder_res) = funded_holder {
        match holder_res {
            Err(err) => {
                entries.push(BenchmarkEntry {
                    id: format!("chain/{sim_slug}/evm2_plan_sim_and_dual_valuation_warm"),
                    category: String::from("evm2_sim"),
                    status: format!("error: {err}"),
                    stats: None,
                    metadata: json!({ "block_number": header.block_number }),
                });
            }
            Ok((sender, sim_header)) => {
                let sim_entries =
                    tokio::task::spawn_blocking(move || -> Result<Vec<BenchmarkEntry>, String> {
                        let fork_db = ErpcForkDb::new(sim_erpc, sim_header, BTreeMap::new())
                            .map_err(|e| format!("{sim_slug} ErpcForkDb: {e}"))?;
                        let sim = Simulator::new(SimBackendDb::ErpcFork(fork_db));
                        let health =
                            HealthBand::new(15_000, 500, 12_000, BorrowAuthority::Forbidden)
                                .map_err(|e| format!("health band: {e}"))?;
                        let mandate = RiskMandate {
                            name: String::from("real-fork-bench-mandate"),
                            chains: BTreeSet::from([sim_chain]),
                            protocols: BTreeSet::from([ProtocolId::Weth]),
                            max_slippage_bps: Bps::new(200).unwrap_or(Bps::ZERO),
                            max_drain_bps: Bps::new(1_000).unwrap_or(Bps::ZERO),
                            health,
                            mode: MandateMode::Passive,
                            raw_calldata: RawCalldataPolicy::Allowed,
                            metamorphic: MetamorphicPolicy::RejectSelfDestruct,
                        };
                        let wrap_val = U256::from(ONE_ETH_WEI / 2);
                        let call_data = Bytes::from(deposit_0Call {}.abi_encode());
                        let tx_raw = RawCallTx {
                            to: sim_weth,
                            value: wrap_val,
                            call_data: call_data.clone(),
                        };
                        let bundle = LoweredBundle {
                            bundle_id: 1,
                            program_id: ProgramId(B256::repeat_byte(0x41)),
                            wave: 0,
                            chain: sim_chain,
                            target: ExecutionTarget::RawCalldata,
                            sender,
                            executor: sender,
                            target_address: sim_weth,
                            native_value: wrap_val,
                            nonce: 0,
                            max_fee_per_gas: sim_header
                                .base_fee_per_gas
                                .saturating_mul(2)
                                .max(5_000_000_000),
                            max_priority_fee_per_gas: 1_000_000,
                            gas_limit: 200_000,
                            block_ref: sim_header.to_block_ref(),
                            verified_codehashes: BTreeMap::new(),
                            verified_impl_codehashes: BTreeMap::new(),
                            mandate_hash: mandate.canonical_hash(),
                            expires_at_unix_secs: sim_header.timestamp.saturating_add(600),
                            transactions: vec![SealedTxEnvelope {
                                to: sim_weth,
                                value: wrap_val,
                                nonce: 0,
                                data: call_data,
                            }],
                            required_boundaries: Vec::new(),
                            sealed_code_pins: Vec::new(),
                            postcondition_commitment: None,
                            payload: LoweredPayload::RawCalldata { txs: vec![tx_raw] },
                        };
                        let mut asset_prices = BTreeMap::new();
                        asset_prices.insert(AssetId::native(sim_chain), AssetBasePrice::one());
                        asset_prices
                            .insert(AssetId::erc20(sim_chain, sim_weth), AssetBasePrice::one());
                        asset_prices
                            .insert(AssetId::erc20(sim_chain, sim_usdc), AssetBasePrice::one());
                        let unwind_override = if best_realizable_usdc.is_zero() {
                            None
                        } else {
                            u128::try_from(best_realizable_usdc).ok()
                        };
                        let req = SimulationRequest {
                            plan_id: PlanId(B256::repeat_byte(0x52)),
                            header: sim_header,
                            block_mode: SimulationBlockMode::HistoricalReplay,
                            beneficiary: Address::repeat_byte(0xfe),
                            prevrandao: sim_header.prevrandao.unwrap_or(B256::ZERO),
                            base_l1_fee_config: BaseL1FeeConfig::LoadFromPredeploy,
                            mandate,
                            base_currency: AssetId::erc20(sim_chain, sim_usdc),
                            expected_execution_id: None,
                            postcondition_enforcement:
                                PostConditionEnforcement::AllowUnguardedDryRun,
                            registry_enforcement: RegistryEnforcement::AllowUnregisteredDryRun,
                            registry: None,
                            contract_checks: Vec::new(),
                            tracked_balances: vec![
                                TrackedBalanceQuery {
                                    account: sender,
                                    token: sim_weth,
                                },
                                TrackedBalanceQuery {
                                    account: sender,
                                    token: sim_usdc,
                                },
                            ],
                            tracked_allowances: Vec::new(),
                            allowed_spenders: BTreeSet::new(),
                            allowed_recipients: BTreeSet::from([sim_weth, sim_usdc]),
                            managed_accounts: BTreeSet::new(),
                            void_return_erc20_allowlist: BTreeSet::new(),
                            expected_safe_module: None,
                            asset_prices,
                            realizable_unwind_override_base: unwind_override,
                            health_readings: Vec::new(),
                            health_probes: Vec::new(),
                            expected_outputs: Vec::new(),
                            max_call_frames: 256,
                        };

                        let t_cold = Instant::now();
                        let first = sim
                            .simulate_bundle(&bundle, &req)
                            .map_err(|e| format!("{sim_slug} evm2 simulate_bundle cold: {e}"))?;
                        let cold_ns = elapsed_ns(t_cold);

                        let mut warm_samples = Vec::with_capacity(sim_iters);
                        for _ in 0..sim_iters {
                            let t0 = Instant::now();
                            let _out = sim.simulate_bundle(&bundle, &req).map_err(|e| {
                                format!("{sim_slug} evm2 simulate_bundle warm: {e}")
                            })?;
                            warm_samples.push(elapsed_ns(t0));
                        }

                        let dv = &first.report.dual_valuation;
                        Ok(vec![BenchmarkEntry {
                            id: format!("chain/{sim_slug}/evm2_plan_sim_and_dual_valuation_warm"),
                            category: String::from("fork_evm2_sim"),
                            status: String::from("ok"),
                            stats: compute_stats(&warm_samples),
                            metadata: json!({
                                "block_number": sim_header.block_number,
                                "cold_first_ns": cold_ns,
                                "sim_success": first.report.success,
                                "firn_mark_base": dv.onchain_mark_base,
                                "ice_realizable_base": dv.swap_realizable_base,
                                "exit_gap_bps": dv.inefficiency_gap_bps,
                            }),
                        }])
                    })
                    .await
                    .map_err(|e| format!("sim join: {e}"))?;
                match sim_entries {
                    Ok(mut ok_entries) => entries.append(&mut ok_entries),
                    Err(fork_err) => {
                        write_stderr_line(&format!(
                            "INFO: {sim_slug} fork bundle sim fell back to live head ErpcForkDb view: {fork_err}"
                        ));
                        let fallback_erpc = Arc::clone(&hyd_erpc);
                        let fallback_entries = tokio::task::spawn_blocking(
                            move || -> Result<Vec<BenchmarkEntry>, String> {
                                let fork_db =
                                    ErpcForkDb::new(fallback_erpc, hyd_header, BTreeMap::new())
                                        .map_err(|e| {
                                            format!("{sim_slug} fallback ErpcForkDb: {e}")
                                        })?;
                                let backend = SimBackendDb::ErpcFork(fork_db);
                                let chain_sim = ChainSimulator::for_header(
                                    hyd_header,
                                    SimulationBlockMode::HistoricalReplay,
                                    Address::repeat_byte(0xfe),
                                    BaseL1FeeConfig::LoadFromPredeploy,
                                )
                                .map_err(|e| format!("{sim_slug} fallback ChainSimulator: {e}"))?;
                                let mut session = Evm2ReplaySession::new(chain_sim, &backend);
                                let view_cd = AlloyBytes::from(
                                    balanceOfCall { account: sim_usdc }.abi_encode(),
                                );
                                let t_cold = Instant::now();
                                let first = session
                                    .static_view_call(sim_weth, view_cd.clone())
                                    .map_err(|e| {
                                        format!("{sim_slug} fallback static_view cold: {e}")
                                    })?;
                                let cold_ns = elapsed_ns(t_cold);
                                if first.output.len() != 32 {
                                    return Err(format!(
                                        "{sim_slug} unexpected balanceOf output len"
                                    ));
                                }
                                let mut warm_samples = Vec::with_capacity(sim_iters);
                                for _ in 0..sim_iters {
                                    let t0 = Instant::now();
                                    let _out = session
                                        .static_view_call(sim_weth, view_cd.clone())
                                        .map_err(|e| {
                                            format!("{sim_slug} fallback static_view warm: {e}")
                                        })?;
                                    warm_samples.push(elapsed_ns(t0));
                                }
                                Ok(vec![BenchmarkEntry {
                                    id: format!("chain/{sim_slug}/evm2_erpc_fork_db_view_warm"),
                                    category: String::from("fork_evm2_sim"),
                                    status: String::from("ok"),
                                    stats: compute_stats(&warm_samples),
                                    metadata: json!({
                                        "block_number": hyd_header.block_number,
                                        "cold_first_ns": cold_ns,
                                    }),
                                }])
                            },
                        )
                        .await
                        .map_err(|e| format!("fallback sim join: {e}"))??;
                        entries.extend(fallback_entries);
                    }
                }
            }
        }
    } else {
        let sim_entries =
            tokio::task::spawn_blocking(move || -> Result<Vec<BenchmarkEntry>, String> {
                let fork_db = ErpcForkDb::new(sim_erpc, header, BTreeMap::new())
                    .map_err(|e| format!("{sim_slug} ErpcForkDb: {e}"))?;
                let backend = SimBackendDb::ErpcFork(fork_db);
                let chain_sim = ChainSimulator::for_header(
                    header,
                    SimulationBlockMode::HistoricalReplay,
                    Address::repeat_byte(0xfe),
                    BaseL1FeeConfig::LoadFromPredeploy,
                )
                .map_err(|e| format!("{sim_slug} ChainSimulator: {e}"))?;
                let mut session = Evm2ReplaySession::new(chain_sim, &backend);
                let view_cd = AlloyBytes::from(balanceOfCall { account: sim_usdc }.abi_encode());

                let t_cold = Instant::now();
                let first = session
                    .static_view_call(sim_weth, view_cd.clone())
                    .map_err(|e| format!("{sim_slug} evm2 static_view cold: {e}"))?;
                let cold_ns = elapsed_ns(t_cold);
                if first.output.len() != 32 {
                    return Err(format!("{sim_slug} unexpected balanceOf output len"));
                }

                let mut warm_samples = Vec::with_capacity(sim_iters);
                for _ in 0..sim_iters {
                    let t0 = Instant::now();
                    let _out = session
                        .static_view_call(sim_weth, view_cd.clone())
                        .map_err(|e| format!("{sim_slug} evm2 static_view warm: {e}"))?;
                    warm_samples.push(elapsed_ns(t0));
                }

                Ok(vec![BenchmarkEntry {
                    id: format!("chain/{sim_slug}/evm2_erpc_fork_db_view_warm"),
                    category: String::from("fork_evm2_sim"),
                    status: String::from("ok"),
                    stats: compute_stats(&warm_samples),
                    metadata: json!({
                        "block_number": header.block_number,
                        "cold_first_ns": cold_ns,
                    }),
                }])
            })
            .await
            .map_err(|e| format!("sim join: {e}"))??;
        entries.extend(sim_entries);
    }
    Ok(entries)
}

// ============================================================================
// Workload 3: Real Repo Large Multi-Chain HCL Compile + Offline Intel
// ============================================================================

fn bench_real_hcl_portfolios(
    registry: &ContractRegistry,
    iterations: usize,
) -> Result<Vec<BenchmarkEntry>, String> {
    let mut entries = Vec::new();
    let root = resolve_repo_root();
    let files = [
        (
            "13_multichain_treasury",
            root.join("examples/13-multichain-4chain-institutional-treasury.hcl"),
        ),
        (
            "14_mainnet_univ4_delta_hedged",
            root.join("examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl"),
        ),
    ];
    let options = CompileOptions::default();

    for (label, path) in files {
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let byte_len = text.len();
        let source = SourceFile::new(FileId(0), label, text.clone())
            .map_err(|e| format!("SourceFile::new {label}: {e}"))?;

        let mut parse_samples = Vec::with_capacity(iterations);
        let mut compile_samples = Vec::with_capacity(iterations);
        let mut intel_samples = Vec::with_capacity(iterations);

        let cursor_utf16 = text.len().checked_div(3).unwrap_or(0);
        for _ in 0..iterations {
            let t0 = Instant::now();
            let parsed = parse_source(&source);
            parse_samples.push(elapsed_ns(t0));

            let t1 = Instant::now();
            let compiled = compile_source(&source, Some(registry), &options);
            compile_samples.push(elapsed_ns(t1));
            let _diag_len = compiled.diagnostics.diagnostics.len();

            let t2 = Instant::now();
            let mapper = Utf16Mapper::new(&text);
            let _comp =
                complete_at_cursor_with_mapper(&text, cursor_utf16, &mapper, None, Some(registry));
            let _hov =
                hover_at_cursor_with_mapper(&text, cursor_utf16, &mapper, None, Some(registry));
            let _def = definition_at_cursor_with_mapper(&text, cursor_utf16, &mapper, None);
            let _graph = extract_ast_fallback_graph_from_arena(&parsed.arena, &mapper, &[]);
            intel_samples.push(elapsed_ns(t2));
        }

        entries.push(BenchmarkEntry {
            id: format!("hcl/{label}/parse_to_arena"),
            category: String::from("hcl"),
            status: String::from("ok"),
            stats: compute_stats(&parse_samples),
            metadata: json!({ "bytes": byte_len }),
        });
        entries.push(BenchmarkEntry {
            id: format!("hcl/{label}/compile_full"),
            category: String::from("hcl"),
            status: String::from("ok"),
            stats: compute_stats(&compile_samples),
            metadata: json!({ "bytes": byte_len }),
        });
        entries.push(BenchmarkEntry {
            id: format!("hcl/{label}/intel_complete_hover_def_graph"),
            category: String::from("hcl"),
            status: String::from("ok"),
            stats: compute_stats(&intel_samples),
            metadata: json!({ "bytes": byte_len }),
        });
    }

    // 3b. Incomplete nested HCL document recovery + completion + hover + fallback graph
    let incomplete_doc = r#"
portfolio "incomplete_nested_bench" {
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  base_currency   = asset.usdc
  owner           = "0x1111111111111111111111111111111111111111"
}
asset "usdc" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}
asset "weth" {
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}
position "base_core" {
  chain         = "base"
  owner         = "0x1111111111111111111111111111111111111111"
  base_currency = asset.usdc
  layer_kind    = "base_asset"
  receipt_asset = asset.
"#;
    let inc_cursor = incomplete_doc.len().saturating_sub(1);
    let mut incomplete_samples = Vec::with_capacity(iterations);
    let mut comp_count = 0_usize;
    for _ in 0..iterations {
        let t0 = Instant::now();
        let mapper = Utf16Mapper::new(incomplete_doc);
        let arena = parse_best_effort(incomplete_doc, Some(inc_cursor));
        let comp = complete_at_cursor_with_mapper(
            incomplete_doc,
            mapper.byte_to_utf16(inc_cursor),
            &mapper,
            None,
            Some(registry),
        );
        let _hov = hover_at_cursor_with_mapper(
            incomplete_doc,
            mapper.byte_to_utf16(inc_cursor),
            &mapper,
            None,
            Some(registry),
        );
        let _graph = extract_ast_fallback_graph_from_arena(&arena, &mapper, &[]);
        incomplete_samples.push(elapsed_ns(t0));
        comp_count = comp.items.len();
        if comp_count == 0 {
            return Err(String::from("incomplete HCL doc returned 0 completions"));
        }
    }
    entries.push(BenchmarkEntry {
        id: String::from("hcl/incomplete_nested_recovery_intel"),
        category: String::from("hcl"),
        status: String::from("ok"),
        stats: compute_stats(&incomplete_samples),
        metadata: json!({ "bytes": incomplete_doc.len(), "completions": comp_count }),
    });

    // 3c. Long multi-byte Unicode lines UTF-16 span mapping benchmark (assert exact roundtrip)
    let mut unicode_doc = String::with_capacity(16_384);
    for line_idx in 0_u32..16 {
        unicode_doc.push_str("# ── Glacier Ledger — €1,250,000 · 日本語テスト · αβγδ — ");
        for _ in 0_u32..8 {
            unicode_doc.push_str("mark-to-exit Δ≤38bps · 🧊❄️ ");
        }
        let _ = writeln!(unicode_doc, "stack_{line_idx}");
    }
    let mut span_offsets = Vec::with_capacity(160);
    for (byte_idx, _) in unicode_doc.char_indices().step_by(24) {
        if span_offsets.len() < 160 {
            span_offsets.push(byte_idx);
        }
    }
    let mut unicode_samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let t0 = Instant::now();
        let mapper = Utf16Mapper::new(&unicode_doc);
        for &offset in &span_offsets {
            let utf16_off = mapper.byte_to_utf16(offset);
            let roundtrip = mapper.utf16_to_byte(utf16_off);
            if roundtrip != offset {
                return Err(format!(
                    "UTF-16 roundtrip mismatch: {offset} != {roundtrip}"
                ));
            }
            let _dto = mapper.byte_range_to_dto(offset, offset);
        }
        unicode_samples.push(elapsed_ns(t0));
    }
    entries.push(BenchmarkEntry {
        id: String::from("hcl/unicode_long_line_utf16_spans"),
        category: String::from("hcl"),
        status: String::from("ok"),
        stats: compute_stats(&unicode_samples),
        metadata: json!({ "bytes": unicode_doc.len(), "spans_checked": span_offsets.len() }),
    });

    Ok(entries)
}

// ============================================================================
// Workload 3.5: Exact-Math 17-Point Quote Batches (Curve NG / Balancer / CLMM)
// ============================================================================

fn bench_exact_math_quote_batches(iterations: usize) -> Result<Vec<BenchmarkEntry>, String> {
    let mut entries = Vec::new();
    let wad = U256::from(ONE_ETH_WEI);

    // 1. Curve StableSwap-NG 3-coin 17-point immutable quote batch (USDC / USDT / DAI)
    let curve_balances = [
        U256::from(25_000_000_u128.saturating_mul(1_000_000)),
        U256::from(24_500_000_u128.saturating_mul(1_000_000)),
        U256::from(25_200_000_u128.saturating_mul(ONE_ETH_WEI)),
    ];
    let curve_rates = [
        U256::from(1_000_000_000_000_u128.saturating_mul(ONE_ETH_WEI)),
        U256::from(1_000_000_000_000_u128.saturating_mul(ONE_ETH_WEI)),
        wad,
    ];
    let curve_view = CurveNgPoolView {
        balances: &curve_balances,
        stored_rates: &curve_rates,
        initial_a: 50_000,
        future_a: 50_000,
        initial_a_time: 1_700_000_000,
        future_a_time: 1_700_000_000,
        fee: 1_000_000,
        offpeg_fee_multiplier: 20_000_000_000,
        admin_fee: 5_000_000_000,
        now_timestamp: 1_795_000_000,
    };
    let mut curve_samples = Vec::with_capacity(iterations);
    let mut curve_last_out = U256::ZERO;
    for _ in 0..iterations {
        let t0 = Instant::now();
        let mut prev_out = U256::ZERO;
        for step in 1_u64..=17 {
            let dx = U256::from(step.saturating_mul(50_000_u64).saturating_mul(1_000_000));
            let quote = quote_curve_ng_exchange(&curve_view, 0, 1, dx)
                .map_err(|e| format!("quote_curve_ng_exchange step {step}: {e}"))?;
            if quote.amount_out <= prev_out {
                return Err(String::from("Curve NG 17pt batch violated monotonicity"));
            }
            prev_out = quote.amount_out;
        }
        curve_samples.push(elapsed_ns(t0));
        curve_last_out = prev_out;
    }
    entries.push(BenchmarkEntry {
        id: String::from("math/curve_ng_3pool_17pt_quote_batch"),
        category: String::from("protocol_math"),
        status: String::from("ok"),
        stats: compute_stats(&curve_samples),
        metadata: json!({ "quotes_per_batch": 17, "max_out_raw": curve_last_out.to_string() }),
    });

    // 2. Balancer Weighted 50/50 17-point quote batch
    let bal_params = WeightedSwapParams {
        balance_in: U256::from(500_u128.saturating_mul(ONE_ETH_WEI)),
        weight_in: U256::from(500_000_000_000_000_000_u128),
        scale_in: wad,
        balance_out: U256::from(1_500_000_u128.saturating_mul(1_000_000)),
        weight_out: U256::from(500_000_000_000_000_000_u128),
        scale_out: U256::from(1_000_000_000_000_u128.saturating_mul(ONE_ETH_WEI)),
        swap_fee_wad: 1_500_000_000_000_000,
    };
    let mut bal_samples = Vec::with_capacity(iterations);
    let mut bal_last_out = U256::ZERO;
    for _ in 0..iterations {
        let t0 = Instant::now();
        let mut prev_out = U256::ZERO;
        for step in 1_u64..=17 {
            let dx = U256::from(u128::from(step).saturating_mul(ONE_ETH_WEI));
            let quote = quote_weighted_exact_in(bal_params, dx)
                .map_err(|e| format!("quote_weighted_exact_in step {step}: {e}"))?;
            if quote.amount_out <= prev_out {
                return Err(String::from("Balancer 17pt batch violated monotonicity"));
            }
            prev_out = quote.amount_out;
        }
        bal_samples.push(elapsed_ns(t0));
        bal_last_out = prev_out;
    }
    entries.push(BenchmarkEntry {
        id: String::from("math/balancer_weighted_17pt_quote_batch"),
        category: String::from("protocol_math"),
        status: String::from("ok"),
        stats: compute_stats(&bal_samples),
        metadata: json!({ "quotes_per_batch": 17, "max_out_raw": bal_last_out.to_string() }),
    });

    // 3. CLMM multi-tick & empty-word boundary walk (both directions, 17 points each)
    let active_tick = -196_255_i32;
    let sqrt_p =
        get_sqrt_ratio_at_tick(active_tick).map_err(|e| format!("get_sqrt_ratio_at_tick: {e}"))?;
    let ticks: [i32; 10] = [
        -212_000, -208_000, -204_000, -200_000, -197_000, -195_000, -192_000, -188_000, -184_000,
        -180_000,
    ];
    let liq_net: [i128; 10] = [
        15_000_000_000_000_000_000,
        15_000_000_000_000_000_000,
        15_000_000_000_000_000_000,
        15_000_000_000_000_000_000,
        20_000_000_000_000_000_000,
        -20_000_000_000_000_000_000,
        -15_000_000_000_000_000_000,
        -15_000_000_000_000_000_000,
        -15_000_000_000_000_000_000,
        -15_000_000_000_000_000_000,
    ];
    let clmm_view = ClmmPoolView {
        sqrt_price_x96: sqrt_p,
        tick: active_tick,
        liquidity: 80_000_000_000_000_000_000,
        fee_ppm: 500,
        tick_spacing: 10,
        ticks: &ticks,
        liquidity_net: &liq_net,
    };
    let mut clmm_samples = Vec::with_capacity(iterations);
    let mut total_crossed = 0_u32;
    for _ in 0..iterations {
        let t0 = Instant::now();
        let mut prev_zfo = U256::ZERO;
        let mut prev_ofz = U256::ZERO;
        let mut crossed = 0_u32;
        for step in 1_u64..=17 {
            let dx_eth = U256::from(
                u128::from(step)
                    .saturating_mul(20_u128)
                    .saturating_mul(ONE_ETH_WEI),
            );
            let q0 = quote_clmm_exact_in(&clmm_view, SwapDirection::ZeroForOne, dx_eth)
                .map_err(|e| format!("quote_clmm ZeroForOne step {step}: {e}"))?;
            if q0.amount_out <= prev_zfo {
                return Err(String::from("CLMM ZeroForOne 17pt violated monotonicity"));
            }
            prev_zfo = q0.amount_out;
            crossed = crossed.saturating_add(u32::from(q0.crossed_ticks));

            let dx_usdc = U256::from(step.saturating_mul(50_000_u64).saturating_mul(1_000_000));
            let q1 = quote_clmm_exact_in(&clmm_view, SwapDirection::OneForZero, dx_usdc)
                .map_err(|e| format!("quote_clmm OneForZero step {step}: {e}"))?;
            if q1.amount_out <= prev_ofz {
                return Err(String::from("CLMM OneForZero 17pt violated monotonicity"));
            }
            prev_ofz = q1.amount_out;
            crossed = crossed.saturating_add(u32::from(q1.crossed_ticks));
        }
        clmm_samples.push(elapsed_ns(t0));
        total_crossed = crossed;
    }
    entries.push(BenchmarkEntry {
        id: String::from("math/clmm_multi_tick_both_dirs_17pt_quote_batch"),
        category: String::from("protocol_math"),
        status: String::from("ok"),
        stats: compute_stats(&clmm_samples),
        metadata: json!({ "quotes_per_batch": 34, "total_ticks_crossed": total_crossed }),
    });

    Ok(entries)
}

// ============================================================================
// Workload 3.75: Pinned ForkSource::Remote Cold vs Warm Cache (3,000 CU/s)
// ============================================================================

async fn bench_pinned_fork_cold_vs_warm(
    upstream_url: &str,
    cache_dir: &Path,
) -> Result<Vec<BenchmarkEntry>, String> {
    let erpc = build_loopback_erpc_client(Chain::EthereumMainnet, upstream_url)?;
    let head = erpc
        .fetch_snapshot_header(Chain::EthereumMainnet, BlockNumberOrTag::Latest)
        .await
        .map_err(|e| format!("pin fetch_snapshot_header: {e}"))?;
    let pin = PinnedForkBlock::new(head.block_number, head.block_hash);

    // Cold launch at pinned block (number + hash), 3,000 CU/s local eRPC budget, bound Foundry cache.
    let cfg_cold = AnvilLaunchConfig::pinned_stock_fork(
        Chain::EthereumMainnet,
        upstream_url.to_owned(),
        pin,
        cache_dir.to_path_buf(),
    )
    .with_fork_compute_units_per_second(AnvilLaunchConfig::LOCAL_ERPC_FORK_COMPUTE_UNITS_PER_SECOND)
    .with_bound_foundry_rpc_cache();
    let t_cold = Instant::now();
    let harness_cold = EphemeralAnvilHarness::spawn(cfg_cold)
        .await
        .map_err(|e| format!("pinned fork cold spawn: {e}"))?;
    let cold_code = harness_cold
        .erpc()
        .get_code_pinned(&head, MAINNET_WETH)
        .await
        .map_err(|e| format!("cold get_code_pinned: {e}"))?;
    let cold_ns = elapsed_ns(t_cold);
    if cold_code.is_empty() {
        return Err(String::from("pinned fork cold WETH9 code empty"));
    }
    harness_cold
        .finish()
        .await
        .map_err(|e| format!("pinned fork cold finish: {e}"))?;

    // Warm launch at the identical pinned block (number + hash), reusing flushed Foundry RPC cache.
    let cfg_warm = AnvilLaunchConfig::pinned_stock_fork(
        Chain::EthereumMainnet,
        upstream_url.to_owned(),
        pin,
        cache_dir.to_path_buf(),
    )
    .with_fork_compute_units_per_second(AnvilLaunchConfig::LOCAL_ERPC_FORK_COMPUTE_UNITS_PER_SECOND)
    .with_bound_foundry_rpc_cache();
    let t_warm = Instant::now();
    let harness_warm = EphemeralAnvilHarness::spawn(cfg_warm)
        .await
        .map_err(|e| format!("pinned fork warm spawn: {e}"))?;
    let warm_code = harness_warm
        .erpc()
        .get_code_pinned(&head, MAINNET_WETH)
        .await
        .map_err(|e| format!("warm get_code_pinned: {e}"))?;
    let warm_ns = elapsed_ns(t_warm);
    if warm_code != cold_code {
        return Err(String::from("pinned fork warm vs cold bytecode mismatch"));
    }
    harness_warm
        .finish()
        .await
        .map_err(|e| format!("pinned fork warm finish: {e}"))?;

    Ok(vec![
        BenchmarkEntry {
            id: String::from("fork/pinned_remote_mainnet_3000cu_cold_spawn_and_read"),
            category: String::from("pinned_fork_cache"),
            status: String::from("ok"),
            stats: compute_stats(&[cold_ns]),
            metadata: json!({
                "block_number": head.block_number,
                "block_hash": format!("{:#x}", head.block_hash),
                "compute_units_per_second": AnvilLaunchConfig::LOCAL_ERPC_FORK_COMPUTE_UNITS_PER_SECOND,
                "cache_dir": cache_dir.display().to_string(),
            }),
        },
        BenchmarkEntry {
            id: String::from("fork/pinned_remote_mainnet_3000cu_warm_spawn_and_read"),
            category: String::from("pinned_fork_cache"),
            status: String::from("ok"),
            stats: compute_stats(&[warm_ns]),
            metadata: json!({
                "block_number": head.block_number,
                "block_hash": format!("{:#x}", head.block_hash),
                "compute_units_per_second": AnvilLaunchConfig::LOCAL_ERPC_FORK_COMPUTE_UNITS_PER_SECOND,
                "cache_dir": cache_dir.display().to_string(),
            }),
        },
    ])
}

// ============================================================================
// Workload 4: Real Out-of-Process hpm-onnx-sidecar UDS HPMX Inference Latency
// ============================================================================

async fn bench_onnx_sidecar(
    socket_path: &Path,
    manifest_path: &Path,
    iterations: usize,
) -> Result<Vec<BenchmarkEntry>, String> {
    let mut entries = Vec::new();
    let (mut cfg, _manifest) =
        OnnxClientConfig::from_manifest_file(socket_path.to_path_buf(), manifest_path)
            .map_err(|e| format!("OnnxClientConfig::from_manifest_file: {e}"))?;
    // Allow generous benchmark measurement timeouts so p99 is recorded without truncation.
    cfg.tier_a_timeout = Duration::from_millis(250);
    cfg.tier_b_timeout = Duration::from_millis(500);
    let client = OnnxSidecarClient::new(cfg);

    // Health check ping
    let mut health_samples = Vec::with_capacity(iterations);
    for seq in 1_u64..=u64::try_from(iterations).unwrap_or(1) {
        let t0 = Instant::now();
        let _pong = client
            .health_check(seq)
            .await
            .map_err(|e| format!("onnx health_check: {e}"))?;
        health_samples.push(elapsed_ns(t0));
    }
    entries.push(BenchmarkEntry {
        id: String::from("onnx_sidecar/uds_hpmx_health_check"),
        category: String::from("onnx_sidecar"),
        status: String::from("ok"),
        stats: compute_stats(&health_samples),
        metadata: json!({ "socket": socket_path.display().to_string() }),
    });

    // Tier-A pre-execution inference over real UDS HPMX + rkyv + CRC32C + tract-onnx
    let sample_code = decode_hex_bytecode(WETH9_CREATION_HEX).unwrap_or_default();
    let sample_cd = transferCall {
        to: MAINNET_USDC,
        amount: U256::from(ONE_ETH_WEI),
    }
    .abi_encode();
    let tier_a_req = encode_tier_a_request(&TierAFeatureInput {
        calldata: &sample_cd,
        target_code: &sample_code,
        tx_value_wei: U256::ZERO,
        gas_limit: 250_000,
        priority_fee_ratio_bps: 1_500,
        sender_nonce: 7,
        target_age_blocks: 12,
        flags: TierAFlags::from_bits(0),
        touches_watched_pool_bitmap: 0x1,
    });
    let mut tier_a_samples = Vec::with_capacity(iterations);
    let mut tier_a_server_us = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let t0 = Instant::now();
        let outcome = client
            .infer_tier_a(&tier_a_req)
            .await
            .map_err(|e| format!("infer_tier_a: {e}"))?;
        tier_a_samples.push(elapsed_ns(t0));
        if let OnnxCallOutcome::Verdict(verdict) = outcome {
            tier_a_server_us.push(u64::from(verdict.inference_us));
        }
    }
    entries.push(BenchmarkEntry {
        id: String::from("onnx_sidecar/tier_a_uds_roundtrip"),
        category: String::from("onnx_sidecar"),
        status: String::from("ok"),
        stats: compute_stats(&tier_a_samples),
        metadata: json!({
            "server_inference_us_p50": compute_stats(&tier_a_server_us).map(|s| s.p50_ns),
        }),
    });

    // Tier-B deep call-frame & structural diff inference over real UDS HPMX
    let deep_req = TierBInferenceRequest::boxed_empty();
    let mut deep_samples = Vec::with_capacity(iterations);
    let mut deep_server_us = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let t0 = Instant::now();
        let outcome = client
            .infer_tier_b(&deep_req)
            .await
            .map_err(|e| format!("infer_tier_b: {e}"))?;
        deep_samples.push(elapsed_ns(t0));
        if let OnnxCallOutcome::Verdict(verdict) = outcome {
            deep_server_us.push(u64::from(verdict.inference_us));
        }
    }
    entries.push(BenchmarkEntry {
        id: String::from("onnx_sidecar/tier_b_uds_roundtrip"),
        category: String::from("onnx_sidecar"),
        status: String::from("ok"),
        stats: compute_stats(&deep_samples),
        metadata: json!({
            "server_inference_us_p50": compute_stats(&deep_server_us).map(|s| s.p50_ns),
        }),
    });

    Ok(entries)
}

fn resolve_git_commit() -> String {
    std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map_or_else(|| String::from("unknown"), |s| s.trim().to_owned())
}

async fn run_all(cfg: BenchConfig) -> Result<RealForkBenchReport, String> {
    let manifest_dir = resolve_repo_root().join("contracts");
    let registry = ContractRegistry::load_from_dir(&manifest_dir)
        .map_err(|e| format!("ContractRegistry::load_from_dir: {e}"))?;

    let mut benchmarks = Vec::new();

    // 1. Live Reth node + txpool + evm2 speculative mempool replay + Sentinel
    if let Some(ref reth_url) = cfg.reth_url {
        write_stderr_line(&format!(
            "==> Running live Reth mempool & evm2 replay benchmarks against {reth_url}..."
        ));
        match Box::pin(bench_live_reth_mempool(
            reth_url,
            cfg.iterations,
            &cfg.fork_cache_dir,
        ))
        .await
        {
            Ok(mut res) => benchmarks.append(&mut res),
            Err(err) => {
                write_stderr_line(&format!("WARN: live Reth benchmark failed: {err}"));
                benchmarks.push(BenchmarkEntry {
                    id: String::from("reth/live_suite"),
                    category: String::from("reth_live"),
                    status: format!("error: {err}"),
                    stats: None,
                    metadata: json!({ "reth_url": reth_url }),
                });
            }
        }
    }

    // 2. Real Mainnet / Base / Optimism / Arbitrum fork & eRPC pipelines
    let erpc_base = cfg
        .erpc_url
        .as_deref()
        .map(|u| u.trim_end_matches('/').to_owned());
    // 1.5. Direct eRPC /main (quorum 2-of-3) vs /sim (2,000 rps local sim project) comparison
    if let Some(ref base) = erpc_base {
        let compare_urls = [
            (
                "erpc/main_quorum_eth_block_number",
                format!("{base}/main/evm/1"),
            ),
            (
                "erpc/sim_2000rps_eth_block_number",
                format!("{base}/sim/evm/1"),
            ),
            (
                "erpc/sim_local_reth_1337_block_number",
                format!("{base}/sim/evm/1337"),
            ),
        ];
        for (bench_id, url) in compare_urls {
            if let Ok(rpc) = build_raw_rpc_client(&url) {
                let mut samples = Vec::with_capacity(cfg.iterations);
                let mut ok = true;
                for _ in 0..cfg.iterations {
                    let t0 = Instant::now();
                    let res: Result<String, _> = rpc.request("eth_blockNumber", ()).await;
                    if res.is_ok() {
                        samples.push(elapsed_ns(t0));
                    } else {
                        ok = false;
                        break;
                    }
                }
                benchmarks.push(BenchmarkEntry {
                    id: String::from(bench_id),
                    category: String::from("erpc_routing"),
                    status: String::from(if ok && !samples.is_empty() {
                        "ok"
                    } else {
                        "unavailable"
                    }),
                    stats: compute_stats(&samples),
                    metadata: json!({ "endpoint": url }),
                });
            }
        }
    }

    let chain_targets = [
        (
            Chain::EthereumMainnet,
            "mainnet",
            cfg.eth_fork_url
                .clone()
                .or_else(|| erpc_base.as_ref().map(|b| format!("{b}/sim/evm/1"))),
            erpc_base.as_ref().map(|b| format!("{b}/sim/evm/1")),
            [1_u64, 10, 50],
            cfg.eth_fork_url.is_some(),
        ),
        (
            Chain::Base,
            "base",
            cfg.base_fork_url
                .clone()
                .or_else(|| erpc_base.as_ref().map(|b| format!("{b}/sim/evm/8453"))),
            erpc_base.as_ref().map(|b| format!("{b}/sim/evm/8453")),
            [1_u64, 10, 50],
            cfg.base_fork_url.is_some(),
        ),
        (
            Chain::Optimism,
            "optimism",
            cfg.op_url
                .clone()
                .or_else(|| erpc_base.as_ref().map(|b| format!("{b}/sim/evm/10"))),
            None,
            [1_u64, 5, 20],
            false,
        ),
        (
            Chain::ArbitrumOne,
            "arbitrum",
            cfg.arb_url
                .clone()
                .or_else(|| erpc_base.as_ref().map(|b| format!("{b}/sim/evm/42161"))),
            None,
            [1_u64, 10, 50],
            false,
        ),
    ];

    for (chain, slug, maybe_url, hydration_url, sizes, is_writable_fork) in chain_targets {
        let Some(rpc_url) = maybe_url else {
            continue;
        };
        let (weth, usdc) = chain_pair(chain);
        let spec = ChainBenchSpec {
            chain,
            slug,
            rpc_url,
            hydration_url,
            weth,
            usdc,
            trade_sizes_weth_tenths: sizes,
            is_writable_fork,
        };
        write_stderr_line(&format!(
            "==> Running real-data {slug} fork/RPC hydration + routing + evm2 sim..."
        ));
        match Box::pin(bench_live_chain_pipeline(
            &spec,
            &registry,
            cfg.iterations,
            cfg.hydration_iterations,
            &cfg.fork_cache_dir,
        ))
        .await
        {
            Ok(mut res) => benchmarks.append(&mut res),
            Err(err) => {
                write_stderr_line(&format!("WARN: {slug} pipeline error: {err}"));
                benchmarks.push(BenchmarkEntry {
                    id: format!("chain/{slug}/pipeline"),
                    category: String::from("fork_hydration"),
                    status: format!("error: {err}"),
                    stats: None,
                    metadata: json!({ "chain": slug }),
                });
            }
        }
    }

    // 3. Large real multi-chain HCL portfolios + incomplete recovery + Unicode spans
    write_stderr_line("==> Running real multi-chain HCL compile & intel benchmarks...");
    let mut hcl_res = bench_real_hcl_portfolios(&registry, cfg.iterations)?;
    benchmarks.append(&mut hcl_res);

    // 3.5. Exact-math 17-point quote batches (Curve NG / Balancer / CLMM)
    write_stderr_line("==> Running exact-math 17-point quote batch benchmarks...");
    let mut math_res = bench_exact_math_quote_batches(cfg.iterations)?;
    benchmarks.append(&mut math_res);

    // 3.75. Optional pinned ForkSource::Remote cold vs warm cache benchmark (3,000 CU/s local eRPC /sim)
    if cfg.run_pinned_fork_cache_bench
        && let Some(upstream) = erpc_base
            .as_ref()
            .map(|b| format!("{b}/sim/evm/1"))
            .or_else(|| cfg.eth_fork_url.clone())
    {
        write_stderr_line(&format!(
            "==> Running pinned ForkSource::Remote cold vs warm cache benchmark against {upstream}..."
        ));
        match Box::pin(bench_pinned_fork_cold_vs_warm(
            &upstream,
            &cfg.fork_cache_dir,
        ))
        .await
        {
            Ok(mut res) => benchmarks.append(&mut res),
            Err(err) => {
                write_stderr_line(&format!("WARN: pinned fork cache bench failed: {err}"));
                benchmarks.push(BenchmarkEntry {
                    id: String::from("fork/pinned_remote_mainnet_3000cu"),
                    category: String::from("pinned_fork_cache"),
                    status: format!("error: {err}"),
                    stats: None,
                    metadata: json!({ "cache_dir": cfg.fork_cache_dir.display().to_string() }),
                });
            }
        }
    }

    // 4. Real out-of-process hpm-onnx-sidecar UDS HPMX benchmarks
    if let Some(ref sock) = cfg.onnx_socket {
        write_stderr_line(&format!(
            "==> Running real hpm-onnx-sidecar UDS benchmarks on {}...",
            sock.display()
        ));
        match Box::pin(bench_onnx_sidecar(sock, &cfg.onnx_manifest, cfg.iterations)).await {
            Ok(mut res) => benchmarks.append(&mut res),
            Err(err) => {
                write_stderr_line(&format!("WARN: onnx-sidecar benchmark error: {err}"));
                benchmarks.push(BenchmarkEntry {
                    id: String::from("onnx_sidecar/uds_suite"),
                    category: String::from("onnx_sidecar"),
                    status: format!("error: {err}"),
                    stats: None,
                    metadata: json!({ "socket": sock.display().to_string() }),
                });
            }
        }
    }

    Ok(RealForkBenchReport {
        schema_version: "1.0.0",
        git_commit: resolve_git_commit(),
        iterations: cfg.iterations,
        hydration_iterations: cfg.hydration_iterations,
        process_telemetry: read_process_telemetry(),
        benchmarks,
    })
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(err) => {
            write_stderr_line(&format!("ERROR: {err}"));
            return ExitCode::from(2);
        }
    };
    let output_path = cfg.output_path.clone();
    match run_all(cfg).await {
        Ok(report) => {
            for entry in &report.benchmarks {
                if let Some(ref st) = entry.stats {
                    write_stdout_line(&format!(
                        "{:<56} p50={:<12} p95={:<12} p99={:<12} mean={}",
                        entry.id,
                        format_ns(st.p50_ns),
                        format_ns(st.p95_ns),
                        format_ns(st.p99_ns),
                        format_ns(st.mean_ns),
                    ));
                } else {
                    write_stdout_line(&format!("{:<56} status={}", entry.id, entry.status));
                }
            }
            if let Some(path) = output_path {
                match serde_json::to_string_pretty(&report) {
                    Ok(json_text) => {
                        if let Err(err) = std::fs::write(&path, format!("{json_text}\n")) {
                            write_stderr_line(&format!(
                                "ERROR: failed writing {}: {err}",
                                path.display()
                            ));
                            return ExitCode::from(1);
                        }
                    }
                    Err(err) => {
                        write_stderr_line(&format!("ERROR: serialize JSON: {err}"));
                        return ExitCode::from(1);
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            write_stderr_line(&format!("ERROR: {err}"));
            ExitCode::from(1)
        }
    }
}
