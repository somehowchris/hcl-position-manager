//! `hpm index` — Strictly RPC-only pool state hydration & snapshot status (`SPEC-09 §3.2 #3`).

use std::path::Path;
use std::time::Instant;

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::address;
use clap::Args;
use hpm_domain::{Chain, ContractId};
use hpm_indexer::{
    BytecodeCheckPolicy, HubTokenClass, HydrationConfig, IndexerStore, PoolSeed, TickHydrationMode,
    TokenSeed, hydrate_pool_snapshot,
};
use hpm_pool_state::{CustodyKind, TokenFlags};
use serde::Serialize;

use crate::error::CliError;
use crate::output::{
    JsonMode, OutputFormat, TerminalStyle, effective_output_format, glyphs, write_stdout_json,
    write_stdout_line,
};
use crate::rpc_bridge::connect_chain_rpc;
use crate::workspace::{
    BASE_USDC, BASE_WETH, MAINNET_USDC, MAINNET_WETH, WorkspaceRegistries, chain_slug,
    parse_chain_arg,
};

/// Arguments for `hpm index`.
#[derive(Args, Debug)]
pub struct IndexArgs {
    /// Target chain (`mainnet` or `base`).
    #[arg(long, default_value = "base")]
    pub chain: String,
    /// Optional explicit RPC URL (strictly RPC-only; third-party data APIs are rejected).
    #[arg(long)]
    pub rpc_url: Option<String>,
    /// Inspect local `IndexerStore` snapshot status without issuing network RPC calls.
    #[arg(long)]
    pub status: bool,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct IndexReport {
    schema_version: &'static str,
    mode: &'static str,
    chain: &'static str,
    endpoint: String,
    block_number: Option<u64>,
    block_hash: Option<String>,
    timestamp_unix_secs: Option<u64>,
    base_fee_per_gas_wei: Option<String>,
    hydrated_pools: usize,
    rejected_pools: usize,
    tokens_indexed: usize,
    elapsed_ms: u64,
    data_dir: String,
}

/// Executes `hpm index`.
///
/// # Errors
///
/// Returns [`CliError::RpcOrIndex`] on disallowed endpoint, RPC failure, or `IndexerStore` I/O
/// failure.
pub async fn run(
    args: &IndexArgs,
    workspace_root: Option<&Path>,
    data_dir: &Path,
    erpc_base_url: &str,
    global_format: OutputFormat,
    style: TerminalStyle,
) -> Result<(), CliError> {
    let chain = parse_chain_arg(&args.chain)?;
    let regs = WorkspaceRegistries::load(workspace_root)?;
    let indexer_dir = data_dir.join("indexer");
    let store = IndexerStore::open(&indexer_dir)?;
    let json_mode = if args.json {
        JsonMode::ForceJson
    } else {
        JsonMode::UseGlobal
    };
    let fmt = effective_output_format(global_format, json_mode);

    if args.status {
        let active = store.active_snapshot(chain);
        let (block_number, block_hash, timestamp_unix_secs, hydrated_pools, tokens_indexed) =
            active.map_or((None, None, None, 0, 0), |snap| {
                (
                    Some(snap.header.block_number),
                    Some(format!("{:#x}", snap.header.block_hash.to_b256())),
                    Some(snap.header.timestamp),
                    usize::try_from(snap.csr.num_pools).unwrap_or(0),
                    snap.tokens.len(),
                )
            });
        let report = IndexReport {
            schema_version: hpm_domain::SCHEMA_VERSION,
            mode: "status",
            chain: chain_slug(chain),
            endpoint: String::from("local-redb"),
            block_number,
            block_hash,
            timestamp_unix_secs,
            base_fee_per_gas_wei: None,
            hydrated_pools,
            rejected_pools: 0,
            tokens_indexed,
            elapsed_ms: 0,
            data_dir: format!("{}", indexer_dir.display()),
        };
        return emit_report(&report, fmt, style);
    }

    let started = Instant::now();
    let managed = connect_chain_rpc(chain, args.rpc_url.as_deref(), erpc_base_url).await?;
    let erpc = managed.client();
    let header = erpc
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await?;

    let (tokens, pools) = build_default_chain_seeds(chain, regs.contracts.as_ref());
    let mut cfg = HydrationConfig::new(chain);
    cfg.bytecode_policy = BytecodeCheckPolicy::VerifyNonEmptyAndPinned;
    cfg.tick_mode = TickHydrationMode::HeaderOnly;

    let hydration = hydrate_pool_snapshot(
        erpc.as_ref(),
        &header,
        &cfg,
        &tokens,
        &pools,
        Some(regs.contracts.as_ref()),
    )
    .await?;
    let hydrated_pools = usize::try_from(hydration.snapshot.csr.num_pools).unwrap_or(0);
    let tokens_indexed = hydration.snapshot.tokens.len();
    let rejected_pools = hydration.rejected_pools.len();
    let owned_snapshot = std::sync::Arc::try_unwrap(hydration.snapshot).map_err(|_| {
        CliError::rpc_or_index("unexpected shared PoolSnapshot reference during index publish")
    })?;
    let _published = store.publish_snapshot(chain, owned_snapshot)?;

    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let report = IndexReport {
        schema_version: hpm_domain::SCHEMA_VERSION,
        mode: "hydrate",
        chain: chain_slug(chain),
        endpoint: String::from(managed.redacted_endpoint()),
        block_number: Some(header.block_number),
        block_hash: Some(format!("{:#x}", header.block_hash)),
        timestamp_unix_secs: Some(header.timestamp),
        base_fee_per_gas_wei: Some(format!("{}", header.base_fee_per_gas)),
        hydrated_pools,
        rejected_pools,
        tokens_indexed,
        elapsed_ms,
        data_dir: format!("{}", indexer_dir.display()),
    };
    emit_report(&report, fmt, style)
}

fn emit_report(
    report: &IndexReport,
    fmt: OutputFormat,
    style: TerminalStyle,
) -> Result<(), CliError> {
    if matches!(fmt, OutputFormat::Json | OutputFormat::Ndjson) {
        return write_stdout_json(report, fmt);
    }
    write_stdout_line(&format!(
        "{} Pool Index ({}) — chain={} · endpoint={}",
        style.signal(glyphs::PASS),
        report.mode,
        report.chain,
        report.endpoint,
    ))?;
    if let Some(blk) = report.block_number {
        write_stdout_line(&format!(
            "  head block : #{blk} ({}) · ts={}",
            report.block_hash.as_deref().unwrap_or("—"),
            report.timestamp_unix_secs.unwrap_or(0),
        ))?;
    } else {
        write_stdout_line("  head block : (no active snapshot cached yet — run without --status)")?;
    }
    write_stdout_line(&format!(
        "  pools      : {} hydrated · {} rejected · {} tokens · {} ms · store={}",
        report.hydrated_pools,
        report.rejected_pools,
        report.tokens_indexed,
        report.elapsed_ms,
        report.data_dir,
    ))
}

fn build_default_chain_seeds(
    chain: Chain,
    registry: &hpm_registry::ContractRegistry,
) -> (Vec<TokenSeed>, Vec<PoolSeed>) {
    match chain {
        Chain::Base => {
            let tokens = vec![
                TokenSeed {
                    address: BASE_WETH,
                    decimals: 18,
                    flags: TokenFlags::new(0),
                    custody_kind: CustodyKind::FungibleErc20,
                    base_price_hint_e18: 3_000_000_000_000_000_000_000,
                    hub_class: HubTokenClass::Hub,
                },
                TokenSeed {
                    address: BASE_USDC,
                    decimals: 6,
                    flags: TokenFlags::new(0),
                    custody_kind: CustodyKind::FungibleErc20,
                    base_price_hint_e18: 1_000_000_000_000_000_000,
                    hub_class: HubTokenClass::Hub,
                },
            ];
            let mut pools = Vec::new();
            if let Ok(cid) = ContractId::new("aerodrome_cl_pool_sample_base")
                && let Some(vc) = registry.get_by_id(&cid)
            {
                pools.push(PoolSeed::AeroCl {
                    address: vc.address,
                    token0: BASE_WETH,
                    token1: BASE_USDC,
                    fee_ppm: 500,
                    tick_spacing: 100,
                    tick_window_words: 0,
                    expected_codehash: Some(vc.codehash),
                });
            }
            (tokens, pools)
        }
        Chain::EthereumMainnet | Chain::Optimism | Chain::ArbitrumOne => {
            let tokens = vec![
                TokenSeed {
                    address: MAINNET_WETH,
                    decimals: 18,
                    flags: TokenFlags::new(0),
                    custody_kind: CustodyKind::FungibleErc20,
                    base_price_hint_e18: 3_000_000_000_000_000_000_000,
                    hub_class: HubTokenClass::Hub,
                },
                TokenSeed {
                    address: MAINNET_USDC,
                    decimals: 6,
                    flags: TokenFlags::new(0),
                    custody_kind: CustodyKind::FungibleErc20,
                    base_price_hint_e18: 1_000_000_000_000_000_000,
                    hub_class: HubTokenClass::Hub,
                },
                TokenSeed {
                    address: address!("0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0"),
                    decimals: 18,
                    flags: TokenFlags::new(0),
                    custody_kind: CustodyKind::FungibleErc20,
                    base_price_hint_e18: 3_500_000_000_000_000_000_000,
                    hub_class: HubTokenClass::Hub,
                },
            ];
            (tokens, Vec::new())
        }
    }
}
