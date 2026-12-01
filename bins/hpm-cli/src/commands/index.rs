//! `hpm index` — Strictly RPC-only multi-protocol factory pool discovery, fail-closed hydration,
//! incremental `DeltaSyncEngine` sync, and local `IndexerStore` status (`SPEC-09 §3.2 #3`).

use std::path::Path;
use std::time::Instant;

use alloy_eips::BlockNumberOrTag;
use clap::Args;
use hpm_indexer::{
    BytecodeCheckPolicy, DEFAULT_ACTIVE_TICK_WINDOW_WORDS, DEFAULT_MAX_POOLS_PER_FACTORY,
    DeltaSyncConfig, DeltaSyncEngine, HydrationConfig, HydrationRequest, HydrationStrictness,
    IndexerError, IndexerStore, PoolDiscoveryConfig, TickHydrationMode, discover_chain_pools,
    hydrate_pool_snapshot_with,
};
use serde::Serialize;

use crate::error::CliError;
use crate::output::{
    JsonMode, OutputFormat, TerminalStyle, effective_output_format, glyphs, write_stdout_json,
    write_stdout_line,
};
use crate::rpc_bridge::connect_chain_rpc;
use crate::workspace::{WorkspaceRegistries, chain_slug, parse_chain_arg};

/// Arguments for `hpm index`.
#[expect(
    clippy::struct_excessive_bools,
    reason = "clap boolean CLI flags (--status, --json, --full-rehydrate)"
)]
#[derive(Args, Debug)]
pub struct IndexArgs {
    /// Target chain (`base`, `mainnet`, `optimism`, or `arbitrum`).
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
    /// Force full factory pool discovery and fail-closed rehydration instead of incremental delta sync.
    #[arg(long)]
    pub full_rehydrate: bool,
    /// Maximum number of child pools enumerated per verified factory contract.
    #[arg(long, default_value_t = DEFAULT_MAX_POOLS_PER_FACTORY)]
    pub max_pools_per_factory: usize,
    /// Optional explicit starting block height for factory pool-creation log scans.
    #[arg(long)]
    pub from_block: Option<u64>,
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
    factories_scanned: usize,
    blocks_synced: usize,
    factory_creations_observed: usize,
    reorg_unwound_blocks: usize,
    elapsed_ms: u64,
    data_dir: String,
}

/// Executes `hpm index`.
///
/// When an active local snapshot already exists for `--chain` (and neither `--full-rehydrate` nor
/// `--from-block` was supplied), advances it incrementally via [`DeltaSyncEngine`] with L1/L2
/// parent-hash reorg recovery. Otherwise performs full strictly RPC-only factory-driven pool
/// discovery across `contracts/manifest.toml` followed by 9-family
/// [`HydrationStrictness::FailClosed`] hydration with [`TickHydrationMode::HydrateActiveWindow`].
///
/// # Errors
///
/// Returns [`CliError::RpcOrIndex`] on disallowed endpoint, RPC failure, or `IndexerStore` I/O
/// failure.
#[expect(
    clippy::too_many_lines,
    reason = "handles local status, incremental delta sync with deep-reorg fallback, and full factory discovery + fail-closed hydration"
)]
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
            factories_scanned: 0,
            blocks_synced: 0,
            factory_creations_observed: 0,
            reorg_unwound_blocks: 0,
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

    // Prefer incremental DeltaSyncEngine whenever an active snapshot exists and no full rehydrate
    // or explicit log-scan start block was requested; fall back to full discovery on deep reorg.
    if !args.full_rehydrate && args.from_block.is_none() && store.active_snapshot(chain).is_some() {
        let engine = DeltaSyncEngine::new(erpc.as_ref(), &store, DeltaSyncConfig::default())
            .with_registry_factories(regs.contracts.as_ref(), chain);
        match engine.sync_to_block(chain, header.block_number).await {
            Ok(sync_rep) => {
                let hydrated_pools = usize::try_from(sync_rep.snapshot.csr.num_pools).unwrap_or(0);
                let tokens_indexed = sync_rep.snapshot.tokens.len();
                let reorg_unwound_blocks = sync_rep
                    .reorg_recovery
                    .as_ref()
                    .map_or(0, |r| r.unwound_blocks);
                let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                let report = IndexReport {
                    schema_version: hpm_domain::SCHEMA_VERSION,
                    mode: "delta_sync",
                    chain: chain_slug(chain),
                    endpoint: String::from(managed.redacted_endpoint()),
                    block_number: Some(sync_rep.snapshot.header.block_number),
                    block_hash: Some(format!(
                        "{:#x}",
                        sync_rep.snapshot.header.block_hash.to_b256()
                    )),
                    timestamp_unix_secs: Some(sync_rep.snapshot.header.timestamp),
                    base_fee_per_gas_wei: Some(format!("{}", header.base_fee_per_gas)),
                    hydrated_pools,
                    rejected_pools: 0,
                    tokens_indexed,
                    factories_scanned: 0,
                    blocks_synced: sync_rep.blocks_applied,
                    factory_creations_observed: sync_rep.factory_pool_creations.len(),
                    reorg_unwound_blocks,
                    elapsed_ms,
                    data_dir: format!("{}", indexer_dir.display()),
                };
                return emit_report(&report, fmt, style);
            }
            Err(IndexerError::DeepReorgBeyondJournal { .. }) => {
                // Deep reorg beyond retained journal window: rebuild cleanly from pinned head.
            }
            Err(err) => return Err(err.into()),
        }
    }

    let disc_cfg = PoolDiscoveryConfig {
        chain,
        from_block: args.from_block,
        max_pools_per_factory: args.max_pools_per_factory.max(1),
        clmm_tick_window_words: DEFAULT_ACTIVE_TICK_WINDOW_WORDS,
        full_rescan: args.full_rehydrate,
        ..PoolDiscoveryConfig::new(chain)
    };
    let discovery = discover_chain_pools(
        erpc.as_ref(),
        &header,
        regs.contracts.as_ref(),
        Some(&store),
        &disc_cfg,
    )
    .await?;

    let mut cfg = HydrationConfig::new(chain);
    cfg.bytecode_policy = BytecodeCheckPolicy::VerifyNonEmptyAndPinned;
    cfg.tick_mode = TickHydrationMode::HydrateActiveWindow;

    let request = HydrationRequest {
        config: cfg,
        strictness: HydrationStrictness::FailClosed,
        tokens: &discovery.tokens,
        pools: &discovery.pools,
        fee_caps: &discovery.fee_caps,
        registry: Some(regs.contracts.as_ref()),
    };
    let hydration = hydrate_pool_snapshot_with(erpc.as_ref(), &header, &request).await?;
    let hydrated_pools = usize::try_from(hydration.snapshot.csr.num_pools).unwrap_or(0);
    let tokens_indexed = hydration.snapshot.tokens.len();
    let rejected_pools = hydration.rejected_pools.len();
    store.register_refresh_metadata_from_seeds(chain, &discovery.pools)?;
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
        factories_scanned: discovery.factories_scanned,
        blocks_synced: 0,
        factory_creations_observed: discovery.newly_discovered_pools,
        reorg_unwound_blocks: 0,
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
        "  pools      : {} hydrated · {} rejected · {} tokens · {} factories · {} blocks synced · {} ms · store={}",
        report.hydrated_pools,
        report.rejected_pools,
        report.tokens_indexed,
        report.factories_scanned,
        report.blocks_synced,
        report.elapsed_ms,
        report.data_dir,
    ))
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use hpm_domain::Chain;

    use super::IndexArgs;
    use crate::workspace::parse_chain_arg;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        args: IndexArgs,
    }

    #[test]
    fn index_args_preserve_legacy_flags_and_parse_new_discovery_flags() {
        let legacy = TestCli::try_parse_from([
            "index",
            "--chain",
            "mainnet",
            "--rpc-url",
            "http://127.0.0.1:8545",
            "--status",
            "--json",
        ])
        .unwrap();
        assert_eq!(legacy.args.chain, "mainnet");
        assert_eq!(
            legacy.args.rpc_url.as_deref(),
            Some("http://127.0.0.1:8545")
        );
        assert!(legacy.args.status);
        assert!(legacy.args.json);
        assert!(!legacy.args.full_rehydrate);
        assert_eq!(
            legacy.args.max_pools_per_factory,
            hpm_indexer::DEFAULT_MAX_POOLS_PER_FACTORY
        );
        assert_eq!(legacy.args.from_block, None);

        let full = TestCli::try_parse_from([
            "index",
            "--chain",
            "arbitrum",
            "--full-rehydrate",
            "--max-pools-per-factory",
            "16",
            "--from-block",
            "250000000",
        ])
        .unwrap();
        assert_eq!(
            parse_chain_arg(&full.args.chain).unwrap(),
            Chain::ArbitrumOne
        );
        assert!(full.args.full_rehydrate);
        assert_eq!(full.args.max_pools_per_factory, 16);
        assert_eq!(full.args.from_block, Some(250_000_000));

        for (slug, expected) in [
            ("base", Chain::Base),
            ("mainnet", Chain::EthereumMainnet),
            ("optimism", Chain::Optimism),
            ("arbitrum", Chain::ArbitrumOne),
        ] {
            assert_eq!(parse_chain_arg(slug).unwrap(), expected);
        }
    }
}
