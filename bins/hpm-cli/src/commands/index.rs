//! `hpm index` — Strictly RPC-only multi-protocol factory pool discovery, fail-closed hydration,
//! incremental `DeltaSyncEngine` sync, and local `IndexerStore` status (`SPEC-09 §3.2 #3`).

use std::path::Path;
use std::time::Instant;

use alloy_eips::BlockNumberOrTag;
use clap::Args;
use hpm_indexer::{
    BytecodeCheckPolicy, DEFAULT_ACTIVE_TICK_WINDOW_WORDS, DEFAULT_MAX_POOLS_PER_FACTORY,
    DeltaSyncConfig, DeltaSyncEngine, HydrationConfig, HydrationRequest, HydrationStrictness,
    IndexerError, IndexerStore, NonLogRefreshMode, PoolDiscoveryConfig, TickHydrationMode,
    discover_chain_pools, hydrate_pool_snapshot_with_store,
};
use serde::Serialize;

use crate::error::CliError;
use crate::output::{
    JsonMode, OutputFormat, TerminalStyle, effective_output_format, glyphs, write_stdout_json,
    write_stdout_line,
};
use crate::rpc_bridge::{connect_chain_rpc, validate_rpc_url_not_banned};
use crate::workspace::{WorkspaceRegistries, chain_slug, parse_chain_arg};

/// Arguments for `hpm index`.
#[expect(
    clippy::struct_excessive_bools,
    reason = "clap boolean CLI flags (--status, --json, --full-rehydrate)"
)]
#[derive(Args, Debug)]
pub struct IndexArgs {
    /// Target chain (`mainnet`, `base`, `optimism`, or `arbitrum`).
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
/// [`HydrationStrictness::FailClosed`] hydration with [`TickHydrationMode::HeaderOnly`].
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
    let indexer_dir = data_dir.join("indexer");
    let json_mode = if args.json {
        JsonMode::ForceJson
    } else {
        JsonMode::UseGlobal
    };
    let fmt = effective_output_format(global_format, json_mode);

    if args.status {
        let active = IndexerStore::status_snapshot(&indexer_dir, chain)?;
        let report = build_status_report(active.as_deref(), chain, &indexer_dir);
        return emit_report(&report, fmt, style);
    }

    // Fail fast on INV-CLI-04 banned vendors, malformed URLs, and disallowed `--erpc-url`
    // endpoints BEFORE loading workspace registries or opening/resetting the on-disk redb store.
    if let Some(raw_url) = args.rpc_url.as_deref() {
        let _ = validate_rpc_url_not_banned(raw_url)?;
    } else {
        let _ = validate_rpc_url_not_banned(erpc_base_url)?;
        let _ = hpm_rpc::ErpcConfig::from_base_url(erpc_base_url, &[chain])?;
    }

    let regs = WorkspaceRegistries::load(workspace_root)?;
    let store = if args.full_rehydrate {
        IndexerStore::open_resetting_chain(&indexer_dir, chain)?
    } else {
        IndexerStore::open(&indexer_dir)?
    };

    let started = Instant::now();
    let managed = connect_chain_rpc(chain, args.rpc_url.as_deref(), erpc_base_url).await?;
    let erpc = managed.client();
    let header = erpc
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await?;

    // Prefer incremental DeltaSyncEngine whenever an active snapshot exists and no full rehydrate
    // or explicit log-scan start block was requested; fall back to full discovery on deep reorg.
    let mut needs_chain_reset = args.full_rehydrate
        || (store.active_snapshot(chain).is_none()
            && store
                .journal()
                .latest_block(chain)
                .map_err(IndexerError::PoolState)?
                .is_some());
    if !args.full_rehydrate && args.from_block.is_none() && store.active_snapshot(chain).is_some() {
        // Only the final snapshot is read, so pinned pool state is refreshed once per published block.
        // 64 blocks keep a worker tick (about 31 Base blocks) in one refresh even after a missed tick.
        let engine = DeltaSyncEngine::new(erpc.as_ref(), &store, DeltaSyncConfig::default())
            .with_registry_factories(regs.contracts.as_ref(), chain)
            .with_non_log_refresh_mode(NonLogRefreshMode::PublishedBlockOnly)
            .with_snapshot_checkpoint_cadence_blocks(64);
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
                // Deep reorg beyond retained journal window: atomically reset journal & stale
                // discovery state for `chain` before fresh discovery & rehydration.
                needs_chain_reset = true;
            }
            Err(err) => return Err(err.into()),
        }
    }

    if needs_chain_reset {
        store.reset_chain_state_for_rehydrate(chain)?;
    }

    let disc_cfg = PoolDiscoveryConfig {
        chain,
        from_block: args.from_block,
        max_pools_per_factory: args.max_pools_per_factory.max(1),
        clmm_tick_window_words: DEFAULT_ACTIVE_TICK_WINDOW_WORDS,
        full_rescan: needs_chain_reset,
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
    cfg.tick_mode = TickHydrationMode::HeaderOnly;

    let request = HydrationRequest {
        config: cfg,
        strictness: HydrationStrictness::FailClosed,
        tokens: &discovery.tokens,
        pools: &discovery.pools,
        fee_caps: &discovery.fee_caps,
        registry: Some(regs.contracts.as_ref()),
    };
    let hydration = hydrate_pool_snapshot_with_store(
        erpc.as_ref(),
        &header,
        &request,
        Some(&store),
        Some(&discovery.venue_meta),
    )
    .await?;
    let hydrated_pools = usize::try_from(hydration.snapshot.csr.num_pools).unwrap_or(0);
    let tokens_indexed = hydration.snapshot.tokens.len();
    let rejected_pools = hydration.rejected_pools.len();
    store.register_refresh_metadata_from_seeds(chain, &discovery.pools)?;
    if !needs_chain_reset
        && store
            .journal()
            .latest_block(chain)
            .map_err(IndexerError::PoolState)?
            .is_some()
    {
        // Explicit `--from-block` hydration jumps directly to `header`: clear the prior journal
        // tip so reopening or subsequent incremental delta sync starts cleanly from `header`.
        store
            .journal()
            .reset_chain(chain)
            .map_err(IndexerError::PoolState)?;
    }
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

fn build_status_report(
    active: Option<&hpm_pool_state::PoolSnapshot>,
    chain: hpm_domain::Chain,
    indexer_dir: &Path,
) -> IndexReport {
    let (block_number, block_hash, timestamp_unix_secs, hydrated_pools, tokens_indexed) = active
        .map_or((None, None, None, 0, 0), |snap| {
            (
                Some(snap.header.block_number),
                Some(format!("{:#x}", snap.header.block_hash.to_b256())),
                Some(snap.header.timestamp),
                usize::try_from(snap.csr.num_pools).unwrap_or(0),
                snap.tokens.len(),
            )
        });
    IndexReport {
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
    }
}

fn format_report_human_lines(report: &IndexReport, style: TerminalStyle) -> [String; 3] {
    let line1 = format!(
        "{} Pool Index ({}) — chain={} · endpoint={}",
        style.signal(glyphs::PASS),
        report.mode,
        report.chain,
        report.endpoint,
    );
    let line2 = report.block_number.map_or_else(
        || String::from("  head block : (no active snapshot cached yet — run without --status)"),
        |blk| {
            format!(
                "  head block : #{blk} ({}) · ts={}",
                report.block_hash.as_deref().unwrap_or("—"),
                report.timestamp_unix_secs.unwrap_or(0),
            )
        },
    );
    let line3 = format!(
        "  pools      : {} hydrated · {} rejected · {} tokens · {} factories · {} blocks synced · {} ms · store={}",
        report.hydrated_pools,
        report.rejected_pools,
        report.tokens_indexed,
        report.factories_scanned,
        report.blocks_synced,
        report.elapsed_ms,
        report.data_dir,
    );
    [line1, line2, line3]
}

fn emit_report(
    report: &IndexReport,
    fmt: OutputFormat,
    style: TerminalStyle,
) -> Result<(), CliError> {
    if matches!(fmt, OutputFormat::Json | OutputFormat::Ndjson) {
        return write_stdout_json(report, fmt);
    }
    for line in format_report_human_lines(report, style) {
        write_stdout_line(&line)?;
    }
    Ok(())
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

    fn encode_all_failed_aggregate3_return(calldata_hex: &str) -> String {
        let raw = hex::decode(calldata_hex.trim_start_matches("0x")).unwrap_or_default();
        let n = raw
            .get(60..68)
            .and_then(|s| <[u8; 8]>::try_from(s).ok())
            .and_then(|b| usize::try_from(u64::from_be_bytes(b)).ok())
            .unwrap_or(0);
        let mut out = Vec::with_capacity(64usize.saturating_add(128usize.saturating_mul(n)));
        let push_u64 = |buf: &mut Vec<u8>, v: u64| {
            let mut w = [0u8; 32];
            w[24..32].copy_from_slice(&v.to_be_bytes());
            buf.extend_from_slice(&w);
        };
        push_u64(&mut out, 32);
        push_u64(&mut out, u64::try_from(n).unwrap());
        for i in 0..n {
            let rel_off = u64::try_from(
                32usize
                    .saturating_mul(n)
                    .saturating_add(96usize.saturating_mul(i)),
            )
            .unwrap();
            push_u64(&mut out, rel_off);
        }
        for _ in 0..n {
            push_u64(&mut out, 0); // success = false
            push_u64(&mut out, 64); // returnData offset
            push_u64(&mut out, 0); // returnData len = 0
        }
        format!("0x{}", hex::encode(out))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "in-process loopback JSON-RPC test server for --full-rehydrate and deep-reorg fallback"
    )]
    async fn spawn_minimal_chain_rpc(
        chain_id: u64,
        head_block: u64,
        head_hash: alloy_primitives::B256,
        parent_hash: alloy_primitives::B256,
    ) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let make_block = |num: u64, h: alloy_primitives::B256, p: alloy_primitives::B256| {
                let ts = 1_795_000_000u64.saturating_add(num.saturating_mul(2));
                serde_json::json!({
                    "number": format!("{num:#x}"),
                    "hash": format!("{h:#x}"),
                    "parentHash": format!("{p:#x}"),
                    "stateRoot": format!("{:#x}", alloy_primitives::B256::repeat_byte(0x22)),
                    "timestamp": format!("{ts:#x}"),
                    "baseFeePerGas": "0x3b9aca00",
                    "nonce": "0x0000000000000000",
                    "sha3Uncles": format!("{:#x}", alloy_primitives::B256::ZERO),
                    "logsBloom": format!("0x{}", "00".repeat(256)),
                    "transactionsRoot": format!("{:#x}", alloy_primitives::B256::ZERO),
                    "receiptsRoot": format!("{:#x}", alloy_primitives::B256::ZERO),
                    "miner": format!("{:#x}", alloy_primitives::Address::ZERO),
                    "mixHash": format!("{:#x}", alloy_primitives::B256::ZERO),
                    "difficulty": "0x0",
                    "extraData": "0x",
                    "gasLimit": "0x1c9c380",
                    "gasUsed": "0x0",
                    "transactions": []
                })
            };
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 8192];
                    let body = loop {
                        let Ok(n) = stream.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        if let Some(chunk) = buf.get(..n) {
                            req.extend_from_slice(chunk);
                        }
                        let txt = String::from_utf8_lossy(&req).into_owned();
                        if let Some((head, b)) = txt.split_once("\r\n\r\n") {
                            let len: usize = head
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .and_then(|v| v.trim().parse().ok())
                                })
                                .unwrap_or(0);
                            if let Some(slice) = b.get(..len) {
                                break slice.to_owned();
                            }
                        }
                    };
                    let parsed: serde_json::Value =
                        serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
                    let handle = |item: &serde_json::Value| -> serde_json::Value {
                        let id = item
                            .get("id")
                            .cloned()
                            .unwrap_or_else(|| serde_json::json!(1));
                        let method = item
                            .get("method")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("");
                        let params = item
                            .get("params")
                            .and_then(serde_json::Value::as_array)
                            .map_or(&[][..], Vec::as_slice);
                        let res = match method {
                            "eth_chainId" => serde_json::json!(format!("{chain_id:#x}")),
                            "eth_getBlockByNumber" => {
                                let tag = params
                                    .first()
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or("latest");
                                if tag == "latest" {
                                    make_block(head_block, head_hash, parent_hash)
                                } else {
                                    let num = u64::from_str_radix(tag.trim_start_matches("0x"), 16)
                                        .unwrap_or(head_block);
                                    if num == head_block {
                                        make_block(head_block, head_hash, parent_hash)
                                    } else {
                                        // Distinct canonical hash per height so stale forked
                                        // journal blocks never match (forces deep reorg).
                                        let h = alloy_primitives::keccak256(num.to_be_bytes());
                                        let p = alloy_primitives::keccak256(
                                            num.saturating_sub(1).to_be_bytes(),
                                        );
                                        make_block(num, h, p)
                                    }
                                }
                            }
                            "eth_getBlockByHash" => make_block(head_block, head_hash, parent_hash),
                            "eth_getLogs" => serde_json::json!([]),
                            "eth_getCode" => serde_json::json!("0x"),
                            "eth_call" => {
                                let data = params
                                    .first()
                                    .and_then(|o| o.get("data").or_else(|| o.get("input")))
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or("0x");
                                serde_json::json!(encode_all_failed_aggregate3_return(data))
                            }
                            _ => serde_json::Value::Null,
                        };
                        serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": res })
                    };
                    let resp_val = parsed.as_array().map_or_else(
                        || handle(&parsed),
                        |arr| serde_json::Value::Array(arr.iter().map(handle).collect()),
                    );
                    let resp_body = serde_json::to_string(&resp_val).unwrap();
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(http.as_bytes()).await;
                });
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    fn seed_stale_chain_state(data_dir: &std::path::Path, chain: Chain, stale_block: u64) {
        use alloy_primitives::{Address, B256};
        use hpm_domain::BlockRef;
        use hpm_indexer::{
            ArchivedPoolSeedPayload, IndexerStore, PersistedDiscoveredPool,
            ReversibleAuxiliaryDelta,
        };
        use hpm_pool_state::{
            AddressBytes, B256Bytes, BlockHeaderRecord, PoolBitmaps, PoolGraphCsr, PoolSnapshot,
            PoolSnapshotHeader, ReversibleBlockDelta,
        };

        let store = IndexerStore::open(&data_dir.join("indexer")).unwrap();
        let stale_hash = B256::repeat_byte(0xAA);
        let stale_parent = B256::repeat_byte(0xA9);
        let blk = BlockRef {
            chain,
            number: stale_block,
            hash: stale_hash,
            parent_hash: stale_parent,
            state_root: B256::repeat_byte(0x01),
            timestamp: 1_795_000_000,
        };
        let csr = PoolGraphCsr::build(0, &[], Vec::new()).unwrap();
        let snap = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(blk),
            Vec::new(),
            csr,
            PoolBitmaps::default(),
        );
        let _ = store.publish_snapshot(chain, snap).unwrap();
        let hdr = BlockHeaderRecord {
            block_number: stale_block,
            block_hash: B256Bytes::from(stale_hash),
            parent_hash: B256Bytes::from(stale_parent),
            state_root: B256Bytes::from(B256::repeat_byte(0x01)),
            timestamp: 1_795_000_000,
            base_fee_per_gas: 1,
        };
        let delta = ReversibleBlockDelta {
            block_number: stale_block,
            block_hash: B256Bytes::from(stale_hash),
            parent_hash: B256Bytes::from(stale_parent),
            uni_v2_deltas: Vec::new(),
            clmm_deltas: Vec::new(),
        };
        let aux = ReversibleAuxiliaryDelta {
            extended_pool_deltas: Vec::new(),
            block_number: stale_block,
            block_hash: B256Bytes::from(stale_hash),
            aero_v2_deltas: Vec::new(),
            erc4626_deltas: Vec::new(),
            clmm_tick_net_deltas: Vec::new(),
            curve_ng_deltas: Vec::new(),
            balancer_deltas: Vec::new(),
            pendle_deltas: Vec::new(),
            structural_swap: None,
        };
        store
            .append_block_delta_atomic(chain, hdr, &delta, &aux)
            .unwrap();
        let stale_factory = Address::repeat_byte(0xF1);
        store
            .set_factory_watermark(chain, stale_factory, stale_block)
            .unwrap();
        store
            .upsert_discovered_pools(
                chain,
                &[PersistedDiscoveredPool {
                    discovered_block: stale_block,
                    factory_address: AddressBytes::from(stale_factory),
                    fee_cap_ppm: 3_000,
                    seed: ArchivedPoolSeedPayload::UniV2 {
                        address: AddressBytes::from(Address::repeat_byte(0x33)),
                        token0: AddressBytes::from(Address::repeat_byte(0x11)),
                        token1: AddressBytes::from(Address::repeat_byte(0x22)),
                        fee_bps: 30,
                        gas_overhead: 90_000,
                        expected_codehash: None,
                    },
                }],
            )
            .unwrap();
    }

    #[tokio::test]
    async fn w7_full_rehydrate_and_deep_reorg_reset_journal_and_stale_discovery() {
        use alloy_primitives::{Address, B256};
        use hpm_indexer::IndexerStore;

        let workspace_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let head_hash = B256::repeat_byte(0x77);
        let head_parent = B256::repeat_byte(0x76);
        let rpc_url = spawn_minimal_chain_rpc(8453, 2_000, head_hash, head_parent).await;

        // Case 1: `--full-rehydrate` resets stale journal (block 1000) + stale discovery seeds,
        // publishes block 2000, and reconciles cleanly across a fresh store reopen!
        let tmp_full = tempfile::TempDir::new().unwrap();
        seed_stale_chain_state(tmp_full.path(), Chain::Base, 1_000);
        let args_full = IndexArgs {
            chain: String::from("base"),
            rpc_url: Some(rpc_url.clone()),
            status: false,
            json: true,
            full_rehydrate: true,
            max_pools_per_factory: 4,
            from_block: Some(2_000),
        };
        super::run(
            &args_full,
            Some(&workspace_root),
            tmp_full.path(),
            "http://127.0.0.1:4000",
            crate::output::OutputFormat::Json,
            crate::output::TerminalStyle::resolve(
                crate::output::ColorMode::Never,
                crate::output::CliTheme::GlacierDark,
            ),
        )
        .await
        .unwrap();

        let reopened_full = IndexerStore::open(&tmp_full.path().join("indexer")).unwrap();
        let snap_full = reopened_full
            .reconcile_snapshot_with_journal(Chain::Base)
            .unwrap()
            .expect("rehydrated Base snapshot must reconcile cleanly after reopen");
        assert_eq!(snap_full.header.block_number, 2_000);
        assert_eq!(snap_full.header.block_hash.to_b256(), head_hash);
        assert_eq!(
            reopened_full
                .load_discovered_pools(Chain::Base)
                .unwrap()
                .len(),
            0,
            "--full-rehydrate must purge stale cached pool seeds"
        );
        assert!(
            reopened_full
                .get_factory_watermark(Chain::Base, Address::repeat_byte(0xF1))
                .unwrap()
                .is_none(),
            "--full-rehydrate must purge stale factory watermarks"
        );

        // Case 2: Incremental run hits `DeepReorgBeyondJournal` (local journal at stale forked
        // block 1000 does not match canonical chain!) -> resets journal + stale discovery seeds,
        // rebuilds cleanly at block 2000, and reconciles cleanly across reopen!
        let tmp_reorg = tempfile::TempDir::new().unwrap();
        seed_stale_chain_state(tmp_reorg.path(), Chain::Base, 1_000);
        let args_reorg = IndexArgs {
            chain: String::from("base"),
            rpc_url: Some(rpc_url),
            status: false,
            json: true,
            full_rehydrate: false,
            max_pools_per_factory: 4,
            from_block: None,
        };
        super::run(
            &args_reorg,
            Some(&workspace_root),
            tmp_reorg.path(),
            "http://127.0.0.1:4000",
            crate::output::OutputFormat::Json,
            crate::output::TerminalStyle::resolve(
                crate::output::ColorMode::Never,
                crate::output::CliTheme::GlacierDark,
            ),
        )
        .await
        .unwrap();

        let reopened_reorg = IndexerStore::open(&tmp_reorg.path().join("indexer")).unwrap();
        let snap_reorg = reopened_reorg
            .reconcile_snapshot_with_journal(Chain::Base)
            .unwrap()
            .expect("deep-reorg fallback snapshot must reconcile cleanly after reopen");
        assert_eq!(snap_reorg.header.block_number, 2_000);
        assert_eq!(snap_reorg.header.block_hash.to_b256(), head_hash);
        assert_eq!(
            reopened_reorg
                .load_discovered_pools(Chain::Base)
                .unwrap()
                .len(),
            0,
            "deep-reorg fallback must purge stale cached pool seeds"
        );
    }

    #[tokio::test]
    async fn status_skips_registry_load_and_preserves_json_and_human_output_parity() {
        use hpm_indexer::IndexerStore;

        let missing_workspace = tempfile::TempDir::new().unwrap();
        let data_tmp = tempfile::TempDir::new().unwrap();
        let style = crate::output::TerminalStyle::resolve(
            crate::output::ColorMode::Never,
            crate::output::CliTheme::GlacierDark,
        );

        // 1. Empty store: `--status` (JSON and human) succeeds even when `--workspace-root`
        // contains no `contracts/` or `protocols/` manifests.
        let status_json_args = IndexArgs {
            chain: String::from("base"),
            rpc_url: None,
            status: true,
            json: true,
            full_rehydrate: false,
            max_pools_per_factory: hpm_indexer::DEFAULT_MAX_POOLS_PER_FACTORY,
            from_block: None,
        };
        let res_json = super::run(
            &status_json_args,
            Some(missing_workspace.path()),
            data_tmp.path(),
            "http://127.0.0.1:4000",
            crate::output::OutputFormat::Human,
            style,
        )
        .await;
        assert!(
            res_json.is_ok(),
            "index --status --json must succeed without loading workspace registries: {res_json:?}"
        );

        let status_human_args = IndexArgs {
            json: false,
            ..status_json_args
        };
        let res_human = super::run(
            &status_human_args,
            Some(missing_workspace.path()),
            data_tmp.path(),
            "http://127.0.0.1:4000",
            crate::output::OutputFormat::Human,
            style,
        )
        .await;
        assert!(
            res_human.is_ok(),
            "index --status human mode must succeed without loading workspace registries: {res_human:?}"
        );

        let indexer_dir = data_tmp.path().join("indexer");
        let empty_store = IndexerStore::open(&indexer_dir).unwrap();
        let empty_report = super::build_status_report(
            empty_store.active_snapshot(Chain::Base).as_deref(),
            Chain::Base,
            &indexer_dir,
        );
        let empty_json = serde_json::to_string_pretty(&empty_report).unwrap();
        let data_dir_json = serde_json::to_string(&format!("{}", indexer_dir.display())).unwrap();
        let expected_empty_json = format!(
            "{{\n  \"schema_version\": \"{}\",\n  \"mode\": \"status\",\n  \"chain\": \"base\",\n  \"endpoint\": \"local-redb\",\n  \"block_number\": null,\n  \"block_hash\": null,\n  \"timestamp_unix_secs\": null,\n  \"base_fee_per_gas_wei\": null,\n  \"hydrated_pools\": 0,\n  \"rejected_pools\": 0,\n  \"tokens_indexed\": 0,\n  \"factories_scanned\": 0,\n  \"blocks_synced\": 0,\n  \"factory_creations_observed\": 0,\n  \"reorg_unwound_blocks\": 0,\n  \"elapsed_ms\": 0,\n  \"data_dir\": {data_dir_json}\n}}",
            hpm_domain::SCHEMA_VERSION,
        );
        assert_eq!(
            empty_json, expected_empty_json,
            "empty index --status --json output must remain byte-exact"
        );
        let empty_lines = super::format_report_human_lines(&empty_report, style);
        assert_eq!(
            empty_lines,
            [
                String::from("● Pool Index (status) — chain=base · endpoint=local-redb"),
                String::from(
                    "  head block : (no active snapshot cached yet — run without --status)"
                ),
                format!(
                    "  pools      : 0 hydrated · 0 rejected · 0 tokens · 0 factories · 0 blocks synced · 0 ms · store={}",
                    indexer_dir.display()
                ),
            ],
            "empty index --status human output must remain byte-exact"
        );
        drop(empty_store);
    }

    #[tokio::test]
    async fn status_reports_seeded_snapshot_and_full_rehydrate_fails_closed_before_reset() {
        use hpm_indexer::IndexerStore;

        let missing_workspace = tempfile::TempDir::new().unwrap();
        let data_tmp = tempfile::TempDir::new().unwrap();
        let indexer_dir = data_tmp.path().join("indexer");
        let style = crate::output::TerminalStyle::resolve(
            crate::output::ColorMode::Never,
            crate::output::CliTheme::GlacierDark,
        );

        // Seeded store: `--status` reports active snapshot block/hash/timestamp byte-for-byte.
        seed_stale_chain_state(data_tmp.path(), Chain::Base, 4_242);
        let seeded_store = IndexerStore::open(&indexer_dir).unwrap();
        let seeded_report = super::build_status_report(
            seeded_store.active_snapshot(Chain::Base).as_deref(),
            Chain::Base,
            &indexer_dir,
        );
        let expected_hash = format!("{:#x}", alloy_primitives::B256::repeat_byte(0xAA));
        let seeded_lines = super::format_report_human_lines(&seeded_report, style);
        assert_eq!(
            seeded_lines,
            [
                String::from("● Pool Index (status) — chain=base · endpoint=local-redb"),
                format!("  head block : #4242 ({expected_hash}) · ts=1795000000"),
                format!(
                    "  pools      : 0 hydrated · 0 rejected · 0 tokens · 0 factories · 0 blocks synced · 0 ms · store={}",
                    indexer_dir.display()
                ),
            ],
            "seeded index --status human output must remain byte-exact"
        );
        drop(seeded_store);

        // 3. Non-status `--full-rehydrate` with missing workspace manifests STILL fails closed
        // BEFORE wiping existing chain state!
        let bad_rehydrate_args = IndexArgs {
            chain: String::from("base"),
            rpc_url: None,
            status: false,
            json: true,
            full_rehydrate: true,
            max_pools_per_factory: hpm_indexer::DEFAULT_MAX_POOLS_PER_FACTORY,
            from_block: None,
        };
        let err = super::run(
            &bad_rehydrate_args,
            Some(missing_workspace.path()),
            data_tmp.path(),
            "http://127.0.0.1:4000",
            crate::output::OutputFormat::Json,
            style,
        )
        .await
        .expect_err("non-status index must still reject missing workspace manifests");
        assert_eq!(
            err.exit_code_u8(),
            crate::error::EXIT_USAGE_ERROR,
            "missing workspace root must yield EXIT_USAGE_ERROR"
        );
        let intact_store = IndexerStore::open(&indexer_dir).unwrap();
        assert_eq!(
            intact_store
                .active_snapshot(Chain::Base)
                .map(|s| s.header.block_number),
            Some(4_242),
            "failed registry load must not reset existing chain snapshot on --full-rehydrate"
        );
    }

    #[tokio::test]
    async fn index_fails_fast_on_banned_or_invalid_rpc_before_registry_load_or_store_reset() {
        let broken_workspace = tempfile::TempDir::new().unwrap();
        let style = crate::output::TerminalStyle::resolve(
            crate::output::ColorMode::Never,
            crate::output::CliTheme::GlacierDark,
        );

        // 1. Banned --rpc-url fails fast (exit 5) without touching workspace or creating data_dir.
        let fresh_data = tempfile::TempDir::new().unwrap();
        let fresh_indexer_dir = fresh_data.path().join("indexer");
        let banned_rpc_args = IndexArgs {
            chain: String::from("base"),
            rpc_url: Some(String::from("https://etherscan.example/api")),
            status: false,
            json: true,
            full_rehydrate: false,
            max_pools_per_factory: hpm_indexer::DEFAULT_MAX_POOLS_PER_FACTORY,
            from_block: None,
        };
        let err = super::run(
            &banned_rpc_args,
            Some(broken_workspace.path()),
            fresh_data.path(),
            "http://127.0.0.1:4000",
            crate::output::OutputFormat::Json,
            style,
        )
        .await
        .expect_err("banned --rpc-url must fail fast with INV-CLI-04");
        assert_eq!(err.exit_code_u8(), crate::error::EXIT_RPC_OR_INDEX_ERROR);
        assert!(
            !fresh_indexer_dir.exists(),
            "fail-fast RPC rejection must not create data_dir/indexer"
        );

        // 2. Banned --erpc-url and non-loopback --erpc-url fail fast (exit 5) without touching workspace.
        let erpc_default_args = IndexArgs {
            rpc_url: None,
            ..banned_rpc_args
        };
        for bad_erpc in [
            "https://defillama.example/prices",
            "https://mainnet.base.org",
            "ftp://127.0.0.1:4000",
        ] {
            let err = super::run(
                &erpc_default_args,
                Some(broken_workspace.path()),
                fresh_data.path(),
                bad_erpc,
                crate::output::OutputFormat::Json,
                style,
            )
            .await
            .expect_err("disallowed --erpc-url must fail fast");
            assert_eq!(
                err.exit_code_u8(),
                crate::error::EXIT_RPC_OR_INDEX_ERROR,
                "expected exit 5 for {bad_erpc}, got: {err}"
            );
            assert!(
                !fresh_indexer_dir.exists(),
                "fail-fast --erpc-url rejection must not create data_dir/indexer for {bad_erpc}"
            );
        }

        // 3. `--full-rehydrate --rpc-url <banned>` MUST fail fast BEFORE wiping existing snapshot!
    }

    #[tokio::test]
    async fn index_full_rehydrate_preserves_snapshot_on_banned_rpc_and_status_stays_local() {
        use hpm_indexer::IndexerStore;

        let broken_workspace = tempfile::TempDir::new().unwrap();
        let data_tmp = tempfile::TempDir::new().unwrap();
        let indexer_dir = data_tmp.path().join("indexer");
        let style = crate::output::TerminalStyle::resolve(
            crate::output::ColorMode::Never,
            crate::output::CliTheme::GlacierDark,
        );

        seed_stale_chain_state(data_tmp.path(), Chain::Base, 9_999);
        let rehydrate_banned = IndexArgs {
            chain: String::from("base"),
            rpc_url: Some(String::from("https://etherscan.example/api")),
            status: false,
            json: true,
            full_rehydrate: true,
            max_pools_per_factory: hpm_indexer::DEFAULT_MAX_POOLS_PER_FACTORY,
            from_block: None,
        };
        let err = super::run(
            &rehydrate_banned,
            Some(broken_workspace.path()),
            data_tmp.path(),
            "http://127.0.0.1:4000",
            crate::output::OutputFormat::Json,
            style,
        )
        .await
        .expect_err("banned --rpc-url with --full-rehydrate must fail fast");
        assert_eq!(err.exit_code_u8(), crate::error::EXIT_RPC_OR_INDEX_ERROR);
        let intact = IndexerStore::open(&indexer_dir).unwrap();
        assert_eq!(
            intact
                .active_snapshot(Chain::Base)
                .map(|s| s.header.block_number),
            Some(9_999),
            "banned --rpc-url must never wipe existing snapshot on --full-rehydrate"
        );
        drop(intact);

        // 4. `--status` remains purely local and succeeds even if a banned --rpc-url flag is passed.
        let status_args = IndexArgs {
            status: true,
            full_rehydrate: false,
            ..rehydrate_banned
        };
        super::run(
            &status_args,
            Some(broken_workspace.path()),
            data_tmp.path(),
            "http://127.0.0.1:4000",
            crate::output::OutputFormat::Json,
            style,
        )
        .await
        .expect("index --status must remain local-only");
    }
}
