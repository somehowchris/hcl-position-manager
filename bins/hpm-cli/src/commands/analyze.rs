//! `hpm analyze` — Arbitrary-wallet RPC-only historical reconstruction (`SPEC-09 §3.2 #9`).
//!
//! Computes TWR/MWR/Realized & Unrealized `PnL`, Cost-Basis Lot Accounting, and RFC 4180 CSV +
//! JSON Reconciliation Exports (`SPEC-08 §4`, `ADR-010`).
//!
//! **STRICT `ADR-010` DISCIPLINE:** ZERO hardcoded wallet addresses, ZERO cached benchmark
//! fixtures, and ZERO third-party indexer or price APIs anywhere in this crate. Every block
//! anchor, position balance, transfer/protocol event log, and per-checkpoint canonical-block
//! onchain oracle price is fetched strictly through `hpm-rpc::ErpcClient`.

use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr as _;
use std::sync::Arc;

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, U256};
use clap::Args;
use hpm_accounting::{CashFlowKind, LedgerOperation, LotLedger, SignedU256};
use hpm_domain::{Chain, CostBasisMethod, HistoricalAnalyticsExport, Known};
use hpm_indexer::history::{
    bracket_archive_block_range, canonical_oracle_token_specs, fetch_canonical_block_pricing,
    validate_history_bounds,
};
use hpm_indexer::{
    CheckpointCacheMode, CheckpointCadence, HistoricalPricingTable, IndexerStore,
    PositionActivityStatus, UnansweredBalances, WalletDiscoveryRequest, WalletHistoryRequest,
};
use hpm_rpc::SnapshotHeader;
use hpm_runtime::{AnalyzeWalletHistoryRequest, HpmRuntime, RuntimeConfig};
use serde::Serialize;

use crate::error::CliError;
use crate::output::{
    JsonMode, OutputFormat, TerminalStyle, effective_output_format, format_scaled_signed_denom,
    format_scaled_unsigned_denom, format_signed_bps, glyphs, write_stdout_line,
};
use crate::render_dag::short_hex;
use crate::rpc_bridge::connect_chain_rpc;
use crate::workspace::{
    ResolvedBaseCurrency, WorkspaceRegistries, chain_slug, parse_chain_arg, resolve_base_currency,
};

/// Arguments for `hpm analyze`.
#[derive(Args, Debug)]
pub struct AnalyzeArgs {
    /// Any arbitrary EVM wallet address (`0x...`) to analyze strictly via RPC (`ADR-010`).
    #[arg(long)]
    pub address: String,
    /// Target EVM chain (`mainnet` or `base`).
    #[arg(long, default_value = "mainnet")]
    pub chain: String,
    /// Window start timestamp (`YYYY-MM-DD`, `YYYY-MM-DDTHH:MM:SSZ`, or Unix seconds).
    #[arg(long)]
    pub from: String,
    /// Window end timestamp (`YYYY-MM-DD`, `YYYY-MM-DDTHH:MM:SSZ`, or Unix seconds).
    #[arg(long)]
    pub to: String,
    /// Checkpoint sampling cadence (`hourly`, `daily`, `weekly`, `6h`, or `blocks:<N>`).
    #[arg(long, default_value = "daily")]
    pub interval: String,
    /// Cost-basis lot relief method (`fifo`, `weighted_average`; `specific_id` fails closed unless
    /// explicit per-disposal lot selections are provided).
    #[arg(long, default_value = "fifo")]
    pub cost_basis: String,
    /// Optional output directory (or `.csv`/`.json` path) for deterministic reconciliation exports.
    #[arg(long)]
    pub reconcile_export: Option<PathBuf>,
    /// Optional explicit RPC URL (strictly RPC-only; third-party data APIs rejected fail-closed).
    #[arg(long)]
    pub rpc_url: Option<String>,
    /// Optional log scan chunk size in blocks (defaults to conservative public-RPC chunking).
    #[arg(long, default_value_t = 5_000)]
    pub log_chunk_size: u64,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct DiscoveredPositionSummary {
    protocol: String,
    contract: Address,
    kind: String,
    status: String,
    balance_or_shares: String,
    first_seen_block: Option<u64>,
    last_seen_block: Option<u64>,
}

#[derive(Debug, Serialize)]
struct LotLedgerSummary {
    cost_basis_method: CostBasisMethod,
    realized_pnl_base_raw: String,
    external_cashflow_base_raw: String,
    remaining_cost_basis_base_raw: String,
    cashflow_events_recorded: usize,
    opening_lot_count: usize,
    disposal_count: usize,
    accounting_complete: bool,
    accounting_warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
struct CanonicalBoundaryPriceSample {
    role: &'static str,
    block_number: u64,
    block_hash: String,
    timestamp: u64,
    native_eth_price_base_e18: Option<String>,
}

#[expect(
    clippy::struct_field_names,
    reason = "stable JSON field names csv_path, json_path, summary_path for machine consumers"
)]
#[derive(Debug, Serialize)]
struct ExportedArtifacts {
    csv_path: Option<String>,
    json_path: Option<String>,
    summary_path: Option<String>,
}

#[derive(Serialize)]
struct SummaryArtifact<'a> {
    schema_version: &'static str,
    chain: &'static str,
    address: Address,
    pricing_mode: &'static str,
    anchor_block_number: u64,
    anchor_block_hash: String,
    anchor_timestamp: u64,
    canonical_boundary_prices: &'a [CanonicalBoundaryPriceSample],
    lot_ledger: &'a LotLedgerSummary,
    positions: &'a [DiscoveredPositionSummary],
}

#[derive(Debug, Serialize)]
struct AnalyzeCliReport {
    schema_version: &'static str,
    chain: &'static str,
    address: Address,
    rpc_endpoint: String,
    pricing_mode: &'static str,
    base_currency_symbol: &'static str,
    base_currency_decimals: u8,
    from_unix_secs: u64,
    to_unix_secs: u64,
    search_low_block: u64,
    search_high_block: u64,
    head_block_number: u64,
    head_block_hash: String,
    native_balance_wei: String,
    oracle_prices_resolved: usize,
    canonical_boundary_prices: Vec<CanonicalBoundaryPriceSample>,
    discovered_positions_total: usize,
    discovered_positions_active: usize,
    discovered_interactions: usize,
    external_cashflows_count: usize,
    checkpoints_count: usize,
    rpc_timestamp_resolutions: usize,
    cached_timestamp_resolutions: usize,
    lot_ledger: LotLedgerSummary,
    positions: Vec<DiscoveredPositionSummary>,
    reconcile_exports: ExportedArtifacts,
    analytics: HistoricalAnalyticsExport,
}

/// Executes `hpm analyze`.
///
/// # Errors
///
/// Returns [`CliError::Usage`] on invalid address/timestamp/interval/cost-basis arguments or
/// O(1)-rejected oversized history bounds, or [`CliError::RpcOrIndex`] on disallowed endpoint,
/// RPC failure, or empty checkpoints.
#[expect(
    clippy::too_many_lines,
    reason = "cohesive general RPC-only wallet analytics pipeline: O(1) bounds, archive bracketing, per-checkpoint canonical oracle pricing, runtime lot ledger, reconciliation export"
)]
pub async fn run(
    args: &AnalyzeArgs,
    workspace_root: Option<&Path>,
    data_dir: &Path,
    erpc_base_url: &str,
    base_currency_raw: &str,
    global_format: OutputFormat,
    style: TerminalStyle,
) -> Result<(), CliError> {
    let owner = Address::from_str(args.address.trim()).map_err(|_| {
        CliError::usage(format!(
            "invalid --address '{}'; expected 0x-prefixed 20-byte EVM address",
            args.address
        ))
    })?;
    if owner.is_zero() {
        return Err(CliError::usage("--address must be a non-zero EVM address"));
    }

    let chain = parse_chain_arg(&args.chain)?;
    let base = resolve_base_currency(base_currency_raw, chain)?;
    let from_ts = parse_timestamp_arg(&args.from)?;
    let to_ts = parse_timestamp_arg(&args.to)?;
    if from_ts > to_ts {
        return Err(CliError::usage(format!(
            "--from ({from_ts}) must be <= --to ({to_ts})"
        )));
    }
    let cost_basis = parse_cost_basis_arg(&args.cost_basis)?;
    let cadence = parse_interval_arg(&args.interval, chain)?;

    // Fail closed in O(1) memory BEFORE opening RPC connections or allocating checkpoint schedules.
    let _expected_cp_count = validate_history_bounds(from_ts, to_ts, &cadence, 0, 0)?;

    let regs = WorkspaceRegistries::load(workspace_root)?;
    let managed = connect_chain_rpc(chain, args.rpc_url.as_deref(), erpc_base_url).await?;
    let erpc = managed.client();

    let head = erpc
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await?;
    if from_ts > head.timestamp {
        return Err(CliError::usage(format!(
            "--from ({from_ts}) exceeds canonical chain head timestamp ({}); refusing to clamp future timestamps",
            head.timestamp
        )));
    }
    if to_ts > head.timestamp {
        return Err(CliError::usage(format!(
            "--to ({to_ts}) exceeds canonical chain head timestamp ({}); refusing to clamp future timestamps",
            head.timestamp
        )));
    }
    let effective_from_ts = from_ts;
    let effective_to_ts = to_ts;

    let (search_low_block, search_high_block) = bracket_archive_block_range(
        erpc.as_ref(),
        chain,
        &head,
        effective_from_ts,
        effective_to_ts,
    )
    .await?;
    let _validated_cp_count = validate_history_bounds(
        effective_from_ts,
        effective_to_ts,
        &cadence,
        search_low_block,
        search_high_block,
    )?;

    // Resolve discovery block bounds tightly around [from, to] using cached binary search.
    let indexer_dir = data_dir.join("indexer");
    let store = Arc::new(IndexerStore::open(&indexer_dir)?);

    let (start_res, end_res) = resolve_analyze_boundary_headers(
        erpc.as_ref(),
        store.as_ref(),
        chain,
        effective_from_ts,
        effective_to_ts,
        search_low_block,
        search_high_block,
    )
    .await?;

    // Query exact canonical-block AaveV3Oracle prices at window start & end anchors for explicit
    // audit provenance; `reconstruct_wallet_history` independently queries EVERY checkpoint and
    // cashflow block at its own canonical block hash via `strict_canonical_aave_oracle`!
    let boundary_headers = if start_res.header.block_number == end_res.header.block_number {
        vec![start_res.header]
    } else {
        vec![start_res.header, end_res.header]
    };
    let mark = erpc.pruning_mark(chain).await;
    let boundary_pricing = fetch_canonical_block_pricing(
        erpc.as_ref(),
        regs.contracts.as_ref(),
        &boundary_headers,
        base.asset_id,
        base.decimals,
    )
    .await?;
    let oracle_prices_resolved = boundary_pricing.total_quotes_resolved;
    let canonical_boundary_prices =
        build_boundary_price_samples(&start_res.header, &end_res.header, &boundary_pricing.table);

    let extra_tokens = canonical_chain_tokens(chain);
    let mut discovery_req = WalletDiscoveryRequest::new(
        chain,
        owner,
        start_res.header.block_number,
        end_res.header.block_number,
    );
    discovery_req.snapshot_header = Some(end_res.header);
    discovery_req.initial_log_chunk_size = args.log_chunk_size.max(1);
    discovery_req.extra_tokens = extra_tokens;
    discovery_req.unanswered_balances = UnansweredBalances::Fail;

    let mut history_req = WalletHistoryRequest::new(
        chain,
        owner,
        effective_from_ts,
        effective_to_ts,
        cadence,
        search_low_block..=search_high_block,
        base.asset_id,
    );
    history_req.initial_log_chunk_size = args.log_chunk_size.max(1);
    history_req.extra_tokens = canonical_chain_tokens(chain);
    // STRICT CANONICAL-BLOCK PRICING (ZERO head-price backfill!):
    history_req.pricing =
        HistoricalPricingTable::strict_canonical_aave_oracle(base.asset_id, base.decimals);
    history_req.cache_mode = CheckpointCacheMode::UseAndPopulateCache;

    let mut rt_cfg = RuntimeConfig::strict_defaults(base.asset_id)?;
    rt_cfg.cost_basis_method = cost_basis;
    let runtime = HpmRuntime::new(rt_cfg, Arc::clone(&regs.contracts))
        .with_erpc(Arc::clone(&erpc))
        .with_indexer_store(Arc::clone(&store));

    let request = AnalyzeWalletHistoryRequest {
        discovery: discovery_req,
        history: history_req,
        cost_basis_method: Some(cost_basis),
        max_stale_blocks: Some(0),
    };
    let bundle = runtime.analyze_wallet_history_since(&request, mark).await?;

    // Consume `bundle.lot_ledger` & `bundle.lot_accounting_warnings` directly from `hpm-runtime`
    // (opening carry-in lots reconciled from start checkpoint; zero errors silently discarded!).
    let lot_summary = summarize_lot_ledger(
        &bundle.lot_ledger,
        bundle.lot_accounting_warnings,
        cost_basis,
    );

    let json_mode = if args.json {
        JsonMode::ForceJson
    } else {
        JsonMode::UseGlobal
    };
    let fmt = effective_output_format(global_format, json_mode);
    let (active_positions_count, positions) = summarize_positions(
        &bundle.discovery.positions,
        fmt,
        args.reconcile_export.as_deref(),
    );
    let native_balance_wei = format_known_u256(&bundle.discovery.native_balance);
    let reconcile_exports = if let Some(ref target) = args.reconcile_export {
        write_reconciliation_exports(
            target,
            chain,
            owner,
            &bundle.csv,
            &bundle.json,
            &canonical_boundary_prices,
            &positions,
            &lot_summary,
            &end_res.header,
        )?
    } else {
        ExportedArtifacts {
            csv_path: None,
            json_path: None,
            summary_path: None,
        }
    };

    let report = AnalyzeCliReport {
        schema_version: hpm_domain::SCHEMA_VERSION,
        chain: chain_slug(chain),
        address: owner,
        rpc_endpoint: String::from(managed.redacted_endpoint()),
        pricing_mode: "canonical_block_aave_v3_oracle",
        base_currency_symbol: base.symbol,
        base_currency_decimals: base.decimals,
        from_unix_secs: effective_from_ts,
        to_unix_secs: effective_to_ts,
        search_low_block,
        search_high_block,
        head_block_number: head.block_number,
        head_block_hash: format!("{:#x}", head.block_hash),
        native_balance_wei,
        oracle_prices_resolved,
        canonical_boundary_prices,
        discovered_positions_total: bundle.discovery.positions.len(),
        discovered_positions_active: active_positions_count,
        discovered_interactions: bundle.discovery.interactions.len(),
        external_cashflows_count: bundle.history.all_cashflows.len(),
        checkpoints_count: bundle.history.checkpoints.len(),
        rpc_timestamp_resolutions: bundle.history.rpc_timestamp_resolutions,
        cached_timestamp_resolutions: bundle.history.cached_timestamp_resolutions,
        lot_ledger: lot_summary,
        positions,
        reconcile_exports,
        analytics: bundle.export,
    };

    drop(managed);

    if matches!(fmt, OutputFormat::Json | OutputFormat::Ndjson) {
        return write_analyze_json(&report, fmt, bundle.json);
    }

    render_human_analytics(&report, base, style)
}

/// Reuse the analytics buffer after writing any reconciliation artifacts.
/// Finish serialization before writing to stdout, including for NDJSON.
fn write_analyze_json(
    report: &AnalyzeCliReport,
    format: OutputFormat,
    analytics_json: String,
) -> Result<(), CliError> {
    let mut bytes = analytics_json.into_bytes();
    bytes.clear();
    match format {
        OutputFormat::Ndjson => serde_json::to_writer(&mut bytes, report),
        OutputFormat::Human | OutputFormat::Json | OutputFormat::Compact => {
            serde_json::to_writer_pretty(&mut bytes, report)
        }
    }
    .map_err(|e| CliError::Codec {
        detail: format!("failed serializing JSON output: {e}"),
    })?;
    let rendered = String::from_utf8(bytes).map_err(|e| CliError::Codec {
        detail: format!("failed serializing JSON output: {e}"),
    })?;
    write_stdout_line(&rendered)
}

/// Resolves both `[from_unix_secs, to_unix_secs]` archive boundary headers concurrently via
/// `tokio::try_join!` (short-circuiting to a single binary search when `from == to`).
pub(crate) async fn resolve_analyze_boundary_headers(
    erpc: &hpm_rpc::ErpcClient,
    store: &IndexerStore,
    chain: Chain,
    from_unix_secs: u64,
    to_unix_secs: u64,
    search_low_block: u64,
    search_high_block: u64,
) -> Result<
    (
        hpm_indexer::TimestampBlockResolution,
        hpm_indexer::TimestampBlockResolution,
    ),
    CliError,
> {
    if from_unix_secs == to_unix_secs {
        let resolved = hpm_indexer::resolve_block_by_timestamp_cached(
            erpc,
            store,
            chain,
            from_unix_secs,
            search_low_block,
            search_high_block,
        )
        .await?;
        return Ok((resolved, resolved));
    }
    let (start_res, end_res) = tokio::try_join!(
        hpm_indexer::resolve_block_by_timestamp_cached(
            erpc,
            store,
            chain,
            from_unix_secs,
            search_low_block,
            search_high_block,
        ),
        hpm_indexer::resolve_block_by_timestamp_cached(
            erpc,
            store,
            chain,
            to_unix_secs,
            search_low_block,
            search_high_block,
        ),
    )?;
    if end_res.header.block_number < start_res.header.block_number {
        return Err(CliError::rpc_or_index(format!(
            "non-monotonic archive block timestamps: resolved end_block ({}) precedes start_block ({})",
            end_res.header.block_number, start_res.header.block_number
        )));
    }
    Ok((start_res, end_res))
}

fn build_boundary_price_samples(
    start_hdr: &SnapshotHeader,
    end_hdr: &SnapshotHeader,
    table: &HistoricalPricingTable,
) -> Vec<CanonicalBoundaryPriceSample> {
    let mut samples = Vec::with_capacity(2);
    for (role, hdr) in [("window_start", start_hdr), ("window_end", end_hdr)] {
        let native_eth_price_base_e18 = match table.price_at(hdr.block_number, Address::ZERO) {
            Known::Known(quote) => Some(format!("{}", quote.price_base_e18)),
            _ => None,
        };
        samples.push(CanonicalBoundaryPriceSample {
            role,
            block_number: hdr.block_number,
            block_hash: format!("{:#x}", hdr.block_hash),
            timestamp: hdr.timestamp,
            native_eth_price_base_e18,
        });
    }
    samples
}

const HUMAN_POSITION_LIMIT: usize = 12;

fn summarize_positions(
    positions: &[hpm_indexer::DiscoveredPosition],
    format: OutputFormat,
    reconcile_export: Option<&Path>,
) -> (usize, Vec<DiscoveredPositionSummary>) {
    // Machine output and reconciliation summaries include closed and unverified rows too.
    let preview =
        reconcile_export.is_none() && matches!(format, OutputFormat::Human | OutputFormat::Compact);
    let capacity = if preview {
        positions.len().min(HUMAN_POSITION_LIMIT)
    } else {
        positions.len()
    };
    let mut rows = Vec::with_capacity(capacity);
    let mut active_count = 0usize;
    for p in positions {
        let active = p.status == PositionActivityStatus::Active;
        if active {
            active_count = active_count.saturating_add(1);
        }
        if preview && (!active || rows.len() >= HUMAN_POSITION_LIMIT) {
            continue;
        }
        rows.push(DiscoveredPositionSummary {
            protocol: format!("{:?}", p.protocol),
            contract: p.contract,
            kind: format!("{:?}", p.kind),
            status: format!("{:?}", p.status),
            balance_or_shares: format_known_u256(&p.balance_or_shares),
            first_seen_block: p.first_seen_block,
            last_seen_block: p.last_seen_block,
        });
    }
    (active_count, rows)
}

fn summarize_lot_ledger(
    ledger: &LotLedger,
    mut warnings: Vec<String>,
    method: CostBasisMethod,
) -> LotLedgerSummary {
    let journal = ledger.journal();
    let opening_lot_count = journal
        .iter()
        .filter(|ev| {
            ev.operation == LedgerOperation::Acquisition
                && ev.kind == CashFlowKind::InternalRebalance
        })
        .count();
    let disposal_count = journal
        .iter()
        .filter(|ev| ev.operation == LedgerOperation::Disposal)
        .count();

    let remaining_cost_basis_base_raw = match ledger.total_remaining_cost_basis() {
        Ok(total) => format!("{total}"),
        Err(err) => {
            warnings.push(format!("remaining cost basis calculation failed: {err}"));
            String::from("unavailable")
        }
    };
    let realized_pnl: SignedU256 = ledger.cumulative_realized_pnl();
    let ext_cf: SignedU256 = ledger.cumulative_external_cashflow();
    let accounting_complete = warnings.is_empty();

    LotLedgerSummary {
        cost_basis_method: method,
        realized_pnl_base_raw: realized_pnl.to_raw_signed_string(),
        external_cashflow_base_raw: ext_cf.to_raw_signed_string(),
        remaining_cost_basis_base_raw,
        cashflow_events_recorded: journal.len(),
        opening_lot_count,
        disposal_count,
        accounting_complete,
        accounting_warnings: warnings,
    }
}

/// Append the same escaped lot warnings to every data row without holding the expanded CSV.
fn write_reconcile_csv(
    writer: impl std::io::Write,
    base_csv: &str,
    lot_summary: &LotLedgerSummary,
) -> std::io::Result<()> {
    use std::io::{BufWriter, Write as _};

    let suffix = format!(
        ",{},\"{}\"\r\n",
        lot_summary.accounting_complete,
        lot_summary
            .accounting_warnings
            .join(" | ")
            .replace('"', "\"\"")
    );
    let mut out = BufWriter::with_capacity(64 * 1024, writer);
    for (idx, line) in base_csv.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        out.write_all(line.as_bytes())?;
        if idx == 0 {
            out.write_all(b",lot_accounting_complete,lot_accounting_warnings\r\n")?;
        } else {
            out.write_all(suffix.as_bytes())?;
        }
    }
    out.flush()
}

fn write_reconcile_csv_file(
    path: &Path,
    base_csv: &str,
    lot_summary: &LotLedgerSummary,
) -> Result<(), CliError> {
    fs::File::create(path)
        .and_then(|file| write_reconcile_csv(file, base_csv, lot_summary))
        .map_err(|e| CliError::io("write reconcile CSV", e))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TopLevelJsonShape {
    Object {
        is_empty: bool,
        has_lot_ledger: bool,
    },
    NonObject,
}

struct TopLevelKey(bool);

impl<'de> serde::Deserialize<'de> for TopLevelKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        struct KeyVisitor;

        impl serde::de::Visitor<'_> for KeyVisitor {
            type Value = TopLevelKey;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON object key string")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(TopLevelKey(value == "lot_ledger"))
            }
        }

        deserializer.deserialize_str(KeyVisitor)
    }
}

impl<'de> serde::Deserialize<'de> for TopLevelJsonShape {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        struct RootVisitor;

        impl<'de> serde::de::Visitor<'de> for RootVisitor {
            type Value = TopLevelJsonShape;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any valid RFC 8259 JSON value")
            }

            fn visit_bool<E>(self, _v: bool) -> Result<Self::Value, E> {
                Ok(TopLevelJsonShape::NonObject)
            }

            fn visit_i64<E>(self, _v: i64) -> Result<Self::Value, E> {
                Ok(TopLevelJsonShape::NonObject)
            }

            fn visit_u64<E>(self, _v: u64) -> Result<Self::Value, E> {
                Ok(TopLevelJsonShape::NonObject)
            }

            fn visit_f64<E>(self, _v: f64) -> Result<Self::Value, E> {
                Ok(TopLevelJsonShape::NonObject)
            }

            fn visit_str<E>(self, _v: &str) -> Result<Self::Value, E> {
                Ok(TopLevelJsonShape::NonObject)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(TopLevelJsonShape::NonObject)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(TopLevelJsonShape::NonObject)
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut is_empty = true;
                let mut has_lot_ledger = false;
                while let Some(TopLevelKey(is_lot_ledger)) = map.next_key::<TopLevelKey>()? {
                    is_empty = false;
                    if is_lot_ledger {
                        has_lot_ledger = true;
                    }
                    let _ = map.next_value::<serde::de::IgnoredAny>()?;
                }
                Ok(TopLevelJsonShape::Object {
                    is_empty,
                    has_lot_ledger,
                })
            }
        }

        deserializer.deserialize_any(RootVisitor)
    }
}

/// Validates RFC 8259 syntax in a single streaming pass without constructing a `serde_json::Value`
/// DOM tree, reporting whether the root is an object, empty, and already defines `"lot_ledger"`.
fn scan_top_level_json_zero_alloc(base_json: &str) -> Result<TopLevelJsonShape, serde_json::Error> {
    serde_json::from_str::<TopLevelJsonShape>(base_json)
}

fn push_indented_json_lines(out: &mut String, json: &str, indent: &str) {
    let mut first = true;
    for line in json.split('\n') {
        if !first {
            out.push('\n');
            out.push_str(indent);
        }
        out.push_str(line);
        first = false;
    }
}

fn enrich_reconcile_json_dom_fallback(
    base_json: &str,
    lot_summary: &LotLedgerSummary,
) -> Result<String, CliError> {
    let mut doc: serde_json::Value =
        serde_json::from_str(base_json).map_err(|e| CliError::Codec {
            detail: format!("failed parsing reconciliation JSON for lot enrichment: {e}"),
        })?;
    let lot_val = serde_json::to_value(lot_summary).map_err(|e| CliError::Codec {
        detail: format!("failed serializing lot ledger summary: {e}"),
    })?;
    if let Some(obj) = doc.as_object_mut() {
        let _ = obj.insert(String::from("lot_ledger"), lot_val);
    }
    serde_json::to_string_pretty(&doc).map_err(|e| CliError::Codec {
        detail: format!("failed serializing enriched reconciliation JSON: {e}"),
    })
}

/// Embeds `lot_ledger` (including `accounting_complete` and `accounting_warnings`) into the
/// exported reconciliation JSON document while preserving every `HistoricalAnalyticsExport` field.
fn enrich_reconcile_json<'a>(
    base_json: &'a str,
    lot_summary: &LotLedgerSummary,
) -> Result<(&'a str, String), CliError> {
    let shape = scan_top_level_json_zero_alloc(base_json).map_err(|e| CliError::Codec {
        detail: format!("failed parsing reconciliation JSON for lot enrichment: {e}"),
    })?;

    let TopLevelJsonShape::Object {
        is_empty,
        has_lot_ledger: false,
    } = shape
    else {
        return enrich_reconcile_json_dom_fallback(base_json, lot_summary).map(|json| ("", json));
    };

    let Some(prefix) = base_json.trim_end().strip_suffix('}') else {
        return enrich_reconcile_json_dom_fallback(base_json, lot_summary).map(|json| ("", json));
    };

    if base_json.contains('\n') {
        let lot_pretty =
            serde_json::to_string_pretty(lot_summary).map_err(|e| CliError::Codec {
                detail: format!("failed serializing lot ledger summary: {e}"),
            })?;
        let extra_indent = lot_pretty
            .bytes()
            .filter(|&b| b == b'\n')
            .count()
            .saturating_mul(2);
        if is_empty {
            let mut out = String::with_capacity(
                lot_pretty
                    .len()
                    .saturating_add(extra_indent)
                    .saturating_add(24),
            );
            out.push_str("{\n  \"lot_ledger\": ");
            push_indented_json_lines(&mut out, &lot_pretty, "  ");
            out.push_str("\n}");
            Ok(("", out))
        } else {
            let body = prefix.trim_end();
            let mut out = String::with_capacity(
                lot_pretty
                    .len()
                    .saturating_add(extra_indent)
                    .saturating_add(24),
            );
            out.push_str(",\n  \"lot_ledger\": ");
            push_indented_json_lines(&mut out, &lot_pretty, "  ");
            out.push_str("\n}");
            Ok((body, out))
        }
    } else {
        let lot_compact_bytes = serde_json::to_vec(lot_summary).map_err(|e| CliError::Codec {
            detail: format!("failed serializing lot ledger summary: {e}"),
        })?;
        let lot_compact = std::str::from_utf8(&lot_compact_bytes).map_err(|e| CliError::Codec {
            detail: format!("failed serializing lot ledger summary: {e}"),
        })?;
        if is_empty {
            let mut out = String::with_capacity(lot_compact.len().saturating_add(16));
            out.push_str("{\"lot_ledger\":");
            out.push_str(lot_compact);
            out.push('}');
            Ok(("", out))
        } else {
            let body = prefix.trim_end();
            let mut out = String::with_capacity(lot_compact.len().saturating_add(16));
            out.push_str(",\"lot_ledger\":");
            out.push_str(lot_compact);
            out.push('}');
            Ok((body, out))
        }
    }
}

fn write_reconcile_json_file(path: &Path, (body, suffix): (&str, String)) -> Result<(), CliError> {
    use std::io::Write as _;

    fs::File::create(path)
        .and_then(|mut file| {
            file.write_all(body.as_bytes())?;
            file.write_all(suffix.as_bytes())
        })
        .map_err(|e| CliError::io("write reconcile JSON", e))
}

#[expect(
    clippy::too_many_lines,
    reason = "renders complete boxed Glacier Ledger historical analytics summary table including lot warnings"
)]
fn render_human_analytics(
    report: &AnalyzeCliReport,
    base: ResolvedBaseCurrency,
    style: TerminalStyle,
) -> Result<(), CliError> {
    let summary = &report.analytics.summary;
    let start_nav = summary.start_nav_base_raw.as_deref().map_or_else(
        || format!("{} unpriced", glyphs::INCOMPLETE),
        |r| format_scaled_unsigned_denom(r, base.decimals, base.symbol),
    );
    let end_nav = summary.end_nav_base_raw.as_deref().map_or_else(
        || format!("{} unpriced", glyphs::INCOMPLETE),
        |r| format_scaled_unsigned_denom(r, base.decimals, base.symbol),
    );
    let net_cf = format_scaled_signed_denom(
        &summary.net_external_cashflow_base_raw,
        base.decimals,
        base.symbol,
    );
    let total_pnl = summary.total_pnl_base_raw.as_deref().map_or_else(
        || format!("{} unpriced", glyphs::INCOMPLETE),
        |r| format_scaled_signed_denom(r, base.decimals, base.symbol),
    );
    let twr_str = summary
        .cumulative_twr_bps
        .map_or_else(|| String::from("n/a"), format_signed_bps);
    let mwr_str = summary
        .cumulative_mwr_bps
        .map_or_else(|| String::from("n/a"), format_signed_bps);

    write_stdout_line(&format!(
        "╭─ {} ─────────────────────────────────────────────────────────╮",
        style.signal("HPM HISTORICAL WALLET ANALYTICS (100% RPC-ONLY)")
    ))?;
    write_stdout_line(&format!(
        "│ Wallet   : {:#x} · Chain: {} · Head: #{} ({})",
        report.address,
        report.chain,
        report.head_block_number,
        short_hex(&report.head_block_hash),
    ))?;
    write_stdout_line(&format!(
        "│ Window   : {} -> {} ({} checkpoints · {} RPC / {} cached ts-resolutions)",
        report.from_unix_secs,
        report.to_unix_secs,
        report.checkpoints_count,
        report.rpc_timestamp_resolutions,
        report.cached_timestamp_resolutions,
    ))?;
    write_stdout_line(&format!(
        "│ RPC      : {} · Pricing: {} ({} boundary quotes)",
        report.rpc_endpoint, report.pricing_mode, report.oracle_prices_resolved,
    ))?;
    write_stdout_line(
        "├─ PERFORMANCE SUMMARY ────────────────────────────────────────────────────────────────────┤",
    )?;
    write_stdout_line(&format!(
        "│  Start NAV : {start_nav:<28} │ End NAV      : {end_nav}"
    ))?;
    write_stdout_line(&format!(
        "│  Net Flow  : {net_cf:<28} │ Total PnL    : {total_pnl}"
    ))?;
    write_stdout_line(&format!(
        "│  Cum. TWR  : {twr_str:<28} │ Cum. MWR     : {mwr_str} · Max DD: {} bps",
        summary.max_drawdown_bps
    ))?;
    write_stdout_line(&format!(
        "│  Lot Ledger: method={:?} · realized_pnl={} · opening_lots={} · disposals={} · complete={}",
        report.lot_ledger.cost_basis_method,
        format_scaled_signed_denom(
            &report.lot_ledger.realized_pnl_base_raw,
            base.decimals,
            base.symbol
        ),
        report.lot_ledger.opening_lot_count,
        report.lot_ledger.disposal_count,
        report.lot_ledger.accounting_complete,
    ))?;
    if !report.lot_ledger.accounting_warnings.is_empty() {
        write_stdout_line(&format!(
            "│  {} INCOMPLETE LOT ACCOUNTING ({} warning(s)):",
            glyphs::WARN,
            report.lot_ledger.accounting_warnings.len(),
        ))?;
        for w in report.lot_ledger.accounting_warnings.iter().take(8) {
            write_stdout_line(&format!("│    {} {w}", glyphs::WARN))?;
        }
    }
    write_stdout_line(
        "├─ DISCOVERED POSITIONS & FOOTPRINT ───────────────────────────────────────────────────────┤",
    )?;
    write_stdout_line(&format!(
        "│  Native Balance : {} wei · Active Positions: {}/{} · Interactions: {} · Cashflows: {}",
        report.native_balance_wei,
        report.discovered_positions_active,
        report.discovered_positions_total,
        report.discovered_interactions,
        report.external_cashflows_count,
    ))?;
    for pos in report
        .positions
        .iter()
        .filter(|p| p.status == "Active")
        .take(HUMAN_POSITION_LIMIT)
    {
        write_stdout_line(&format!(
            "│    {} {:<18} {:<14} {} bal={}",
            glyphs::PASS,
            pos.protocol,
            pos.kind,
            short_hex(&format!("{:#x}", pos.contract)),
            pos.balance_or_shares,
        ))?;
    }
    if let Some(ref csv) = report.reconcile_exports.csv_path {
        write_stdout_line(
            "├─ RECONCILIATION ARTIFACTS ───────────────────────────────────────────────────────────────┤",
        )?;
        write_stdout_line(&format!("│  {} CSV     : {csv}", glyphs::PASS))?;
        if let Some(ref json) = report.reconcile_exports.json_path {
            write_stdout_line(&format!("│  {} JSON    : {json}", glyphs::PASS))?;
        }
        if let Some(ref sum) = report.reconcile_exports.summary_path {
            write_stdout_line(&format!("│  {} Summary : {sum}", glyphs::PASS))?;
        }
    }
    write_stdout_line(
        "╰──────────────────────────────────────────────────────────────────────────────────────────╯",
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "writes deterministic CSV, JSON, and summary reconciliation artifacts to target directory or file"
)]
fn write_reconciliation_exports(
    target: &Path,
    chain: Chain,
    owner: Address,
    base_csv: &str,
    base_json: &str,
    canonical_boundary_prices: &[CanonicalBoundaryPriceSample],
    positions: &[DiscoveredPositionSummary],
    lot_summary: &LotLedgerSummary,
    anchor: &SnapshotHeader,
) -> Result<ExportedArtifacts, CliError> {
    // CSV repeats every accounting warning on every row. Only enrich requested formats.
    let ext = target.extension().unwrap_or_default();
    if ext.eq_ignore_ascii_case("csv") {
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| CliError::io("create reconcile dir", e))?;
        }
        write_reconcile_csv_file(target, base_csv, lot_summary)?;
        return Ok(ExportedArtifacts {
            csv_path: Some(format!("{}", target.display())),
            json_path: None,
            summary_path: None,
        });
    }
    let json = enrich_reconcile_json(base_json, lot_summary)?;
    if ext.eq_ignore_ascii_case("json") {
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| CliError::io("create reconcile dir", e))?;
        }
        write_reconcile_json_file(target, json)?;
        return Ok(ExportedArtifacts {
            csv_path: None,
            json_path: Some(format!("{}", target.display())),
            summary_path: None,
        });
    }

    fs::create_dir_all(target).map_err(|e| CliError::io("create reconcile export dir", e))?;
    let stem = format!("reconcile_{}_{:x}", chain_slug(chain), owner);
    let csv_path = target.join(format!("{stem}.csv"));
    let json_path = target.join(format!("{stem}.json"));
    let summary_path = target.join(format!("{stem}_summary.json"));

    write_reconcile_csv_file(&csv_path, base_csv, lot_summary)?;
    write_reconcile_json_file(&json_path, json)?;

    let summary_doc = SummaryArtifact {
        schema_version: hpm_domain::SCHEMA_VERSION,
        chain: chain_slug(chain),
        address: owner,
        pricing_mode: "canonical_block_aave_v3_oracle",
        anchor_block_number: anchor.block_number,
        anchor_block_hash: format!("{:#x}", anchor.block_hash),
        anchor_timestamp: anchor.timestamp,
        canonical_boundary_prices,
        lot_ledger: lot_summary,
        positions,
    };
    let summary_json = serde_json::to_string_pretty(&summary_doc).map_err(|e| CliError::Codec {
        detail: format!("failed serializing reconciliation summary: {e}"),
    })?;
    fs::write(&summary_path, summary_json)
        .map_err(|e| CliError::io("write reconcile summary JSON", e))?;

    Ok(ExportedArtifacts {
        csv_path: Some(format!("{}", csv_path.display())),
        json_path: Some(format!("{}", json_path.display())),
        summary_path: Some(format!("{}", summary_path.display())),
    })
}

fn canonical_chain_tokens(chain: Chain) -> Vec<Address> {
    canonical_oracle_token_specs(chain)
        .into_iter()
        .map(|(a, _)| a)
        .collect()
}

fn format_known_u256(val: &Known<U256>) -> String {
    match val {
        Known::Known(v) => format!("{v}"),
        Known::Stale {
            value,
            older_than_blocks,
            ..
        } => format!("{value} (stale +{older_than_blocks} blk)"),
        Known::Unknown(r) => format!("unknown({r:?})"),
        Known::Unavailable(r) => format!("unavailable({r:?})"),
        Known::Unsupported(r) => format!("unsupported({r:?})"),
    }
}

fn parse_cost_basis_arg(raw: &str) -> Result<CostBasisMethod, CliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "fifo" => Ok(CostBasisMethod::Fifo),
        "weighted_average" | "weighted-average" | "avg" => Ok(CostBasisMethod::WeightedAverage),
        "specific_id" | "specific-id" | "specific" => Err(CliError::usage(
            "--cost-basis specific_id requires explicit per-disposal lot selections which are not supplied by RPC-only historical replay; use fifo or weighted_average",
        )),
        other => Err(CliError::usage(format!(
            "unsupported --cost-basis '{other}'; expected fifo or weighted_average"
        ))),
    }
}

fn parse_interval_arg(raw: &str, chain: Chain) -> Result<CheckpointCadence, CliError> {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "hourly" | "1h" => Ok(CheckpointCadence::Hourly),
        "daily" | "1d" => Ok(CheckpointCadence::Daily),
        "weekly" | "1w" => Ok(CheckpointCadence::Weekly),
        "6h" => Ok(CheckpointCadence::CustomIntervalSecs(21_600)),
        "block" => {
            let secs = match chain {
                Chain::EthereumMainnet => 12,
                Chain::Base | Chain::Optimism => 2,
                Chain::ArbitrumOne => 1,
            };
            Ok(CheckpointCadence::CustomIntervalSecs(secs))
        }
        _ => {
            if let Some(rest) = lower.strip_prefix("blocks:") {
                let n = rest.parse::<u64>().map_err(|_| {
                    CliError::usage(format!("invalid block step in --interval '{raw}'"))
                })?;
                if n == 0 {
                    return Err(CliError::usage("--interval blocks:<N> requires N >= 1"));
                }
                let secs_per_blk: u64 = match chain {
                    Chain::EthereumMainnet => 12,
                    Chain::Base | Chain::Optimism => 2,
                    Chain::ArbitrumOne => 1,
                };
                return Ok(CheckpointCadence::CustomIntervalSecs(
                    n.saturating_mul(secs_per_blk).max(1),
                ));
            }
            Err(CliError::usage(format!(
                "unsupported --interval '{raw}'; expected hourly, daily, weekly, 6h, block, or blocks:<N>"
            )))
        }
    }
}

/// Parses an ISO-8601 UTC date/datetime (`YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SSZ`) or raw Unix
/// timestamp in seconds into `u64` Unix seconds (pure checked integer math, zero external deps).
///
/// # Errors
///
/// Returns [`CliError::Usage`] if the string is not a valid Unix timestamp or ISO-8601 UTC date.
pub fn parse_timestamp_arg(raw: &str) -> Result<u64, CliError> {
    let s = raw.trim();
    if let Ok(unix) = s.parse::<u64>() {
        return Ok(unix);
    }

    let cleaned = s
        .strip_suffix('Z')
        .or_else(|| s.strip_suffix('z'))
        .unwrap_or(s);
    let (date_part, time_part) = match cleaned.split_once('T').or_else(|| cleaned.split_once(' ')) {
        Some((d, t)) => (d, Some(t)),
        None => (cleaned, None),
    };

    let mut d_parts = date_part.split('-');
    let year = d_parts
        .next()
        .and_then(|p| p.parse::<i64>().ok())
        .ok_or_else(|| CliError::usage(format!("invalid ISO-8601 timestamp '{raw}'")))?;
    let month = d_parts
        .next()
        .and_then(|p| p.parse::<u32>().ok())
        .ok_or_else(|| CliError::usage(format!("invalid ISO-8601 timestamp '{raw}'")))?;
    let day = d_parts
        .next()
        .and_then(|p| p.parse::<u32>().ok())
        .ok_or_else(|| CliError::usage(format!("invalid ISO-8601 timestamp '{raw}'")))?;
    if d_parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(CliError::usage(format!(
            "invalid ISO-8601 date components in '{raw}'"
        )));
    }

    let (hour, min, sec) = if let Some(tp) = time_part {
        let mut t_parts = tp.split(':');
        let h = t_parts
            .next()
            .and_then(|p| p.parse::<u64>().ok())
            .ok_or_else(|| CliError::usage(format!("invalid ISO-8601 time in '{raw}'")))?;
        let m = t_parts
            .next()
            .and_then(|p| p.parse::<u64>().ok())
            .ok_or_else(|| CliError::usage(format!("invalid ISO-8601 time in '{raw}'")))?;
        let sc = t_parts
            .next()
            .and_then(|p| p.split('.').next())
            .and_then(|p| p.parse::<u64>().ok())
            .unwrap_or(0);
        if h > 23 || m > 59 || sc > 60 {
            return Err(CliError::usage(format!(
                "out-of-range ISO-8601 time in '{raw}'"
            )));
        }
        (h, m, sc)
    } else {
        (0, 0, 0)
    };

    let days = days_from_civil(year, month, day)?;
    let secs = days
        .checked_mul(86_400)
        .and_then(|v| v.checked_add(hour.saturating_mul(3_600)))
        .and_then(|v| v.checked_add(min.saturating_mul(60)))
        .and_then(|v| v.checked_add(sec))
        .ok_or_else(|| CliError::usage(format!("timestamp overflow for '{raw}'")))?;
    Ok(secs)
}

/// Howard Hinnant's exact integer civil-date -> days since `1970-01-01` conversion.
fn days_from_civil(year: i64, month: u32, day: u32) -> Result<u64, CliError> {
    let m = i64::from(month);
    let d = i64::from(day);
    let y = if m <= 2 { year.saturating_sub(1) } else { year };
    let era = (if y >= 0 { y } else { y.saturating_sub(399) })
        .checked_div(400)
        .unwrap_or(0);
    let yoe = y.saturating_sub(era.saturating_mul(400));
    let mp = if m > 2 {
        m.saturating_sub(3)
    } else {
        m.saturating_add(9)
    };
    let doy = 153i64
        .saturating_mul(mp)
        .saturating_add(2)
        .checked_div(5)
        .unwrap_or(0)
        .saturating_add(d.saturating_sub(1));
    let doe = yoe
        .saturating_mul(365)
        .saturating_add(yoe.checked_div(4).unwrap_or(0))
        .saturating_sub(yoe.checked_div(100).unwrap_or(0))
        .saturating_add(doy);
    let days = era
        .saturating_mul(146_097)
        .saturating_add(doe)
        .saturating_sub(719_468);
    u64::try_from(days).map_err(|_| CliError::usage("timestamp precedes 1970-01-01 Unix epoch"))
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{B256, U256, address};
    use hpm_domain::{
        AssetId, BlockRef, Chain, CostBasisMethod, Known, ProtocolId, UnknownReason,
        ValuationCompleteness, YieldComponentKind,
    };
    use hpm_indexer::history::{
        CacheOrigin, CashflowDirection, ExternalCashflowRecord, HistoricalBalanceEntry,
        WalletHistoryCheckpoint, WalletHistoryReport,
    };
    use hpm_indexer::{DiscoveredPositionKind, PositionActivityStatus};
    use hpm_runtime::runtime::populate_wallet_lot_ledger;

    use super::{
        enrich_reconcile_json, parse_cost_basis_arg, summarize_lot_ledger, write_reconcile_csv,
    };
    use crate::error::CliError;

    #[test]
    fn terminal_preview_counts_all_active_positions_and_keeps_full_exports() {
        use crate::output::OutputFormat;
        use alloy_primitives::Address;

        let positions: Vec<_> = (1u8..=16)
            .map(|id| hpm_indexer::DiscoveredPosition {
                protocol: ProtocolId::Weth,
                contract: Address::with_last_byte(id),
                kind: DiscoveredPositionKind::TokenBalance,
                status: match id {
                    1 => PositionActivityStatus::Unverified,
                    3 => PositionActivityStatus::HistoricalClosed,
                    _ => PositionActivityStatus::Active,
                },
                balance_or_shares: Known::Known(U256::from(id)),
                debt_amount: None,
                claimable_rewards: None,
                exchange_rate_e18: None,
                clmm_detail: None,
                lending_detail: None,
                yield_tag: YieldComponentKind::Principal,
                first_seen_block: None,
                last_seen_block: None,
            })
            .collect();
        for fmt in [OutputFormat::Human, OutputFormat::Compact] {
            let (active, preview) = super::summarize_positions(&positions, fmt, None);
            assert_eq!(active, 14);
            assert_eq!(preview.len(), 12);
            assert!(preview.iter().all(|row| row.status == "Active"));
            assert_eq!(
                preview.first().map(|row| row.contract),
                Some(Address::with_last_byte(2))
            );
            assert_eq!(
                preview.last().map(|row| row.contract),
                Some(Address::with_last_byte(14))
            );
        }
        for (fmt, export) in [
            (OutputFormat::Human, Some(std::path::Path::new("reports"))),
            (OutputFormat::Json, None),
            (OutputFormat::Ndjson, None),
        ] {
            let (active, full) = super::summarize_positions(&positions, fmt, export);
            assert_eq!(active, 14);
            assert!(
                full.iter()
                    .map(|row| row.contract)
                    .eq(positions.iter().map(|p| p.contract))
            );
        }
    }

    /// Pins the lot-ledger summary counts for transfer and distribution entries: a transfer-in lot
    /// is not an opening lot and a distribution is not a disposal.
    #[test]
    fn lot_summary_excludes_transfers_and_distributions_from_lot_counts() -> Result<(), String> {
        use hpm_accounting::{
            AcquisitionRequest, CashFlowKind, DisposalRequest, DistributionRequest, LotLedger,
            TransferRequest,
        };
        use hpm_domain::PositionId;

        let usdc = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
        let weth = address!("0x4200000000000000000000000000000000000006");
        let recipient = address!("0x5555555555555555555555555555555555555555");
        let asset = AssetId::erc20(Chain::Base, weth);
        let source = PositionId::new("source").map_err(|e| e.to_string())?;
        let vault = PositionId::new("vault").map_err(|e| e.to_string())?;
        let mut ledger = LotLedger::new(AssetId::erc20(Chain::Base, usdc), CostBasisMethod::Fifo);

        ledger
            .record_acquisition(AcquisitionRequest {
                lot_id: String::from("opening"),
                position_id: source.clone(),
                asset,
                timestamp_unix_secs: 1_760_000_000,
                quantity: U256::from(100u64),
                cost_base: U256::from(1_000u64),
                cash_flow_kind: CashFlowKind::InternalRebalance,
            })
            .map_err(|e| format!("opening lot: {e}"))?;
        ledger
            .record_internal_transfer(TransferRequest {
                transfer_id: String::from("t-1"),
                from_position_id: source.clone(),
                to_position_id: vault.clone(),
                asset,
                timestamp_unix_secs: 1_760_000_100,
                quantity: U256::from(40u64),
                specific_lot_id: None,
            })
            .map_err(|e| format!("transfer: {e}"))?;
        ledger
            .record_distribution(DistributionRequest {
                distribution_id: String::from("d-1"),
                position_id: source,
                asset,
                timestamp_unix_secs: 1_760_000_200,
                quantity: U256::from(10u64),
                value_base: U256::from(120u64),
                recipient,
                specific_lot_id: None,
            })
            .map_err(|e| format!("distribution: {e}"))?;
        ledger
            .record_disposal(&DisposalRequest {
                position_id: vault,
                asset,
                timestamp_unix_secs: 1_760_000_300,
                quantity: U256::from(20u64),
                proceeds_base: U256::from(260u64),
                specific_lot_id: None,
                cash_flow_kind: CashFlowKind::ExternalWithdrawal,
            })
            .map_err(|e| format!("disposal: {e}"))?;

        let summary = summarize_lot_ledger(&ledger, Vec::new(), CostBasisMethod::Fifo);
        let counts = (
            summary.cashflow_events_recorded,
            summary.opening_lot_count,
            summary.disposal_count,
        );
        if counts != (5, 1, 1) {
            return Err(format!(
                "expected (events, opening lots, disposals) = (5, 1, 1), got {counts:?}"
            ));
        }
        if !summary.accounting_complete {
            return Err(format!(
                "unexpected lot-accounting warnings: {:?}",
                summary.accounting_warnings
            ));
        }
        Ok(())
    }

    #[test]
    fn specific_id_cost_basis_fails_closed() -> Result<(), String> {
        for raw in ["specific_id", "specific-id", "specific"] {
            match parse_cost_basis_arg(raw) {
                Err(CliError::Usage { .. }) => {}
                other => {
                    return Err(format!(
                        "cost basis '{raw}' must fail closed with CliError::Usage, got {other:?}"
                    ));
                }
            }
        }
        Ok(())
    }

    fn sample_lot_ledger_summary() -> super::LotLedgerSummary {
        super::LotLedgerSummary {
            cost_basis_method: CostBasisMethod::Fifo,
            realized_pnl_base_raw: String::from("123456"),
            external_cashflow_base_raw: String::from("-50000"),
            remaining_cost_basis_base_raw: String::from("987654"),
            cashflow_events_recorded: 7,
            opening_lot_count: 2,
            disposal_count: 3,
            accounting_complete: false,
            accounting_warnings: vec![String::from("missing oracle quote at block 120")],
        }
    }

    fn write_sample_export(
        target: &std::path::Path,
        json: &str,
    ) -> Result<super::ExportedArtifacts, CliError> {
        let anchor = hpm_rpc::SnapshotHeader {
            chain: Chain::Base,
            block_number: 120,
            block_hash: B256::repeat_byte(1),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_760_000_000,
            base_fee_per_gas: 0,
            excess_blob_gas: None,
            prevrandao: None,
        };
        super::write_reconciliation_exports(
            target,
            Chain::Base,
            alloy_primitives::Address::repeat_byte(1),
            "block\r\n120\r\n",
            json,
            &[],
            &[],
            &sample_lot_ledger_summary(),
            &anchor,
        )
    }

    #[test]
    fn reconcile_csv_only_does_not_parse_json() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("nested/wallet.CsV");
        let files = write_sample_export(&path, "invalid JSON").expect("CSV export");
        assert_eq!(files.csv_path.as_deref(), path.to_str(), "CSV path");
        assert!(
            files.json_path.is_none() && files.summary_path.is_none(),
            "CSV only"
        );
        assert_eq!(
            std::fs::read_to_string(path).expect("read CSV"),
            "block,lot_accounting_complete,lot_accounting_warnings\r\n120,false,\"missing oracle quote at block 120\"\r\n",
            "preserve CSV warnings and CRLF"
        );
    }

    #[test]
    fn reconcile_csv_repeats_escaped_warnings_and_skips_blank_lines() {
        let mut summary = sample_lot_ledger_summary();
        summary.accounting_warnings = vec!["missing \"price\", ETH".into(), "line\n二".into()];
        let mut csv = Vec::new();
        write_reconcile_csv(&mut csv, "block\n120\r\n\r\n121", &summary).expect("CSV export");
        assert_eq!(
            csv,
            concat!(
                "block,lot_accounting_complete,lot_accounting_warnings\r\n",
                "120,false,\"missing \"\"price\"\", ETH | line\n二\"\r\n",
                "121,false,\"missing \"\"price\"\", ETH | line\n二\"\r\n",
            )
            .as_bytes(),
            "each row must contain the complete quoted warning field"
        );
    }

    #[test]
    fn reconcile_csv_handles_empty_and_complete_exports() {
        let mut summary = sample_lot_ledger_summary();
        summary.accounting_warnings.clear();
        summary.accounting_complete = true;
        let header = "block,lot_accounting_complete,lot_accounting_warnings\r\n";
        for (input, expected) in [
            ("", String::new()),
            ("block", header.to_owned()),
            ("block\r\n120\r\n", format!("{header}120,true,\"\"\r\n")),
        ] {
            let mut csv = Vec::new();
            write_reconcile_csv(&mut csv, input, &summary).expect("CSV export");
            assert_eq!(csv, expected.as_bytes(), "input {input:?}");
        }
    }

    #[test]
    fn reconcile_csv_streams_over_128_mib_and_propagates_flush_errors() {
        #[derive(Default)]
        struct Sink {
            bytes: usize,
            largest_write: usize,
        }
        impl std::io::Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.bytes += buf.len();
                self.largest_write = self.largest_write.max(buf.len());
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }

        let mut summary = sample_lot_ledger_summary();
        summary.accounting_warnings = vec!["w".repeat(128 * 1024)];
        let input = format!("block\n{}", "120\n".repeat(1024));
        let mut sink = Sink::default();
        let error = write_reconcile_csv(&mut sink, &input, &summary).expect_err("flush failure");
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe, "flush error");
        let header_len = b"block,lot_accounting_complete,lot_accounting_warnings\r\n".len();
        let row_len = b"120,false,\"\"\r\n".len() + 128 * 1024;
        assert_eq!(sink.bytes, header_len + 1024 * row_len, "all bytes sent");
        assert!(sink.largest_write <= row_len, "one warning field at a time");
    }

    #[test]
    fn reconcile_csv_reports_write_failure() {
        let mut full = [0_u8; 1];
        let error = write_reconcile_csv(
            full.as_mut_slice(),
            "block\n120",
            &sample_lot_ledger_summary(),
        )
        .expect_err("short destination");
        assert_eq!(error.kind(), std::io::ErrorKind::WriteZero, "write error");
    }

    #[test]
    fn reconcile_json_only_preserves_compact_bytes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("nested/wallet.JsOn");
        let files = write_sample_export(&path, r#"{"series":[]}"#).expect("JSON export");
        assert_eq!(files.json_path.as_deref(), path.to_str(), "JSON path");
        assert!(
            files.csv_path.is_none() && files.summary_path.is_none(),
            "JSON only"
        );
        let ledger = serde_json::to_string(&sample_lot_ledger_summary()).expect("lot summary");
        assert_eq!(
            std::fs::read_to_string(path).expect("read JSON"),
            format!(r#"{{"series":[],"lot_ledger":{ledger}}}"#),
            "preserve JSON field order and whitespace"
        );
    }

    #[test]
    fn reconcile_json_borrows_the_original_body_and_writes_exact_bytes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("wallet.json");
        let summary = sample_lot_ledger_summary();
        let compact = serde_json::to_string(&summary).expect("compact ledger");
        let pretty = serde_json::to_string_pretty(&summary)
            .expect("pretty ledger")
            .replace('\n', "\n  ");
        for (prefix, ending, suffix) in [
            (
                r#"  {"series":[ "二}" ]"#,
                "  } ",
                format!(r#","lot_ledger":{compact}}}"#),
            ),
            (
                "{\r\n  \"series\": [ ]",
                "\r\n}\r\n",
                format!(",\n  \"lot_ledger\": {pretty}\n}}"),
            ),
        ] {
            let input = format!("{prefix}{ending}");
            let (body, _) = enrich_reconcile_json(&input, &summary).expect("enrich JSON");
            assert_eq!(body, prefix, "borrow the entire original prefix");
            assert_eq!(body.as_ptr(), input.as_ptr(), "reuse the input allocation");

            std::fs::write(&path, [b'x'; 1024]).expect("seed longer JSON");
            write_sample_export(&path, &input).expect("JSON export");
            assert_eq!(
                std::fs::read_to_string(&path).expect("read JSON"),
                format!("{prefix}{suffix}"),
                "preserve original formatting and truncate stale bytes"
            );
        }
    }

    #[test]
    fn reconcile_json_create_error_keeps_write_context() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("wallet.json");
        std::fs::create_dir(&path).expect("block JSON creation");
        assert!(
            matches!(
                write_sample_export(&path, r#"{"series":[]}"#),
                Err(CliError::Io {
                    context: "write reconcile JSON",
                    ..
                })
            ),
            "retain JSON write context on file creation errors"
        );
    }

    #[test]
    fn reconcile_directory_writes_both_formats_and_summary() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let single = tmp.path().join("single.csv");
        std::fs::write(&single, [b'x'; 256]).expect("seed longer file");
        write_sample_export(&single, "{}").expect("replace single CSV");
        let single_csv = std::fs::read_to_string(single).expect("read single CSV");
        let stem = format!(
            "reconcile_base_{:x}",
            alloy_primitives::Address::repeat_byte(1)
        );
        for name in ["wallet", "wallet.other"] {
            let dir = tmp.path().join(name);
            let files = write_sample_export(&dir, "{}").expect("directory export");
            for (path, suffix) in [
                (files.csv_path, ".csv"),
                (files.json_path, ".json"),
                (files.summary_path, "_summary.json"),
            ] {
                let expected = dir.join(format!("{stem}{suffix}"));
                assert_eq!(path.as_deref(), expected.to_str(), "artifact path");
                let content = std::fs::read_to_string(expected).expect("read artifact");
                if suffix == ".csv" {
                    assert_eq!(content, single_csv, "directory and single CSV must match");
                }
                assert!(
                    content.contains("missing oracle quote at block 120"),
                    "{suffix} warning"
                );
            }
        }
    }

    #[test]
    fn reconcile_csv_create_error_stops_directory_export() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let stem = format!(
            "reconcile_base_{:x}",
            alloy_primitives::Address::repeat_byte(1)
        );
        let blocked = tmp.path().join(format!("{stem}.csv"));
        std::fs::create_dir(&blocked).expect("block CSV creation");
        for target in [&blocked, tmp.path()] {
            let error = write_sample_export(target, "{}").expect_err("CSV create failure");
            assert!(
                matches!(
                    error,
                    CliError::Io {
                        context: "write reconcile CSV",
                        ..
                    }
                ),
                "preserve CSV error context for {target:?}"
            );
        }
        assert_eq!(
            std::fs::read_dir(tmp.path())
                .expect("read directory")
                .count(),
            1,
            "no JSON artifacts after a failed CSV"
        );
    }

    #[test]
    fn reconcile_json_error_precedes_filesystem_changes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        for name in ["nested/wallet.json", "nested/wallet"] {
            let result = write_sample_export(&tmp.path().join(name), "{");
            assert!(
                matches!(result, Err(CliError::Codec { .. })),
                "{name} should fail"
            );
            assert!(
                !tmp.path().join("nested").exists(),
                "no partial export for {name}"
            );
        }
    }

    #[test]
    fn enrich_reconcile_json_streaming_matches_dom_reference_across_valid_cases()
    -> Result<(), String> {
        let summary = sample_lot_ledger_summary();
        let multi_checkpoint_pretty = serde_json::to_string_pretty(&serde_json::json!({
            "chain": "base",
            "owner": "0x1111111111111111111111111111111111111111",
            "series": [
                { "block": 100, "nav": "1000000", "nested": { "lot_ledger": "preserved" } },
                { "block": 200, "nav": "1250000", "warnings": [] }
            ],
            "summary": { "twr_bps": 2500, "complete": true }
        }))
        .map_err(|e| format!("serialize fixture: {e}"))?;
        let escaped_lot_ledger = format!(
            "{{\"series\":[],\"lot{}u005fledger\":{{\"stale\":true}}}}",
            '\\'
        );
        let valid_cases = [
            ("multi_checkpoint_pretty", multi_checkpoint_pretty.as_str()),
            (
                "compact_single_line",
                r#"{"series":[{"block":1}],"ok":true}"#,
            ),
            ("empty_compact", "{}"),
            ("empty_spaced", "  {   }  "),
            ("empty_multiline", "{\n}\n"),
            (
                "crlf_multiline",
                "{\r\n  \"a\": 1,\r\n  \"b\": [2, 3]\r\n}\r\n",
            ),
            (
                "overwrite_lot_ledger",
                r#"{"series":[],"lot_ledger":{"stale":true}}"#,
            ),
            ("overwrite_escaped_lot_ledger", escaped_lot_ledger.as_str()),
            (
                "nested_lot_ledger",
                "{\n  \"inner\": {\n    \"lot_ledger\": 1\n  }\n}",
            ),
            ("non_object_array", "[1, 2, {\"a\": true}]"),
            ("non_object_number", "123"),
            ("non_object_float", "12.5"),
            ("non_object_string", "\"plain\""),
            ("non_object_null", "null"),
        ];
        for (label, input) in valid_cases {
            let (body, suffix) = enrich_reconcile_json(input, &summary)
                .map_err(|e| format!("{label}: fast failed: {e}"))?;
            let fast = format!("{body}{suffix}");
            let dom = super::enrich_reconcile_json_dom_fallback(input, &summary)
                .map_err(|e| format!("{label}: dom failed: {e}"))?;
            let fast_val: serde_json::Value = serde_json::from_str(&fast)
                .map_err(|e| format!("{label}: fast JSON invalid: {e}\n{fast}"))?;
            let dom_val: serde_json::Value = serde_json::from_str(&dom)
                .map_err(|e| format!("{label}: dom JSON invalid: {e}"))?;
            if fast_val != dom_val {
                return Err(format!(
                    "{label}: Value mismatch\nfast={fast_val}\ndom={dom_val}"
                ));
            }
            let fast_canon =
                serde_json::to_vec(&fast_val).map_err(|e| format!("{label}: canon fast: {e}"))?;
            let dom_canon =
                serde_json::to_vec(&dom_val).map_err(|e| format!("{label}: canon dom: {e}"))?;
            if fast_canon != dom_canon {
                return Err(format!("{label}: canonical JSON byte mismatch"));
            }
        }
        let (body, suffix) = enrich_reconcile_json("{}", &summary)
            .map_err(|e| format!("compact empty failed: {e}"))?;
        let compact_out = format!("{body}{suffix}");
        if compact_out.contains('\n') {
            return Err(format!(
                "compact {{}} should stay single-line: {compact_out}"
            ));
        }
        let (body, suffix) = enrich_reconcile_json(&multi_checkpoint_pretty, &summary)
            .map_err(|e| format!("pretty failed: {e}"))?;
        let pretty_out = format!("{body}{suffix}");
        if !pretty_out.contains("\n  \"lot_ledger\": {\n") {
            return Err(format!("pretty output lost indentation:\n{pretty_out}"));
        }
        Ok(())
    }

    #[test]
    fn enrich_reconcile_json_streaming_fails_closed_on_malformed_json() -> Result<(), String> {
        let summary = sample_lot_ledger_summary();
        for bad in [
            "",
            "{",
            "{invalid}",
            r#"{"a": 1,}"#,
            r#"{"a": 1} trailing"#,
            "[1, 2,]",
            r#"{"a": [1, 2"#,
        ] {
            match (
                enrich_reconcile_json(bad, &summary),
                super::enrich_reconcile_json_dom_fallback(bad, &summary),
            ) {
                (Err(CliError::Codec { .. }), Err(CliError::Codec { .. })) => {}
                (f, d) => {
                    return Err(format!(
                        "malformed {bad:?} parity mismatch: fast={f:?}, dom={d:?}"
                    ));
                }
            }
        }
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "constructs synthetic start-block holding + partial/unpriced outflows and verifies LotLedgerSummary + CSV + JSON enrichment"
    )]
    fn lot_summary_reconciles_opening_lots_and_surfaces_warnings_in_csv_and_json()
    -> Result<(), String> {
        let owner = address!("0x1111111111111111111111111111111111111111");
        let usdc = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
        let weth = address!("0x4200000000000000000000000000000000000006");
        let base_asset = AssetId::erc20(Chain::Base, usdc);

        let start_cp = WalletHistoryCheckpoint {
            block_ref: BlockRef {
                chain: Chain::Base,
                number: 100,
                hash: B256::repeat_byte(0x01),
                parent_hash: B256::repeat_byte(0x00),
                state_root: B256::ZERO,
                timestamp: 1_760_000_000,
            },
            native_balance: Known::Known(U256::ZERO),
            native_value_base: Known::Known(U256::ZERO),
            balances: vec![HistoricalBalanceEntry {
                contract: weth,
                protocol: ProtocolId::Weth,
                kind: DiscoveredPositionKind::TokenBalance,
                yield_tag: YieldComponentKind::Principal,
                status: PositionActivityStatus::Active,
                quantity: Known::Known(U256::from(100u64)),
                debt: None,
                rewards: None,
                exchange_rate_e18: None,
                value_base: Known::Known(U256::from(1_000u64)),
            }],
            external_cashflows: Vec::new(),
            total_mark_base: Known::Known(U256::from(1_000u64)),
            completeness: ValuationCompleteness::Complete,
            origin: CacheOrigin::RpcArchive,
        };
        let partial_outflow = ExternalCashflowRecord {
            block_number: 110,
            timestamp: 1_760_000_100,
            tx_hash: B256::repeat_byte(0x02),
            log_index: 0,
            protocol: ProtocolId::Weth,
            asset: weth,
            direction: CashflowDirection::Outflow,
            amount_raw: U256::from(40u64),
            amount_base: Known::Known(U256::from(500u64)),
        };
        let unpriced_outflow = ExternalCashflowRecord {
            block_number: 120,
            timestamp: 1_760_000_200,
            tx_hash: B256::repeat_byte(0x03),
            log_index: 1,
            protocol: ProtocolId::Weth,
            asset: weth,
            direction: CashflowDirection::Outflow,
            amount_raw: U256::from(10u64),
            amount_base: Known::Unknown(UnknownReason::MissingOraclePrice),
        };

        let history = WalletHistoryReport {
            chain: Chain::Base,
            owner,
            base_currency: base_asset,
            from_ts: 1_760_000_000,
            to_ts: 1_760_000_200,
            checkpoints: vec![start_cp],
            all_cashflows: vec![partial_outflow, unpriced_outflow],
            rpc_timestamp_resolutions: 1,
            cached_timestamp_resolutions: 0,
        };

        let (ledger, warnings) = populate_wallet_lot_ledger(&history, CostBasisMethod::Fifo, 0)
            .map_err(|e| format!("populate_wallet_lot_ledger: {e}"))?;
        let summary = summarize_lot_ledger(&ledger, warnings, CostBasisMethod::Fifo);

        if summary.opening_lot_count != 1 {
            return Err(format!(
                "expected 1 opening carry-in lot from start block, got {}",
                summary.opening_lot_count
            ));
        }
        if summary.disposal_count != 1 {
            return Err(format!(
                "expected 1 priced disposal against opening lot, got {}",
                summary.disposal_count
            ));
        }
        if summary.accounting_complete {
            return Err(String::from(
                "unpriced cashflow must mark accounting_complete = false",
            ));
        }
        if summary.accounting_warnings.is_empty() {
            return Err(String::from("expected explicit accounting warning"));
        }

        let mut bytes = Vec::new();
        write_reconcile_csv(&mut bytes, "col_a,col_b\r\n1,2\r\n", &summary)
            .map_err(|e| format!("write CSV: {e}"))?;
        let csv = std::str::from_utf8(&bytes).map_err(|e| format!("CSV encoding: {e}"))?;
        let lines: Vec<&str> = csv.lines().collect();
        if lines.len() != 2 {
            return Err(format!("expected 2 CSV lines, got {}", lines.len()));
        }
        let header = lines.first().copied().unwrap_or("");
        let row = lines.get(1).copied().unwrap_or("");
        if !header.ends_with(",lot_accounting_complete,lot_accounting_warnings") {
            return Err(format!("unexpected enriched CSV header: {header}"));
        }
        if !row.contains(",false,\"") {
            return Err(format!(
                "enriched CSV row missing incomplete lot warning flag: {row}"
            ));
        }

        let (body, suffix) = enrich_reconcile_json("{\"series\":[]}", &summary)
            .map_err(|e| format!("enrich_reconcile_json: {e}"))?;
        let enriched_json = format!("{body}{suffix}");
        let parsed: serde_json::Value = serde_json::from_str(&enriched_json)
            .map_err(|e| format!("parse enriched json: {e}"))?;
        if parsed
            .get("lot_ledger")
            .and_then(|l| l.get("accounting_complete"))
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        {
            return Err(format!(
                "enriched JSON missing lot_ledger.accounting_complete=false: {parsed}"
            ));
        }
        Ok(())
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end mock RPC test verifying parallel analyze boundary resolution and equal-bound short-circuit"
    )]
    async fn resolve_analyze_boundary_headers_parallel_parity_and_equal_short_circuit()
    -> Result<(), String> {
        use std::collections::BTreeMap;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use hpm_indexer::IndexerStore;
        use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;
        use tokio::sync::oneshot;

        let base_ts: u64 = 1_700_000_000;
        let step_secs: u64 = 12;
        let lo_blk: u64 = 2_000_000;
        let hi_blk: u64 = lo_blk.saturating_add(256);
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
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 16 * 1024];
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
                            let tag = req
                                .get("params")
                                .and_then(serde_json::Value::as_array)
                                .and_then(|p| p.first())
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("latest");
                            let num = if tag == "latest" {
                                hi_blk
                            } else {
                                u64::from_str_radix(tag.trim_start_matches("0x"), 16)
                                    .unwrap_or(hi_blk)
                            };
                            let ts = base_ts.saturating_add(num.saturating_mul(step_secs));
                            let mut hash_b = [0u8; 32];
                            hash_b[0] = 0xAC;
                            hash_b[24..32].copy_from_slice(&num.to_be_bytes());
                            let mut parent_b = [0u8; 32];
                            parent_b[0] = 0xAC;
                            parent_b[24..32]
                                .copy_from_slice(&num.saturating_sub(1).to_be_bytes());
                            let zero32 = format!("0x{:064x}", 0u64);
                            let zero_bloom = format!("0x{}", "00".repeat(256));
                            let resp_body = serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "number": format!("0x{num:x}"),
                                    "hash": format!("0x{}", hex::encode(hash_b)),
                                    "parentHash": format!("0x{}", hex::encode(parent_b)),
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
                                    "timestamp": format!("0x{ts:x}"),
                                    "baseFeePerGas": "0x3b9aca00",
                                    "blobGasUsed": "0x0",
                                    "excessBlobGas": "0x0",
                                    "mixHash": format!("0x{:064x}", 0x42u64),
                                    "transactions": [],
                                    "uncles": []
                                }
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

        let from_ts = base_ts.saturating_add((lo_blk.saturating_add(48)).saturating_mul(step_secs));
        let to_ts = base_ts.saturating_add((lo_blk.saturating_add(200)).saturating_mul(step_secs));

        let tmp_par = tempfile::tempdir().map_err(|e| format!("tempdir par: {e}"))?;
        let store_par =
            IndexerStore::open(tmp_par.path()).map_err(|e| format!("store par: {e}"))?;
        let (start_par, end_par) = super::resolve_analyze_boundary_headers(
            &erpc,
            &store_par,
            Chain::EthereumMainnet,
            from_ts,
            to_ts,
            lo_blk,
            hi_blk,
        )
        .await
        .map_err(|e| format!("parallel boundary resolve failed: {e}"))?;

        if start_par.header.block_number != lo_blk.saturating_add(48)
            || end_par.header.block_number != lo_blk.saturating_add(200)
        {
            return Err(format!(
                "unexpected resolved blocks: ({}, {})",
                start_par.header.block_number, end_par.header.block_number
            ));
        }

        // Equal bounds must short-circuit to 1 binary search.
        let tmp_eq = tempfile::tempdir().map_err(|e| format!("tempdir eq: {e}"))?;
        let store_eq = IndexerStore::open(tmp_eq.path()).map_err(|e| format!("store eq: {e}"))?;
        calls.store(0, Ordering::Relaxed);
        let (eq_s, eq_e) = super::resolve_analyze_boundary_headers(
            &erpc,
            &store_eq,
            Chain::EthereumMainnet,
            from_ts,
            from_ts,
            lo_blk,
            hi_blk,
        )
        .await
        .map_err(|e| format!("equal boundary resolve failed: {e}"))?;
        let eq_calls = calls.load(Ordering::Relaxed);
        let _ = stop_tx.send(());

        if eq_s.header != eq_e.header || eq_s.header.block_number != lo_blk.saturating_add(48) {
            return Err(format!(
                "equal bounds mismatch: ({}, {})",
                eq_s.header.block_number, eq_e.header.block_number
            ));
        }
        if eq_calls > 12 {
            return Err(format!(
                "equal bounds should short-circuit to 1 binary search, used {eq_calls} RPCs"
            ));
        }
        Ok(())
    }
}
