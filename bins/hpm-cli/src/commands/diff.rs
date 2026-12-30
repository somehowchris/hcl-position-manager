//! `hpm diff` — Terraform-style desired HCL vs live observed position delta (`SPEC-09 §3.2 #6`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::future::{Future, poll_fn};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::str::FromStr as _;
use std::task::Poll;

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, U256};
use bytes::Bytes;
use clap::Args;
use hpm_domain::{
    AssetKind, Diagnostic, FileId, Known, ProtocolId, SourceFile, UnavailableReason, UnknownReason,
    UnsupportedReason,
};
use hpm_execution_ir::{IrOp, ValueId};
use hpm_flow::{
    DesiredPositionSpec, ObservedPositionState, PositionChangeKind, PositionDiff,
    reconcile_positions,
};
use hpm_hcl::{
    CompileMode, CompiledCallArgValue, CompiledProgram, compile_source, render_envelope,
};
use hpm_indexer::{WalletDiscoveryRequest, discover_wallet_positions};
use serde::Serialize;

use crate::error::CliError;
use crate::lowering_bridge::{DEFAULT_PREVIEW_SENDER, infer_primary_chain};
use crate::output::{
    JsonMode, OutputFormat, TerminalStyle, effective_output_format, glyphs, write_stderr_line,
    write_stdout_json, write_stdout_line,
};
use crate::rpc_bridge::connect_chain_rpc;
use crate::workspace::{WorkspaceRegistries, chain_slug, parse_var_bindings};

/// Arguments for `hpm diff`.
#[derive(Args, Debug)]
pub struct DiffArgs {
    /// Path to the target `.hcl` strategy file.
    pub file: PathBuf,
    /// Optional explicit RPC URL to observe live onchain balances (strictly RPC-only).
    #[arg(long)]
    pub rpc_url: Option<String>,
    /// Optional wallet owner address override (`0x...`).
    #[arg(long)]
    pub owner: Option<String>,
    /// Input variable bindings (`KEY=VALUE`).
    #[arg(long = "var")]
    pub vars: Vec<String>,
    /// Emit machine-readable JSON diff report.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct DiffJsonReport {
    schema_version: &'static str,
    file: String,
    program_id: String,
    owner: Address,
    observation_source: &'static str,
    to_create: usize,
    to_update: usize,
    to_destroy: usize,
    unchanged: usize,
    diffs: Vec<PositionDiff>,
    diagnostics: Vec<Diagnostic>,
}

/// Executes `hpm diff`.
///
/// # Errors
///
/// Returns [`CliError::Compile`] if HCL fails compilation, or [`CliError::RpcOrIndex`] if live
/// RPC observation fails.
#[expect(
    clippy::too_many_lines,
    reason = "orchestrates HCL compile, optional RPC wallet discovery, state reconciliation, and Terraform-style diff output"
)]
pub async fn run(
    args: &DiffArgs,
    workspace_root: Option<&Path>,
    erpc_base_url: &str,
    global_format: OutputFormat,
    style: TerminalStyle,
) -> Result<(), CliError> {
    let source_text =
        fs::read_to_string(&args.file).map_err(|e| CliError::io("read HCL strategy file", e))?;
    let file_display = format!("{}", args.file.display());
    let source = SourceFile::new(FileId(0), file_display.as_str(), source_text.as_str())?;
    let input_bindings = parse_var_bindings(&args.vars)?;

    let regs = WorkspaceRegistries::load(workspace_root)?;
    let mut opts = regs
        .protocols
        .into_compile_options_for_strategy(CompileMode::Plan, &source_text);
    opts.input_bindings = input_bindings;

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
            detail: String::from("compiler produced no program"),
        });
    };

    let owner = match &args.owner {
        Some(raw) => Address::from_str(raw.trim())
            .map_err(|_| CliError::usage(format!("invalid --owner address '{raw}'")))?,
        None => program
            .workspace
            .default_owner
            .filter(|a| !a.is_zero())
            .unwrap_or(DEFAULT_PREVIEW_SENDER),
    };

    // Derive desired position specs directly from compiled HCL IR actions + compiled call amounts.
    let target_amounts = derive_desired_position_targets(&program);
    let mut desired = Vec::with_capacity(program.positions.len());
    for pos in &program.positions {
        let target_amt = target_amounts
            .get(pos.id.as_str())
            .copied()
            .unwrap_or(U256::ZERO);
        desired.push(DesiredPositionSpec {
            position_id: hpm_domain::PositionId::new(pos.id.as_str())?,
            chain: pos.chain,
            protocol: pos.protocol.unwrap_or(ProtocolId::Weth),
            asset: pos.receipt_asset,
            target_amount: target_amt,
            hysteresis_amount: U256::ZERO,
            params_hash: B256::ZERO,
        });
    }

    let (observed, observation_source) = if let Some(rpc_url) = args.rpc_url.as_deref() {
        let chain = infer_primary_chain(&program);
        let managed = connect_chain_rpc(chain, Some(rpc_url), erpc_base_url).await?;
        let erpc = managed.client();
        let header = erpc
            .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
            .await?;
        let scan_from = header.block_number.saturating_sub(100);
        let mut disc_req =
            WalletDiscoveryRequest::new(chain, owner, scan_from, header.block_number);
        // Share the pin with fallback balance reads. Discovery still checks it after scanning logs.
        disc_req.snapshot_header = Some(header);
        let disc =
            discover_wallet_positions(erpc.as_ref(), regs.contracts.as_ref(), None, &disc_req)
                .await?;

        let mut by_contract: BTreeMap<Address, Known<U256>> = BTreeMap::new();
        for p in disc.positions {
            by_contract.insert(p.contract, p.balance_or_shares);
        }

        let mut missing_tokens: Vec<Address> = Vec::new();
        let mut seen_missing: BTreeSet<Address> = BTreeSet::new();
        for spec in &desired {
            if let AssetKind::Erc20(addr) = spec.asset.kind
                && !by_contract.contains_key(&addr)
                && seen_missing.insert(addr)
            {
                missing_tokens.push(addr);
            }
        }
        if !missing_tokens.is_empty() {
            let fetched =
                query_erc20_balances_pinned_batch(erpc.as_ref(), &header, &missing_tokens, owner)
                    .await;
            for (addr, bal) in fetched {
                let _ = by_contract.insert(addr, bal);
            }
        }

        let mut matched_contracts: BTreeSet<Address> = BTreeSet::new();
        let mut obs_list = Vec::with_capacity(desired.len());
        for spec in &desired {
            let obs_amt = match spec.asset.kind {
                AssetKind::Native => copy_known_u256(&disc.native_balance),
                AssetKind::Erc20(addr) => {
                    matched_contracts.insert(addr);
                    by_contract.get(&addr).map_or(
                        Known::Unavailable(UnavailableReason::RpcTimeout),
                        copy_known_u256,
                    )
                }
            };
            obs_list.push(ObservedPositionState {
                position_id: hpm_domain::PositionId::new(spec.position_id.as_str())?,
                observed_amount: obs_amt,
                params_hash: B256::ZERO,
            });
        }

        // Surface live discovered positions absent from desired HCL so `reconcile_positions`
        // emits `- destroy` instead of silently ignoring unmanaged live holdings.
        for (&contract, bal) in &by_contract {
            if matched_contracts.contains(&contract) {
                continue;
            }
            let non_zero = match bal {
                Known::Known(v) | Known::Stale { value: v, .. } => !v.is_zero(),
                Known::Unknown(_) | Known::Unsupported(_) | Known::Unavailable(_) => false,
            };
            if non_zero {
                obs_list.push(ObservedPositionState {
                    position_id: hpm_domain::PositionId::new(format!(
                        "observed.{}.{contract:#x}",
                        chain_slug(chain)
                    ))?,
                    observed_amount: copy_known_u256(bal),
                    params_hash: B256::ZERO,
                });
            }
        }
        (obs_list, "live_rpc")
    } else {
        // Offline clean-slate baseline diff (no prior state observed).
        (Vec::new(), "offline_baseline")
    };

    let recon = reconcile_positions(&desired, &observed, 0);

    let mut to_create = 0usize;
    let mut to_update = 0usize;
    let mut to_destroy = 0usize;
    let mut unchanged = 0usize;
    for d in &recon.diffs {
        match d.change {
            PositionChangeKind::Create => to_create = to_create.saturating_add(1),
            PositionChangeKind::Increase
            | PositionChangeKind::Decrease
            | PositionChangeKind::UpdateInPlace => to_update = to_update.saturating_add(1),
            PositionChangeKind::Destroy => to_destroy = to_destroy.saturating_add(1),
            PositionChangeKind::NoOp => unchanged = unchanged.saturating_add(1),
        }
    }

    let report = DiffJsonReport {
        schema_version: hpm_domain::SCHEMA_VERSION,
        file: file_display,
        program_id: format!("{:#x}", program.program_id.0),
        owner,
        observation_source,
        to_create,
        to_update,
        to_destroy,
        unchanged,
        diffs: recon.diffs,
        diagnostics: recon.diagnostics,
    };

    let json_mode = if args.json {
        JsonMode::ForceJson
    } else {
        JsonMode::UseGlobal
    };
    let fmt = effective_output_format(global_format, json_mode);
    if matches!(fmt, OutputFormat::Json | OutputFormat::Ndjson) {
        return write_stdout_json(&report, fmt);
    }

    write_stdout_line(&format!(
        "{} HPM State Diff — {} (owner={:#x} · source={})",
        style.signal(glyphs::LIVE),
        report.file,
        report.owner,
        report.observation_source,
    ))?;
    for d in &report.diffs {
        let (sym, verb) = match d.change {
            PositionChangeKind::Create => ("+", "create"),
            PositionChangeKind::Increase => ("~", "increase"),
            PositionChangeKind::Decrease => ("~", "decrease"),
            PositionChangeKind::UpdateInPlace => ("~", "update"),
            PositionChangeKind::Destroy => ("−", "destroy"),
            PositionChangeKind::NoOp => ("=", "no-op"),
        };
        let obs_str = d
            .observed_amount
            .map_or_else(|| String::from("unavailable"), |v| format!("{v}"));
        write_stdout_line(&format!(
            "  [{sym}] {verb:<8} {:<26} ({:<7} · {:?}) observed={obs_str} -> target={} (delta={})",
            d.position_id.as_str(),
            chain_slug(d.chain),
            d.protocol,
            d.target_amount,
            d.delta_amount,
        ))?;
    }
    for diag in &report.diagnostics {
        write_stdout_line(&format!(
            "  {} [{}] {}",
            style.warn(glyphs::WARN),
            diag.code,
            diag.message
        ))?;
    }
    write_stdout_line(&format!(
        "Plan delta: {} to create, {} to update, {} to destroy, {} unchanged ({} blocked)",
        report.to_create,
        report.to_update,
        report.to_destroy,
        report.unchanged,
        report.diagnostics.len(),
    ))
}

const fn copy_known_u256(known: &Known<U256>) -> Known<U256> {
    match known {
        Known::Known(v) => Known::Known(*v),
        Known::Stale {
            value,
            observed_at,
            older_than_blocks,
        } => Known::Stale {
            value: *value,
            observed_at: *observed_at,
            older_than_blocks: *older_than_blocks,
        },
        Known::Unknown(r) => Known::Unknown(match r {
            UnknownReason::UnboundInput => UnknownReason::UnboundInput,
            UnknownReason::MissingOraclePrice => UnknownReason::MissingOraclePrice,
            _ => UnknownReason::NotYetObserved,
        }),
        Known::Unsupported(r) => Known::Unsupported(match r {
            UnsupportedReason::ChainUnsupported => UnsupportedReason::ChainUnsupported,
            _ => UnsupportedReason::ProtocolUnsupported,
        }),
        Known::Unavailable(r) => Known::Unavailable(match r {
            UnavailableReason::ArchiveUnavailable => UnavailableReason::ArchiveUnavailable,
            UnavailableReason::ViewCallReverted => UnavailableReason::ViewCallReverted,
            UnavailableReason::MissingWitness => UnavailableReason::MissingWitness,
            _ => UnavailableReason::RpcTimeout,
        }),
    }
}

fn decode_const_literal_u256(canonical_bytes: &[u8]) -> Option<U256> {
    if canonical_bytes.first() == Some(&2)
        && canonical_bytes.len() == 33
        && let Some(slice) = canonical_bytes.get(1..33)
    {
        return Some(U256::from_be_slice(slice));
    }
    if canonical_bytes.first() == Some(&11)
        && canonical_bytes.len() >= 34
        && let Some(colon_idx) = canonical_bytes.len().checked_sub(33)
        && canonical_bytes.get(colon_idx) == Some(&b':')
        && let Some(slice) = canonical_bytes.get(colon_idx.saturating_add(1)..)
        && slice.len() == 32
    {
        return Some(U256::from_be_slice(slice));
    }
    if !canonical_bytes.is_empty() && canonical_bytes.iter().all(u8::is_ascii_digit) {
        return core::str::from_utf8(canonical_bytes)
            .ok()
            .and_then(|s| U256::from_str_radix(s, 10).ok());
    }
    None
}

fn encode_erc20_balance_of_calldata(owner: Address) -> Bytes {
    // ABI-encode ERC-20 `balanceOf(address)` (`0x70a08231` + 32-byte left-padded `owner`).
    let mut calldata = [0u8; 36];
    calldata[0] = 0x70;
    calldata[1] = 0xa0;
    calldata[2] = 0x82;
    calldata[3] = 0x31;
    calldata[16..36].copy_from_slice(owner.as_slice());
    Bytes::copy_from_slice(&calldata)
}

fn decode_erc20_balance_word(raw: &[u8]) -> Known<U256> {
    if raw.len() >= 32
        && let Some(word) = raw.get(0..32)
    {
        Known::Known(U256::from_be_slice(word))
    } else {
        Known::Unavailable(UnavailableReason::RpcTimeout)
    }
}

async fn query_erc20_balance_pinned_with_calldata(
    erpc: &hpm_rpc::ErpcClient,
    header: &hpm_rpc::SnapshotHeader,
    token: Address,
    calldata: Bytes,
) -> Known<U256> {
    erpc.eth_call_pinned(header, token, calldata)
        .await
        .map_or(Known::Unavailable(UnavailableReason::RpcTimeout), |raw| {
            decode_erc20_balance_word(raw.as_ref())
        })
}

/// Queries ERC-20 `balanceOf(owner)` for all distinct `tokens` at the pinned EIP-1898 `header`
/// in a single `Multicall3.aggregate3` RPC pass, falling back to individual `eth_call_pinned`
/// queries only if Multicall3 is unavailable on the target chain/fork.
/// Maximum concurrent fallback ERC-20 `balanceOf` RPCs polled simultaneously when Multicall3 is
/// unavailable or fails.
const MAX_CONCURRENT_BALANCE_FALLBACKS: usize = 16;

async fn join_all_bounded<F, T>(
    max_concurrency: usize,
    futures: impl IntoIterator<Item = F>,
) -> Vec<T>
where
    F: Future<Output = T>,
{
    let limit = max_concurrency.max(1);
    let mut queued = futures.into_iter().enumerate();
    let (lower_hint, _) = queued.size_hint();
    let mut active: Vec<(usize, Pin<Box<F>>)> = Vec::with_capacity(limit.min(lower_hint.max(1)));
    let mut results: Vec<Option<T>> = Vec::with_capacity(lower_hint);

    while active.len() < limit {
        let Some((idx, fut)) = queued.next() else {
            break;
        };
        if results.len() <= idx {
            results.resize_with(idx.saturating_add(1), || None);
        }
        active.push((idx, Box::pin(fut)));
    }

    poll_fn(|cx| {
        let mut cursor = 0;
        while cursor < active.len() {
            let poll_res = match active.get_mut(cursor) {
                Some((_, fut)) => fut.as_mut().poll(cx),
                None => break,
            };
            match poll_res {
                Poll::Pending => {
                    cursor = cursor.saturating_add(1);
                }
                Poll::Ready(value) => {
                    let (idx, _) = active.swap_remove(cursor);
                    if let Some(slot) = results.get_mut(idx) {
                        *slot = Some(value);
                    }
                    if let Some((next_idx, next_fut)) = queued.next() {
                        if results.len() <= next_idx {
                            results.resize_with(next_idx.saturating_add(1), || None);
                        }
                        active.push((next_idx, Box::pin(next_fut)));
                    }
                }
            }
        }
        if active.is_empty() {
            let collected = results.iter_mut().filter_map(Option::take).collect();
            Poll::Ready(collected)
        } else {
            Poll::Pending
        }
    })
    .await
}

pub(crate) async fn query_erc20_balances_pinned_batch(
    erpc: &hpm_rpc::ErpcClient,
    header: &hpm_rpc::SnapshotHeader,
    tokens: &[Address],
    owner: Address,
) -> BTreeMap<Address, Known<U256>> {
    let mut results = BTreeMap::new();
    if tokens.is_empty() {
        return results;
    }

    let mut unique_tokens = Vec::with_capacity(tokens.len());
    let mut seen = BTreeSet::new();
    for &token in tokens {
        if seen.insert(token) {
            unique_tokens.push(token);
        }
    }

    let calldata = encode_erc20_balance_of_calldata(owner);
    if let &[single] = unique_tokens.as_slice() {
        let bal = query_erc20_balance_pinned_with_calldata(erpc, header, single, calldata).await;
        let _ = results.insert(single, bal);
        return results;
    }

    let reqs: Vec<hpm_rpc::MulticallRequest> = unique_tokens
        .iter()
        .map(|&token| hpm_rpc::MulticallRequest::allow_failure(token, Bytes::clone(&calldata)))
        .collect();

    if let Ok(mc_results) = erpc.multicall3_pinned(header, &reqs).await
        && mc_results.len() == unique_tokens.len()
    {
        for (&token, res) in unique_tokens.iter().zip(mc_results) {
            let known = if res.succeeded {
                decode_erc20_balance_word(res.return_data.as_ref())
            } else {
                Known::Unavailable(UnavailableReason::RpcTimeout)
            };
            let _ = results.insert(token, known);
        }
        return results;
    }

    // Graceful bounded-concurrency fallback if the target chain/fork has no Multicall3 deployment
    // or aggregate3 fails.
    let fetched = join_all_bounded(
        MAX_CONCURRENT_BALANCE_FALLBACKS,
        unique_tokens.iter().map(|&token| {
            let calldata = Bytes::clone(&calldata);
            async move {
                let bal =
                    query_erc20_balance_pinned_with_calldata(erpc, header, token, calldata).await;
                (token, bal)
            }
        }),
    )
    .await;
    for (token, bal) in fetched {
        let _ = results.insert(token, bal);
    }
    results
}

const NO_NEXT_TARGET_EVENT: usize = usize::MAX;

#[derive(Clone, Copy)]
enum IrTargetOp {
    Add,
    Sub,
}

#[derive(Clone, Copy)]
struct IrTargetEvent {
    amount: U256,
    op: IrTargetOp,
}

struct AddressBucket {
    head: usize,
    // None once this address has events from more than one protocol.
    only_protocol: Option<ProtocolId>,
}

// Each head identifies a complete list within one immutable index. Keep the
// slots distinct: the same event can head different address and protocol lists.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct IrTargetHeads<'a> {
    pool: Option<&'a usize>,
    receipt: Option<&'a usize>,
    protocol: Option<&'a usize>,
    swap: Option<&'a usize>,
}

struct IrTargetIndex {
    events: Vec<IrTargetEvent>,
    head_by_addr: std::collections::HashMap<(hpm_domain::Chain, Address), AddressBucket>,
    next_by_addr: Vec<usize>,
    head_by_proto: std::collections::HashMap<(hpm_domain::Chain, ProtocolId), usize>,
    next_by_proto: Vec<usize>,
    head_by_swap: std::collections::HashMap<(hpm_domain::Chain, hpm_domain::AssetId), usize>,
    next_by_swap: Vec<usize>,
}

impl IrTargetIndex {
    fn push_protocol_event(
        &mut self,
        chain: hpm_domain::Chain,
        protocol: ProtocolId,
        target: Address,
        amount: U256,
        op: IrTargetOp,
    ) {
        let ev_idx = self.events.len();
        self.events.push(IrTargetEvent { amount, op });
        let bucket = self
            .head_by_addr
            .entry((chain, target))
            .or_insert(AddressBucket {
                head: NO_NEXT_TARGET_EVENT,
                only_protocol: Some(protocol),
            });
        if bucket.only_protocol != Some(protocol) {
            bucket.only_protocol = None;
        }
        self.next_by_addr.push(bucket.head);
        bucket.head = ev_idx;
        let prev_proto = self
            .head_by_proto
            .insert((chain, protocol), ev_idx)
            .unwrap_or(NO_NEXT_TARGET_EVENT);
        self.next_by_proto.push(prev_proto);
        self.next_by_swap.push(NO_NEXT_TARGET_EVENT);
    }

    fn push_swap_event(
        &mut self,
        chain: hpm_domain::Chain,
        asset_out: hpm_domain::AssetId,
        amount: U256,
    ) {
        let ev_idx = self.events.len();
        self.events.push(IrTargetEvent {
            amount,
            op: IrTargetOp::Add,
        });
        self.next_by_addr.push(NO_NEXT_TARGET_EVENT);
        self.next_by_proto.push(NO_NEXT_TARGET_EVENT);
        let prev_swap = self
            .head_by_swap
            .insert((chain, asset_out), ev_idx)
            .unwrap_or(NO_NEXT_TARGET_EVENT);
        self.next_by_swap.push(prev_swap);
    }

    fn build(nodes: &[hpm_execution_ir::IrNode]) -> Self {
        let mut const_count: usize = 0;
        let mut event_cap: usize = 0;
        for ir_node in nodes {
            match &ir_node.op {
                IrOp::ConstLiteral { .. } => const_count = const_count.saturating_add(1),
                IrOp::Deposit { .. } | IrOp::Withdraw { .. } | IrOp::Swap { .. } => {
                    event_cap = event_cap.saturating_add(1);
                }
                _ => {}
            }
        }

        let mut const_u256: std::collections::HashMap<ValueId, U256> =
            std::collections::HashMap::with_capacity(const_count);
        for ir_node in nodes {
            if let IrOp::ConstLiteral { canonical_bytes } = &ir_node.op
                && let Some(val) = decode_const_literal_u256(canonical_bytes)
                && let Some(&out_val) = ir_node.outputs.first()
            {
                let _ = const_u256.insert(out_val, val);
            }
        }

        let mut index = Self {
            events: Vec::with_capacity(event_cap),
            head_by_addr: std::collections::HashMap::with_capacity(event_cap.min(nodes.len())),
            next_by_addr: Vec::with_capacity(event_cap),
            head_by_proto: std::collections::HashMap::with_capacity(16),
            next_by_proto: Vec::with_capacity(event_cap),
            head_by_swap: std::collections::HashMap::with_capacity(event_cap >> 1),
            next_by_swap: Vec::with_capacity(event_cap),
        };

        for ir_node in nodes {
            match &ir_node.op {
                IrOp::Deposit {
                    protocol, target, ..
                } => {
                    if let Some(amount) = ir_node
                        .inputs
                        .iter()
                        .find_map(|vid| const_u256.get(vid).copied())
                        && !amount.is_zero()
                    {
                        index.push_protocol_event(
                            ir_node.chain,
                            *protocol,
                            *target,
                            amount,
                            IrTargetOp::Add,
                        );
                    }
                }
                IrOp::Withdraw { protocol, target } => {
                    if let Some(amount) = ir_node
                        .inputs
                        .iter()
                        .find_map(|vid| const_u256.get(vid).copied())
                        && !amount.is_zero()
                    {
                        index.push_protocol_event(
                            ir_node.chain,
                            *protocol,
                            *target,
                            amount,
                            IrTargetOp::Sub,
                        );
                    }
                }
                IrOp::Swap { asset_out, .. } => {
                    if let Some(amount) = ir_node
                        .inputs
                        .iter()
                        .find_map(|vid| const_u256.get(vid).copied())
                        && !amount.is_zero()
                    {
                        index.push_swap_event(ir_node.chain, *asset_out, amount);
                    }
                }
                _ => {}
            }
        }

        index
    }

    fn collect_bucket(head: Option<&usize>, next: &[usize], out: &mut Vec<usize>) -> u8 {
        let mut cursor = head.copied().unwrap_or(NO_NEXT_TARGET_EVENT);
        if cursor == NO_NEXT_TARGET_EVENT {
            return 0;
        }
        while cursor != NO_NEXT_TARGET_EVENT {
            out.push(cursor);
            cursor = next.get(cursor).copied().unwrap_or(NO_NEXT_TARGET_EVENT);
        }
        1
    }

    const fn apply_event(net_target: U256, ev: IrTargetEvent) -> U256 {
        match ev.op {
            IrTargetOp::Add => net_target.saturating_add(ev.amount),
            IrTargetOp::Sub => net_target.saturating_sub(ev.amount),
        }
    }

    fn evaluate_position<'idx>(
        &'idx self,
        pos: &hpm_hcl::CompiledPosition,
        receipt_addr: Option<Address>,
        scratch: &mut Vec<usize>,
        totals: &mut std::collections::HashMap<IrTargetHeads<'idx>, U256>,
    ) -> U256 {
        // Omit an address only when the selected protocol covers its entire list.
        let address_head = |addr| {
            let bucket = self.head_by_addr.get(&(pos.chain, addr))?;
            if pos.protocol.is_some() && bucket.only_protocol == pos.protocol {
                return None;
            }
            Some(&bucket.head)
        };
        let heads = IrTargetHeads {
            pool: pos.pool_address.and_then(address_head),
            receipt: receipt_addr
                .filter(|&addr| pos.pool_address != Some(addr))
                .and_then(address_head),
            protocol: pos
                .protocol
                .and_then(|p| self.head_by_proto.get(&(pos.chain, p))),
            swap: self.head_by_swap.get(&(pos.chain, pos.receipt_asset)),
        };
        if let Some(&total) = totals.get(&heads) {
            return total;
        }
        let total = self.replay(heads, scratch);
        // Skip trivial replays and bound the cache by the index size even
        // when positions request many different combinations of the same lists.
        if scratch.len() > 1 && totals.len() < self.events.len() {
            let _ = totals.insert(heads, total);
        }
        total
    }

    fn replay(&self, heads: IrTargetHeads<'_>, scratch: &mut Vec<usize>) -> U256 {
        scratch.clear();
        let mut buckets = Self::collect_bucket(heads.pool, &self.next_by_addr, scratch);
        buckets = buckets.saturating_add(Self::collect_bucket(
            heads.receipt,
            &self.next_by_addr,
            scratch,
        ));
        buckets = buckets.saturating_add(Self::collect_bucket(
            heads.protocol,
            &self.next_by_proto,
            scratch,
        ));
        buckets = buckets.saturating_add(Self::collect_bucket(
            heads.swap,
            &self.next_by_swap,
            scratch,
        ));
        if buckets == 0 {
            return U256::ZERO;
        }
        if buckets == 1 {
            // A single intrusive chain is strictly descending with zero duplicates; replay in
            // reverse for exact original node order without sorting.
            let mut net_target = U256::ZERO;
            for &ev_idx in scratch.iter().rev() {
                if let Some(&ev) = self.events.get(ev_idx) {
                    net_target = Self::apply_event(net_target, ev);
                }
            }
            return net_target;
        }
        scratch.sort_unstable();
        scratch.dedup();
        let mut net_target = U256::ZERO;
        for &ev_idx in scratch.iter() {
            if let Some(&ev) = self.events.get(ev_idx) {
                net_target = Self::apply_event(net_target, ev);
            }
        }
        net_target
    }
}

#[derive(Clone, Copy)]
struct ContractCallTotals {
    matched_amount: U256,
    native_amount: U256,
}

struct ContractCallIndex {
    by_chain_addr: std::collections::HashMap<(hpm_domain::Chain, Address), ContractCallTotals>,
    native_by_chain: std::collections::HashMap<hpm_domain::Chain, U256>,
}

fn contract_call_matched_amount(call: &hpm_hcl::CompiledContractCall) -> U256 {
    if call.native_value.is_zero() {
        call.args
            .iter()
            .find_map(|a| match a.value {
                CompiledCallArgValue::Uint256(v) => Some(v),
                _ => None,
            })
            .unwrap_or(U256::ZERO)
    } else {
        call.native_value
    }
}

#[cfg(test)]
fn sum_contract_calls_for_position_linear(
    calls: &[hpm_hcl::CompiledContractCall],
    pos: &hpm_hcl::CompiledPosition,
    receipt_addr: Option<Address>,
) -> U256 {
    let matches_addr =
        |target: Address| pos.pool_address == Some(target) || receipt_addr == Some(target);
    let mut net_target = U256::ZERO;
    for call in calls {
        if call.chain != pos.chain {
            continue;
        }
        if matches_addr(call.target) {
            net_target = net_target.saturating_add(contract_call_matched_amount(call));
        } else if pos.layer_depth == 0
            && matches!(pos.receipt_asset.kind, AssetKind::Native)
            && !call.native_value.is_zero()
        {
            net_target = net_target.saturating_add(call.native_value);
        }
    }
    net_target
}

impl ContractCallIndex {
    fn build(calls: &[hpm_hcl::CompiledContractCall]) -> Self {
        let mut by_chain_addr: std::collections::HashMap<
            (hpm_domain::Chain, Address),
            ContractCallTotals,
        > = std::collections::HashMap::with_capacity(calls.len());
        let mut native_by_chain: std::collections::HashMap<hpm_domain::Chain, U256> =
            std::collections::HashMap::with_capacity(4);

        for call in calls {
            let call_amt = contract_call_matched_amount(call);
            if call_amt.is_zero() && call.native_value.is_zero() {
                continue;
            }
            let entry =
                by_chain_addr
                    .entry((call.chain, call.target))
                    .or_insert(ContractCallTotals {
                        matched_amount: U256::ZERO,
                        native_amount: U256::ZERO,
                    });
            entry.matched_amount = entry.matched_amount.saturating_add(call_amt);
            if !call.native_value.is_zero() {
                entry.native_amount = entry.native_amount.saturating_add(call.native_value);
                let chain_entry = native_by_chain.entry(call.chain).or_insert(U256::ZERO);
                *chain_entry = chain_entry.saturating_add(call.native_value);
            }
        }

        Self {
            by_chain_addr,
            native_by_chain,
        }
    }

    fn evaluate_position(
        &self,
        pos: &hpm_hcl::CompiledPosition,
        receipt_addr: Option<Address>,
    ) -> U256 {
        let mut total = U256::ZERO;
        let mut matched_native = U256::ZERO;
        if let Some(pool_addr) = pos.pool_address
            && let Some(entry) = self.by_chain_addr.get(&(pos.chain, pool_addr))
        {
            total = total.saturating_add(entry.matched_amount);
            matched_native = matched_native.saturating_add(entry.native_amount);
        }
        if let Some(rcpt_addr) = receipt_addr
            && pos.pool_address != Some(rcpt_addr)
            && let Some(entry) = self.by_chain_addr.get(&(pos.chain, rcpt_addr))
        {
            total = total.saturating_add(entry.matched_amount);
            matched_native = matched_native.saturating_add(entry.native_amount);
        }
        if pos.layer_depth == 0 && matches!(pos.receipt_asset.kind, AssetKind::Native) {
            let chain_native = self
                .native_by_chain
                .get(&pos.chain)
                .copied()
                .unwrap_or(U256::ZERO);
            // Below MAX both native sums are exact. If chain_native reaches MAX,
            // total already includes at least matched_native, so adding their
            // complement still yields MAX. No overflow requires a replay.
            let unmatched_native = chain_native.saturating_sub(matched_native);
            total = total.saturating_add(unmatched_native);
        }
        total
    }
}

const EMPTY_PACKED_BUCKET: u32 = u32::MAX;
const PACKED_INDEX_MASK: u32 = 0x00FF_FFFF;
const MAX_PACKED_MAP_LEN: usize = 0x00FF_FFFE;
const NO_POS_LINK: u32 = u32::MAX;
const MAX_STREAM_FANOUT: u32 = 32;
const INLINE_STREAM_POSITIONS: usize = 32;
const MAX_INLINE_PROTOS_PER_CHAIN: usize = 8;

#[inline]
const fn chain_slot(chain: hpm_domain::Chain) -> usize {
    match chain {
        hpm_domain::Chain::EthereumMainnet => 0,
        hpm_domain::Chain::Base => 1,
        hpm_domain::Chain::Optimism => 2,
        hpm_domain::Chain::ArbitrumOne => 3,
    }
}

#[inline]
const fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
fn addr_words(addr: Address) -> (u64, u64, u32) {
    let (&[c0, c1], rem) = addr.0.0.as_chunks::<8>() else {
        return (0, 0, 0);
    };
    let tail = <[u8; 4]>::try_from(rem).unwrap_or([0; 4]);
    (
        u64::from_ne_bytes(c0),
        u64::from_ne_bytes(c1),
        u32::from_ne_bytes(tail),
    )
}

#[inline]
fn hash_addr_words(addr: Address) -> u64 {
    let (w0, w1, w2) = addr_words(addr);
    w0.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ w1.rotate_left(17) ^ u64::from(w2).rotate_left(37)
}

#[inline]
fn eq_addr(a: Address, b: Address) -> bool {
    let ((a0, a1, a2), (b0, b1, b2)) = (addr_words(a), addr_words(b));
    ((a0 ^ b0) | (a1 ^ b1) | u64::from(a2 ^ b2)) == 0
}

trait StreamKey {
    fn hash64(&self) -> u64;
    fn fast_eq(&self, other: &Self) -> bool;
}

impl StreamKey for (hpm_domain::Chain, Address) {
    #[inline]
    fn hash64(&self) -> u64 {
        let tag = u64::try_from(chain_slot(self.0)).unwrap_or(0);
        mix64(hash_addr_words(self.1) ^ tag.wrapping_mul(0x517c_c1b7_2722_0a95))
    }

    #[inline]
    fn fast_eq(&self, other: &Self) -> bool {
        self.0 == other.0 && eq_addr(self.1, other.1)
    }
}

impl StreamKey for (hpm_domain::Chain, hpm_domain::AssetId) {
    #[inline]
    fn hash64(&self) -> u64 {
        let tag = (u64::try_from(chain_slot(self.0)).unwrap_or(0) << 4)
            | u64::try_from(chain_slot(self.1.chain)).unwrap_or(0);
        let kind_h = match self.1.kind {
            AssetKind::Native => 0x243f_6a88_85a3_08d3u64,
            AssetKind::Erc20(addr) => hash_addr_words(addr) ^ 0x1319_8a2e_0370_7344u64,
        };
        mix64(kind_h ^ tag.wrapping_mul(0x9e37_79b9_7f4a_7c15))
    }

    #[inline]
    fn fast_eq(&self, other: &Self) -> bool {
        self == other
    }
}

#[derive(Clone, Copy)]
struct PosList {
    first: u32,
    extra_head: u32,
    count: u32,
}

impl PosList {
    const EMPTY: Self = Self {
        first: 0,
        extra_head: NO_POS_LINK,
        count: 0,
    };

    #[inline]
    fn append(&mut self, pos_idx: u32, extra_links: &mut Vec<(u32, u32)>) -> bool {
        if self.count == 0 {
            *self = Self {
                first: pos_idx,
                extra_head: NO_POS_LINK,
                count: 1,
            };
            return true;
        }
        let Ok(link_idx) = u32::try_from(extra_links.len()) else {
            return false;
        };
        extra_links.push((pos_idx, self.extra_head));
        self.extra_head = link_idx;
        self.count = self.count.saturating_add(1);
        self.count <= MAX_STREAM_FANOUT
    }
}

/// Fixed-capacity open-addressed `K -> PosList` map storing 4-byte `(tag8 | idx24)` buckets
/// (zero `SipHash`, zero mid-build rehashing when sized to exact key upper bound).
struct FixedPosMap<K> {
    buckets: Vec<u32>,
    entries: Vec<(K, PosList)>,
}

impl<K: StreamKey> FixedPosMap<K> {
    fn with_max_entries(max_entries: usize) -> Option<Self> {
        let cap = (max_entries <= MAX_PACKED_MAP_LEN).then(|| {
            max_entries
                .saturating_mul(2)
                .max(8)
                .checked_next_power_of_two()
        })??;
        Some(Self {
            buckets: vec![EMPTY_PACKED_BUCKET; cap],
            entries: Vec::with_capacity(max_entries),
        })
    }

    #[inline]
    fn probe(&self, key: &K, hash: u64) -> Option<Result<usize, usize>> {
        let mask = self.buckets.len().checked_sub(1)?;
        let tag = u32::try_from(hash >> 56).unwrap_or(0).min(0xFE) << 24;
        let mut slot = usize::try_from(hash & u64::try_from(mask).unwrap_or(0)).unwrap_or(0);
        for _ in 0..self.buckets.len() {
            let p = self
                .buckets
                .get(slot)
                .copied()
                .unwrap_or(EMPTY_PACKED_BUCKET);
            if p == EMPTY_PACKED_BUCKET {
                return Some(Err(slot));
            }
            if (p & !PACKED_INDEX_MASK) == tag {
                let idx = usize::try_from(p & PACKED_INDEX_MASK).unwrap_or(usize::MAX);
                if self.entries.get(idx).is_some_and(|(k, _)| k.fast_eq(key)) {
                    return Some(Ok(idx));
                }
            }
            slot = slot.wrapping_add(1) & mask;
        }
        None
    }

    #[inline]
    fn get(&self, key: &K) -> Option<PosList> {
        let Ok(idx) = self.probe(key, key.hash64())? else {
            return None;
        };
        self.entries.get(idx).map(|(_, v)| *v)
    }

    #[inline]
    fn push(&mut self, key: K, pos_idx: u32, extra_links: &mut Vec<(u32, u32)>) -> Option<()> {
        let hash = key.hash64();
        match self.probe(&key, hash)? {
            Ok(idx) => self
                .entries
                .get_mut(idx)?
                .1
                .append(pos_idx, extra_links)
                .then_some(()),
            Err(slot) => {
                let idx = self.entries.len();
                let idx_u32 = u32::try_from(idx)
                    .ok()
                    .filter(|_| idx < MAX_PACKED_MAP_LEN)?;
                let tag = u32::try_from(hash >> 56).unwrap_or(0).min(0xFE) << 24;
                self.entries.push((
                    key,
                    PosList {
                        first: pos_idx,
                        extra_head: NO_POS_LINK,
                        count: 1,
                    },
                ));
                if let Some(b) = self.buckets.get_mut(slot) {
                    *b = tag | idx_u32;
                }
                Some(())
            }
        }
    }
}

/// Stack-first `ValueId -> U256` table (zero heap allocation for `ValueId(0..64)`, spilling lazily).
struct ConstValueTable {
    inline: [Option<U256>; 64],
    spilled: Option<std::collections::HashMap<ValueId, U256>>,
}

impl ConstValueTable {
    const fn new() -> Self {
        Self {
            inline: [None; 64],
            spilled: None,
        }
    }

    #[inline]
    fn insert(&mut self, id: ValueId, val: U256) {
        if let Some(slot) = usize::try_from(id.0)
            .ok()
            .and_then(|i| self.inline.get_mut(i))
        {
            *slot = Some(val);
        } else {
            let _ = self
                .spilled
                .get_or_insert_with(std::collections::HashMap::new)
                .insert(id, val);
        }
    }

    #[inline]
    fn get(&self, id: ValueId) -> Option<U256> {
        if let Some(&slot) = usize::try_from(id.0).ok().and_then(|i| self.inline.get(i)) {
            return slot;
        }
        self.spilled.as_ref().and_then(|m| m.get(&id).copied())
    }
}

struct StreamEvalState<'a> {
    net_targets: &'a mut [U256],
    last_seen: &'a mut [u32],
    stamp: u32,
}

struct PositionStreamIndex {
    by_addr: FixedPosMap<(hpm_domain::Chain, Address)>,
    proto_inline: [[(ProtocolId, PosList); MAX_INLINE_PROTOS_PER_CHAIN]; 4],
    proto_len: [usize; 4],
    by_swap: FixedPosMap<(hpm_domain::Chain, hpm_domain::AssetId)>,
    extra_links: Vec<(u32, u32)>,
    has_any_proto: bool,
    has_any_parent: bool,
}

impl PositionStreamIndex {
    fn build(positions: &[hpm_hcl::CompiledPosition]) -> Option<Self> {
        let pos_len = positions.len();
        u32::try_from(pos_len).ok()?;
        let mut idx = Self {
            by_addr: FixedPosMap::with_max_entries(pos_len.saturating_mul(2))?,
            proto_inline: [[(ProtocolId::Weth, PosList::EMPTY); MAX_INLINE_PROTOS_PER_CHAIN]; 4],
            proto_len: [0; 4],
            by_swap: FixedPosMap::with_max_entries(pos_len)?,
            extra_links: Vec::new(),
            has_any_proto: false,
            has_any_parent: false,
        };
        for (raw_idx, pos) in positions.iter().enumerate() {
            let pos_idx = u32::try_from(raw_idx).ok()?;
            idx.has_any_parent |= pos.parent.is_some();
            if let Some(a) = pos.pool_address {
                idx.by_addr
                    .push((pos.chain, a), pos_idx, &mut idx.extra_links)?;
            }
            if let AssetKind::Erc20(rcpt) = pos.receipt_asset.kind
                && pos.pool_address.is_none_or(|p| !eq_addr(p, rcpt))
            {
                idx.by_addr
                    .push((pos.chain, rcpt), pos_idx, &mut idx.extra_links)?;
            }
            if let Some(proto) = pos.protocol {
                idx.has_any_proto = true;
                idx.push_proto(pos.chain, proto, pos_idx)?;
            }
            idx.by_swap.push(
                (pos.chain, pos.receipt_asset),
                pos_idx,
                &mut idx.extra_links,
            )?;
        }
        Some(idx)
    }

    #[inline]
    fn push_proto(
        &mut self,
        chain: hpm_domain::Chain,
        proto: ProtocolId,
        pos_idx: u32,
    ) -> Option<()> {
        let c = chain_slot(chain);
        let len = self.proto_len.get(c).copied().unwrap_or(0);
        let bucket = self.proto_inline.get_mut(c)?;
        if let Some(e) = bucket
            .get_mut(..len)
            .and_then(|s| s.iter_mut().find(|e| e.0 == proto))
        {
            return e.1.append(pos_idx, &mut self.extra_links).then_some(());
        }
        *bucket.get_mut(len)? = (
            proto,
            PosList {
                first: pos_idx,
                extra_head: NO_POS_LINK,
                count: 1,
            },
        );
        if let Some(l) = self.proto_len.get_mut(c) {
            *l = len.saturating_add(1);
        }
        Some(())
    }

    #[inline]
    fn for_each_pos(&self, list: PosList, mut f: impl FnMut(usize)) {
        if let Ok(first) = usize::try_from(list.first) {
            f(first);
        }
        let mut cursor = list.extra_head;
        while cursor != NO_POS_LINK
            && let Some(&(p_u32, next)) = usize::try_from(cursor)
                .ok()
                .and_then(|i| self.extra_links.get(i))
        {
            if let Ok(p) = usize::try_from(p_u32) {
                f(p);
            }
            cursor = next;
        }
    }

    #[inline]
    fn apply_protocol_op(
        &self,
        chain: hpm_domain::Chain,
        protocol: ProtocolId,
        target: Address,
        amount: U256,
        op: IrTargetOp,
        state: &mut StreamEvalState<'_>,
    ) {
        let addr_list = self.by_addr.get(&(chain, target));
        let proto_list = self
            .has_any_proto
            .then(|| {
                let c = chain_slot(chain);
                let len = self.proto_len.get(c).copied().unwrap_or(0);
                self.proto_inline
                    .get(c)?
                    .get(..len)?
                    .iter()
                    .find_map(|&(p, l)| (p == protocol).then_some(l))
            })
            .flatten();
        let apply = |targets: &mut [U256], p: usize| {
            if let Some(dst) = targets.get_mut(p) {
                *dst = match op {
                    IrTargetOp::Add => dst.saturating_add(amount),
                    IrTargetOp::Sub => dst.saturating_sub(amount),
                };
            }
        };
        match (addr_list, proto_list) {
            (Some(a), None) | (None, Some(a)) => {
                self.for_each_pos(a, |p| apply(state.net_targets, p));
            }
            (Some(a), Some(b)) if a.extra_head == NO_POS_LINK => {
                let skip_p = usize::try_from(a.first).unwrap_or(usize::MAX);
                apply(state.net_targets, skip_p);
                self.for_each_pos(b, |p| {
                    if p != skip_p {
                        apply(state.net_targets, p);
                    }
                });
            }
            (Some(a), Some(b)) => {
                state.stamp = state.stamp.wrapping_add(1);
                let cur = state.stamp;
                self.for_each_pos(a, |p| {
                    if let Some(s) = state.last_seen.get_mut(p) {
                        *s = cur;
                    }
                    apply(state.net_targets, p);
                });
                self.for_each_pos(b, |p| {
                    if state.last_seen.get(p).copied() != Some(cur) {
                        apply(state.net_targets, p);
                    }
                });
            }
            (None, None) => {}
        }
    }

    #[inline]
    fn apply_op_node(
        &self,
        ir_node: &hpm_execution_ir::IrNode,
        const_u256: &ConstValueTable,
        state: &mut StreamEvalState<'_>,
    ) {
        let Some(amt) = ir_node
            .inputs
            .iter()
            .find_map(|&v| const_u256.get(v))
            .filter(|a| !a.is_zero())
        else {
            return;
        };
        let c = ir_node.chain;
        match &ir_node.op {
            IrOp::Deposit {
                protocol, target, ..
            } => self.apply_protocol_op(c, *protocol, *target, amt, IrTargetOp::Add, state),
            IrOp::Withdraw { protocol, target } => {
                self.apply_protocol_op(c, *protocol, *target, amt, IrTargetOp::Sub, state);
            }
            IrOp::Swap { asset_out, .. } => {
                if let Some(swap_list) = self.by_swap.get(&(c, *asset_out)) {
                    self.for_each_pos(swap_list, |p| {
                        if let Some(dst) = state.net_targets.get_mut(p) {
                            *dst = dst.saturating_add(amt);
                        }
                    });
                }
            }
            _ => {}
        }
    }

    fn apply_ir_nodes_single_pass(
        &self,
        nodes: &[hpm_execution_ir::IrNode],
        net_targets: &mut [U256],
        last_seen: &mut [u32],
    ) {
        let mut const_u256 = ConstValueTable::new();
        let (mut seen_op, mut late_const) = (false, false);
        let mut state = StreamEvalState {
            net_targets,
            last_seen,
            stamp: 0,
        };
        for ir_node in nodes {
            match &ir_node.op {
                IrOp::ConstLiteral { canonical_bytes } => {
                    if let Some(val) = decode_const_literal_u256(canonical_bytes)
                        && let Some(&out_val) = ir_node.outputs.first()
                    {
                        const_u256.insert(out_val, val);
                        late_const |= seen_op;
                    }
                }
                IrOp::Deposit { .. } | IrOp::Withdraw { .. } | IrOp::Swap { .. } => {
                    seen_op = true;
                    if !late_const {
                        self.apply_op_node(ir_node, &const_u256, &mut state);
                    }
                }
                _ => {}
            }
        }
        if late_const {
            state.net_targets.fill(U256::ZERO);
            state.last_seen.fill(0);
            state.stamp = 0;
            for ir_node in nodes {
                self.apply_op_node(ir_node, &const_u256, &mut state);
            }
        }
    }

    fn apply_contract_calls(
        &self,
        positions: &[hpm_hcl::CompiledPosition],
        calls: &[hpm_hcl::CompiledContractCall],
        net_targets: &mut [U256],
        last_seen: &mut [u32],
    ) {
        let (mut any_eligible, mut native_mask) = (false, 0u8);
        let mut native_roots: Vec<(u8, usize)> = Vec::new();
        for (p, (pos, (target, st))) in positions
            .iter()
            .zip(net_targets.iter().zip(last_seen.iter_mut()))
            .enumerate()
        {
            if !target.is_zero() {
                *st = u32::MAX;
                continue;
            }
            *st = 0;
            any_eligible = true;
            if pos.layer_depth == 0 && matches!(pos.receipt_asset.kind, AssetKind::Native) {
                let c = u8::try_from(chain_slot(pos.chain)).unwrap_or(0);
                native_mask |= 1u8 << c;
                native_roots.push((c, p));
            }
        }
        if !any_eligible {
            return;
        }
        let mut stamp: u32 = 0;
        for call in calls {
            let call_amt = contract_call_matched_amount(call);
            if call_amt.is_zero() && call.native_value.is_zero() {
                continue;
            }
            let c = u8::try_from(chain_slot(call.chain)).unwrap_or(0);
            let need_stamp = !call.native_value.is_zero() && (native_mask & (1u8 << c)) != 0;
            if need_stamp {
                stamp = stamp.wrapping_add(1);
            }
            if let Some(addr_list) = self.by_addr.get(&(call.chain, call.target)) {
                self.for_each_pos(addr_list, |p| {
                    if let Some(st) = last_seen.get_mut(p)
                        && *st != u32::MAX
                    {
                        if need_stamp {
                            *st = stamp;
                        }
                        if let Some(dst) = net_targets.get_mut(p) {
                            *dst = dst.saturating_add(call_amt);
                        }
                    }
                });
            }
            if need_stamp {
                for &(root_chain, p) in &native_roots {
                    if root_chain == c
                        && last_seen.get(p).copied() != Some(stamp)
                        && let Some(dst) = net_targets.get_mut(p)
                    {
                        *dst = dst.saturating_add(call.native_value);
                    }
                }
            }
        }
    }

    fn execute_into(
        &self,
        program: &CompiledProgram,
        net_targets: &mut [U256],
        last_seen: &mut [u32],
    ) -> BTreeMap<String, U256> {
        self.apply_ir_nodes_single_pass(program.ir.graph.nodes(), net_targets, last_seen);
        if !program.contract_calls.is_empty() {
            self.apply_contract_calls(
                &program.positions,
                &program.contract_calls,
                net_targets,
                last_seen,
            );
        }
        let mut targets: BTreeMap<String, U256> = if program.positions.len() >= 32 {
            let mut order: Vec<(&str, usize)> = program
                .positions
                .iter()
                .enumerate()
                .map(|(i, pos)| (pos.id.as_str(), i))
                .collect();
            order.sort_unstable();
            order
                .into_iter()
                .map(|(id, i)| {
                    (
                        String::from(id),
                        net_targets.get(i).copied().unwrap_or(U256::ZERO),
                    )
                })
                .collect()
        } else {
            program
                .positions
                .iter()
                .zip(net_targets.iter())
                .map(|(pos, &amt)| (String::from(pos.id.as_str()), amt))
                .collect()
        };
        if self.has_any_parent {
            propagate_parent_targets(&program.positions, &mut targets);
        }
        targets
    }
}

fn derive_desired_position_targets_stream(
    program: &CompiledProgram,
) -> Option<BTreeMap<String, U256>> {
    let fits_u32 = |n: usize| u32::try_from(n).is_ok_and(|v| v < u32::MAX);
    if !fits_u32(program.ir.graph.nodes().len()) || !fits_u32(program.contract_calls.len()) {
        return None;
    }
    let pos_index = PositionStreamIndex::build(&program.positions)?;
    let pos_len = program.positions.len();
    if pos_len <= INLINE_STREAM_POSITIONS {
        let mut net_buf = [U256::ZERO; INLINE_STREAM_POSITIONS];
        let mut seen_buf = [0u32; INLINE_STREAM_POSITIONS];
        return Some(pos_index.execute_into(
            program,
            net_buf.get_mut(..pos_len)?,
            seen_buf.get_mut(..pos_len)?,
        ));
    }
    let mut net_targets = vec![U256::ZERO; pos_len];
    let mut last_seen = if pos_index.has_any_proto || !program.contract_calls.is_empty() {
        vec![0u32; pos_len]
    } else {
        Vec::new()
    };
    Some(pos_index.execute_into(program, &mut net_targets, &mut last_seen))
}

fn propagate_parent_targets(
    positions: &[hpm_hcl::CompiledPosition],
    targets: &mut BTreeMap<String, U256>,
) {
    for pos in positions {
        let Some(parent_id) = pos.parent.as_ref() else {
            continue;
        };
        let cur = targets.get(pos.id.as_str()).copied().unwrap_or(U256::ZERO);
        if cur.is_zero()
            && let Some(&parent_amt) = targets.get(parent_id.as_str())
            && !parent_amt.is_zero()
        {
            if let Some(slot) = targets.get_mut(pos.id.as_str()) {
                *slot = parent_amt;
            } else {
                let _ = targets.insert(String::from(pos.id.as_str()), parent_amt);
            }
        }
    }
}

#[cfg(test)]
fn derive_desired_position_targets_linear(program: &CompiledProgram) -> BTreeMap<String, U256> {
    let mut const_u256: BTreeMap<ValueId, U256> = BTreeMap::new();
    for ir_node in program.ir.graph.nodes() {
        if let IrOp::ConstLiteral { canonical_bytes } = &ir_node.op
            && let Some(val) = decode_const_literal_u256(canonical_bytes)
            && let Some(&out_val) = ir_node.outputs.first()
        {
            let _ = const_u256.insert(out_val, val);
        }
    }

    let mut targets: BTreeMap<String, U256> = BTreeMap::new();
    for pos in &program.positions {
        let mut net_target = U256::ZERO;
        let receipt_addr = match pos.receipt_asset.kind {
            AssetKind::Native => None,
            AssetKind::Erc20(addr) => Some(addr),
        };
        let matches_addr =
            |target: Address| pos.pool_address == Some(target) || receipt_addr == Some(target);

        for ir_node in program.ir.graph.nodes() {
            if ir_node.chain != pos.chain {
                continue;
            }
            let ir_amount = ir_node
                .inputs
                .iter()
                .find_map(|vid| const_u256.get(vid).copied());
            match &ir_node.op {
                IrOp::Deposit {
                    protocol, target, ..
                } if matches_addr(*target) || pos.protocol == Some(*protocol) => {
                    if let Some(amt) = ir_amount {
                        net_target = net_target.saturating_add(amt);
                    }
                }
                IrOp::Withdraw { protocol, target }
                    if matches_addr(*target) || pos.protocol == Some(*protocol) =>
                {
                    if let Some(amt) = ir_amount {
                        net_target = net_target.saturating_sub(amt);
                    }
                }
                IrOp::Swap { asset_out, .. } if pos.receipt_asset == *asset_out => {
                    if let Some(amt) = ir_amount {
                        net_target = net_target.saturating_add(amt);
                    }
                }
                _ => {}
            }
        }

        if net_target.is_zero() {
            net_target =
                sum_contract_calls_for_position_linear(&program.contract_calls, pos, receipt_addr);
        }

        let _ = targets.insert(String::from(pos.id.as_str()), net_target);
    }

    propagate_parent_targets(&program.positions, &mut targets);
    targets
}

fn derive_desired_position_targets_indexed(program: &CompiledProgram) -> BTreeMap<String, U256> {
    if program.positions.is_empty() {
        return BTreeMap::new();
    }
    if let Some(targets) = derive_desired_position_targets_stream(program) {
        return targets;
    }
    let ir_index = IrTargetIndex::build(program.ir.graph.nodes());
    // Only IR replay is shared. Call fallback and inheritance are position-specific.
    let mut ir_totals = std::collections::HashMap::new();
    let mut call_index: Option<ContractCallIndex> = None;
    let mut scratch: Vec<usize> = Vec::new();
    let mut targets: BTreeMap<String, U256> = BTreeMap::new();

    for pos in &program.positions {
        let receipt_addr = match pos.receipt_asset.kind {
            AssetKind::Native => None,
            AssetKind::Erc20(addr) => Some(addr),
        };
        let mut net_target =
            ir_index.evaluate_position(pos, receipt_addr, &mut scratch, &mut ir_totals);
        if net_target.is_zero() && !program.contract_calls.is_empty() {
            let calls_idx =
                call_index.get_or_insert_with(|| ContractCallIndex::build(&program.contract_calls));
            net_target = calls_idx.evaluate_position(pos, receipt_addr);
        }
        let _ = targets.insert(String::from(pos.id.as_str()), net_target);
    }

    propagate_parent_targets(&program.positions, &mut targets);
    targets
}

pub(crate) fn derive_desired_position_targets(program: &CompiledProgram) -> BTreeMap<String, U256> {
    derive_desired_position_targets_indexed(program)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use alloy_primitives::{Address, B256, U256, address};
    use hpm_domain::{Chain, Known, UnavailableReason};
    use hpm_rpc::{
        ErpcClient, ErpcConfig, ErpcEndpointPolicy, MULTICALL3_ADDRESS, PathValidationMode,
        SnapshotHeader,
    };
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    use super::query_erc20_balances_pinned_batch;

    #[tokio::test]
    async fn diff_fails_fast_on_missing_file_and_bad_var_without_touching_workspace()
    -> Result<(), String> {
        use std::fs;

        use super::{DiffArgs, run};
        use crate::error::CliError;
        use crate::output::{CliTheme, ColorMode, OutputFormat, TerminalStyle};

        let broken_workspace = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
        let contracts_dir = broken_workspace.path().join("contracts");
        fs::create_dir_all(&contracts_dir).map_err(|e| format!("mkdir contracts: {e}"))?;
        fs::write(contracts_dir.join("manifest.toml"), "not valid toml {{{")
            .map_err(|e| format!("write corrupt manifest: {e}"))?;
        let style = TerminalStyle::resolve(ColorMode::Never, CliTheme::GlacierDark);

        // Missing file fails with CliError::Io (exit 7) before workspace loading (even with bad --var).
        let missing_args = DiffArgs {
            file: broken_workspace.path().join("does-not-exist.hcl"),
            rpc_url: None,
            owner: None,
            vars: vec![String::from("BAD")],
            json: false,
        };
        let Err(missing_err) = run(
            &missing_args,
            Some(broken_workspace.path()),
            "http://127.0.0.1:4000",
            OutputFormat::Human,
            style,
        )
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
        let bad_var_args = DiffArgs {
            file: existing_file,
            rpc_url: None,
            owner: None,
            vars: vec![String::from("BAD")],
            json: false,
        };
        let Err(bad_var_err) = run(
            &bad_var_args,
            Some(broken_workspace.path()),
            "http://127.0.0.1:4000",
            OutputFormat::Human,
            style,
        )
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

    fn decode_aggregate3_targets(data: &[u8]) -> Vec<Address> {
        let Some(body) = data.get(4..) else {
            return Vec::new();
        };
        let Some(off_slice) = body.get(0..32) else {
            return Vec::new();
        };
        let Ok(arr_off) = usize::try_from(U256::from_be_slice(off_slice)) else {
            return Vec::new();
        };
        let Some(len_slice) = body.get(arr_off..arr_off.saturating_add(32)) else {
            return Vec::new();
        };
        let Ok(count) = usize::try_from(U256::from_be_slice(len_slice)) else {
            return Vec::new();
        };
        let elems_base = arr_off.saturating_add(32);
        let mut targets = Vec::with_capacity(count);
        for idx in 0..count {
            let head = elems_base.saturating_add(idx.saturating_mul(32));
            let Some(rel_slice) = body.get(head..head.saturating_add(32)) else {
                break;
            };
            let Ok(rel) = usize::try_from(U256::from_be_slice(rel_slice)) else {
                break;
            };
            let elem = elems_base.saturating_add(rel);
            if let Some(addr_slice) = body.get(elem.saturating_add(12)..elem.saturating_add(32)) {
                targets.push(Address::from_slice(addr_slice));
            }
        }
        targets
    }

    fn encode_result3_array(items: &[(bool, Vec<u8>)]) -> Vec<u8> {
        let mut elems = Vec::with_capacity(items.len());
        for (ok, ret) in items {
            let padded = ret.len().div_ceil(32).saturating_mul(32);
            let mut elem = Vec::with_capacity(96usize.saturating_add(padded));
            elem.extend_from_slice(&U256::from(u64::from(*ok)).to_be_bytes::<32>());
            elem.extend_from_slice(&U256::from(64u64).to_be_bytes::<32>());
            elem.extend_from_slice(&U256::from(ret.len()).to_be_bytes::<32>());
            elem.extend_from_slice(ret);
            elem.resize(96usize.saturating_add(padded), 0u8);
            elems.push(elem);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&U256::from(32u64).to_be_bytes::<32>());
        out.extend_from_slice(&U256::from(items.len()).to_be_bytes::<32>());
        let mut offset = items.len().saturating_mul(32);
        for elem in &elems {
            out.extend_from_slice(&U256::from(offset).to_be_bytes::<32>());
            offset = offset.saturating_add(elem.len());
        }
        for elem in elems {
            out.extend_from_slice(&elem);
        }
        out
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum MockMulticallMode {
        Enabled,
        Disabled,
    }

    #[expect(
        clippy::too_many_lines,
        reason = "self-contained mock JSON-RPC server supporting Multicall3 aggregate3 and direct eth_call fallback"
    )]
    async fn spawn_balance_mock_rpc(
        multicall_mode: MockMulticallMode,
        reverting_token: Option<Address>,
        http_calls: Arc<AtomicUsize>,
    ) -> Result<(String, oneshot::Sender<()>), String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind mock rpc: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("local_addr: {e}"))?
            .port();
        let (tx, mut rx) = oneshot::channel::<()>();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut stream, _)) = accepted else { break; };
                        let _ = stream.set_nodelay(true);
                        let calls = Arc::clone(&http_calls);
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 64 * 1024];
                            let Ok(n) = stream.read(&mut buf).await else { return; };
                            let raw = buf.get(..n).unwrap_or(&[]);
                            let body = raw
                                .windows(4)
                                .position(|w| w == b"\r\n\r\n")
                                .and_then(|pos| raw.get(pos.saturating_add(4)..))
                                .unwrap_or(&[]);
                            let _ = calls.fetch_add(1, Ordering::Relaxed);
                            let req = serde_json::from_slice::<serde_json::Value>(body)
                                .unwrap_or(serde_json::Value::Null);
                            let id = req
                                .get("id")
                                .and_then(serde_json::Value::as_u64)
                                .unwrap_or(1);
                            let call_obj = req
                                .get("params")
                                .and_then(serde_json::Value::as_array)
                                .and_then(|arr| arr.first())
                                .and_then(serde_json::Value::as_object);
                            let target = call_obj
                                .and_then(|o| o.get("to"))
                                .and_then(serde_json::Value::as_str)
                                .and_then(|s| s.parse::<Address>().ok())
                                .unwrap_or(Address::ZERO);
                            let data_hex = call_obj
                                .and_then(|o| o.get("data").or_else(|| o.get("input")))
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("0x");
                            let calldata = hex::decode(data_hex.trim_start_matches("0x"))
                                .unwrap_or_default();

                            let resp_json = if target == MULTICALL3_ADDRESS {
                                if multicall_mode == MockMulticallMode::Enabled {
                                    let targets = decode_aggregate3_targets(&calldata);
                                    let items: Vec<(bool, Vec<u8>)> = targets
                                        .into_iter()
                                        .map(|tok| {
                                            if Some(tok) == reverting_token {
                                                (false, Vec::new())
                                            } else {
                                                let last = tok.as_slice().last().copied().unwrap_or(0);
                                                let val = U256::from(u64::from(last).saturating_mul(1_000));
                                                (true, val.to_be_bytes::<32>().to_vec())
                                            }
                                        })
                                        .collect();
                                    let enc = encode_result3_array(&items);
                                    serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "result": format!("0x{}", hex::encode(enc))
                                    })
                                } else {
                                    serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "result": "0x"
                                    })
                                }
                            } else if Some(target) == reverting_token {
                                serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "error": {"code": 3, "message": "execution reverted"}
                                })
                            } else {
                                let last = target.as_slice().last().copied().unwrap_or(0);
                                let val = U256::from(u64::from(last).saturating_mul(1_000));
                                serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": format!("0x{}", hex::encode(val.to_be_bytes::<32>()))
                                })
                            };

                            let resp_body = resp_json.to_string();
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

        Ok((format!("http://127.0.0.1:{port}"), tx))
    }

    fn test_erpc(url: &str) -> Result<ErpcClient, String> {
        let parsed = url::Url::parse(url).map_err(|e| format!("parse url: {e}"))?;
        let mut endpoints = BTreeMap::new();
        let _ = endpoints.insert(Chain::EthereumMainnet, parsed);
        let cfg = ErpcConfig::from_endpoints(
            endpoints,
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::AllowLocalForkPath,
        )
        .map_err(|e| format!("erpc config: {e}"))?;
        ErpcClient::new(cfg).map_err(|e| format!("erpc client: {e}"))
    }

    fn test_header() -> SnapshotHeader {
        SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 24_000_000,
            block_hash: B256::repeat_byte(0xAA),
            parent_hash: B256::repeat_byte(0x99),
            state_root: B256::repeat_byte(0x88),
            timestamp: 1_760_000_000,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0x42)),
        }
    }

    #[tokio::test]
    async fn query_erc20_balances_pinned_batch_uses_single_multicall3_and_handles_subcall_revert()
    -> Result<(), String> {
        let reverting = address!("0x1000000000000000000000000000000000000003");
        let calls = Arc::new(AtomicUsize::new(0));
        let (url, shutdown) = spawn_balance_mock_rpc(
            MockMulticallMode::Enabled,
            Some(reverting),
            Arc::clone(&calls),
        )
        .await?;
        let erpc = test_erpc(&url)?;
        let owner = address!("0x1111111111111111111111111111111111111111");
        let mut tokens: Vec<Address> = (1u8..=10u8)
            .map(|i| {
                let mut bytes = [0u8; 20];
                bytes[0] = 0x10;
                bytes[19] = i;
                Address::new(bytes)
            })
            .collect();
        // Include duplicate tokens to verify deduplication.
        if let Some(&first) = tokens.first() {
            tokens.push(first);
        }

        let got = query_erc20_balances_pinned_batch(&erpc, &test_header(), &tokens, owner).await;
        let _ = shutdown.send(());

        if calls.load(Ordering::Relaxed) != 1 {
            return Err(format!(
                "expected exactly 1 Multicall3 HTTP RPC for 10 distinct tokens, got {}",
                calls.load(Ordering::Relaxed)
            ));
        }
        if got.len() != 10 {
            return Err(format!(
                "expected 10 unique token balances, got {}",
                got.len()
            ));
        }
        for i in 1u8..=10u8 {
            let mut bytes = [0u8; 20];
            bytes[0] = 0x10;
            bytes[19] = i;
            let tok = Address::new(bytes);
            let actual = got
                .get(&tok)
                .ok_or_else(|| format!("missing token {tok:#x}"))?;
            if tok == reverting {
                if !matches!(actual, Known::Unavailable(UnavailableReason::RpcTimeout)) {
                    return Err(format!(
                        "reverting subcall must map to Unavailable(RpcTimeout), got {actual:?}"
                    ));
                }
            } else {
                let expected = U256::from(u64::from(i).saturating_mul(1_000));
                if !matches!(actual, Known::Known(v) if *v == expected) {
                    return Err(format!(
                        "token {tok:#x}: expected Known({expected}), got {actual:?}"
                    ));
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn query_erc20_balances_pinned_batch_falls_back_when_multicall3_unavailable()
    -> Result<(), String> {
        let calls = Arc::new(AtomicUsize::new(0));
        let (url, shutdown) =
            spawn_balance_mock_rpc(MockMulticallMode::Disabled, None, Arc::clone(&calls)).await?;
        let erpc = test_erpc(&url)?;
        let owner = address!("0x1111111111111111111111111111111111111111");
        let tokens: Vec<Address> = (1u8..=4u8)
            .map(|i| {
                let mut bytes = [0u8; 20];
                bytes[0] = 0x10;
                bytes[19] = i;
                Address::new(bytes)
            })
            .collect();

        let got = query_erc20_balances_pinned_batch(&erpc, &test_header(), &tokens, owner).await;
        let _ = shutdown.send(());

        // 1 failed Multicall3 probe + 4 direct fallback eth_calls = 5 HTTP RPCs.
        if calls.load(Ordering::Relaxed) != 5 {
            return Err(format!(
                "expected 1 failed multicall + 4 fallback eth_calls = 5 RPCs, got {}",
                calls.load(Ordering::Relaxed)
            ));
        }
        for i in 1u8..=4u8 {
            let mut bytes = [0u8; 20];
            bytes[0] = 0x10;
            bytes[19] = i;
            let tok = Address::new(bytes);
            let expected = U256::from(u64::from(i).saturating_mul(1_000));
            match got.get(&tok) {
                Some(Known::Known(v)) if *v == expected => {}
                other => {
                    return Err(format!(
                        "fallback token {tok:#x}: expected Known({expected}), got {other:?}"
                    ));
                }
            }
        }
        Ok(())
    }

    fn make_addr(tag: u8, idx: usize) -> Address {
        let mut bytes = [0u8; 20];
        bytes[0] = tag;
        let idx_u64 = u64::try_from(idx).unwrap_or(u64::MAX);
        bytes[12..20].copy_from_slice(&idx_u64.to_be_bytes());
        Address::new(bytes)
    }

    fn encode_const_u256(val: U256) -> Vec<u8> {
        let mut out = Vec::with_capacity(33);
        out.push(2u8);
        out.extend_from_slice(&val.to_be_bytes::<32>());
        out
    }

    fn push_const_node(
        graph: &mut hpm_execution_ir::ActionGraph,
        chain: Chain,
        val: U256,
    ) -> Result<hpm_execution_ir::ValueId, String> {
        let node = hpm_execution_ir::IrNode {
            id: hpm_execution_ir::NodeId(0),
            label: String::from("const"),
            chain,
            op: hpm_execution_ir::IrOp::ConstLiteral {
                canonical_bytes: encode_const_u256(val),
            },
            inputs: smallvec::SmallVec::new(),
            outputs: smallvec::SmallVec::new(),
            stage: hpm_domain::Stage::Const,
            availability: hpm_domain::Availability::Const,
            provenance: hpm_domain::AvailabilityProvenance::default(),
            execution_target: None,
            batch_id: None,
            produced_boundary: None,
            effects: hpm_domain::EffectSet::EMPTY,
            custody: None,
            resources: smallvec::SmallVec::new(),
            entitlements: smallvec::SmallVec::new(),
            source_span: None,
        };
        let nid = graph
            .push_node(node)
            .map_err(|e| format!("push const node: {e}"))?;
        graph
            .push_value_with_provenance(
                nid,
                hpm_execution_ir::IrType::Uint256,
                hpm_domain::Stage::Const,
                hpm_domain::AvailabilityProvenance::default(),
            )
            .map_err(|e| format!("push const val: {e}"))
    }

    fn push_op_node(
        graph: &mut hpm_execution_ir::ActionGraph,
        chain: Chain,
        op: hpm_execution_ir::IrOp,
        input: hpm_execution_ir::ValueId,
    ) -> Result<hpm_execution_ir::NodeId, String> {
        let mut inputs = smallvec::SmallVec::new();
        inputs.push(input);
        let node = hpm_execution_ir::IrNode {
            id: hpm_execution_ir::NodeId(0),
            label: String::from("op"),
            chain,
            op,
            inputs,
            outputs: smallvec::SmallVec::new(),
            stage: hpm_domain::Stage::Transaction,
            availability: hpm_domain::Availability::Const,
            provenance: hpm_domain::AvailabilityProvenance::default(),
            execution_target: None,
            batch_id: None,
            produced_boundary: None,
            effects: hpm_domain::EffectSet::EMPTY,
            custody: None,
            resources: smallvec::SmallVec::new(),
            entitlements: smallvec::SmallVec::new(),
            source_span: None,
        };
        graph
            .push_node(node)
            .map_err(|e| format!("push op node: {e}"))
    }

    const TEST_CHAINS: [Chain; 3] = [Chain::EthereumMainnet, Chain::Base, Chain::ArbitrumOne];
    const TEST_PROTOS: [hpm_domain::ProtocolId; 4] = [
        hpm_domain::ProtocolId::AaveV3,
        hpm_domain::ProtocolId::MorphoBlue,
        hpm_domain::ProtocolId::UniswapV3,
        hpm_domain::ProtocolId::PendleV4,
    ];

    fn make_test_position(
        id: &str,
        parent: Option<&str>,
        layer_depth: u8,
        chain: Chain,
        protocol: Option<hpm_domain::ProtocolId>,
        receipt_asset: hpm_domain::AssetId,
        pool_address: Option<Address>,
    ) -> Result<hpm_hcl::CompiledPosition, String> {
        let pos_id = hpm_domain::PositionId::new(id).map_err(|e| format!("pos id: {e}"))?;
        let parent_id = match parent {
            Some(p) => Some(hpm_domain::PositionId::new(p).map_err(|e| format!("parent id: {e}"))?),
            None => None,
        };
        let receipt_standard = match receipt_asset.kind {
            hpm_domain::AssetKind::Native => hpm_domain::ReceiptStandard::Native,
            hpm_domain::AssetKind::Erc20(_) => hpm_domain::ReceiptStandard::Erc20Fungible,
        };
        Ok(hpm_hcl::CompiledPosition {
            id: pos_id,
            parent: parent_id,
            layer_depth,
            chain,
            owner: make_addr(0x01, 0),
            protocol,
            protocol_slug: None,
            underlying_protocol: None,
            base_currency: hpm_domain::AssetId::native(chain),
            layer_kind: String::from("vault"),
            receipt_standard,
            receipt_asset,
            pool_address,
            pool_id: None,
            custody_root: B256::ZERO,
            span: hpm_domain::SourceSpan {
                file_id: hpm_domain::FileId(0),
                start: 0,
                end: 0,
            },
        })
    }

    fn make_test_call(
        idx: usize,
        chain: Chain,
        target: Address,
        native_value: U256,
        args: Vec<hpm_hcl::CompiledCallArg>,
    ) -> hpm_hcl::CompiledContractCall {
        hpm_hcl::CompiledContractCall {
            node_id: hpm_execution_ir::NodeId(u32::try_from(idx).unwrap_or(0)),
            label: format!("call_{idx}"),
            chain,
            target,
            contract_alias: String::from("vault"),
            method_name: Some(String::from("deposit")),
            selector: Some([0x12, 0x34, 0x56, 0x78]),
            native_value,
            native_value_input: None,
            args,
            encoded_calldata: None,
        }
    }

    fn make_test_program(
        graph: hpm_execution_ir::ActionGraph,
        positions: Vec<hpm_hcl::CompiledPosition>,
        contract_calls: Vec<hpm_hcl::CompiledContractCall>,
    ) -> hpm_hcl::CompiledProgram {
        let ir = hpm_execution_ir::ProgramIr::new(graph, B256::ZERO);
        let program_id = ir.compute_program_id();
        hpm_hcl::CompiledProgram {
            program_id,
            ir,
            workspace: hpm_hcl::WorkspaceMetadata::default(),
            assets: BTreeMap::new(),
            contracts: BTreeMap::new(),
            protocols: BTreeMap::new(),
            positions,
            mandates: BTreeMap::new(),
            contract_calls,
            outputs: BTreeMap::new(),
            diagnostics: hpm_domain::DiagnosticEnvelope::default(),
        }
    }

    fn build_synthetic_positions(
        num_positions: usize,
    ) -> Result<Vec<hpm_hcl::CompiledPosition>, String> {
        let mut positions = Vec::with_capacity(num_positions);
        for idx in 0..num_positions {
            let chain = TEST_CHAINS
                .get(idx.checked_rem(TEST_CHAINS.len()).unwrap_or(0))
                .copied()
                .unwrap_or(Chain::EthereumMainnet);
            let is_native_root = idx.checked_rem(17) == Some(0);
            let receipt_asset = if is_native_root {
                hpm_domain::AssetId::native(chain)
            } else {
                hpm_domain::AssetId::erc20(chain, make_addr(0x20, idx))
            };
            let pool_address = (idx.checked_rem(19) != Some(0)).then(|| make_addr(0x10, idx));
            let protocol = (idx.checked_rem(11) == Some(0))
                .then(|| {
                    TEST_PROTOS
                        .get(idx.checked_rem(TEST_PROTOS.len()).unwrap_or(0))
                        .copied()
                })
                .flatten();
            let parent_name = (idx > 0 && idx.checked_rem(13) == Some(0))
                .then(|| format!("pos_{}", idx.saturating_sub(1)));
            positions.push(make_test_position(
                &format!("pos_{idx}"),
                parent_name.as_deref(),
                u8::from(!is_native_root),
                chain,
                protocol,
                receipt_asset,
                pool_address,
            )?);
        }
        Ok(positions)
    }

    fn build_synthetic_target_program(
        num_positions: usize,
        num_ir_ops: usize,
        num_calls: usize,
    ) -> Result<hpm_hcl::CompiledProgram, String> {
        let positions = build_synthetic_positions(num_positions)?;
        let mut graph = hpm_execution_ir::ActionGraph::new();
        let mut const_vals = Vec::with_capacity(32);
        for c in 0..32usize {
            let v = U256::from(
                u64::try_from(c.saturating_add(1))
                    .unwrap_or(1)
                    .saturating_mul(1_000),
            );
            const_vals.push(push_const_node(&mut graph, Chain::EthereumMainnet, v)?);
        }

        let pos_mod = num_positions.max(1);
        for i in 0..num_ir_ops.saturating_sub(const_vals.len()) {
            let target_pos = i.checked_rem(pos_mod).unwrap_or(0);
            let chain = TEST_CHAINS
                .get(target_pos.checked_rem(TEST_CHAINS.len()).unwrap_or(0))
                .copied()
                .unwrap_or(Chain::EthereumMainnet);
            let val_id = const_vals
                .get(i.checked_rem(const_vals.len()).unwrap_or(0))
                .copied()
                .unwrap_or(hpm_execution_ir::ValueId(0));
            let proto = TEST_PROTOS
                .get(i.checked_rem(TEST_PROTOS.len()).unwrap_or(0))
                .copied()
                .unwrap_or(hpm_domain::ProtocolId::AaveV3);
            let op = match i.checked_rem(5).unwrap_or(0) {
                0 | 1 => hpm_execution_ir::IrOp::Deposit {
                    protocol: proto,
                    target: make_addr(0x10, target_pos),
                    pool_id: None,
                },
                2 => hpm_execution_ir::IrOp::Withdraw {
                    protocol: proto,
                    target: make_addr(0x10, target_pos),
                },
                3 => hpm_execution_ir::IrOp::Swap {
                    asset_in: hpm_domain::AssetId::native(chain),
                    asset_out: hpm_domain::AssetId::erc20(chain, make_addr(0x20, target_pos)),
                    max_slippage_bps: 50,
                    min_amount_out: None,
                },
                _ => hpm_execution_ir::IrOp::Assert {
                    label: String::from("noop"),
                },
            };
            let _ = push_op_node(&mut graph, chain, op, val_id)?;
        }

        let mut contract_calls = Vec::with_capacity(num_calls);
        for c in 0..num_calls {
            let target_pos = c.checked_rem(pos_mod).unwrap_or(0);
            let chain = TEST_CHAINS
                .get(target_pos.checked_rem(TEST_CHAINS.len()).unwrap_or(0))
                .copied()
                .unwrap_or(Chain::EthereumMainnet);
            let native_value = if c.checked_rem(4) == Some(0) {
                U256::from(
                    u64::try_from(c.saturating_add(1))
                        .unwrap_or(1)
                        .saturating_mul(500),
                )
            } else {
                U256::ZERO
            };
            let args = vec![hpm_hcl::CompiledCallArg {
                abi_type: String::from("uint256"),
                value_id: const_vals
                    .get(c.checked_rem(const_vals.len()).unwrap_or(0))
                    .copied()
                    .unwrap_or(hpm_execution_ir::ValueId(0)),
                value: hpm_hcl::CompiledCallArgValue::Uint256(U256::from(
                    u64::try_from(c.saturating_add(1))
                        .unwrap_or(1)
                        .saturating_mul(777),
                )),
            }];
            contract_calls.push(make_test_call(
                c,
                chain,
                make_addr(0x10, target_pos),
                native_value,
                args,
            ));
        }

        Ok(make_test_program(graph, positions, contract_calls))
    }

    fn digest_targets(targets: &BTreeMap<String, U256>) -> B256 {
        let mut buf = Vec::with_capacity(targets.len().saturating_mul(48));
        for (k, v) in targets {
            let klen = u64::try_from(k.len()).unwrap_or(u64::MAX);
            buf.extend_from_slice(&klen.to_be_bytes());
            buf.extend_from_slice(k.as_bytes());
            buf.extend_from_slice(&v.to_be_bytes::<32>());
        }
        alloy_primitives::keccak256(&buf)
    }

    #[test]
    fn derive_desired_position_targets_indexed_matches_linear_across_scales() -> Result<(), String>
    {
        for (positions, ir_ops, calls) in [(20, 74, 20), (200, 1_100, 200), (1_000, 4_400, 1_000)] {
            let prog = build_synthetic_target_program(positions, ir_ops, calls)?;
            let expected = super::derive_desired_position_targets_linear(&prog);
            let indexed = super::derive_desired_position_targets_indexed(&prog);
            let dispatch = super::derive_desired_position_targets(&prog);
            if indexed != expected {
                return Err(format!(
                    "indexed diverged from linear for ({positions}, {ir_ops}, {calls})"
                ));
            }
            if dispatch != expected {
                return Err(format!(
                    "dispatched diverged from linear for ({positions}, {ir_ops}, {calls})"
                ));
            }
            if digest_targets(&indexed) != digest_targets(&expected) {
                return Err(format!(
                    "keccak digest mismatch for ({positions}, {ir_ops}, {calls})"
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn indexed_targets_distinguish_overlapping_lists() -> Result<(), String> {
        // With 21 addresses the synthetic operations cycle through different
        // protocols at the same address. Vary one list at a time, then repeat
        // the combinations in the same index under different position IDs.
        let mut program = build_synthetic_target_program(21, 320, 0)?;
        program.positions.clear();
        let chain = Chain::EthereumMainnet;
        let a = make_addr(0x10, 0);
        let b = make_addr(0x10, 3);
        let swap = make_addr(0x20, 3);
        let missing = make_addr(0xEE, 1);
        for _ in 0..2 {
            for pool in [None, Some(a), Some(b)] {
                for receipt in [a, b, swap, missing] {
                    for protocol in [None, Some(hpm_domain::ProtocolId::AaveV3)] {
                        program.positions.push(make_test_position(
                            &format!("pos_{}", program.positions.len()),
                            None,
                            1,
                            chain,
                            protocol,
                            hpm_domain::AssetId::erc20(chain, receipt),
                            pool,
                        )?);
                    }
                }
            }
        }
        let expected = super::derive_desired_position_targets_linear(&program);
        let actual = super::derive_desired_position_targets(&program);
        if actual != expected {
            return Err(format!(
                "overlapping lists: expected={expected:?} actual={actual:?}"
            ));
        }
        Ok(())
    }

    #[test]
    fn cached_zero_target_preserves_call_fallback_and_inheritance() -> Result<(), String> {
        let chain = Chain::Base;
        let protocol = hpm_domain::ProtocolId::AaveV3;
        let mut graph = hpm_execution_ir::ActionGraph::new();
        let amount = push_const_node(&mut graph, chain, U256::from(5u64))?;
        for idx in 1..=2 {
            let target = make_addr(0x20, idx);
            let _ = push_op_node(
                &mut graph,
                chain,
                hpm_execution_ir::IrOp::Withdraw { protocol, target },
                amount,
            )?;
        }
        let position = |id, parent, idx| {
            make_test_position(
                id,
                parent,
                1,
                chain,
                Some(protocol),
                hpm_domain::AssetId::erc20(chain, make_addr(0x20, idx)),
                None,
            )
        };
        let positions = vec![
            position("first", None, 1)?,
            position("second", None, 2)?,
            position("child", Some("second"), 3)?,
            position("missing", None, 4)?,
        ];
        let calls = vec![
            make_test_call(0, chain, make_addr(0x20, 1), U256::from(7u64), Vec::new()),
            make_test_call(1, chain, make_addr(0x20, 2), U256::from(9u64), Vec::new()),
        ];
        let program = make_test_program(graph, positions, calls);
        // The two distinct receipt addresses are covered by the same protocol.
        let index = super::IrTargetIndex::build(program.ir.graph.nodes());
        let mut totals = std::collections::HashMap::new();
        let mut scratch = Vec::new();
        for pos in &program.positions {
            let hpm_domain::AssetKind::Erc20(addr) = pos.receipt_asset.kind else {
                return Err(String::from("expected an ERC-20 receipt"));
            };
            let _ = index.evaluate_position(pos, Some(addr), &mut scratch, &mut totals);
        }
        if totals.len() != 1 || totals.values().next() != Some(&U256::ZERO) {
            return Err(String::from("expected one shared zero protocol total"));
        }
        let targets = super::derive_desired_position_targets_indexed(&program);
        let expected = super::derive_desired_position_targets_linear(&program);
        if targets != expected {
            return Err(format!(
                "zero fallback: expected={expected:?} actual={targets:?}"
            ));
        }
        Ok(())
    }

    #[test]
    fn derive_desired_position_targets_preserves_order_dedup_and_parent_inheritance()
    -> Result<(), String> {
        let chain = Chain::EthereumMainnet;
        let shared_addr = make_addr(0xAA, 1);
        let mut graph = hpm_execution_ir::ActionGraph::new();
        let v100 = push_const_node(&mut graph, chain, U256::from(100u64))?;
        let v150 = push_const_node(&mut graph, chain, U256::from(150u64))?;
        let v40 = push_const_node(&mut graph, chain, U256::from(40u64))?;

        // Interleaved non-commutative sequence matching pool_address, receipt_asset, and protocol:
        // 0 + 100 - 150 (= 0) + 40 (= 40) + swap(100) (= 140).
        let _ = push_op_node(
            &mut graph,
            chain,
            hpm_execution_ir::IrOp::Deposit {
                protocol: hpm_domain::ProtocolId::AaveV3,
                target: shared_addr,
                pool_id: None,
            },
            v100,
        )?;
        let _ = push_op_node(
            &mut graph,
            chain,
            hpm_execution_ir::IrOp::Withdraw {
                protocol: hpm_domain::ProtocolId::AaveV3,
                target: shared_addr,
            },
            v150,
        )?;
        let _ = push_op_node(
            &mut graph,
            chain,
            hpm_execution_ir::IrOp::Deposit {
                protocol: hpm_domain::ProtocolId::AaveV3,
                target: shared_addr,
                pool_id: None,
            },
            v40,
        )?;
        let _ = push_op_node(
            &mut graph,
            chain,
            hpm_execution_ir::IrOp::Swap {
                asset_in: hpm_domain::AssetId::native(chain),
                asset_out: hpm_domain::AssetId::erc20(chain, shared_addr),
                max_slippage_bps: 25,
                min_amount_out: None,
            },
            v100,
        )?;

        let pos_multi = make_test_position(
            "pos_multi",
            None,
            1,
            chain,
            Some(hpm_domain::ProtocolId::AaveV3),
            hpm_domain::AssetId::erc20(chain, shared_addr),
            Some(shared_addr),
        )?;
        let pos_child = make_test_position(
            "pos_child",
            Some("pos_multi"),
            2,
            Chain::Optimism,
            None,
            hpm_domain::AssetId::erc20(Chain::Optimism, make_addr(0xEE, 9)),
            None,
        )?;
        let prog = make_test_program(graph, vec![pos_multi, pos_child], Vec::new());

        let expected = super::derive_desired_position_targets_linear(&prog);
        let indexed = super::derive_desired_position_targets_indexed(&prog);
        if indexed != expected {
            return Err(format!(
                "mismatch: expected={expected:?} indexed={indexed:?}"
            ));
        }
        if indexed.get("pos_multi").copied() != Some(U256::from(140u64)) {
            return Err(format!(
                "expected pos_multi=140, got {:?}",
                indexed.get("pos_multi")
            ));
        }
        if indexed.get("pos_child").copied() != Some(U256::from(140u64)) {
            return Err(format!(
                "expected pos_child=140, got {:?}",
                indexed.get("pos_child")
            ));
        }
        Ok(())
    }

    #[test]
    fn saturated_call_totals_match_linear_replay_across_chains() -> Result<(), String> {
        let chain = Chain::Base;
        let a = make_addr(0xDD, 1);
        let b = make_addr(0xDD, 2);
        let arg = |amount| hpm_hcl::CompiledCallArg {
            abi_type: String::from("uint256"),
            value_id: hpm_execution_ir::ValueId(0),
            value: hpm_hcl::CompiledCallArgValue::Uint256(amount),
        };
        for big in [U256::ZERO, U256::from(3u64), U256::MAX] {
            let calls = [
                make_test_call(0, chain, a, U256::ZERO, vec![arg(U256::MAX)]),
                make_test_call(1, chain, a, U256::ZERO, vec![arg(U256::from(1u64))]),
                make_test_call(2, chain, a, big, Vec::new()),
                make_test_call(3, chain, b, U256::from(5u64), vec![arg(U256::MAX)]),
                make_test_call(4, chain, b, U256::ZERO, vec![arg(U256::from(2u64))]),
                make_test_call(5, Chain::Optimism, a, U256::from(11u64), Vec::new()),
            ];
            let index = super::ContractCallIndex::build(&calls);
            for chain in [chain, Chain::Optimism, Chain::ArbitrumOne] {
                for pool in [None, Some(a), Some(b)] {
                    for receipt in [None, Some(a), Some(b)] {
                        let asset = receipt.map_or_else(
                            || hpm_domain::AssetId::native(chain),
                            |addr| hpm_domain::AssetId::erc20(chain, addr),
                        );
                        for depth in [0, 1] {
                            let pos =
                                make_test_position("p", None, depth, chain, None, asset, pool)?;
                            let expected = super::sum_contract_calls_for_position_linear(
                                &calls, &pos, receipt,
                            );
                            let actual = index.evaluate_position(&pos, receipt);
                            if actual != expected {
                                return Err(format!(
                                    "call target mismatch for {pos:?}, big={big}: expected {expected}, got {actual}"
                                ));
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn derive_desired_position_targets_preserves_u256_max_saturation_parity() -> Result<(), String>
    {
        let chain = Chain::EthereumMainnet;
        let other_addr = make_addr(0xBB, 2);
        let call_addr_a = make_addr(0xDD, 1);
        let call_addr_b = make_addr(0xDD, 2);
        let proto = hpm_domain::ProtocolId::MorphoBlue;

        let mut graph = hpm_execution_ir::ActionGraph::new();
        let vmax = push_const_node(&mut graph, chain, U256::MAX)?;
        let v100 = push_const_node(&mut graph, chain, U256::from(100u64))?;
        let v40 = push_const_node(&mut graph, chain, U256::from(40u64))?;

        let _ = push_op_node(
            &mut graph,
            chain,
            hpm_execution_ir::IrOp::Deposit {
                protocol: proto,
                target: other_addr,
                pool_id: None,
            },
            vmax,
        )?;
        let _ = push_op_node(
            &mut graph,
            chain,
            hpm_execution_ir::IrOp::Deposit {
                protocol: proto,
                target: other_addr,
                pool_id: None,
            },
            v100,
        )?;
        let _ = push_op_node(
            &mut graph,
            chain,
            hpm_execution_ir::IrOp::Withdraw {
                protocol: proto,
                target: other_addr,
            },
            v40,
        )?;

        let positions = vec![
            make_test_position(
                "pos_ir_sat",
                None,
                1,
                chain,
                Some(proto),
                hpm_domain::AssetId::erc20(chain, make_addr(0xCC, 3)),
                Some(other_addr),
            )?,
            make_test_position(
                "pos_native_sat",
                None,
                0,
                chain,
                None,
                hpm_domain::AssetId::native(chain),
                Some(call_addr_a),
            )?,
            make_test_position(
                "pos_native_other",
                None,
                0,
                chain,
                None,
                hpm_domain::AssetId::native(chain),
                Some(call_addr_b),
            )?,
        ];
        let contract_calls = vec![
            make_test_call(
                0,
                chain,
                call_addr_a,
                U256::MAX.saturating_sub(U256::from(5u64)),
                Vec::new(),
            ),
            make_test_call(1, chain, call_addr_a, U256::from(10u64), Vec::new()),
            make_test_call(2, chain, call_addr_b, U256::from(7u64), Vec::new()),
        ];

        let prog = make_test_program(graph, positions, contract_calls);
        let expected = super::derive_desired_position_targets_linear(&prog);
        let indexed = super::derive_desired_position_targets_indexed(&prog);
        if indexed != expected {
            return Err(format!(
                "saturation mismatch: expected={expected:?} indexed={indexed:?}"
            ));
        }
        let expected_vals = [
            ("pos_ir_sat", U256::MAX.saturating_sub(U256::from(40u64))),
            ("pos_native_sat", U256::MAX),
            ("pos_native_other", U256::MAX),
        ];
        for (key, want) in expected_vals {
            if indexed.get(key).copied() != Some(want) {
                return Err(format!("expected {key}={want}, got {:?}", indexed.get(key)));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn join_all_bounded_enforces_concurrency_cap_and_preserves_order() -> Result<(), String> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let out = super::join_all_bounded(
            5,
            (0..20usize).map(|idx| {
                let in_flight = Arc::clone(&in_flight);
                let max_in_flight = Arc::clone(&max_in_flight);
                async move {
                    let cur = in_flight.fetch_add(1, Ordering::SeqCst).saturating_add(1);
                    max_in_flight.fetch_max(cur, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(if idx % 3 == 0 { 5 } else { 1 }))
                        .await;
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    idx.saturating_mul(3)
                }
            }),
        )
        .await;
        let expected: Vec<usize> = (0..20usize).map(|idx| idx.saturating_mul(3)).collect();
        if out != expected {
            return Err(format!("order mismatch: got {out:?}"));
        }
        let peak = max_in_flight.load(Ordering::SeqCst);
        if !(2..=5).contains(&peak) {
            return Err(format!("expected peak concurrency in 2..=5, got {peak}"));
        }
        Ok(())
    }

    fn build_late_const_spill_graph(
        chain: Chain,
        addr_a: Address,
        addr_b: Address,
    ) -> Result<hpm_execution_ir::ActionGraph, String> {
        use hpm_domain::ProtocolId;

        let mut graph = hpm_execution_ir::ActionGraph::new();
        let mut consts = Vec::new();
        for i in 0..70u64 {
            consts.push(push_const_node(
                &mut graph,
                chain,
                U256::from(i.saturating_add(1)),
            )?);
        }
        let early_v = consts.first().copied().ok_or("missing early const")?;
        let spilled_v = consts.get(67).copied().ok_or("missing spilled const")?;
        let late_v = hpm_execution_ir::ValueId(70);
        let dep = |protocol, target| hpm_execution_ir::IrOp::Deposit {
            protocol,
            target,
            pool_id: None,
        };
        let _ = push_op_node(
            &mut graph,
            chain,
            dep(ProtocolId::AaveV3, addr_a),
            spilled_v,
        )?;
        let _ = push_op_node(
            &mut graph,
            chain,
            dep(ProtocolId::CompoundV3, addr_b),
            late_v,
        )?;
        let _ = push_op_node(
            &mut graph,
            chain,
            hpm_execution_ir::IrOp::Swap {
                asset_in: hpm_domain::AssetId::erc20(chain, make_addr(0x62, 1)),
                asset_out: hpm_domain::AssetId::erc20(chain, make_addr(0x62, 2)),
                max_slippage_bps: 50,
                min_amount_out: None,
            },
            early_v,
        )?;
        let actual_late_v = push_const_node(&mut graph, chain, U256::from(777u64))?;
        if actual_late_v != late_v {
            return Err(format!("expected late_v={late_v:?}, got {actual_late_v:?}"));
        }
        Ok(graph)
    }

    #[test]
    fn position_stream_index_edge_cases_match_linear() -> Result<(), String> {
        use hpm_domain::ProtocolId;

        let chain = Chain::Base;
        let (addr_a, addr_b, native_matched_addr) =
            (make_addr(0x61, 1), make_addr(0x61, 2), make_addr(0x64, 1));
        let graph = build_late_const_spill_graph(chain, addr_a, addr_b)?;

        let mut positions = Vec::with_capacity(38);
        for i in 0..34usize {
            let id = if i == 33 {
                String::from("pos_005")
            } else {
                format!("pos_{i:03}")
            };
            positions.push(make_test_position(
                &id,
                None,
                1,
                chain,
                (i < 2).then_some(ProtocolId::AaveV3),
                hpm_domain::AssetId::erc20(chain, make_addr(0x62, (i % 5).saturating_add(1))),
                Some(make_addr(0x63, i.saturating_add(1))),
            )?);
        }
        for (id, depth, proto, asset, pool) in [
            (
                "native_matched_zero_amt",
                0,
                None,
                hpm_domain::AssetId::native(chain),
                Some(native_matched_addr),
            ),
            (
                "native_unmatched",
                0,
                None,
                hpm_domain::AssetId::native(chain),
                Some(make_addr(0x64, 9)),
            ),
            (
                "late_const_target",
                1,
                Some(ProtocolId::CompoundV3),
                hpm_domain::AssetId::erc20(chain, make_addr(0x65, 1)),
                Some(addr_b),
            ),
        ] {
            positions.push(make_test_position(
                id, None, depth, chain, proto, asset, pool,
            )?);
        }

        let calls = vec![
            make_test_call(
                0,
                chain,
                native_matched_addr,
                U256::MAX.saturating_sub(U256::from(2u64)),
                Vec::new(),
            ),
            make_test_call(1, chain, make_addr(0x64, 5), U256::from(9u64), Vec::new()),
        ];
        let prog = make_test_program(graph, positions, calls);
        if super::derive_desired_position_targets_stream(&prog).is_none() {
            return Err(String::from(
                "expected stream path to handle edge-case program",
            ));
        }
        let expected = super::derive_desired_position_targets_linear(&prog);
        let actual = super::derive_desired_position_targets(&prog);
        if actual != expected {
            return Err(format!(
                "stream edge mismatch:\nexpected={expected:?}\nactual={actual:?}"
            ));
        }
        if actual.get("late_const_target").copied() != Some(U256::from(777u64)) {
            return Err(format!(
                "expected late_const_target=777, got {:?}",
                actual.get("late_const_target")
            ));
        }
        Ok(())
    }

    #[test]
    fn position_stream_index_fanout_and_protocol_fallbacks_match_linear() -> Result<(), String> {
        use hpm_domain::ProtocolId;

        let chain = Chain::Base;
        // 1. High fanout (> 32 positions sharing one protocol) triggers clean IrTargetIndex fallback.
        let mut g_fan = hpm_execution_ir::ActionGraph::new();
        let v10 = push_const_node(&mut g_fan, chain, U256::from(10u64))?;
        let _ = push_op_node(
            &mut g_fan,
            chain,
            hpm_execution_ir::IrOp::Deposit {
                protocol: ProtocolId::AaveV3,
                target: make_addr(0x70, 1),
                pool_id: None,
            },
            v10,
        )?;
        let mut fan_positions = Vec::with_capacity(35);
        for i in 0..35usize {
            fan_positions.push(make_test_position(
                &format!("fan_{i:02}"),
                None,
                1,
                chain,
                Some(ProtocolId::AaveV3),
                hpm_domain::AssetId::erc20(chain, make_addr(0x71, i.saturating_add(1))),
                None,
            )?);
        }
        let fan_prog = make_test_program(g_fan, fan_positions, Vec::new());
        if super::derive_desired_position_targets_stream(&fan_prog).is_some() {
            return Err(String::from(
                "expected >32 fanout to fall back to IrTargetIndex",
            ));
        }
        if super::derive_desired_position_targets(&fan_prog)
            != super::derive_desired_position_targets_linear(&fan_prog)
        {
            return Err(String::from("high-fanout fallback mismatch"));
        }

        // 3. > 8 distinct protocols on one chain triggers clean IrTargetIndex fallback.
        let protos = [
            ProtocolId::Weth,
            ProtocolId::AaveV3,
            ProtocolId::CompoundV3,
            ProtocolId::UniswapV3,
            ProtocolId::UniswapV2,
            ProtocolId::UniswapV4,
            ProtocolId::AerodromeV2,
            ProtocolId::MorphoBlue,
            ProtocolId::PendleV4,
        ];
        let mut g_pro = hpm_execution_ir::ActionGraph::new();
        let v5 = push_const_node(&mut g_pro, chain, U256::from(5u64))?;
        let mut pro_positions = Vec::new();
        for (i, &proto) in protos.iter().enumerate() {
            let target = make_addr(0x75, i.saturating_add(1));
            let _ = push_op_node(
                &mut g_pro,
                chain,
                hpm_execution_ir::IrOp::Deposit {
                    protocol: proto,
                    target,
                    pool_id: None,
                },
                v5,
            )?;
            pro_positions.push(make_test_position(
                &format!("proto_{i}"),
                None,
                1,
                chain,
                Some(proto),
                hpm_domain::AssetId::erc20(chain, make_addr(0x76, i.saturating_add(1))),
                Some(target),
            )?);
        }
        let pro_prog = make_test_program(g_pro, pro_positions, Vec::new());
        if super::derive_desired_position_targets_stream(&pro_prog).is_some() {
            return Err(String::from(
                "expected >8 protocols/chain to fall back to IrTargetIndex",
            ));
        }
        if super::derive_desired_position_targets(&pro_prog)
            != super::derive_desired_position_targets_linear(&pro_prog)
        {
            return Err(String::from("many-protocol fallback mismatch"));
        }

        Ok(())
    }
}
