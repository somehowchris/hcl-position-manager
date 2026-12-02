//! `hpm diff` — Terraform-style desired HCL vs live observed position delta (`SPEC-09 §3.2 #6`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr as _;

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
    let regs = WorkspaceRegistries::load(workspace_root)?;
    let source_text =
        fs::read_to_string(&args.file).map_err(|e| CliError::io("read HCL strategy file", e))?;
    let file_display = format!("{}", args.file.display());
    let source = SourceFile::new(FileId(0), file_display.as_str(), source_text.as_str())?;

    let mut opts = regs.protocols.build_compile_options(CompileMode::Plan);
    opts.input_bindings = parse_var_bindings(&args.vars)?;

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
        let disc_req = WalletDiscoveryRequest::new(chain, owner, scan_from, header.block_number);
        let disc =
            discover_wallet_positions(erpc.as_ref(), regs.contracts.as_ref(), None, &disc_req)
                .await?;

        let mut by_contract: BTreeMap<Address, Known<U256>> = BTreeMap::new();
        for p in disc.positions {
            by_contract.insert(p.contract, p.balance_or_shares);
        }

        let mut matched_contracts: BTreeSet<Address> = BTreeSet::new();
        let mut obs_list = Vec::with_capacity(desired.len());
        for spec in &desired {
            let obs_amt = match spec.asset.kind {
                AssetKind::Native => copy_known_u256(&disc.native_balance),
                AssetKind::Erc20(addr) => {
                    matched_contracts.insert(addr);
                    if let Some(known) = by_contract.get(&addr) {
                        copy_known_u256(known)
                    } else {
                        let queried =
                            query_erc20_balance_pinned(erpc.as_ref(), &header, addr, owner).await;
                        by_contract.insert(addr, copy_known_u256(&queried));
                        queried
                    }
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

async fn query_erc20_balance_pinned(
    erpc: &hpm_rpc::ErpcClient,
    header: &hpm_rpc::SnapshotHeader,
    token: Address,
    owner: Address,
) -> Known<U256> {
    // ABI-encode ERC-20 `balanceOf(address)` (`0x70a08231` + 32-byte left-padded `owner`).
    let mut calldata = [0u8; 36];
    calldata[0] = 0x70;
    calldata[1] = 0xa0;
    calldata[2] = 0x82;
    calldata[3] = 0x31;
    calldata[16..36].copy_from_slice(owner.as_slice());
    match erpc
        .eth_call_pinned(header, token, Bytes::copy_from_slice(&calldata))
        .await
    {
        Ok(raw) if raw.len() >= 32 => raw
            .get(0..32)
            .map_or(Known::Unavailable(UnavailableReason::RpcTimeout), |word| {
                Known::Known(U256::from_be_slice(word))
            }),
        Ok(_) | Err(_) => Known::Unavailable(UnavailableReason::RpcTimeout),
    }
}

pub(crate) fn derive_desired_position_targets(program: &CompiledProgram) -> BTreeMap<String, U256> {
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
            for call in &program.contract_calls {
                if call.chain != pos.chain {
                    continue;
                }
                if matches_addr(call.target) {
                    let call_amt = if call.native_value.is_zero() {
                        call.args
                            .iter()
                            .find_map(|a| match a.value {
                                CompiledCallArgValue::Uint256(v) => Some(v),
                                _ => None,
                            })
                            .unwrap_or(U256::ZERO)
                    } else {
                        call.native_value
                    };
                    net_target = net_target.saturating_add(call_amt);
                } else if pos.layer_depth == 0
                    && matches!(pos.receipt_asset.kind, AssetKind::Native)
                    && !call.native_value.is_zero()
                {
                    net_target = net_target.saturating_add(call.native_value);
                }
            }
        }

        let _ = targets.insert(String::from(pos.id.as_str()), net_target);
    }

    for pos in &program.positions {
        let cur = targets.get(pos.id.as_str()).copied().unwrap_or(U256::ZERO);
        if cur.is_zero()
            && let Some(parent_id) = pos.parent.as_ref()
            && let Some(&parent_amt) = targets.get(parent_id.as_str())
            && !parent_amt.is_zero()
        {
            let _ = targets.insert(String::from(pos.id.as_str()), parent_amt);
        }
    }

    targets
}
