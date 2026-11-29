//! `hpm diff` — Terraform-style desired HCL vs live observed position delta (`SPEC-09 §3.2 #6`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr as _;

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, U256};
use clap::Args;
use hpm_domain::{Diagnostic, FileId, Known, ProtocolId, SourceFile, UnavailableReason};
use hpm_flow::{
    DesiredPositionSpec, ObservedPositionState, PositionChangeKind, PositionDiff,
    reconcile_positions,
};
use hpm_hcl::{CompileMode, compile_source, render_envelope};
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

    // Derive desired position specs directly from compiled HCL positions + compiled call amounts.
    let mut desired = Vec::with_capacity(program.positions.len());
    let total_call_val = program
        .total_contract_call_native_value()
        .unwrap_or(U256::ZERO);
    for pos in &program.positions {
        let target_amt = if pos.layer_depth == 0 {
            total_call_val
        } else {
            total_call_val.max(U256::from(1u64))
        };
        desired.push(DesiredPositionSpec {
            position_id: hpm_domain::PositionId::new(pos.id.as_str())?,
            chain: pos.chain,
            protocol: pos.protocol.unwrap_or(ProtocolId::Weth),
            asset: pos.receipt_asset,
            target_amount: target_amt,
            hysteresis_amount: U256::ZERO,
            params_hash: pos.custody_root,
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

        let mut native_balance_opt = Some(disc.native_balance);
        let mut obs_list = Vec::with_capacity(desired.len());
        for spec in &desired {
            let obs_amt = match spec.asset.kind {
                hpm_domain::AssetKind::Native => native_balance_opt
                    .take()
                    .unwrap_or(Known::Unavailable(UnavailableReason::RpcTimeout)),
                hpm_domain::AssetKind::Erc20(addr) => by_contract
                    .remove(&addr)
                    .unwrap_or(Known::Unavailable(UnavailableReason::RpcTimeout)),
            };
            obs_list.push(ObservedPositionState {
                position_id: hpm_domain::PositionId::new(spec.position_id.as_str())?,
                observed_amount: obs_amt,
                params_hash: B256::ZERO,
            });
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
