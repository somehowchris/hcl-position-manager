//! `hpm status` — Durable `ExecutionJournal` & `CrossChainSagaStore` inspector (`SPEC-09 §3.2 #8`).

use std::path::Path;
use std::str::FromStr as _;

use alloy_primitives::B256;
use clap::Args;
use hpm_bridge::{CrossChainSagaStore, SagaRecord};
use hpm_domain::ExecutionId;
use hpm_exec::{ExecutionJournal, JournalEntry};
use serde::Serialize;

use crate::error::CliError;
use crate::output::{
    JsonMode, OutputFormat, TerminalStyle, effective_output_format, glyphs, write_stdout_json,
    write_stdout_line,
};
use crate::render_dag::short_hex;
use crate::workspace::chain_slug;

/// Arguments for `hpm status`.
#[derive(Args, Debug)]
pub struct StatusArgs {
    /// Inspect a specific cross-chain saga by 32-byte hex ID (`0x...`).
    #[arg(long)]
    pub saga: Option<String>,
    /// Inspect all journal entries for a specific 32-byte hex `ExecutionId` (`0x...`).
    #[arg(long)]
    pub execution_id: Option<String>,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct StatusReport {
    schema_version: &'static str,
    data_dir: String,
    saga_invariants_ok: bool,
    queried_saga: Option<SagaRecord>,
    active_sagas: Vec<SagaRecord>,
    pending_journal_entries: Vec<JournalEntry>,
    queried_execution_entries: Vec<JournalEntry>,
}

/// Executes `hpm status`.
///
/// # Errors
///
/// Returns [`CliError::Usage`] on malformed hex IDs or [`CliError::PolicyBlocked`] if `redb`
/// journal/saga store opens or invariant checks fail.
#[expect(
    clippy::too_many_lines,
    reason = "inspects durable ExecutionJournal and CrossChainSagaStore with invariant checks and human/JSON rendering"
)]
pub fn run(
    args: &StatusArgs,
    data_dir: &Path,
    global_format: OutputFormat,
    style: TerminalStyle,
) -> Result<(), CliError> {
    std::fs::create_dir_all(data_dir).map_err(|e| CliError::io("create data dir", e))?;
    let journal_path = data_dir.join("journal.redb");
    let saga_path = data_dir.join("sagas.redb");

    let journal = ExecutionJournal::open(&journal_path)?;
    let saga_store = CrossChainSagaStore::open(&saga_path)?;
    saga_store.verify_store_invariants()?;

    let queried_saga = if let Some(ref raw_id) = args.saga {
        let id = B256::from_str(raw_id.trim())
            .map_err(|_| CliError::usage(format!("invalid --saga 32-byte hex ID '{raw_id}'")))?;
        saga_store.load_saga(id)?
    } else {
        None
    };

    let queried_execution_entries = if let Some(ref raw_exec) = args.execution_id {
        let id = B256::from_str(raw_exec.trim()).map_err(|_| {
            CliError::usage(format!(
                "invalid --execution-id 32-byte hex ID '{raw_exec}'"
            ))
        })?;
        journal.load_entries_for_execution(ExecutionId(id))?
    } else {
        Vec::new()
    };

    let active_sagas = saga_store.list_active_sagas()?;
    let pending_journal_entries = journal.list_pending_entries()?;

    let report = StatusReport {
        schema_version: hpm_domain::SCHEMA_VERSION,
        data_dir: format!("{}", data_dir.display()),
        saga_invariants_ok: true,
        queried_saga,
        active_sagas,
        pending_journal_entries,
        queried_execution_entries,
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
        "{} HPM Execution & Cross-Chain Saga Status (store={})",
        style.signal(glyphs::PASS),
        report.data_dir,
    ))?;
    write_stdout_line(&format!(
        "  Saga Store Invariants : {} PASS (`AtMostOnceReservation` + `NoUnreservedSpend`)",
        glyphs::PASS
    ))?;

    if let Some(ref saga) = report.queried_saga {
        write_stdout_line(&format!(
            "  Queried Saga          : {} state={:?} ({} -> {}, protocol={:?}, boundary=AB-{})",
            short_hex(&format!("{:#x}", saga.saga_id)),
            saga.state,
            chain_slug(saga.src_chain),
            chain_slug(saga.dst_chain),
            saga.protocol,
            saga.boundary_id.0,
        ))?;
    } else if args.saga.is_some() {
        write_stdout_line(&format!(
            "  Queried Saga          : {} not found in store",
            glyphs::WARN
        ))?;
    }

    write_stdout_line(&format!(
        "  Active Sagas          : {}",
        report.active_sagas.len()
    ))?;
    for saga in &report.active_sagas {
        write_stdout_line(&format!(
            "    {} saga={} boundary=AB-{} {} -> {} state={:?} amount_in={}",
            glyphs::BRIDGE_SOLID,
            short_hex(&format!("{:#x}", saga.saga_id)),
            saga.boundary_id.0,
            chain_slug(saga.src_chain),
            chain_slug(saga.dst_chain),
            saga.state,
            saga.amount_in,
        ))?;
    }

    write_stdout_line(&format!(
        "  Pending Journal Txs   : {}",
        report.pending_journal_entries.len()
    ))?;
    for entry in &report.pending_journal_entries {
        write_stdout_line(&format!(
            "    {} exec={} tx#{} chain={} nonce={} state={:?}",
            glyphs::QUEUED,
            short_hex(&format!("{:#x}", entry.execution_id.0)),
            entry.tx_index,
            chain_slug(entry.chain),
            entry.nonce,
            entry.state,
        ))?;
    }

    if !report.queried_execution_entries.is_empty() {
        write_stdout_line(&format!(
            "  Execution Entries     : {}",
            report.queried_execution_entries.len()
        ))?;
        for entry in &report.queried_execution_entries {
            write_stdout_line(&format!(
                "    {} tx#{} chain={} nonce={} state={:?}",
                glyphs::PASS,
                entry.tx_index,
                chain_slug(entry.chain),
                entry.nonce,
                entry.state,
            ))?;
        }
    }
    Ok(())
}
