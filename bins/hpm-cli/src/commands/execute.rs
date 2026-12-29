//! `hpm execute` — Fail-closed approval-gated execution & unsigned EIP-1559 export
//! (`SPEC-09 §3.2 #7`, `INV-CLI-06`, `INV-CLI-07`).
//!
//! **STRICT `INV-CLI-06` SECURITY GUARANTEE:**
//! - ZERO `--private-key` CLI flags
//! - ZERO `--mnemonic` / `--seed` CLI flags
//! - ZERO `--passphrase` CLI flags
//! - ZERO secret environment variable reads
//! - Interactive encrypted keystore passphrases are read strictly via non-echoing
//!   `rustix::termios` into `Zeroizing<String>` (or mounted `0400` `--passphrase-file`).
//! - NEVER self-approves: requires explicit `--approve-digest <0x64-hex>` (or interactive 6-hex
//!   digest confirmation on a real TTY) matching the fresh local REVM 43 `SimulationCertificate`.

use std::fs;
use std::path::PathBuf;
use std::str::FromStr as _;
use std::sync::Arc;

use alloy_primitives::{Address, B256};
use clap::Args;
use hpm_bridge::CrossChainSagaStore;
use hpm_domain::{FileId, SimulationCertificate, SourceFile};
use hpm_exec::{
    Broadcaster, Eip1559FeeParams, ExecutionJournal, ExecutionMode, ExecutionSigner,
    ExternalWalletMode, KeystorePassphraseSource, KeystoreSigner, SecretPassphrase,
    UnsignedEip1559Envelope, build_unsigned_eip1559_envelope,
};
use hpm_hcl::{CompileMode, compile_source, render_envelope};
use hpm_runtime::{
    ApprovalGrant, ExecuteApprovedRequest, ExecutionSigningInput, HpmRuntime, RuntimeConfig,
};
use serde::Serialize;

use crate::ExecuteContext;
use crate::error::CliError;
use crate::lowering_bridge::{
    GuardVerificationStatus, LiveBroadcastVerdict, SimulateStrategyParams, SimulationMode,
    current_unix_secs, plan_lower_and_simulate,
};
use crate::output::{
    JsonMode, OutputFormat, effective_output_format, glyphs, write_stderr_line, write_stdout_json,
    write_stdout_line,
};
use crate::render_safety::{
    RequestedExecution, SafetyScreenGate, SafetyScreenProvenance, digest_suffix_6,
    render_safety_screen,
};
use crate::rpc_bridge::connect_chain_rpc;
use crate::tty::{
    InteractivePolicy, prompt_approval_digest_confirmation, read_keystore_passphrase_tty,
};
use crate::workspace::{WorkspaceRegistries, chain_slug, parse_backend_arg, parse_var_bindings};

/// Arguments for `hpm execute` (STRICT `INV-CLI-06`: ZERO `--private-key` or `--mnemonic` flags!).
#[derive(Args, Debug)]
pub struct ExecuteArgs {
    /// Path to the `.hcl` strategy file to lower, REVM-simulate, verify, and execute/export.
    pub file: PathBuf,
    /// Path to an encrypted Web3 V3 / EIP-2335 JSON keystore file (mutually exclusive with
    /// `--unsigned-out`; passphrase prompted interactively via non-echoing `rustix::termios`
    /// unless `--passphrase-file` is provided).
    #[arg(long, conflicts_with = "unsigned_out")]
    pub keystore: Option<PathBuf>,
    /// Optional path to a `0400` mounted keystore passphrase file (e.g., Kubernetes tmpfs secret;
    /// NEVER pass secrets via CLI args or env vars).
    #[arg(long, requires = "keystore")]
    pub passphrase_file: Option<PathBuf>,
    /// Export verified unsigned EIP-1559 transaction envelopes to `<PATH>` for offline / hardware
    /// wallet / `WalletConnect` / EIP-1193 signing (zero private keys touched!).
    #[arg(long, conflicts_with = "keystore")]
    pub unsigned_out: Option<PathBuf>,
    /// Explicit 32-byte `0x...` `approval_digest` matching the fresh local REVM 43
    /// `SimulationReport.approval_digest` (`INV-CLI-07`: never self-approves!).
    #[arg(long)]
    pub approve_digest: Option<String>,
    /// Optional execution backend override (`weiroll`, `makina`, `multicall3`, `raw_calldata`).
    #[arg(long)]
    pub backend: Option<String>,
    /// Backend deployment and route validation options.
    #[command(flatten)]
    pub execution: crate::lowering_bridge::ExecutionOptions,
    /// Optional sender EOA address override (`0x...`).
    #[arg(long)]
    pub sender: Option<String>,
    /// Optional deployed `HpmPostConditionGuard` contract address (`0x...`, required alongside
    /// `--rpc-url` for `--keystore` live broadcast per `FC-10`).
    #[arg(long)]
    pub guard_address: Option<String>,
    /// Optional explicit RPC URL for live simulation & broadcast (strictly RPC-only).
    #[arg(long)]
    pub rpc_url: Option<String>,
    /// Input variable bindings (`KEY=VALUE`).
    #[arg(long = "var")]
    pub vars: Vec<String>,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct UnsignedExportArtifact {
    schema_version: &'static str,
    chain: &'static str,
    simulation_mode: SimulationMode,
    guard_address: Address,
    guard_status: GuardVerificationStatus,
    execution_id: String,
    approval_digest: String,
    certificate: SimulationCertificate,
    envelopes: Vec<UnsignedEip1559Envelope>,
}

#[derive(Debug, Serialize)]
struct ExecuteJsonOutput {
    schema_version: &'static str,
    mode: &'static str,
    simulation_mode: SimulationMode,
    guard_status: GuardVerificationStatus,
    chain: &'static str,
    execution_id: String,
    approval_digest: String,
    unsigned_out_path: Option<String>,
    broadcasted_tx_hashes: Vec<String>,
}

/// Executes `hpm execute`.
///
/// # Errors
///
/// Returns [`CliError::PolicyBlocked`] (exit 2) on missing/mismatched `approval_digest`, hazard
/// alert, or a `--keystore` run without live fork + onchain guard provenance (`FC-01`/`FC-10`,
/// checked before the digest), [`CliError::SimulationRevert`] (exit 3) on REVM revert,
/// [`CliError::UserAborted`] (exit 4) on operator abort, or [`CliError::Usage`] (exit 7) if
/// neither `--keystore` nor `--unsigned-out` is supplied.
#[expect(
    clippy::too_many_lines,
    reason = "enforces compile -> REVM sim -> 6-zone safety screen -> explicit approval_digest -> unsigned export OR non-echoing keystore broadcast"
)]
pub async fn run(args: &ExecuteArgs, ctx: ExecuteContext<'_>) -> Result<(), CliError> {
    if args.keystore.is_none() && args.unsigned_out.is_none() {
        return Err(CliError::usage(
            "INV-CLI-06: specify either `--unsigned-out <PATH>` (zero-custody unsigned EIP-1559 export) or `--keystore <PATH>` (encrypted Web3 keystore with non-echoing passphrase)",
        ));
    }

    let source_text =
        fs::read_to_string(&args.file).map_err(|e| CliError::io("read HCL strategy file", e))?;
    let file_display = format!("{}", args.file.display());
    let source = SourceFile::new(FileId(0), file_display.as_str(), source_text.as_str())?;
    let input_bindings = parse_var_bindings(&args.vars)?;
    let backend_override = match &args.backend {
        Some(raw) => Some(parse_backend_arg(raw)?),
        None => None,
    };
    let sender_override = match &args.sender {
        Some(raw) => Some(
            Address::from_str(raw.trim())
                .map_err(|_| CliError::usage(format!("invalid --sender address '{raw}'")))?,
        ),
        None => None,
    };
    let guard_address_override = match &args.guard_address {
        Some(raw) => Some(
            Address::from_str(raw.trim())
                .map_err(|_| CliError::usage(format!("invalid --guard-address '{raw}'")))?,
        ),
        None => None,
    };
    let approve_digest_override = match &args.approve_digest {
        Some(raw) => Some(B256::from_str(raw.trim()).map_err(|_| {
            CliError::usage(format!(
                "invalid --approve-digest '{raw}'; expected 0x-prefixed 32-byte hex digest"
            ))
        })?),
        None => None,
    };

    let regs =
        WorkspaceRegistries::load_for_strategy_source(ctx.workspace_root, source_text.as_str())?;
    let mut opts = regs.protocols.build_compile_options(CompileMode::Plan);
    opts.input_bindings = input_bindings;

    let outcome = compile_source(&source, Some(regs.contracts.as_ref()), &opts);
    if outcome.diagnostics.has_errors() {
        let rendered = render_envelope(&outcome.diagnostics, &source, ctx.style.miette_theme());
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

    // 1. Fresh lowering + local REVM 43 simulation (`INV-CLI-07`: NEVER self-approves!).
    let simulated = plan_lower_and_simulate(SimulateStrategyParams {
        workspace_root: &regs.root,
        contracts: Arc::clone(&regs.contracts),
        program: &program,
        backend_override,
        sender_override,
        guard_address_override,
        rpc_url: args.rpc_url.as_deref(),
        erpc_base_url: ctx.erpc_base_url,
        base_currency_raw: ctx.base_currency_raw,
        nonce_override: None,
        execution: Some(&args.execution),
    })
    .await?;

    let json_mode = if args.json {
        JsonMode::ForceJson
    } else {
        JsonMode::UseGlobal
    };
    let fmt = effective_output_format(ctx.global_format, json_mode);
    let report = &simulated.sim.simulation.report;
    let dual = simulated.sim.dual_valuation();
    // One `FC-01` / `FC-10` verdict for both the safety screen and the `--keystore` gate (step 3b).
    let requested = if args.keystore.is_some() {
        RequestedExecution::KeystoreBroadcast(LiveBroadcastVerdict::for_provenance(
            simulated.simulation_mode,
            simulated.guard_status,
        ))
    } else {
        RequestedExecution::UnsignedExport
    };

    // 2. Always render the 6-Zone Pre-Execution Safety Screen (stderr in JSON mode so stdout stays pure JSON).
    let screen = render_safety_screen(
        &simulated.sim.sealed.bundle,
        report,
        dual,
        simulated.base,
        simulated.plan.response.async_strategy,
        SafetyScreenGate {
            provenance: SafetyScreenProvenance {
                simulation_mode: simulated.simulation_mode,
                guard_status: simulated.guard_status,
            },
            requested,
        },
        ctx.style,
    );
    if matches!(fmt, OutputFormat::Json | OutputFormat::Ndjson) {
        write_stderr_line(&screen)?;
    } else {
        write_stdout_line(&screen)?;
    }

    // 3. Fail closed if simulation reverted, certificate is absent, or any blocking alert fired.
    if !report.success {
        return Err(CliError::sim_revert(
            "local REVM 43 execution reverted — execution gate locked",
        ));
    }
    if report.risk_alerts.iter().any(|a| a.blocks_approval) {
        return Err(CliError::policy_blocked(
            "critical hazard alert blocks approval — DO NOT SIGN",
        ));
    }
    let Some(cert) = report.certificate.as_ref() else {
        return Err(CliError::policy_blocked(
            "local REVM 43 did not issue a valid SimulationCertificate — execution blocked",
        ));
    };

    // 3b. STRICT `FC-01` / `FC-10` FAIL-CLOSED GATE for `--keystore`: NEVER sign or live-broadcast an
    //     offline-witness bundle or a bundle whose terminal `HpmPostConditionGuard` was not verified
    //     onchain! This depends only on simulation provenance, so it runs BEFORE the approval digest
    //     check: an offline-witness digest binds the current wall-clock second (`expires_at`), and a
    //     stale or wrong digest must not mask the provenance refusal (nor prompt for approval first).
    if let RequestedExecution::KeystoreBroadcast(verdict) = requested {
        ensure_live_broadcast_provenance(verdict)?;
    }

    // 4. Explicit approval_digest verification (`INV-CLI-07`: ZERO blind `--yes`, NEVER self-approves!).
    let approved_digest = verify_explicit_approval(approve_digest_override, cert, ctx.interactive)?;

    // 4b. Authoritative wall-clock certificate expiry gate (`FC-01` — applies to BOTH `--unsigned-out`
    //     and `--keystore` so an operator pausing past TTL cannot export or broadcast stale payloads!).
    ensure_certificate_not_expired(cert, current_unix_secs())?;

    let exec_id = simulated.sim.sealed.execution_id;
    let bundle = &simulated.sim.sealed.bundle;
    let fees = Eip1559FeeParams {
        max_fee_per_gas: bundle.max_fee_per_gas,
        max_priority_fee_per_gas: bundle.max_priority_fee_per_gas,
        gas_limit: bundle.gas_limit,
    };

    // 5a. Zero-custody unsigned EIP-1559 export path (`--unsigned-out <PATH>`)
    if let Some(ref out_path) = args.unsigned_out {
        let mut envelopes = Vec::with_capacity(bundle.transactions.len());
        for (idx, sealed_tx) in bundle.transactions.iter().enumerate() {
            let tx_index = u32::try_from(idx)
                .map_err(|_| CliError::usage("bundle transaction index exceeds u32"))?;
            envelopes.push(build_unsigned_eip1559_envelope(
                exec_id,
                tx_index,
                bundle.chain,
                bundle.sender,
                sealed_tx,
                fees,
                ExternalWalletMode::QrOffline,
            ));
        }

        let artifact = UnsignedExportArtifact {
            schema_version: hpm_domain::SCHEMA_VERSION,
            chain: chain_slug(bundle.chain),
            simulation_mode: simulated.simulation_mode,
            guard_address: simulated.guard_address,
            guard_status: simulated.guard_status,
            execution_id: format!("{:#x}", exec_id.0),
            approval_digest: format!("{approved_digest:#x}"),
            certificate: SimulationCertificate {
                execution_id: cert.execution_id,
                approval_digest: cert.approval_digest,
                block_ref: cert.block_ref,
                mandate_hash: cert.mandate_hash,
                expires_at_unix_secs: cert.expires_at_unix_secs,
                simulation_outcome_digest: cert.simulation_outcome_digest,
            },
            envelopes,
        };
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| CliError::io("create unsigned-out dir", e))?;
        }
        let payload_json =
            serde_json::to_string_pretty(&artifact).map_err(|e| CliError::Codec {
                detail: format!("failed serializing unsigned EIP-1559 payload: {e}"),
            })?;
        // Recheck certificate TTL immediately before writing unsigned artifact (`FC-01`).
        ensure_certificate_not_expired(cert, current_unix_secs())?;
        fs::write(out_path, payload_json)
            .map_err(|e| CliError::io("write unsigned EIP-1559 payload", e))?;

        let out = ExecuteJsonOutput {
            schema_version: hpm_domain::SCHEMA_VERSION,
            mode: "unsigned_export",
            simulation_mode: simulated.simulation_mode,
            guard_status: simulated.guard_status,
            chain: chain_slug(bundle.chain),
            execution_id: format!("{:#x}", exec_id.0),
            approval_digest: format!("{approved_digest:#x}"),
            unsigned_out_path: Some(format!("{}", out_path.display())),
            broadcasted_tx_hashes: Vec::new(),
        };
        if matches!(fmt, OutputFormat::Json | OutputFormat::Ndjson) {
            return write_stdout_json(&out, fmt);
        }
        write_stdout_line(&format!(
            "{} Exported {} verified unsigned EIP-1559 envelope(s) to {} (mode={:?}, guard={:?}, approval_digest={approved_digest:#x})",
            ctx.style.signal(glyphs::PASS),
            artifact.envelopes.len(),
            out_path.display(),
            simulated.simulation_mode,
            simulated.guard_status,
        ))?;
        return Ok(());
    }

    // 5b. Encrypted keystore signing + Journal-Before-Broadcast execution path (`--keystore <PATH>`).
    //     The `FC-01` / `FC-10` live-provenance gate already ran at step 3b.
    let Some(ref ks_path) = args.keystore else {
        return Err(CliError::usage("missing --keystore or --unsigned-out"));
    };
    let passphrase_source = if let Some(ref secret_file) = args.passphrase_file {
        KeystorePassphraseSource::SecretFile(PathBuf::from(secret_file))
    } else {
        let secret =
            read_keystore_passphrase_tty("Enter encrypted keystore passphrase: ", ctx.interactive)?;
        KeystorePassphraseSource::InMemory(SecretPassphrase::from_string(String::from(
            secret.as_str(),
        )))
    };

    let ks_signer = KeystoreSigner::new(PathBuf::from(ks_path), bundle.sender, passphrase_source)?;
    let exec_signer = ExecutionSigner::KeystoreFile(ks_signer);

    let managed =
        connect_chain_rpc(bundle.chain, args.rpc_url.as_deref(), ctx.erpc_base_url).await?;
    let erpc = managed.client();
    let broadcaster_erpc = managed.new_owned_client()?;
    fs::create_dir_all(ctx.data_dir).map_err(|e| CliError::io("create data dir", e))?;
    let journal = ExecutionJournal::open(ctx.data_dir.join("journal.redb"))?;
    let saga_store = Arc::new(CrossChainSagaStore::open(ctx.data_dir.join("sagas.redb"))?);
    let broadcaster = Arc::new(Broadcaster::new(broadcaster_erpc, journal)?);

    let rt_cfg = RuntimeConfig::strict_defaults(simulated.base.asset_id)?;
    let exec_runtime = HpmRuntime::new(rt_cfg, Arc::clone(&regs.contracts))
        .with_erpc(erpc)
        .with_saga_store(saga_store)
        .with_broadcaster(broadcaster);

    let broadcast_now = current_unix_secs();
    ensure_certificate_not_expired(cert, broadcast_now)?;
    let receipt = exec_runtime
        .execute_approved(ExecuteApprovedRequest {
            bundle,
            certificate: Some(cert),
            simulation: Some(&simulated.sim.simulation),
            grant: ApprovalGrant {
                execution_id: exec_id,
                expected_approval_digest: approved_digest,
                now_unix_secs: broadcast_now,
                mode: ExecutionMode::LiveBroadcast,
            },
            signing: ExecutionSigningInput::Signer(&exec_signer),
        })
        .await?;

    let tx_hashes: Vec<String> = receipt
        .transactions
        .iter()
        .map(|t| format!("{:#x}", t.tx_hash))
        .collect();
    let out = ExecuteJsonOutput {
        schema_version: hpm_domain::SCHEMA_VERSION,
        mode: "keystore_broadcast",
        simulation_mode: simulated.simulation_mode,
        guard_status: simulated.guard_status,
        chain: chain_slug(bundle.chain),
        execution_id: format!("{:#x}", exec_id.0),
        approval_digest: format!("{approved_digest:#x}"),
        unsigned_out_path: None,
        broadcasted_tx_hashes: tx_hashes,
    };
    if matches!(fmt, OutputFormat::Json | OutputFormat::Ndjson) {
        return write_stdout_json(&out, fmt);
    }
    write_stdout_line(&format!(
        "{} Broadcasted {} signed transaction(s) on {} (execution_id={:#x})",
        ctx.style.signal(glyphs::PASS),
        out.broadcasted_tx_hashes.len(),
        out.chain,
        exec_id.0,
    ))?;
    for hash in &out.broadcasted_tx_hashes {
        write_stdout_line(&format!("  tx_hash : {hash}"))?;
    }
    Ok(())
}

fn verify_explicit_approval(
    supplied_digest: Option<B256>,
    cert: &SimulationCertificate,
    interactive: InteractivePolicy,
) -> Result<B256, CliError> {
    if let Some(supplied) = supplied_digest {
        if supplied != cert.approval_digest {
            return Err(CliError::policy_blocked(format!(
                "INV-CLI-07: --approve-digest ({supplied:#x}) does not match fresh SimulationCertificate.approval_digest ({:#x}); re-inspect `hpm simulate` output before approving",
                cert.approval_digest
            )));
        }
        return Ok(supplied);
    }

    let expected_hex = format!("{:#x}", cert.approval_digest);
    let suffix_6 = digest_suffix_6(&expected_hex);
    prompt_approval_digest_confirmation(&suffix_6, interactive)?;
    Ok(cert.approval_digest)
}

/// `FC-01` / `FC-10`: `--keystore` signing and live broadcast require a live RPC fork simulation
/// AND an `HpmPostConditionGuard` verified onchain at the pinned block
/// ([`LiveBroadcastVerdict::for_provenance`]).
fn ensure_live_broadcast_provenance(verdict: LiveBroadcastVerdict) -> Result<(), CliError> {
    match verdict {
        LiveBroadcastVerdict::Permitted => Ok(()),
        LiveBroadcastVerdict::Refused => Err(CliError::policy_blocked(
            "FC-01/FC-10: `--keystore` live broadcast requires live RPC fork simulation (`--rpc-url`) AND an onchain HpmPostConditionGuard (`--guard-address`) verified at the pinned block to match CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH; refusing to broadcast offline-witness bundle",
        )),
    }
}

fn ensure_certificate_not_expired(
    cert: &SimulationCertificate,
    now_secs: u64,
) -> Result<(), CliError> {
    if now_secs >= cert.expires_at_unix_secs {
        return Err(CliError::policy_blocked(format!(
            "FC-01: SimulationCertificate expired at unix={} (now={now_secs}); re-run simulation",
            cert.expires_at_unix_secs
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloy_primitives::B256;
    use hpm_domain::{BlockRef, Chain, SimulationCertificate};

    use super::{ensure_certificate_not_expired, ensure_live_broadcast_provenance};
    use crate::error::CliError;
    use crate::lowering_bridge::{GuardVerificationStatus, LiveBroadcastVerdict, SimulationMode};

    #[test]
    fn fc01_fc10_keystore_gate_requires_live_fork_and_onchain_guard() -> Result<(), String> {
        if let Err(err) = ensure_live_broadcast_provenance(LiveBroadcastVerdict::for_provenance(
            SimulationMode::LiveFork,
            GuardVerificationStatus::VerifiedOnchain,
        )) {
            return Err(format!("live fork + verified guard must pass, got {err}"));
        }
        for (mode, guard) in [
            (
                SimulationMode::OfflineWitness,
                GuardVerificationStatus::OfflineWitnessOnly,
            ),
            (
                SimulationMode::OfflineWitness,
                GuardVerificationStatus::VerifiedOnchain,
            ),
            (
                SimulationMode::LiveFork,
                GuardVerificationStatus::OfflineWitnessOnly,
            ),
        ] {
            match ensure_live_broadcast_provenance(LiveBroadcastVerdict::for_provenance(
                mode, guard,
            )) {
                Err(CliError::PolicyBlocked { ref detail })
                    if detail.starts_with("FC-01/FC-10") => {}
                other => {
                    return Err(format!(
                        "{mode:?} + {guard:?} must fail closed with FC-01/FC-10, got {other:?}"
                    ));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn fc01_certificate_expiry_gate_rejects_expired_and_accepts_fresh() -> Result<(), String> {
        let cert = SimulationCertificate {
            execution_id: B256::repeat_byte(0x11),
            approval_digest: B256::repeat_byte(0x22),
            block_ref: BlockRef {
                chain: Chain::Base,
                number: 100,
                hash: B256::repeat_byte(0x33),
                parent_hash: B256::repeat_byte(0x44),
                state_root: B256::ZERO,
                timestamp: 1_760_000_000,
            },
            mandate_hash: B256::repeat_byte(0x55),
            expires_at_unix_secs: 1_760_000_300,
            simulation_outcome_digest: B256::repeat_byte(0x66),
        };

        if let Err(err) = ensure_certificate_not_expired(&cert, 1_760_000_299) {
            return Err(format!(
                "strictly before deadline should succeed, got {err}"
            ));
        }
        match ensure_certificate_not_expired(&cert, 1_760_000_300) {
            Err(CliError::PolicyBlocked { .. }) => {}
            other => {
                return Err(format!(
                    "exact boundary (now == expires_at) must fail closed with PolicyBlocked, got {other:?}"
                ));
            }
        }
        match ensure_certificate_not_expired(&cert, 1_760_000_301) {
            Err(CliError::PolicyBlocked { .. }) => Ok(()),
            other => Err(format!(
                "past deadline must fail closed with PolicyBlocked, got {other:?}"
            )),
        }
    }

    #[tokio::test]
    async fn execute_fails_fast_on_missing_file_and_bad_var_without_touching_workspace()
    -> Result<(), String> {
        use std::fs;

        use super::{ExecuteArgs, run};
        use crate::ExecuteContext;
        use crate::lowering_bridge::ExecutionOptions;
        use crate::output::{CliTheme, ColorMode, OutputFormat, TerminalStyle};
        use crate::tty::InteractivePolicy;

        let broken_workspace = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
        let contracts_dir = broken_workspace.path().join("contracts");
        fs::create_dir_all(&contracts_dir).map_err(|e| format!("mkdir contracts: {e}"))?;
        fs::write(contracts_dir.join("manifest.toml"), "not valid toml {{{")
            .map_err(|e| format!("write corrupt manifest: {e}"))?;
        let data_dir = broken_workspace.path().join(".hpm");
        let style = TerminalStyle::resolve(ColorMode::Never, CliTheme::GlacierDark);
        let ctx = ExecuteContext {
            workspace_root: Some(broken_workspace.path()),
            data_dir: data_dir.as_path(),
            erpc_base_url: "http://127.0.0.1:4000",
            base_currency_raw: "USDC",
            interactive: InteractivePolicy::NonInteractive,
            global_format: OutputFormat::Human,
            style,
        };
        let default_exec = || ExecutionOptions {
            finalists: 5,
            executor: None,
            makina_context: None,
            delta_math: None,
        };

        // Missing file fails with CliError::Io (exit 7) before workspace loading (even with bad --var).
        let missing_args = ExecuteArgs {
            file: broken_workspace.path().join("does-not-exist.hcl"),
            keystore: None,
            passphrase_file: None,
            unsigned_out: Some(broken_workspace.path().join("unsigned.json")),
            approve_digest: None,
            backend: None,
            execution: default_exec(),
            sender: None,
            guard_address: None,
            rpc_url: None,
            vars: vec![String::from("BAD")],
            json: false,
        };
        let Err(missing_err) = Box::pin(run(&missing_args, ctx)).await else {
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
        let bad_var_args = ExecuteArgs {
            file: existing_file,
            keystore: None,
            passphrase_file: None,
            unsigned_out: Some(broken_workspace.path().join("unsigned.json")),
            approve_digest: None,
            backend: None,
            execution: default_exec(),
            sender: None,
            guard_address: None,
            rpc_url: None,
            vars: vec![String::from("BAD")],
            json: false,
        };
        let Err(bad_var_err) = Box::pin(run(&bad_var_args, ctx)).await else {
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

    #[tokio::test]
    async fn execute_fails_fast_on_bad_backend_sender_and_guard_address_without_touching_workspace()
    -> Result<(), String> {
        use std::fs;

        use super::{ExecuteArgs, run};
        use crate::ExecuteContext;
        use crate::lowering_bridge::ExecutionOptions;
        use crate::output::{CliTheme, ColorMode, OutputFormat, TerminalStyle};
        use crate::tty::InteractivePolicy;

        let broken_workspace = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
        let contracts_dir = broken_workspace.path().join("contracts");
        fs::create_dir_all(&contracts_dir).map_err(|e| format!("mkdir contracts: {e}"))?;
        fs::write(contracts_dir.join("manifest.toml"), "not valid toml {{{")
            .map_err(|e| format!("write corrupt manifest: {e}"))?;
        let existing_file = broken_workspace.path().join("minimal.hcl");
        fs::write(&existing_file, "# empty\n").map_err(|e| format!("write minimal.hcl: {e}"))?;
        let data_dir = broken_workspace.path().join(".hpm");
        let style = TerminalStyle::resolve(ColorMode::Never, CliTheme::GlacierDark);
        let ctx = ExecuteContext {
            workspace_root: Some(broken_workspace.path()),
            data_dir: data_dir.as_path(),
            erpc_base_url: "http://127.0.0.1:4000",
            base_currency_raw: "USDC",
            interactive: InteractivePolicy::NonInteractive,
            global_format: OutputFormat::Human,
            style,
        };
        let default_exec = || ExecutionOptions {
            finalists: 5,
            executor: None,
            makina_context: None,
            delta_math: None,
        };

        for (label, backend, sender, guard_address, expected_substr) in [
            (
                "invalid --backend",
                Some(String::from("not-a-backend")),
                Some(String::from("bad-sender")),
                Some(String::from("bad-guard")),
                "not-a-backend",
            ),
            (
                "invalid --sender",
                Some(String::from("multicall3")),
                Some(String::from("not-an-address")),
                Some(String::from("bad-guard")),
                "invalid --sender address 'not-an-address'",
            ),
            (
                "invalid --guard-address",
                Some(String::from("multicall3")),
                Some(String::from("0x1111111111111111111111111111111111111111")),
                Some(String::from("not-a-guard")),
                "invalid --guard-address 'not-a-guard'",
            ),
        ] {
            let flag_args = ExecuteArgs {
                file: existing_file.clone(),
                keystore: None,
                passphrase_file: None,
                unsigned_out: Some(broken_workspace.path().join("unsigned.json")),
                approve_digest: None,
                backend,
                execution: default_exec(),
                sender,
                guard_address,
                rpc_url: None,
                vars: Vec::new(),
                json: false,
            };
            let Err(err) = Box::pin(run(&flag_args, ctx)).await else {
                return Err(format!("{label} must fail fast before workspace load"));
            };
            if !matches!(err, CliError::Usage { ref detail } if detail.contains(expected_substr))
                || err.exit_code_u8() != 7
            {
                return Err(format!(
                    "{label}: expected CliError::Usage containing `{expected_substr}` (exit 7), got {err:?} (exit {})",
                    err.exit_code_u8()
                ));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn execute_fails_fast_on_malformed_approve_digest_without_touching_workspace()
    -> Result<(), String> {
        use std::fs;

        use super::{ExecuteArgs, run};
        use crate::ExecuteContext;
        use crate::lowering_bridge::ExecutionOptions;
        use crate::output::{CliTheme, ColorMode, OutputFormat, TerminalStyle};
        use crate::tty::InteractivePolicy;

        let broken_workspace = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
        let contracts_dir = broken_workspace.path().join("contracts");
        fs::create_dir_all(&contracts_dir).map_err(|e| format!("mkdir contracts: {e}"))?;
        fs::write(contracts_dir.join("manifest.toml"), "not valid toml {{{")
            .map_err(|e| format!("write corrupt manifest: {e}"))?;
        let existing_file = broken_workspace.path().join("minimal.hcl");
        fs::write(&existing_file, "# empty\n").map_err(|e| format!("write minimal.hcl: {e}"))?;
        let data_dir = broken_workspace.path().join(".hpm");
        let style = TerminalStyle::resolve(ColorMode::Never, CliTheme::GlacierDark);
        let ctx = ExecuteContext {
            workspace_root: Some(broken_workspace.path()),
            data_dir: data_dir.as_path(),
            erpc_base_url: "http://127.0.0.1:4000",
            base_currency_raw: "USDC",
            interactive: InteractivePolicy::NonInteractive,
            global_format: OutputFormat::Human,
            style,
        };
        let default_exec = || ExecutionOptions {
            finalists: 5,
            executor: None,
            makina_context: None,
            delta_math: None,
        };

        let too_short_62 = format!("0x{}", "a".repeat(62));
        let too_long_66 = format!("0x{}", "a".repeat(66));
        let non_hex_64 = format!("0x{}", "z".repeat(64));

        for bad_digest in [
            "",
            "   ",
            "not-a-digest",
            "0x1234",
            too_short_62.as_str(),
            too_long_66.as_str(),
            non_hex_64.as_str(),
        ] {
            let args = ExecuteArgs {
                file: existing_file.clone(),
                keystore: None,
                passphrase_file: None,
                unsigned_out: Some(broken_workspace.path().join("unsigned.json")),
                approve_digest: Some(String::from(bad_digest)),
                backend: Some(String::from("multicall3")),
                execution: default_exec(),
                sender: Some(String::from("0x1111111111111111111111111111111111111111")),
                guard_address: Some(String::from("0x2222222222222222222222222222222222222222")),
                rpc_url: None,
                vars: Vec::new(),
                json: false,
            };
            let Err(err) = Box::pin(run(&args, ctx)).await else {
                return Err(format!(
                    "malformed --approve-digest '{bad_digest}' must fail fast before workspace load"
                ));
            };
            let expected = format!(
                "invalid --approve-digest '{bad_digest}'; expected 0x-prefixed 32-byte hex digest"
            );
            if !matches!(err, CliError::Usage { ref detail } if detail == &expected)
                || err.exit_code_u8() != 7
            {
                return Err(format!(
                    "bad digest '{bad_digest}': expected CliError::Usage `{expected}` (exit 7), got {err:?} (exit {})",
                    err.exit_code_u8()
                ));
            }
        }

        Ok(())
    }

    #[tokio::test]
    async fn execute_valid_approve_digest_syntax_reaches_workspace_and_keeps_flag_precedence()
    -> Result<(), String> {
        use std::fs;

        use super::{ExecuteArgs, run};
        use crate::ExecuteContext;
        use crate::lowering_bridge::ExecutionOptions;
        use crate::output::{CliTheme, ColorMode, OutputFormat, TerminalStyle};
        use crate::tty::InteractivePolicy;

        let broken_workspace = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
        let contracts_dir = broken_workspace.path().join("contracts");
        fs::create_dir_all(&contracts_dir).map_err(|e| format!("mkdir contracts: {e}"))?;
        fs::write(contracts_dir.join("manifest.toml"), "not valid toml {{{")
            .map_err(|e| format!("write corrupt manifest: {e}"))?;
        let existing_file = broken_workspace.path().join("minimal.hcl");
        fs::write(&existing_file, "# empty\n").map_err(|e| format!("write minimal.hcl: {e}"))?;
        let data_dir = broken_workspace.path().join(".hpm");
        let style = TerminalStyle::resolve(ColorMode::Never, CliTheme::GlacierDark);
        let ctx = ExecuteContext {
            workspace_root: Some(broken_workspace.path()),
            data_dir: data_dir.as_path(),
            erpc_base_url: "http://127.0.0.1:4000",
            base_currency_raw: "USDC",
            interactive: InteractivePolicy::NonInteractive,
            global_format: OutputFormat::Human,
            style,
        };
        let default_exec = || ExecutionOptions {
            finalists: 5,
            executor: None,
            makina_context: None,
            delta_math: None,
        };

        // Syntactically valid digests (with optional surrounding whitespace or bare 64-hex) must
        // pass CLI parsing and proceed to workspace loading (hitting the broken manifest).
        let valid_prefixed = format!("  0x{}  ", "11".repeat(32));
        let valid_bare = "22".repeat(32);
        for valid_digest in [valid_prefixed.as_str(), valid_bare.as_str()] {
            let args = ExecuteArgs {
                file: existing_file.clone(),
                keystore: None,
                passphrase_file: None,
                unsigned_out: Some(broken_workspace.path().join("unsigned.json")),
                approve_digest: Some(String::from(valid_digest)),
                backend: None,
                execution: default_exec(),
                sender: None,
                guard_address: None,
                rpc_url: None,
                vars: Vec::new(),
                json: false,
            };
            let Err(err) = Box::pin(run(&args, ctx)).await else {
                return Err(String::from(
                    "broken workspace manifest must fail once valid digest passes syntax check",
                ));
            };
            if matches!(err, CliError::Usage { ref detail } if detail.contains("--approve-digest"))
            {
                return Err(format!(
                    "valid digest '{valid_digest}' was wrongly rejected by CLI syntax check: {err:?}"
                ));
            }
        }

        // Earlier flags (`--guard-address`) retain strict precedence ahead of `--approve-digest`.
        let precedence_args = ExecuteArgs {
            file: existing_file,
            keystore: None,
            passphrase_file: None,
            unsigned_out: Some(broken_workspace.path().join("unsigned.json")),
            approve_digest: Some(String::from("not-a-digest")),
            backend: Some(String::from("multicall3")),
            execution: default_exec(),
            sender: Some(String::from("0x1111111111111111111111111111111111111111")),
            guard_address: Some(String::from("not-a-guard")),
            rpc_url: None,
            vars: Vec::new(),
            json: false,
        };
        let Err(prec_err) = Box::pin(run(&precedence_args, ctx)).await else {
            return Err(String::from("bad --guard-address must fail fast"));
        };
        if !matches!(
            prec_err,
            CliError::Usage { ref detail } if detail.contains("invalid --guard-address 'not-a-guard'")
        ) || prec_err.exit_code_u8() != 7
        {
            return Err(format!(
                "expected --guard-address precedence ahead of --approve-digest, got {prec_err:?}"
            ));
        }

        Ok(())
    }

    #[test]
    fn execute_verify_explicit_approval_matches_and_rejects_mismatch() -> Result<(), String> {
        use super::verify_explicit_approval;
        use crate::tty::InteractivePolicy;

        let expected = B256::repeat_byte(0xab);
        let wrong = B256::repeat_byte(0xcd);
        let cert = SimulationCertificate {
            execution_id: B256::repeat_byte(0x11),
            approval_digest: expected,
            block_ref: BlockRef {
                chain: Chain::Base,
                number: 100,
                hash: B256::repeat_byte(0x33),
                parent_hash: B256::repeat_byte(0x44),
                state_root: B256::ZERO,
                timestamp: 1_760_000_000,
            },
            mandate_hash: B256::repeat_byte(0x55),
            expires_at_unix_secs: 1_760_000_300,
            simulation_outcome_digest: B256::repeat_byte(0x66),
        };

        let matched =
            verify_explicit_approval(Some(expected), &cert, InteractivePolicy::NonInteractive)
                .map_err(|e| format!("matching digest must pass: {e}"))?;
        if matched != expected {
            return Err(format!("expected {expected:#x}, got {matched:#x}"));
        }

        match verify_explicit_approval(Some(wrong), &cert, InteractivePolicy::NonInteractive) {
            Err(CliError::PolicyBlocked { ref detail }) if detail.contains("INV-CLI-07") => {}
            other => {
                return Err(format!(
                    "mismatched digest must fail with PolicyBlocked INV-CLI-07, got {other:?}"
                ));
            }
        }

        match verify_explicit_approval(None, &cert, InteractivePolicy::NonInteractive) {
            Err(CliError::PolicyBlocked { ref detail }) if detail.contains("INV-CLI-07") => Ok(()),
            other => Err(format!(
                "missing digest in non-interactive mode must fail with PolicyBlocked INV-CLI-07, got {other:?}"
            )),
        }
    }

    #[test]
    fn execute_lazy_protocol_loading_matches_full_registry_compile_parity() -> Result<(), String> {
        use std::fs;
        use std::path::PathBuf;

        use hpm_domain::{FileId, SourceFile};
        use hpm_hcl::{CompileMode, compile_source};

        use crate::workspace::WorkspaceRegistries;

        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..");
        let full = WorkspaceRegistries::load(Some(&repo_root))
            .map_err(|e| format!("full WorkspaceRegistries::load failed: {e}"))?;
        let full_opts = full.protocols.build_compile_options(CompileMode::Plan);

        for rel in [
            "examples/06-base-weth-concrete-revm-call.hcl",
            "examples/01-aave-v3-lending.hcl",
            "examples/desired-state/01-weth-wrap-v2.hcl",
            "examples/desired-state/04-saero-revenue-split.hcl",
        ] {
            let path = repo_root.join(rel);
            let src_text = fs::read_to_string(&path).map_err(|e| format!("read {rel}: {e}"))?;
            let lazy =
                WorkspaceRegistries::load_for_strategy_source(Some(&repo_root), src_text.as_str())
                    .map_err(|e| format!("lazy load for {rel}: {e}"))?;
            if lazy.protocols.len() >= full.protocols.len() {
                return Err(format!(
                    "{rel}: expected lazy module count ({}) < full ({})",
                    lazy.protocols.len(),
                    full.protocols.len()
                ));
            }
            let src = SourceFile::new(FileId(0), rel, src_text.as_str())
                .map_err(|e| format!("source {rel}: {e}"))?;
            let lazy_opts = lazy.protocols.build_compile_options(CompileMode::Plan);
            let out_full = compile_source(&src, Some(full.contracts.as_ref()), &full_opts);
            let out_lazy = compile_source(&src, Some(lazy.contracts.as_ref()), &lazy_opts);
            if out_full.diagnostics.has_errors() != out_lazy.diagnostics.has_errors() {
                return Err(format!("{rel}: error presence mismatch"));
            }
            if out_full.diagnostics.diagnostics.len() != out_lazy.diagnostics.diagnostics.len() {
                return Err(format!(
                    "{rel}: diagnostic count mismatch ({} vs {})",
                    out_full.diagnostics.diagnostics.len(),
                    out_lazy.diagnostics.diagnostics.len()
                ));
            }
            let p_full = out_full.program.as_ref().map(|p| p.program_id);
            let p_lazy = out_lazy.program.as_ref().map(|p| p.program_id);
            if p_full != p_lazy {
                return Err(format!(
                    "{rel}: compiled ProgramId mismatch ({p_full:?} vs {p_lazy:?})"
                ));
            }
        }
        Ok(())
    }
}
