//! Step 7: the context and report digests, the [`SimulationCertificate`] and its verification,
//! and the certified wave-spend attestation.
#![deny(clippy::arithmetic_side_effects)]

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{
    AnomalyAlert, ApprovalDeltaDto, AssetId, CanonicalWriter, Chain, ExecutionId, GasBreakdown,
    PlanId, SCHEMA_VERSION, SimulationCertificate, SimulationReport, StateDiffSummary,
    TokenDeltaDto,
};
use hpm_execution_ir::LoweredBundle;
use hpm_kernel::{ApprovalCheckResult, ReceiptGate, evaluate_approval_gate};
use hpm_registry::LiveVerificationReceipt;

use super::execute::{ConcreteCall, ExecutedBundle};
use super::report::{AssembleContext, EffectiveOutcome, EvaluatedEconomics, SimulationOutput};
use super::request::{DecodeEventsMode, RegistryEnforcement};
use crate::chain_rules::SimulationBlockMode;
use crate::decode::decode_log_event;
use crate::error::SimError;

/// Sealed cryptographic witness pairing a [`SimulationReport`]'s live `token_deltas`,
/// `approval_deltas`, gas breakdown, and `risk_alerts` directly to its [`SimulationCertificate`]
/// (`R2-B2` / `FC-01` / `FC-07`).
///
/// Fields are private to `hpm-sim` so callers cannot forge an unsimulated report against an
/// existing certificate; [`verify_report_matches_certificate`] live-recomputes `report_digest`
/// from `report` and checks that `combine(context_digest, report_digest)` equals
/// `certificate.simulation_outcome_digest` and reproduces `certificate.approval_digest`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SimulationOutcomeEvidence {
    context_digest: B256,
    report_digest: B256,
}

impl SimulationOutcomeEvidence {
    /// Returns the committed simulation context leaf digest (`execution_id`, `block_mode`,
    /// `prevrandao`, concrete calls, and pre-state verification receipts).
    #[must_use]
    pub const fn context_digest(&self) -> B256 {
        self.context_digest
    }

    /// Returns the committed [`SimulationReport`] leaf digest (`token_deltas`, `approval_deltas`,
    /// gas breakdown, and `risk_alerts`).
    #[must_use]
    pub const fn report_digest(&self) -> B256 {
        self.report_digest
    }
}

/// Sealed REVM-authenticated wave spend attestation minted strictly by
/// [`SimulationOutput::certify_wave_spend_for_recipient`] (`R3-B2` / `R4-B1` / `FC-07`).
///
/// All fields are private so callers cannot fabricate a spend debit, custody account, bundle
/// envelope count, or `simulation_outcome_digest` when acquiring a `CrossChainSagaStore`
/// submission claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CertifiedWaveSpendAttestation {
    execution_id: ExecutionId,
    chain: Chain,
    simulation_outcome_digest: B256,
    approval_digest: B256,
    expected_sender: Address,
    attested_custody_account: Address,
    total_bundle_txs: u32,
    sealed_bundle_digest: B256,
    target_asset: AssetId,
    certified_debit_amount: U256,
    attestation_digest: B256,
}

impl CertifiedWaveSpendAttestation {
    /// Exact sealed [`ExecutionId`] verified by local REVM 42.
    #[must_use]
    pub const fn execution_id(&self) -> ExecutionId {
        self.execution_id
    }

    /// Target destination chain verified by REVM.
    #[must_use]
    pub const fn chain(&self) -> Chain {
        self.chain
    }

    /// Authenticated `SimulationCertificate::simulation_outcome_digest`.
    #[must_use]
    pub const fn simulation_outcome_digest(&self) -> B256 {
        self.simulation_outcome_digest
    }

    /// Authenticated `SimulationCertificate::approval_digest`.
    #[must_use]
    pub const fn approval_digest(&self) -> B256 {
        self.approval_digest
    }

    /// Expected originating transaction sender (`bundle.sender`).
    #[must_use]
    pub const fn expected_sender(&self) -> Address {
        self.expected_sender
    }

    /// Mandatory non-zero custody account (`saga.recipient`) whose spend debit is attested (`R4-B1`).
    #[must_use]
    pub const fn attested_custody_account(&self) -> Address {
        self.attested_custody_account
    }

    /// Exact number of immutable envelopes in `bundle.transactions`.
    #[must_use]
    pub const fn total_bundle_txs(&self) -> u32 {
        self.total_bundle_txs
    }

    /// Canonical BLAKE3 digest of `bundle.transactions` (`bundle.transactions_digest()`).
    #[must_use]
    pub const fn sealed_bundle_digest(&self) -> B256 {
        self.sealed_bundle_digest
    }

    /// Target destination asset whose REVM-observed net debit was certified.
    #[must_use]
    pub const fn target_asset(&self) -> AssetId {
        self.target_asset
    }

    /// Exact REVM-verified spend debit amount in smallest units of `target_asset`.
    #[must_use]
    pub const fn certified_debit_amount(&self) -> U256 {
        self.certified_debit_amount
    }

    /// Domain-separated BLAKE3 digest sealing all attestation fields.
    #[must_use]
    pub const fn attestation_digest(&self) -> B256 {
        self.attestation_digest
    }

    /// Recomputes and verifies internal cryptographic integrity of this attestation.
    #[must_use]
    pub fn verify_integrity(&self) -> bool {
        !self.execution_id.0.is_zero()
            && !self.simulation_outcome_digest.is_zero()
            && !self.approval_digest.is_zero()
            && !self.expected_sender.is_zero()
            && !self.attested_custody_account.is_zero()
            && self.total_bundle_txs > 0
            && !self.sealed_bundle_digest.is_zero()
            && !self.certified_debit_amount.is_zero()
            && self.target_asset.chain == self.chain
            && self.compute_attestation_digest() == self.attestation_digest
    }

    fn compute_attestation_digest(&self) -> B256 {
        let mut w = CanonicalWriter::new("hpm.dev/v1/certified-wave-spend-attestation");
        w.write_b256(self.execution_id.0)
            .write_u64(self.chain.chain_id().0)
            .write_b256(self.simulation_outcome_digest)
            .write_b256(self.approval_digest)
            .write_address(self.expected_sender)
            .write_address(self.attested_custody_account)
            .write_u32(self.total_bundle_txs)
            .write_b256(self.sealed_bundle_digest);
        write_asset_id(&mut w, self.target_asset);
        w.write_u256(self.certified_debit_amount);
        w.finalize()
    }
}

impl SimulationOutput {
    /// Mints a sealed [`CertifiedWaveSpendAttestation`] bound to a mandatory non-zero
    /// `custody_account` (`saga.recipient`), measuring the REVM-verified net debit covering
    /// `bundle.sender`, `custody_account`, and `bundle.executor` (`R3-B2` / `R4-B1` / `FC-07`).
    ///
    /// # Errors
    ///
    /// Returns [`SimError::ContextMismatch`] if `custody_account` is zero, `bundle` fails sealed
    /// invariant validation, `report` lacks an authentic matching [`SimulationCertificate`],
    /// `target_asset.chain` disagrees with `bundle.chain`, or REVM observed zero net debit for
    /// `target_asset`.
    pub fn certify_wave_spend_for_recipient(
        &self,
        bundle: &LoweredBundle,
        target_asset: AssetId,
        custody_account: Address,
    ) -> Result<CertifiedWaveSpendAttestation, SimError> {
        if custody_account.is_zero() {
            return Err(SimError::ContextMismatch(String::from(
                "R4-B1: custody_account must be non-zero when certifying Wave 1+ spend",
            )));
        }
        bundle.validate_sealed_invariants().map_err(|e| {
            SimError::ContextMismatch(format!(
                "R3-B2: cannot certify wave spend on invalid bundle: {e}"
            ))
        })?;
        if target_asset.chain != bundle.chain {
            return Err(SimError::ContextMismatch(String::from(
                "R3-B2: target_asset chain disagrees with LoweredBundle chain",
            )));
        }
        let total_bundle_txs = u32::try_from(bundle.transactions.len()).map_err(|_| {
            SimError::ContextMismatch(String::from("R3-B2: bundle transaction count exceeds u32"))
        })?;
        if total_bundle_txs == 0 {
            return Err(SimError::ContextMismatch(String::from(
                "R3-B2: Wave 1+ bundle must contain at least one sealed transaction",
            )));
        }
        let exec_id = bundle.compute_execution_id();
        let cert = self.report.certificate.as_ref().ok_or_else(|| {
            SimError::ContextMismatch(String::from(
                "R3-B2: cannot certify wave spend without an authentic SimulationCertificate",
            ))
        })?;
        if !cert.verify_against_metadata(
            exec_id.0,
            self.report.approval_digest,
            bundle.block_ref,
            bundle.mandate_hash,
            bundle.expires_at_unix_secs,
        ) {
            return Err(SimError::ContextMismatch(String::from(
                "R3-B2: SimulationCertificate failed authenticated binding against LoweredBundle",
            )));
        }
        verify_report_matches_certificate(&self.report, cert, &self.outcome_evidence)?;

        let certified_debit_amount =
            derive_certified_wave_debit(bundle, &self.report, target_asset, custody_account)?;
        let mut att = CertifiedWaveSpendAttestation {
            execution_id: exec_id,
            chain: bundle.chain,
            simulation_outcome_digest: cert.simulation_outcome_digest,
            approval_digest: cert.approval_digest,
            expected_sender: bundle.sender,
            attested_custody_account: custody_account,
            total_bundle_txs,
            sealed_bundle_digest: bundle.transactions_digest(),
            target_asset,
            certified_debit_amount,
            attestation_digest: B256::ZERO,
        };
        att.attestation_digest = att.compute_attestation_digest();
        if !att.verify_integrity() {
            return Err(SimError::ContextMismatch(String::from(
                "R3-B2: minted CertifiedWaveSpendAttestation failed integrity check",
            )));
        }
        Ok(att)
    }
}

fn observed_report_debit_for_account(
    report: &SimulationReport,
    account: Address,
    asset: AssetId,
) -> Result<U256, SimError> {
    let delta = report
        .token_deltas
        .iter()
        .find(|d| d.account == account && d.asset == asset)
        .ok_or_else(|| {
            SimError::ContextMismatch(format!(
                "R5-B1: certified SimulationReport lacks explicit REVM-observed balance entry for custody account {account} and asset {asset:?}"
            ))
        })?;
    let Some(neg) = delta.delta_raw_signed.as_str().strip_prefix('-') else {
        return Ok(U256::ZERO);
    };
    U256::from_str_radix(neg, 10).map_err(|_| {
        SimError::ContextMismatch(String::from(
            "R3-B2: malformed negative token_delta in certified SimulationReport",
        ))
    })
}

fn optional_negative_report_debit_for_account(
    report: &SimulationReport,
    account: Address,
    asset: AssetId,
) -> Result<U256, SimError> {
    let Some(delta) = report
        .token_deltas
        .iter()
        .find(|d| d.account == account && d.asset == asset)
    else {
        return Ok(U256::ZERO);
    };
    let Some(neg) = delta.delta_raw_signed.as_str().strip_prefix('-') else {
        return Ok(U256::ZERO);
    };
    U256::from_str_radix(neg, 10).map_err(|_| {
        SimError::ContextMismatch(String::from(
            "R3-B2: malformed negative token_delta in certified SimulationReport",
        ))
    })
}

fn derive_certified_wave_debit(
    bundle: &LoweredBundle,
    report: &SimulationReport,
    target_asset: AssetId,
    custody_account: Address,
) -> Result<U256, SimError> {
    match target_asset.kind {
        hpm_domain::AssetKind::Native => {
            let mut tx_value_sum = U256::ZERO;
            for tx in &bundle.transactions {
                tx_value_sum = tx_value_sum.checked_add(tx.value).ok_or_else(|| {
                    SimError::ContextMismatch(String::from(
                        "R3-B2: Wave 1+ native tx value sum overflowed U256",
                    ))
                })?;
            }
            let gas_fee_wei = U256::from_str_radix(&report.gas_breakdown.total_native_fee_wei, 10)
                .map_err(|_| {
                    SimError::ContextMismatch(String::from(
                        "R3-B2: malformed total_native_fee_wei in SimulationReport",
                    ))
                })?;
            let sender_sim_debit =
                observed_report_debit_for_account(report, bundle.sender, target_asset)?
                    .saturating_sub(gas_fee_wei);
            // R5-B1: Always require explicit REVM-observed pre/post balance coverage for
            // `custody_account` (never silently treat a missing delta entry as 0).
            let custody_debit = if custody_account == bundle.sender {
                U256::ZERO
            } else {
                observed_report_debit_for_account(report, custody_account, target_asset)?
            };
            let exec_debit =
                if bundle.executor != bundle.sender && bundle.executor != custody_account {
                    observed_report_debit_for_account(report, bundle.executor, target_asset)?
                } else {
                    U256::ZERO
                };
            let actual = tx_value_sum
                .max(sender_sim_debit)
                .checked_add(custody_debit)
                .and_then(|v| v.checked_add(exec_debit))
                .ok_or_else(|| {
                    SimError::ContextMismatch(String::from(
                        "R3-B2: Wave 1+ native spend debit overflowed U256",
                    ))
                })?;
            if actual.is_zero() {
                return Err(SimError::ContextMismatch(String::from(
                    "R3-B2: Wave 1+ bundle has zero REVM-verified native spend debit",
                )));
            }
            Ok(actual)
        }
        hpm_domain::AssetKind::Erc20(_) => {
            // R5-B1: Require explicit REVM-observed pre/post balance entry for `(custody_account,
            // target_asset)` (fail closed if unobserved — never silently treat missing delta as 0!).
            let mut total =
                observed_report_debit_for_account(report, custody_account, target_asset)?;
            if bundle.sender != custody_account {
                let sender_debit = optional_negative_report_debit_for_account(
                    report,
                    bundle.sender,
                    target_asset,
                )?;
                total = total.checked_add(sender_debit).ok_or_else(|| {
                    SimError::ContextMismatch(String::from(
                        "R3-B2: Wave 1+ ERC-20 sender spend debit overflowed U256",
                    ))
                })?;
            }
            if bundle.executor != bundle.sender && bundle.executor != custody_account {
                let exec_debit = optional_negative_report_debit_for_account(
                    report,
                    bundle.executor,
                    target_asset,
                )?;
                total = total.checked_add(exec_debit).ok_or_else(|| {
                    SimError::ContextMismatch(String::from(
                        "R3-B2: Wave 1+ ERC-20 executor spend debit overflowed U256",
                    ))
                })?;
            }
            if total.is_zero() {
                return Err(SimError::ContextMismatch(String::from(
                    "R3-B2: Wave 1+ bundle has zero REVM-verified ERC-20 spend debit",
                )));
            }
            Ok(total)
        }
    }
}

pub(super) struct ReportPayloadParts {
    pub(super) econ: EvaluatedEconomics,
    pub(super) revert_reason: Option<hpm_domain::DecodedRevert>,
    pub(super) token_deltas: Vec<TokenDeltaDto>,
    pub(super) approval_deltas: Vec<ApprovalDeltaDto>,
    pub(super) gas_breakdown: GasBreakdown,
}

pub(super) fn finalize_simulation_report(
    ctx: AssembleContext<'_>,
    executed: &ExecutedBundle,
    verification_receipts: &[LiveVerificationReceipt],
    parts: ReportPayloadParts,
) -> (SimulationReport, SimulationOutcomeEvidence) {
    let effective_outcome = parts.econ.effective_outcome;
    let effective_success = effective_outcome == EffectiveOutcome::Succeeded;
    let decoded_events = match ctx.decode_events_mode {
        DecodeEventsMode::Eager => executed
            .committed_logs
            .iter()
            .map(|log| decode_log_event(log, ctx.req.registry, ctx.bundle.chain.chain_id()))
            .collect(),
        DecodeEventsMode::Deferred => Vec::new(),
    };
    let state_diff_summary = StateDiffSummary {
        touched_accounts: u32::try_from(executed.touched_accounts.len()).unwrap_or(u32::MAX),
        storage_writes: executed.storage_writes,
        emitted_logs: u32::try_from(executed.committed_logs.len()).unwrap_or(u32::MAX),
    };
    let execution_id = ctx.execution_id;
    let context_digest = compute_simulation_context_digest(&ApprovalDigestInput {
        execution_id,
        bundle: ctx.bundle,
        block_mode: ctx.req.block_mode,
        prevrandao: ctx.req.prevrandao,
        concrete_calls: ctx.concrete_calls,
        verification_receipts,
    });
    let report_digest = compute_simulation_report_digest_parts(&ReportDigestParts {
        plan_id: ctx.req.plan_id,
        bundle_id: ctx.bundle.bundle_id,
        block_ref: &ctx.bundle.block_ref,
        success: effective_success,
        gas_breakdown: &parts.gas_breakdown,
        token_deltas: &parts.token_deltas,
        approval_deltas: &parts.approval_deltas,
        alerts: &parts.econ.risk_alerts,
    });
    let simulation_outcome_digest =
        combine_simulation_outcome_digest(context_digest, report_digest);
    let approval_digest = SimulationCertificate::compute_authenticated_digest_parts(
        execution_id.0,
        &ctx.bundle.block_ref,
        ctx.bundle.mandate_hash,
        ctx.bundle.expires_at_unix_secs,
        simulation_outcome_digest,
    );
    let has_blocking_alert = parts.econ.risk_alerts.iter().any(|a| a.blocks_approval);
    // FC-02: Unregistered dry-run simulations (`AllowUnregisteredDryRun` or `registry == None`)
    // NEVER issue a `SimulationCertificate`!
    let registry_certified = ctx.req.registry_enforcement
        == RegistryEnforcement::RequireManifestForCertification
        && ctx.req.registry.is_some();
    let certificate = (effective_success && !has_blocking_alert && registry_certified).then(|| {
        SimulationCertificate::new_authenticated(
            execution_id.0,
            ctx.bundle.block_ref,
            ctx.bundle.mandate_hash,
            ctx.bundle.expires_at_unix_secs,
            simulation_outcome_digest,
        )
    });

    let report = SimulationReport {
        schema_version: SCHEMA_VERSION.to_owned(),
        plan_id: ctx.req.plan_id,
        bundle_id: ctx.bundle.bundle_id,
        block_ref: ctx.bundle.block_ref,
        success: effective_success,
        revert_reason: parts.revert_reason,
        token_deltas: parts.token_deltas,
        approval_deltas: parts.approval_deltas,
        dual_valuation: parts.econ.dual_valuation,
        gas_breakdown: parts.gas_breakdown,
        decoded_events,
        state_diff_summary,
        risk_alerts: parts.econ.risk_alerts,
        approval_digest,
        certificate,
    };
    let evidence = SimulationOutcomeEvidence {
        context_digest,
        report_digest,
    };
    (report, evidence)
}

/// Cryptographically authenticates a [`SimulationReport`] against its [`SimulationCertificate`]
/// (`R2-B2`).
///
/// Recomputes [`compute_simulation_report_digest`] over `report`'s live `token_deltas`,
/// `approval_deltas`, `gas_breakdown`, and `risk_alerts`, combines it with the sealed
/// [`SimulationOutcomeEvidence`] emitted by `Simulator::simulate_bundle`, and verifies the
/// resulting root matches BOTH `certificate.simulation_outcome_digest` AND
/// `certificate.approval_digest`. Rejects any 1-wei tampering of `report.token_deltas` or swapping
/// an uncertified/unrelated report onto a valid certificate.
///
/// # Errors
///
/// Returns [`SimError::ContextMismatch`] if any field of `report`, `certificate`, or `evidence`
/// fails cryptographic verification.
pub fn verify_report_matches_certificate(
    report: &SimulationReport,
    certificate: &SimulationCertificate,
    evidence: &SimulationOutcomeEvidence,
) -> Result<(), SimError> {
    if !report.success || report.risk_alerts.iter().any(|a| a.blocks_approval) {
        return Err(SimError::ContextMismatch(String::from(
            "E5010-R2B2-REPORT: simulation report did not succeed without blocking alerts",
        )));
    }
    if report.block_ref != certificate.block_ref {
        return Err(SimError::ContextMismatch(String::from(
            "E5010-R2B2-BLOCKREF: simulation report block_ref disagrees with certificate",
        )));
    }
    if report.approval_digest != certificate.approval_digest
        || report.certificate.as_ref() != Some(certificate)
    {
        return Err(SimError::ContextMismatch(String::from(
            "E5010-R2B2-CERT: simulation report approval_digest or embedded certificate mismatch",
        )));
    }
    if !certificate.verify_against_metadata(
        certificate.execution_id,
        certificate.approval_digest,
        certificate.block_ref,
        certificate.mandate_hash,
        certificate.expires_at_unix_secs,
    ) {
        return Err(SimError::ContextMismatch(String::from(
            "E5010-R2B2-META: simulation certificate failed self-authenticated BLAKE3 verification",
        )));
    }
    let live_report_digest = compute_simulation_report_digest(report);
    if live_report_digest != evidence.report_digest {
        return Err(SimError::ContextMismatch(String::from(
            "E5010-R2B2-DELTA-TAMPER: simulation report fields diverge from sealed outcome evidence",
        )));
    }
    let recomputed_outcome =
        combine_simulation_outcome_digest(evidence.context_digest, live_report_digest);
    if recomputed_outcome != certificate.simulation_outcome_digest {
        return Err(SimError::ContextMismatch(String::from(
            "E5010-R2B2-OUTCOME: recomputed report+context Merkle root disagrees with certificate",
        )));
    }
    let recomputed_approval = SimulationCertificate::compute_authenticated_digest_parts(
        certificate.execution_id,
        &report.block_ref,
        certificate.mandate_hash,
        certificate.expires_at_unix_secs,
        recomputed_outcome,
    );
    if recomputed_approval != certificate.approval_digest {
        return Err(SimError::ContextMismatch(String::from(
            "E5010-R2B2-DIGEST: recomputed approval_digest disagrees with certificate",
        )));
    }
    Ok(())
}

/// Cryptographically verifies a [`SimulationCertificate`] (`FC-01`/`FC-07`).
///
/// Checks `candidate_bundle`, the independently authenticated `expected_approval_digest`,
/// wall-clock time, and [`ReceiptGate`] via `hpm-kernel::evaluate_approval_gate`.
///
/// Enforces:
/// - `candidate_bundle.validate_sealed_invariants()` MUST pass.
/// - `cert.verify_against_metadata(...)` cryptographically recomputes the authenticated BLAKE3
///   certificate digest over `(candidate_exec_id, block_ref, mandate_hash, expires_at_unix_secs,
///   cert.simulation_outcome_digest)` and verifies it equals `expected_approval_digest` AND
///   `cert.approval_digest` (impossible to decouple `approval_digest` from `execution_id` across
///   serialization boundaries!).
/// - Post-async bundles (`wave > 0` or non-empty `required_boundaries`) MUST NOT pass with
///   [`ReceiptGate::NotRequired`] (`FC-07`).
#[must_use]
pub fn verify_certificate_against_bundle(
    cert: &SimulationCertificate,
    candidate_bundle: &LoweredBundle,
    expected_approval_digest: B256,
    now_unix_secs: u64,
    receipt_gate: ReceiptGate,
) -> ApprovalCheckResult {
    if candidate_bundle.validate_sealed_invariants().is_err() {
        return ApprovalCheckResult::DigestMismatch;
    }
    let candidate_exec_id = candidate_bundle.compute_execution_id();
    if !cert.verify_against_metadata(
        candidate_exec_id.0,
        expected_approval_digest,
        candidate_bundle.block_ref,
        candidate_bundle.mandate_hash,
        candidate_bundle.expires_at_unix_secs,
    ) {
        return ApprovalCheckResult::DigestMismatch;
    }
    if (candidate_bundle.wave > 0 || !candidate_bundle.required_boundaries.is_empty())
        && receipt_gate == ReceiptGate::NotRequired
    {
        return ApprovalCheckResult::PendingReceipt;
    }
    evaluate_approval_gate(
        candidate_exec_id.0.0,
        cert.execution_id.0,
        now_unix_secs,
        cert.expires_at_unix_secs,
        receipt_gate,
    )
}

struct ApprovalDigestInput<'a> {
    execution_id: ExecutionId,
    bundle: &'a LoweredBundle,
    block_mode: SimulationBlockMode,
    prevrandao: B256,
    concrete_calls: &'a [ConcreteCall],
    verification_receipts: &'a [LiveVerificationReceipt],
}

fn write_asset_id(w: &mut CanonicalWriter, asset: AssetId) {
    w.write_u64(asset.chain.chain_id().0);
    match asset.kind {
        hpm_domain::AssetKind::Native => {
            w.write_u8(0);
        }
        hpm_domain::AssetKind::Erc20(addr) => {
            w.write_u8(1).write_address(addr);
        }
    }
}

fn compute_simulation_context_digest(input: &ApprovalDigestInput<'_>) -> B256 {
    let mut w = CanonicalWriter::new("hpm.dev/v1/simulation-context-digest");
    w.write_b256(input.execution_id.0)
        .write_u64(input.bundle.block_ref.chain.chain_id().0)
        .write_u64(input.bundle.block_ref.number)
        .write_b256(input.bundle.block_ref.hash)
        .write_b256(input.bundle.mandate_hash)
        .write_u64(input.bundle.expires_at_unix_secs)
        .write_b256(input.prevrandao);

    // Commit explicit execution mode (`FC-08`: separates hypothetical child-block simulation from
    // exact historical replay certification!).
    match input.block_mode {
        SimulationBlockMode::HistoricalReplay => {
            w.write_u8(0);
        }
        SimulationBlockMode::HypotheticalChildBlock {
            next_block_number,
            next_timestamp,
            next_base_fee,
        } => {
            w.write_u8(1)
                .write_u64(next_block_number)
                .write_u64(next_timestamp)
                .write_u8(u8::from(next_base_fee.is_some()));
            if let Some(bf) = next_base_fee {
                w.write_u64(bf);
            }
        }
    }

    // Commit the exact executed transaction envelopes verbatim (to, value, nonce, data) and all
    // pre-state contract/proxy verification receipts (`FC-01`).
    w.write_u32(u32::try_from(input.concrete_calls.len()).unwrap_or(u32::MAX));
    for call in input.concrete_calls {
        w.write_address(call.to)
            .write_u256(call.value)
            .write_u64(call.nonce)
            .write_bytes(call.data.as_ref());
    }

    w.write_u32(u32::try_from(input.verification_receipts.len()).unwrap_or(u32::MAX));
    for receipt in input.verification_receipts {
        w.write_address(receipt.address)
            .write_b256(receipt.verified_codehash)
            .write_u8(u8::from(receipt.verified_implementation.is_some()));
        if let Some(impl_addr) = receipt.verified_implementation {
            w.write_address(impl_addr);
        }
        w.write_u8(u8::from(receipt.verified_impl_codehash.is_some()));
        if let Some(impl_hash) = receipt.verified_impl_codehash {
            w.write_b256(impl_hash);
        }
    }

    w.finalize()
}

struct ReportDigestParts<'a> {
    plan_id: PlanId,
    bundle_id: u32,
    block_ref: &'a hpm_domain::BlockRef,
    success: bool,
    gas_breakdown: &'a GasBreakdown,
    token_deltas: &'a [TokenDeltaDto],
    approval_deltas: &'a [ApprovalDeltaDto],
    alerts: &'a [AnomalyAlert],
}

fn compute_simulation_report_digest_parts(parts: &ReportDigestParts<'_>) -> B256 {
    let mut w = CanonicalWriter::new("hpm.dev/v1/simulation-report-digest");
    w.write_b256(parts.plan_id.0)
        .write_u32(parts.bundle_id)
        .write_u64(parts.block_ref.chain.chain_id().0)
        .write_u64(parts.block_ref.number)
        .write_b256(parts.block_ref.hash)
        .write_b256(parts.block_ref.parent_hash)
        .write_b256(parts.block_ref.state_root)
        .write_u64(parts.block_ref.timestamp)
        .write_u8(u8::from(parts.success))
        .write_u64(parts.gas_breakdown.tx_gas_used)
        .write_str(&parts.gas_breakdown.l1_data_fee_wei)
        .write_str(&parts.gas_breakdown.operator_fee_wei)
        .write_str(&parts.gas_breakdown.total_native_fee_wei);

    w.write_u32(u32::try_from(parts.token_deltas.len()).unwrap_or(u32::MAX));
    for d in parts.token_deltas {
        w.write_address(d.account);
        write_asset_id(&mut w, d.asset);
        w.write_str(&d.delta_raw_signed);
    }

    w.write_u32(u32::try_from(parts.approval_deltas.len()).unwrap_or(u32::MAX));
    for a in parts.approval_deltas {
        write_asset_id(&mut w, a.token);
        w.write_address(a.owner)
            .write_address(a.spender)
            .write_str(&a.next_raw);
    }

    w.write_u32(u32::try_from(parts.alerts.len()).unwrap_or(u32::MAX));
    for al in parts.alerts {
        w.write_str(&al.alert_id)
            .write_u8(u8::from(al.blocks_approval))
            .write_str(&al.summary);
    }

    w.finalize()
}

/// Computes the canonical BLAKE3 digest of a [`SimulationReport`]'s live outcome fields.
#[must_use]
pub fn compute_simulation_report_digest(report: &SimulationReport) -> B256 {
    compute_simulation_report_digest_parts(&ReportDigestParts {
        plan_id: report.plan_id,
        bundle_id: report.bundle_id,
        block_ref: &report.block_ref,
        success: report.success,
        gas_breakdown: &report.gas_breakdown,
        token_deltas: &report.token_deltas,
        approval_deltas: &report.approval_deltas,
        alerts: &report.risk_alerts,
    })
}

fn combine_simulation_outcome_digest(context_digest: B256, report_digest: B256) -> B256 {
    let mut w = CanonicalWriter::new("hpm.dev/v1/simulation-outcome-digest");
    w.write_b256(context_digest).write_b256(report_digest);
    w.finalize()
}
