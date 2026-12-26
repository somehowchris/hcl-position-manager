//! Sealed local REVM 42 external-quote verification and Stage-5 comparison (`R3-M7` / `SPEC-06 §5.5`).
//!
//! `VerifiedExternalQuoteReceipt` has strictly private fields and can ONLY be minted by
//! [`simulate_verified_external_quote`] executing a single atomic lowered bundle inside local
//! REVM 42 over the pinned snapshot block. Callers cannot fabricate or supply unverified reports,
//! deltas, or digests into [`compare_local_vs_external_quote`].

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{AssetId, AssetKind, CanonicalWriter, ExecutionTarget, SimulationReport};
use hpm_execution_ir::LoweredBundle;
use hpm_kernel::{Rounding, checked_mul_div_u256};
use hpm_pool_state::PoolSnapshot;
use hpm_routing::{
    EXTERNAL_QUOTE_RECEIPT_DOMAIN, ExternalQuoteComparison, ExternalQuoteOptIn,
    ExternalQuoteSubmission, RevmVerificationState, RouteCandidate, RoutingError, SwapRouter,
    compute_external_calldata_hash, convert_wei_fee_to_token_units_ceil, signed_bps_delta,
    validate_external_quote_submission_parity,
};

use crate::db::SimBackendDb;
use crate::error::SimError;
use crate::inspector::CallFrame;
use crate::pipeline::{
    ASSERT_POST_CONDITIONS_SELECTOR, CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH, SimulationOutput,
    SimulationRequest, Simulator, verify_report_matches_certificate,
};

/// Input bundle and pinned snapshot metadata for [`simulate_verified_external_quote`].
#[derive(Debug)]
pub struct VerifiedExternalQuoteRequest<'a> {
    /// Concrete single-transaction lowered bundle wrapping the quoted external swap call.
    pub bundle: &'a LoweredBundle,
    /// Local REVM 42 simulation request pinned to the same snapshot block as `snapshot`.
    pub sim_request: &'a SimulationRequest<'a>,
    /// Static-dispatch local REVM state backend pinned to `snapshot.header`.
    pub backend: SimBackendDb,
    /// Pinned [`PoolSnapshot`] supplying block pin and dimensional gas conversion pricing.
    pub snapshot: &'a PoolSnapshot,
    /// Quoted external swap router contract address that MUST be invoked verbatim.
    pub quoted_target: Address,
    /// Exact raw calldata bytes that MUST be executed against `quoted_target` (`len >= 4`).
    pub quoted_calldata: &'a [u8],
    /// Recipient address whose `output_token` balance credit measures gross output.
    pub recipient: Address,
    /// Input asset debited from `bundle.sender`.
    pub input_token: AssetId,
    /// Output asset credited to `recipient`.
    pub output_token: AssetId,
    /// Expected input amount debited from `bundle.sender`.
    pub expected_input_amount: U256,
}

/// Complete output of [`simulate_verified_external_quote`].
#[derive(Clone, Debug)]
pub struct VerifiedExternalQuoteOutput {
    /// Sealed REVM-authenticated external quote receipt consumable by
    /// [`compare_local_vs_external_quote`].
    pub receipt: VerifiedExternalQuoteReceipt,
    /// Full local REVM 42 simulation output produced during verification.
    pub simulation: SimulationOutput,
}

/// Sealed local REVM 42 receipt for a verified single-call external swap quote (`R3-M7`).
///
/// All fields are private and there is no public constructor or `Deserialize` implementation:
/// instances can ONLY be minted inside `hpm-sim` by [`simulate_verified_external_quote`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedExternalQuoteReceipt {
    snapshot_block_hash: B256,
    quoted_target: Address,
    quoted_calldata_hash: B256,
    sender: Address,
    recipient: Address,
    input_token: AssetId,
    input_amount_debited: U256,
    output_token: AssetId,
    output_amount_credited: U256,
    revm_gas_used: u64,
    revm_total_native_fee_wei: U256,
    fee_in_output_units: U256,
    revm_net_value_base: U256,
    simulation_execution_id: B256,
    simulation_outcome_digest: B256,
    simulation_certificate_digest: B256,
    receipt_digest: B256,
}

impl VerifiedExternalQuoteReceipt {
    /// Pinned snapshot block hash verified across `PoolSnapshot`, `LoweredBundle`, and REVM.
    #[must_use]
    pub const fn snapshot_block_hash(&self) -> B256 {
        self.snapshot_block_hash
    }

    /// External router target contract actually executed in local REVM 42.
    #[must_use]
    pub const fn quoted_target(&self) -> Address {
        self.quoted_target
    }

    /// `keccak256` digest of the exact calldata executed against `quoted_target`.
    #[must_use]
    pub const fn quoted_calldata_hash(&self) -> B256 {
        self.quoted_calldata_hash
    }

    /// Transaction sender (`from`) whose `input_token` balance was debited.
    #[must_use]
    pub const fn sender(&self) -> Address {
        self.sender
    }

    /// Output recipient whose `output_token` balance was credited.
    #[must_use]
    pub const fn recipient(&self) -> Address {
        self.recipient
    }

    /// Input asset debited from `sender`.
    #[must_use]
    pub const fn input_token(&self) -> AssetId {
        self.input_token
    }

    /// Verified input amount debited from `sender` by the single quote call.
    #[must_use]
    pub const fn input_amount_debited(&self) -> U256 {
        self.input_amount_debited
    }

    /// Output asset credited to `recipient`.
    #[must_use]
    pub const fn output_token(&self) -> AssetId {
        self.output_token
    }

    /// Verified output amount credited to `recipient` by the single quote call.
    #[must_use]
    pub const fn output_amount_credited(&self) -> U256 {
        self.output_amount_credited
    }

    /// Actual EVM gas units consumed in local REVM 42 execution.
    #[must_use]
    pub const fn revm_gas_used(&self) -> u64 {
        self.revm_gas_used
    }

    /// Total native fee in wei (`L2 execution + Base L1 DA + Jovian operator`) charged by REVM.
    #[must_use]
    pub const fn revm_total_native_fee_wei(&self) -> U256 {
        self.revm_total_native_fee_wei
    }

    /// Ceiling-rounded total REVM native fee converted into smallest units of `output_token`.
    #[must_use]
    pub const fn fee_in_output_units(&self) -> U256 {
        self.fee_in_output_units
    }

    /// REVM dual-valuation realizable net value in `base_currency` units.
    #[must_use]
    pub const fn revm_net_value_base(&self) -> U256 {
        self.revm_net_value_base
    }

    /// Sealed `ExecutionId` verified by REVM.
    #[must_use]
    pub const fn simulation_execution_id(&self) -> B256 {
        self.simulation_execution_id
    }

    /// Authenticated REVM `SimulationCertificate::simulation_outcome_digest`.
    #[must_use]
    pub const fn simulation_outcome_digest(&self) -> B256 {
        self.simulation_outcome_digest
    }

    /// Authenticated REVM `SimulationCertificate::approval_digest`.
    #[must_use]
    pub const fn simulation_certificate_digest(&self) -> B256 {
        self.simulation_certificate_digest
    }

    /// Canonical domain-separated BLAKE3 digest sealing all receipt fields.
    #[must_use]
    pub const fn receipt_digest(&self) -> B256 {
        self.receipt_digest
    }

    /// Derives a verified [`RevmVerificationState`] from this sealed receipt.
    #[must_use]
    pub const fn to_revm_verification_state(&self) -> RevmVerificationState {
        RevmVerificationState::Verified {
            observed_net_out: self
                .output_amount_credited
                .saturating_sub(self.fee_in_output_units),
            observed_gas_used: self.revm_gas_used,
            observed_net_value_base: self.revm_net_value_base,
        }
    }

    /// Verifies non-zero invariants and recomputes the canonical BLAKE3 `receipt_digest`.
    ///
    /// # Errors
    ///
    /// Returns [`RoutingError::ExternalQuoteUnverified`] if any field or digest is invalid.
    pub fn verify_integrity(&self) -> Result<(), RoutingError> {
        if self.snapshot_block_hash.is_zero()
            || self.quoted_target.is_zero()
            || self.quoted_calldata_hash.is_zero()
            || self.sender.is_zero()
            || self.recipient.is_zero()
            || self.input_amount_debited.is_zero()
            || self.output_amount_credited.is_zero()
            || self.revm_gas_used == 0
            || self.simulation_execution_id.is_zero()
            || self.simulation_outcome_digest.is_zero()
            || self.simulation_certificate_digest.is_zero()
            || self.receipt_digest.is_zero()
            || self.input_token == self.output_token
        {
            return Err(RoutingError::ExternalQuoteUnverified(
                "sealed external quote receipt contains zero or invalid identity fields",
            ));
        }
        if self.compute_receipt_digest() != self.receipt_digest {
            return Err(RoutingError::ExternalQuoteUnverified(
                "sealed external quote receipt BLAKE3 digest mismatch",
            ));
        }
        Ok(())
    }

    fn compute_receipt_digest(&self) -> B256 {
        let mut w = CanonicalWriter::new(EXTERNAL_QUOTE_RECEIPT_DOMAIN);
        w.write_b256(self.snapshot_block_hash)
            .write_address(self.quoted_target)
            .write_b256(self.quoted_calldata_hash)
            .write_address(self.sender)
            .write_address(self.recipient);
        write_asset(&mut w, self.input_token);
        w.write_u256(self.input_amount_debited);
        write_asset(&mut w, self.output_token);
        w.write_u256(self.output_amount_credited)
            .write_u64(self.revm_gas_used)
            .write_u256(self.revm_total_native_fee_wei)
            .write_u256(self.fee_in_output_units)
            .write_u256(self.revm_net_value_base)
            .write_b256(self.simulation_execution_id)
            .write_b256(self.simulation_outcome_digest)
            .write_b256(self.simulation_certificate_digest);
        w.finalize()
    }
}

/// Executes a single-tx external swap quote in local REVM 42 and mints a sealed
/// [`VerifiedExternalQuoteReceipt`] (`R3-M7`).
///
/// Verifies exact single-call frame attribution, [`hpm_domain::SimulationCertificate`] binding,
/// input/output balance deltas, and pinned `snapshot` native-fee conversion before sealing.
///
/// # Errors
///
/// Returns [`SimError`] if bundle/snapshot pins disagree, the transaction fails/reverts/lacks a
/// certificate, the call trace executes any unrelated non-guard call, input/output deltas fail
/// verification, or dimensional fee conversion fails closed.
#[expect(
    clippy::too_many_lines,
    reason = "enforces complete single-call REVM execution, certificate verification, frame attribution, delta reconciliation, and sealed receipt minting"
)]
pub fn simulate_verified_external_quote(
    req: VerifiedExternalQuoteRequest<'_>,
) -> Result<VerifiedExternalQuoteOutput, SimError> {
    req.bundle.validate_sealed_invariants().map_err(|e| {
        SimError::ContextMismatch(format!(
            "R3-M7: external quote bundle failed sealed invariants: {e}"
        ))
    })?;
    if req.bundle.transactions.len() != 1 {
        return Err(SimError::ContextMismatch(String::from(
            "R3-M7: external quote bundle MUST contain strictly one atomic transaction",
        )));
    }
    if req.quoted_calldata.len() < 4
        || req.quoted_target.is_zero()
        || req.recipient.is_zero()
        || req.expected_input_amount.is_zero()
        || req.input_token == req.output_token
    {
        return Err(SimError::ContextMismatch(String::from(
            "R3-M7: invalid external quote target, calldata, recipient, or asset parameters",
        )));
    }
    let chain = req.bundle.chain;
    if req.input_token.chain != chain
        || req.output_token.chain != chain
        || req.sim_request.header.chain != chain
        || req.snapshot.header.chain_id != chain.chain_id().0
    {
        return Err(SimError::ContextMismatch(String::from(
            "R3-M7: chain mismatch across bundle, simulation header, PoolSnapshot, and assets",
        )));
    }
    let pinned_hash = req.snapshot.header.block_hash.to_b256();
    let pinned_number = req.snapshot.header.block_number;
    if pinned_hash.is_zero()
        || req.bundle.block_ref.hash != pinned_hash
        || req.bundle.block_ref.number != pinned_number
        || req.sim_request.header.block_hash != pinned_hash
        || req.sim_request.header.block_number != pinned_number
    {
        return Err(SimError::ContextMismatch(String::from(
            "R3-M7: external quote bundle, REVM header, and PoolSnapshot must share identical (block_hash, block_number)",
        )));
    }

    let expected_native_value = match req.input_token.kind {
        AssetKind::Native => req.expected_input_amount,
        AssetKind::Erc20(_) => U256::ZERO,
    };
    let Some(tx0) = req.bundle.transactions.first() else {
        return Err(SimError::ContextMismatch(String::from(
            "R3-M7: external quote bundle missing tx 0",
        )));
    };
    if req.bundle.native_value != expected_native_value || tx0.value != expected_native_value {
        return Err(SimError::ContextMismatch(String::from(
            "R3-M7: external quote bundle native_value disagrees with input_token/expected_input_amount",
        )));
    }

    let out_token_addr = match req.output_token.kind {
        AssetKind::Native => Address::ZERO,
        AssetKind::Erc20(addr) => addr,
    };
    let out_token_id = req.snapshot.token_id(out_token_addr).ok_or_else(|| {
        SimError::ContextMismatch(String::from(
            "R3-M7: output_token missing from pinned PoolSnapshot",
        ))
    })?;

    let simulation = Simulator::new(req.backend).simulate_bundle(req.bundle, req.sim_request)?;
    let report = &simulation.report;
    let cert = report.certificate.as_ref().ok_or_else(|| {
        SimError::ContextMismatch(String::from(
            "R3-M7: external quote REVM simulation did not issue a valid SimulationCertificate",
        ))
    })?;
    let exec_id = req.bundle.compute_execution_id();
    if !cert.verify_against_metadata(
        exec_id.0,
        report.approval_digest,
        req.bundle.block_ref,
        req.bundle.mandate_hash,
        req.bundle.expires_at_unix_secs,
    ) {
        return Err(SimError::ContextMismatch(String::from(
            "R3-M7: external quote SimulationCertificate failed authenticated metadata check",
        )));
    }
    verify_report_matches_certificate(report, cert, &simulation.outcome_evidence)?;

    verify_single_quote_call_frames(
        &simulation.call_frames,
        &simulation.verification_receipts,
        req.bundle,
        req.quoted_target,
        req.quoted_calldata,
    )?;

    let revm_gas_used = report.gas_breakdown.tx_gas_used;
    if revm_gas_used == 0 {
        return Err(SimError::ContextMismatch(String::from(
            "R3-M7: external quote REVM gas_breakdown.tx_gas_used must be > 0",
        )));
    }
    let revm_total_native_fee_wei =
        U256::from_str_radix(&report.gas_breakdown.total_native_fee_wei, 10).map_err(|_| {
            SimError::ContextMismatch(String::from(
                "R3-M7: malformed total_native_fee_wei in REVM gas breakdown",
            ))
        })?;
    let fee_in_output_units =
        convert_wei_fee_to_token_units_ceil(req.snapshot, revm_total_native_fee_wei, out_token_id)
            .map_err(|e| {
                SimError::ContextMismatch(format!("R3-M7: failed converting REVM native fee: {e}"))
            })?;

    let input_amount_debited = extract_quote_input_debit(
        report,
        req.bundle.sender,
        req.input_token,
        revm_total_native_fee_wei,
    )?;
    if input_amount_debited != req.expected_input_amount {
        return Err(SimError::ContextMismatch(format!(
            "R3-M7: REVM-observed sender input debit ({input_amount_debited}) disagrees with expected_input_amount ({})",
            req.expected_input_amount
        )));
    }
    let output_amount_credited = extract_quote_output_credit(
        report,
        req.bundle.sender,
        req.recipient,
        req.output_token,
        revm_total_native_fee_wei,
    )?;

    let revm_net_value_base = report
        .dual_valuation
        .swap_realizable_base
        .as_deref()
        .or(report.dual_valuation.onchain_mark_base.as_deref())
        .and_then(|s| U256::from_str_radix(s, 10).ok())
        .unwrap_or(U256::ZERO);

    let quoted_calldata_hash = compute_external_calldata_hash(req.quoted_calldata);
    let mut receipt = VerifiedExternalQuoteReceipt {
        snapshot_block_hash: pinned_hash,
        quoted_target: req.quoted_target,
        quoted_calldata_hash,
        sender: req.bundle.sender,
        recipient: req.recipient,
        input_token: req.input_token,
        input_amount_debited,
        output_token: req.output_token,
        output_amount_credited,
        revm_gas_used,
        revm_total_native_fee_wei,
        fee_in_output_units,
        revm_net_value_base,
        simulation_execution_id: exec_id.0,
        simulation_outcome_digest: cert.simulation_outcome_digest,
        simulation_certificate_digest: cert.approval_digest,
        receipt_digest: B256::ZERO,
    };
    receipt.receipt_digest = receipt.compute_receipt_digest();
    receipt.verify_integrity().map_err(|e| {
        SimError::ContextMismatch(format!("R3-M7: minted quote receipt integrity error: {e}"))
    })?;

    Ok(VerifiedExternalQuoteOutput {
        receipt,
        simulation,
    })
}

/// Compares a local REVM-verified [`RouteCandidate`] against an external quote using a sealed
/// [`VerifiedExternalQuoteReceipt`] (`R3-M7` / `SPEC-06 §5.5 & §7`).
///
/// Provider-reported `quoted_gross_out` and `quoted_gas_units` are NEVER used for winner
/// selection; winner selection uses strictly REVM-observed net-of-gas outputs on the identical
/// pinned snapshot block.
///
/// # Errors
///
/// Returns [`RoutingError::ExternalQuoteDisabled`] (`E4021`) if `opt_in == Disabled`, or
/// [`RoutingError::ExternalQuoteUnverified`] if either candidate lacks valid REVM evidence or
/// pinned quote parameters diverge.
pub fn compare_local_vs_external_quote(
    local: &RouteCandidate,
    external: &ExternalQuoteSubmission,
    external_receipt: Option<&VerifiedExternalQuoteReceipt>,
    opt_in: ExternalQuoteOptIn,
) -> Result<ExternalQuoteComparison, RoutingError> {
    if opt_in == ExternalQuoteOptIn::Disabled {
        return Err(RoutingError::ExternalQuoteDisabled);
    }
    validate_external_quote_submission_parity(local, external)?;

    let (local_net_out, local_obs_gas) = match local.revm_verified {
        RevmVerificationState::Verified {
            observed_net_out,
            observed_gas_used,
            ..
        } if observed_gas_used > 0 => (observed_net_out, observed_gas_used),
        RevmVerificationState::Verified { .. } => {
            return Err(RoutingError::ExternalQuoteUnverified(
                "local candidate REVM observed_gas_used must be > 0",
            ));
        }
        RevmVerificationState::PendingSimulation | RevmVerificationState::Rejected { .. } => {
            return Err(RoutingError::ExternalQuoteUnverified(
                "local candidate must be REVM-verified before external quote comparison",
            ));
        }
    };

    let receipt = external_receipt.ok_or(RoutingError::ExternalQuoteUnverified(
        "external quote comparison requires a sealed hpm-sim VerifiedExternalQuoteReceipt",
    ))?;
    receipt.verify_integrity()?;

    if receipt.snapshot_block_hash() != local.plan.snapshot_block_hash
        || receipt.snapshot_block_hash() != external.snapshot_block_hash
    {
        return Err(RoutingError::ExternalQuoteUnverified(
            "sealed external quote receipt snapshot_block_hash disagrees with local/external pin",
        ));
    }
    if receipt.quoted_target() != external.target
        || receipt.quoted_calldata_hash() != external.calldata_hash
    {
        return Err(RoutingError::ExternalQuoteUnverified(
            "sealed external quote receipt (target, calldata_hash) disagrees with submission",
        ));
    }
    if receipt.input_token() != external.token_in
        || receipt.output_token() != external.token_out
        || receipt.input_amount_debited() != external.amount_in
    {
        return Err(RoutingError::ExternalQuoteUnverified(
            "sealed external quote receipt (input_token, output_token, amount_in) disagrees with submission",
        ));
    }
    if receipt.revm_total_native_fee_wei() > U256::ZERO && receipt.fee_in_output_units().is_zero() {
        return Err(RoutingError::ExternalQuoteUnverified(
            "sealed external quote receipt has zero fee_in_output_units on non-zero native fee",
        ));
    }
    if !local.plan.gas_cost_out_token.is_zero()
        && (receipt.fee_in_output_units().is_zero()
            || receipt.revm_total_native_fee_wei().is_zero())
    {
        return Err(RoutingError::ExternalQuoteUnverified(
            "sealed external quote receipt understated fee_in_output_units as zero on a non-zero gas block",
        ));
    }

    // `RevmVerificationState::Verified::observed_net_out` is already net-of-gas (matching
    // `VerifiedExternalQuoteReceipt::to_revm_verification_state` and `rerank_candidates_with_revm`),
    // so NEVER subtract `local.plan.gas_cost_out_token` a second time. Reconstruct local gross
    // output using the REVM-observed `local_obs_gas` scaled to output-token fee units.
    let local_obs_gas_cost_out = compute_revm_local_gas_cost_out(local, local_obs_gas, receipt)?;
    let local_gross_out = local_net_out.saturating_add(local_obs_gas_cost_out);
    let external_net_out = receipt
        .output_amount_credited()
        .saturating_sub(receipt.fee_in_output_units());
    let net_bps_delta = signed_bps_delta(local_net_out, external_net_out);

    let selected_winner = if external_net_out > local_net_out {
        SwapRouter::ExternalOneInchV6
    } else {
        SwapRouter::LocalConvex
    };

    Ok(ExternalQuoteComparison {
        external_source: external.source,
        selected_winner,
        snapshot_block_hash: local.plan.snapshot_block_hash,
        token_in: external.token_in,
        token_out: external.token_out,
        amount_in: external.amount_in,
        local_gross_out,
        local_gas_units: local_obs_gas,
        local_net_out,
        local_solve_us: local.plan.telemetry.total_solve_us,
        external_gross_out: receipt.output_amount_credited(),
        external_gas_units: receipt.revm_gas_used(),
        external_net_out,
        external_quote_latency_us: external.quote_latency_us,
        external_block_delta: external.block_delta,
        net_bps_delta,
        external_target: receipt.quoted_target(),
        external_calldata_hash: receipt.quoted_calldata_hash(),
        external_simulation_certificate_digest: receipt.simulation_certificate_digest(),
        external_receipt_digest: receipt.receipt_digest(),
        revm_verified: receipt.to_revm_verification_state(),
    })
}

fn compute_revm_local_gas_cost_out(
    local: &RouteCandidate,
    local_obs_gas: u64,
    receipt: &VerifiedExternalQuoteReceipt,
) -> Result<U256, RoutingError> {
    if local.plan.expected_gas_units > 0 && !local.plan.gas_cost_out_token.is_zero() {
        let scaled = checked_mul_div_u256(
            *local.plan.gas_cost_out_token.as_limbs(),
            [local_obs_gas, 0, 0, 0],
            [local.plan.expected_gas_units, 0, 0, 0],
            Rounding::Up,
        )
        .map_err(|_| {
            RoutingError::ExternalQuoteUnverified("local REVM gas cost scaling overflowed U256")
        })?;
        return Ok(U256::from_limbs(scaled));
    }
    if receipt.revm_gas_used() > 0 && !receipt.fee_in_output_units().is_zero() {
        let scaled = checked_mul_div_u256(
            *receipt.fee_in_output_units().as_limbs(),
            [local_obs_gas, 0, 0, 0],
            [receipt.revm_gas_used(), 0, 0, 0],
            Rounding::Up,
        )
        .map_err(|_| {
            RoutingError::ExternalQuoteUnverified(
                "local REVM gas cost derivation from receipt overflowed U256",
            )
        })?;
        return Ok(U256::from_limbs(scaled));
    }
    Ok(local.plan.gas_cost_out_token)
}

fn write_asset(w: &mut CanonicalWriter, asset: AssetId) {
    w.write_u64(asset.chain.chain_id().0);
    match asset.kind {
        AssetKind::Native => {
            w.write_u8(0);
        }
        AssetKind::Erc20(addr) => {
            w.write_u8(1).write_address(addr);
        }
    }
}

fn verify_single_quote_call_frames(
    frames: &[CallFrame],
    verification_receipts: &[hpm_registry::LiveVerificationReceipt],
    bundle: &LoweredBundle,
    quoted_target: Address,
    quoted_calldata: &[u8],
) -> Result<(), SimError> {
    let mut depth0_count: usize = 0;
    let mut matched_quote_calls: usize = 0;

    match bundle.target {
        ExecutionTarget::RawCalldata => {
            for frame in frames {
                if frame.depth == 0 {
                    depth0_count = depth0_count.saturating_add(1);
                    if frame.succeeded
                        && frame.committed
                        && frame.target == quoted_target
                        && frame.input.as_ref() == quoted_calldata
                    {
                        matched_quote_calls = matched_quote_calls.saturating_add(1);
                    } else {
                        return Err(SimError::ContextMismatch(String::from(
                            "R4-M4: direct external quote call frame diverged from (target, calldata)",
                        )));
                    }
                }
            }
            if depth0_count != 1 || matched_quote_calls != 1 {
                return Err(SimError::ContextMismatch(String::from(
                    "R4-M4: direct external quote must commit strictly one call matching (target, calldata)",
                )));
            }
        }
        ExecutionTarget::Multicall3 | ExecutionTarget::Weiroll | ExecutionTarget::Makina { .. } => {
            let mut non_guard_depth1_count: usize = 0;
            let mut canonical_guard_frames: usize = 0;
            let executor = bundle.executor;
            // Hoist loop-invariant canonical `HpmPostConditionGuard` receipt verification out of
            // the frame loop (`O(F * R) -> O(F + R)`).
            let verified_canonical_guard = bundle
                .postcondition_commitment
                .as_ref()
                .map(|pc| pc.guard_address)
                .filter(|&guard_addr| {
                    verification_receipts.iter().any(|r| {
                        r.address == guard_addr
                            && r.verified_codehash == CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH
                            && r.verified_implementation.is_none()
                    })
                });
            for frame in frames {
                if frame.depth == 0 {
                    depth0_count = depth0_count.saturating_add(1);
                    if !frame.succeeded || !frame.committed || frame.target != executor {
                        return Err(SimError::ContextMismatch(String::from(
                            "R4-M4: external quote wrapper top-level call did not succeed against executor",
                        )));
                    }
                } else if frame.depth == 1 {
                    // R4-M4: ZERO caller-supplied guard exemptions! A second depth-1 frame is
                    // permitted ONLY if it is a terminal, zero-value `assertPostConditions` call
                    // to the bundle's `post_conditions.guard_address` whose REVM-verified runtime
                    // bytecode hash strictly equals `CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH`
                    // (pure read-only view bytecode that cannot mutate state or inflate balances).
                    let is_verified_canonical_guard = verified_canonical_guard
                        == Some(frame.target)
                        && frame.value.is_zero()
                        && frame
                            .input
                            .as_ref()
                            .starts_with(&ASSERT_POST_CONDITIONS_SELECTOR);
                    if is_verified_canonical_guard {
                        if !frame.succeeded
                            || !frame.committed
                            || matched_quote_calls != 1
                            || canonical_guard_frames != 0
                        {
                            return Err(SimError::ContextMismatch(String::from(
                                "R4-M4: canonical HpmPostConditionGuard frame must succeed once strictly after the single quote call",
                            )));
                        }
                        canonical_guard_frames = canonical_guard_frames.saturating_add(1);
                        continue;
                    }
                    if canonical_guard_frames != 0 {
                        return Err(SimError::ContextMismatch(String::from(
                            "R4-M4: unexpected subcall after terminal HpmPostConditionGuard rejected",
                        )));
                    }
                    non_guard_depth1_count = non_guard_depth1_count.saturating_add(1);
                    if frame.succeeded
                        && frame.committed
                        && frame.target == quoted_target
                        && frame.input.as_ref() == quoted_calldata
                    {
                        matched_quote_calls = matched_quote_calls.saturating_add(1);
                    } else {
                        return Err(SimError::ContextMismatch(String::from(
                            "R4-M4: external quote wrapper executed an unattributed side call (rejected)",
                        )));
                    }
                }
            }
            if depth0_count != 1 || non_guard_depth1_count != 1 || matched_quote_calls != 1 {
                return Err(SimError::ContextMismatch(String::from(
                    "R4-M4: external quote wrapper must execute strictly one swap call matching (target, calldata)",
                )));
            }
        }
    }
    Ok(())
}

fn parse_signed_delta(raw: &str) -> Result<(bool, U256), SimError> {
    if let Some(neg) = raw.strip_prefix('-') {
        let mag = U256::from_str_radix(neg, 10).map_err(|_| {
            SimError::ContextMismatch(String::from(
                "R3-M7: invalid negative token_delta in SimulationReport",
            ))
        })?;
        Ok((true, mag))
    } else {
        let pos = raw.strip_prefix('+').unwrap_or(raw);
        let mag = U256::from_str_radix(pos, 10).map_err(|_| {
            SimError::ContextMismatch(String::from(
                "R3-M7: invalid positive token_delta in SimulationReport",
            ))
        })?;
        Ok((false, mag))
    }
}

fn extract_quote_input_debit(
    report: &SimulationReport,
    sender: Address,
    input_token: AssetId,
    total_native_fee_wei: U256,
) -> Result<U256, SimError> {
    let delta = report
        .token_deltas
        .iter()
        .find(|d| d.account == sender && d.asset == input_token)
        .ok_or_else(|| {
            SimError::ContextMismatch(String::from(
                "R3-M7: SimulationReport missing sender input_token delta",
            ))
        })?;
    let (is_neg, mag) = parse_signed_delta(delta.delta_raw_signed.as_str())?;
    if !is_neg {
        return Err(SimError::ContextMismatch(String::from(
            "R3-M7: sender input_token delta was not a debit",
        )));
    }
    let debited = match input_token.kind {
        AssetKind::Native => mag.checked_sub(total_native_fee_wei).ok_or_else(|| {
            SimError::ContextMismatch(String::from(
                "R3-M7: sender native debit smaller than REVM total native fee",
            ))
        })?,
        AssetKind::Erc20(_) => mag,
    };
    if debited.is_zero() {
        return Err(SimError::ContextMismatch(String::from(
            "R3-M7: external quote produced zero sender input_token debit",
        )));
    }
    Ok(debited)
}

fn extract_quote_output_credit(
    report: &SimulationReport,
    sender: Address,
    recipient: Address,
    output_token: AssetId,
    total_native_fee_wei: U256,
) -> Result<U256, SimError> {
    let delta = report
        .token_deltas
        .iter()
        .find(|d| d.account == recipient && d.asset == output_token)
        .ok_or_else(|| {
            SimError::ContextMismatch(String::from(
                "R3-M7: SimulationReport missing recipient output_token delta",
            ))
        })?;
    let (is_neg, mag) = parse_signed_delta(delta.delta_raw_signed.as_str())?;
    let credited = match output_token.kind {
        AssetKind::Native if recipient == sender => {
            if is_neg {
                total_native_fee_wei.checked_sub(mag).ok_or_else(|| {
                    SimError::ContextMismatch(String::from(
                        "R3-M7: external quote produced net negative native output for sender",
                    ))
                })?
            } else {
                mag.checked_add(total_native_fee_wei).ok_or_else(|| {
                    SimError::ContextMismatch(String::from(
                        "R3-M7: external quote native output overflowed U256",
                    ))
                })?
            }
        }
        AssetKind::Native | AssetKind::Erc20(_) => {
            if is_neg {
                return Err(SimError::ContextMismatch(String::from(
                    "R3-M7: external quote produced negative recipient output_token delta",
                )));
            }
            mag
        }
    };
    if credited.is_zero() {
        return Err(SimError::ContextMismatch(String::from(
            "R3-M7: external quote produced zero recipient output_token credit",
        )));
    }
    Ok(credited)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use alloy_primitives::{Address, B256, Bytes, U256, address};
    use hpm_domain::{BlockRef, Chain, ExecutionTarget, ProgramId};
    use hpm_execution_ir::{LoweredBundle, LoweredPayload, PostConditionCommitment};
    use hpm_registry::LiveVerificationReceipt;

    use super::verify_single_quote_call_frames;
    use crate::inspector::{CallFrame, CallFrameKind};
    use crate::pipeline::{
        ASSERT_POST_CONDITIONS_SELECTOR, CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
    };

    const EXECUTOR: Address = address!("0x1000000000000000000000000000000000000001");
    const ROUTER: Address = address!("0x2000000000000000000000000000000000000002");
    const GUARD: Address = address!("0x3000000000000000000000000000000000000003");

    fn test_bundle(target: ExecutionTarget, guard: Option<Address>) -> LoweredBundle {
        LoweredBundle {
            bundle_id: 1,
            program_id: ProgramId(B256::repeat_byte(0x11)),
            wave: 0,
            chain: Chain::Base,
            target,
            sender: EXECUTOR,
            executor: EXECUTOR,
            target_address: EXECUTOR,
            native_value: U256::ZERO,
            nonce: 0,
            max_fee_per_gas: 1_000_000_000,
            max_priority_fee_per_gas: 100_000,
            gas_limit: 500_000,
            block_ref: BlockRef {
                chain: Chain::Base,
                number: 100,
                hash: B256::repeat_byte(0xAA),
                parent_hash: B256::repeat_byte(0xA9),
                state_root: B256::repeat_byte(0xAB),
                timestamp: 1_800_000_000,
            },
            verified_codehashes: BTreeMap::new(),
            verified_impl_codehashes: BTreeMap::new(),
            mandate_hash: B256::repeat_byte(0x22),
            expires_at_unix_secs: 1_900_000_000,
            transactions: Vec::new(),
            required_boundaries: Vec::new(),
            sealed_code_pins: Vec::new(),
            postcondition_commitment: guard.map(|guard_address| PostConditionCommitment {
                guard_address,
                mandatory_guard_call_index: 1,
                checks_digest: B256::repeat_byte(0x44),
                min_output_check_count: 1,
                health_check_count: 0,
                codehash_pin_count: 0,
            }),
            payload: LoweredPayload::RawCalldata { txs: Vec::new() },
        }
    }

    fn receipt(
        addr: Address,
        codehash: B256,
        impl_addr: Option<Address>,
    ) -> LiveVerificationReceipt {
        LiveVerificationReceipt {
            address: addr,
            verified_codehash: codehash,
            verified_implementation: impl_addr,
            verified_impl_codehash: None,
            verified_facets: Vec::new(),
            requires_reapproval: false,
        }
    }

    fn ok_frame(depth: u32, target: Address, value: U256, input: &[u8]) -> CallFrame {
        CallFrame {
            depth,
            kind: CallFrameKind::Call,
            caller: EXECUTOR,
            target,
            bytecode_address: target,
            codehash: B256::repeat_byte(0x55),
            value,
            gas_limit: 100_000,
            gas_used: 10_000,
            input: Bytes::copy_from_slice(input),
            output: Bytes::new(),
            succeeded: true,
            committed: true,
        }
    }

    fn canonical_guard_calldata() -> Vec<u8> {
        let mut guard_cd = Vec::from(ASSERT_POST_CONDITIONS_SELECTOR);
        guard_cd.extend_from_slice(&[0u8; 32]);
        guard_cd
    }

    fn receipts_with_canonical_guard() -> Vec<LiveVerificationReceipt> {
        let mut receipts: Vec<LiveVerificationReceipt> = (0u8..64)
            .map(|i| {
                receipt(
                    Address::repeat_byte(i.wrapping_add(0x40)),
                    B256::repeat_byte(i),
                    None,
                )
            })
            .collect();
        receipts.push(receipt(
            GUARD,
            CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
            None,
        ));
        receipts
    }

    #[test]
    fn hoisted_canonical_guard_accepts_valid_multicall_and_rejects_bad_receipts() {
        let quote_cd = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02];
        let guard_cd = canonical_guard_calldata();
        let bundle = test_bundle(ExecutionTarget::Multicall3, Some(GUARD));
        let receipts = receipts_with_canonical_guard();

        let valid_frames = vec![
            ok_frame(0, EXECUTOR, U256::ZERO, &[]),
            ok_frame(1, ROUTER, U256::ZERO, &quote_cd),
            ok_frame(2, Address::repeat_byte(0x99), U256::ZERO, &[]),
            ok_frame(1, GUARD, U256::ZERO, &guard_cd),
        ];
        assert!(
            verify_single_quote_call_frames(&valid_frames, &receipts, &bundle, ROUTER, &quote_cd)
                .is_ok(),
            "valid quote + terminal canonical guard must pass"
        );

        let proxy_receipts = vec![receipt(
            GUARD,
            CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
            Some(Address::repeat_byte(0x88)),
        )];
        assert!(
            verify_single_quote_call_frames(
                &valid_frames,
                &proxy_receipts,
                &bundle,
                ROUTER,
                &quote_cd
            )
            .is_err(),
            "proxy guard receipt must be rejected"
        );

        let bad_hash_receipts = vec![receipt(GUARD, B256::repeat_byte(0xEE), None)];
        assert!(
            verify_single_quote_call_frames(
                &valid_frames,
                &bad_hash_receipts,
                &bundle,
                ROUTER,
                &quote_cd
            )
            .is_err(),
            "non-canonical guard codehash must be rejected"
        );
    }

    #[test]
    fn hoisted_canonical_guard_rejects_bad_ordering_value_and_extra_calls() {
        let quote_cd = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02];
        let guard_cd = canonical_guard_calldata();
        let bundle = test_bundle(ExecutionTarget::Multicall3, Some(GUARD));
        let receipts = receipts_with_canonical_guard();

        let bad_cases = [
            (
                "guard before quote",
                vec![
                    ok_frame(0, EXECUTOR, U256::ZERO, &[]),
                    ok_frame(1, GUARD, U256::ZERO, &guard_cd),
                    ok_frame(1, ROUTER, U256::ZERO, &quote_cd),
                ],
            ),
            (
                "guard with non-zero ETH value",
                vec![
                    ok_frame(0, EXECUTOR, U256::ZERO, &[]),
                    ok_frame(1, ROUTER, U256::ZERO, &quote_cd),
                    ok_frame(1, GUARD, U256::from(1u64), &guard_cd),
                ],
            ),
            (
                "duplicate guard frame",
                vec![
                    ok_frame(0, EXECUTOR, U256::ZERO, &[]),
                    ok_frame(1, ROUTER, U256::ZERO, &quote_cd),
                    ok_frame(1, GUARD, U256::ZERO, &guard_cd),
                    ok_frame(1, GUARD, U256::ZERO, &guard_cd),
                ],
            ),
            (
                "subcall after terminal guard",
                vec![
                    ok_frame(0, EXECUTOR, U256::ZERO, &[]),
                    ok_frame(1, ROUTER, U256::ZERO, &quote_cd),
                    ok_frame(1, GUARD, U256::ZERO, &guard_cd),
                    ok_frame(1, ROUTER, U256::ZERO, &quote_cd),
                ],
            ),
        ];
        for (label, frames) in bad_cases {
            assert!(
                verify_single_quote_call_frames(&frames, &receipts, &bundle, ROUTER, &quote_cd)
                    .is_err(),
                "{label} must be rejected"
            );
        }
    }
}
