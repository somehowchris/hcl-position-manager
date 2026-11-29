//! Pre-Broadcast Safety Gate enforcing `FC-01` (`ExecutionId` byte-identity + live certificate)
//! and `FC-07` (verified [`BoundaryReservationProof`] for wave > 0 / cross-chain bundles).

use std::borrow::Cow;
use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{
    AssetId, AssetKind, BoundaryId, CanonicalWriter, Chain, ExecutionId, SimulationCertificate,
};
use hpm_execution_ir::{LoweredBundle, LoweredPayload};
use hpm_kernel::{ApprovalCheckResult, ReceiptGate, evaluate_approval_gate};
use serde::{Deserialize, Serialize};

use crate::error::ExecError;

/// Canonical BLAKE3 domain separator shared with `hpm-bridge` for boundary reservation proofs.
pub const BOUNDARY_RESERVATION_PROOF_DOMAIN: &str = "hpm.dev/v1/boundary-reservation-proof";

const ERC20_APPROVE_SELECTOR: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3];
const ERC20_TRANSFER_SELECTOR: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
const ERC20_TRANSFER_FROM_SELECTOR: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];

/// Execution mode separating live broadcast from dry-run preview (zero `bool` parameters).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed execution mode ontology enforcing strict dry-run broadcast prohibition"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    /// Live broadcast permitted ONLY after all safety gates pass.
    LiveBroadcast,
    /// Dry-run preview: strictly rejected by [`crate::Broadcaster::broadcast_bundle`].
    DryRunPreview,
}

/// Authenticated upstream cross-chain boundary reservation proof (`FC-07`, `CrossChainSaga.tla`).
///
/// Proves that an upstream async boundary (`BoundaryId`) finalized onchain, was atomically
/// reserved at most once for `reserved_for_execution_id`, holds a live unexpired
/// `PostAsyncApproved` approval in `CrossChainSagaStore`, and bounds the bundle's actual spend
/// debit (`0 < actual_bundle_spend_amount == approved_spend_amount <= verified_delivered_amount`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BoundaryReservationProof {
    /// Async boundary identifier required by the downstream post-async bundle.
    pub boundary_id: BoundaryId,
    /// Durable cross-chain saga identifier in `hpm-bridge`.
    pub saga_id: B256,
    /// Global cross-saga destination receipt key committed in `redb` `receipt_res`.
    pub receipt_key: B256,
    /// Exact downstream post-async [`ExecutionId`] authorized to spend this reservation.
    pub reserved_for_execution_id: ExecutionId,
    /// Destination asset reserved by the saga (chain must match `bundle.chain`).
    pub dst_asset: AssetId,
    /// RPC-verified finalized amount actually delivered on the destination chain.
    pub verified_delivered_amount: U256,
    /// Approved post-async spend amount (`0 < approved_spend_amount <= verified_delivered_amount`).
    pub approved_spend_amount: U256,
    /// Actual spend debit of the candidate destination bundle verified against the live saga store.
    pub actual_bundle_spend_amount: U256,
    /// Active monotonic approval version recorded in `CrossChainSagaStore` (`> 0`).
    pub approval_version: u32,
    /// Active post-async approval expiration Unix timestamp in seconds (`now < expires_at`).
    pub approval_expires_at_unix_secs: u64,
    /// Unix timestamp when live `CrossChainSagaStore` verification attested `PostAsyncApproved`.
    pub store_verified_at_unix_secs: u64,
    /// Canonical destination block hash at which the bridge fill finalized.
    pub dst_block_hash: B256,
    /// Canonical destination block height at which the bridge fill finalized.
    pub dst_block_number: u64,
    /// Canonical domain-separated BLAKE3 commitment over all fields above.
    pub reservation_digest: B256,
}

/// Input parameters for constructing an authenticated [`BoundaryReservationProof`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BoundaryReservationParams {
    /// Async boundary identifier required by the downstream post-async bundle.
    pub boundary_id: BoundaryId,
    /// Durable cross-chain saga identifier in `hpm-bridge`.
    pub saga_id: B256,
    /// Global cross-saga destination receipt key committed in `redb` `receipt_res`.
    pub receipt_key: B256,
    /// Exact downstream post-async [`ExecutionId`] authorized to spend this reservation.
    pub reserved_for_execution_id: ExecutionId,
    /// Destination asset reserved by the saga.
    pub dst_asset: AssetId,
    /// RPC-verified finalized amount actually delivered on the destination chain.
    pub verified_delivered_amount: U256,
    /// Approved post-async spend amount (`0 < approved_spend_amount <= verified_delivered_amount`).
    pub approved_spend_amount: U256,
    /// Actual spend debit of the candidate destination bundle (`== approved_spend_amount`).
    pub actual_bundle_spend_amount: U256,
    /// Active monotonic approval version recorded in `CrossChainSagaStore` (`> 0`).
    pub approval_version: u32,
    /// Active post-async approval expiration Unix timestamp in seconds (`now < expires_at`).
    pub approval_expires_at_unix_secs: u64,
    /// Unix timestamp when live `CrossChainSagaStore` verification attested `PostAsyncApproved`.
    pub store_verified_at_unix_secs: u64,
    /// Canonical destination block hash at which the bridge fill finalized.
    pub dst_block_hash: B256,
    /// Canonical destination block height at which the bridge fill finalized.
    pub dst_block_number: u64,
}

impl BoundaryReservationProof {
    /// Computes the canonical BLAKE3 digest committing all fields of a reservation proof.
    #[must_use]
    pub fn compute_digest(params: &BoundaryReservationParams) -> B256 {
        let mut w = CanonicalWriter::new(BOUNDARY_RESERVATION_PROOF_DOMAIN);
        w.write_u32(params.boundary_id.0)
            .write_b256(params.saga_id)
            .write_b256(params.receipt_key)
            .write_b256(params.reserved_for_execution_id.0)
            .write_u64(params.dst_asset.chain.chain_id().0);
        match params.dst_asset.kind {
            AssetKind::Native => {
                w.write_u8(0);
            }
            AssetKind::Erc20(token) => {
                w.write_u8(1).write_address(token);
            }
        }
        w.write_u256(params.verified_delivered_amount)
            .write_u256(params.approved_spend_amount)
            .write_u256(params.actual_bundle_spend_amount)
            .write_u32(params.approval_version)
            .write_u64(params.approval_expires_at_unix_secs)
            .write_u64(params.store_verified_at_unix_secs)
            .write_b256(params.dst_block_hash)
            .write_u64(params.dst_block_number);
        w.finalize()
    }

    /// Constructs an authenticated [`BoundaryReservationProof`].
    #[must_use]
    pub fn new_authenticated(params: BoundaryReservationParams) -> Self {
        let reservation_digest = Self::compute_digest(&params);
        Self {
            boundary_id: params.boundary_id,
            saga_id: params.saga_id,
            receipt_key: params.receipt_key,
            reserved_for_execution_id: params.reserved_for_execution_id,
            dst_asset: params.dst_asset,
            verified_delivered_amount: params.verified_delivered_amount,
            approved_spend_amount: params.approved_spend_amount,
            actual_bundle_spend_amount: params.actual_bundle_spend_amount,
            approval_version: params.approval_version,
            approval_expires_at_unix_secs: params.approval_expires_at_unix_secs,
            store_verified_at_unix_secs: params.store_verified_at_unix_secs,
            dst_block_hash: params.dst_block_hash,
            dst_block_number: params.dst_block_number,
            reservation_digest,
        }
    }

    /// Verifies cryptographic authenticity, non-zero evidence, live approval freshness
    /// (`now_unix_secs < approval_expires_at_unix_secs`), exact spend parity
    /// (`0 < actual_bundle_spend_amount == approved_spend_amount <= verified_delivered_amount`),
    /// destination chain parity, and exact binding to `(expected_boundary, expected_execution_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::InvalidBoundaryReservation`] on any invariant violation.
    pub fn verify_for_execution(
        &self,
        expected_boundary: BoundaryId,
        expected_execution_id: ExecutionId,
        expected_chain: Chain,
        now_unix_secs: u64,
    ) -> Result<(), ExecError> {
        if self.boundary_id != expected_boundary {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: expected_boundary,
                detail: Cow::Borrowed("proof boundary_id disagrees with required boundary"),
            });
        }
        if self.dst_asset.chain != expected_chain {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: expected_boundary,
                detail: Cow::Borrowed("proof dst_asset.chain disagrees with bundle.chain"),
            });
        }
        if self.saga_id.is_zero()
            || self.receipt_key.is_zero()
            || self.dst_block_hash.is_zero()
            || self.approval_version == 0
            || self.store_verified_at_unix_secs == 0
        {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: expected_boundary,
                detail: Cow::Borrowed(
                    "proof contains zero saga_id, receipt_key, dst_block_hash, approval_version, or store verification timestamp",
                ),
            });
        }
        if self.reserved_for_execution_id != expected_execution_id {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: expected_boundary,
                detail: Cow::Borrowed(
                    "proof reserved_for_execution_id does not match candidate bundle ExecutionId",
                ),
            });
        }
        if now_unix_secs >= self.approval_expires_at_unix_secs {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: expected_boundary,
                detail: Cow::Borrowed("post-async saga approval expired prior to broadcast"),
            });
        }
        if self.verified_delivered_amount.is_zero()
            || self.approved_spend_amount.is_zero()
            || self.actual_bundle_spend_amount.is_zero()
        {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: expected_boundary,
                detail: Cow::Borrowed(
                    "proof delivered, approved spend, and actual bundle spend amounts must be > 0",
                ),
            });
        }
        if self.actual_bundle_spend_amount != self.approved_spend_amount {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: expected_boundary,
                detail: Cow::Borrowed(
                    "actual_bundle_spend_amount does not match approved_spend_amount",
                ),
            });
        }
        if self.approved_spend_amount > self.verified_delivered_amount {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: expected_boundary,
                detail: Cow::Borrowed("approved_spend_amount exceeds verified_delivered_amount"),
            });
        }
        let recomputed = Self::compute_digest(&BoundaryReservationParams {
            boundary_id: self.boundary_id,
            saga_id: self.saga_id,
            receipt_key: self.receipt_key,
            reserved_for_execution_id: self.reserved_for_execution_id,
            dst_asset: self.dst_asset,
            verified_delivered_amount: self.verified_delivered_amount,
            approved_spend_amount: self.approved_spend_amount,
            actual_bundle_spend_amount: self.actual_bundle_spend_amount,
            approval_version: self.approval_version,
            approval_expires_at_unix_secs: self.approval_expires_at_unix_secs,
            store_verified_at_unix_secs: self.store_verified_at_unix_secs,
            dst_block_hash: self.dst_block_hash,
            dst_block_number: self.dst_block_number,
        });
        if self.reservation_digest.is_zero() || recomputed != self.reservation_digest {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: expected_boundary,
                detail: Cow::Borrowed("proof BLAKE3 reservation_digest verification failed"),
            });
        }
        Ok(())
    }
}

/// Sealed capability token produced ONLY after [`verify_pre_broadcast_gate`] succeeds.
///
/// Private fields guarantee no caller outside this module can forge an authorization ticket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedExecutionTicket {
    execution_id: ExecutionId,
    approval_digest: B256,
    chain: Chain,
    sender: Address,
    tx_count: u32,
    expires_at_unix_secs: u64,
    min_boundary_approval_expires_at: Option<u64>,
}

impl VerifiedExecutionTicket {
    /// Returns the verified canonical [`ExecutionId`].
    #[must_use]
    pub const fn execution_id(&self) -> ExecutionId {
        self.execution_id
    }

    /// Returns the verified operator `approval_digest`.
    #[must_use]
    pub const fn approval_digest(&self) -> B256 {
        self.approval_digest
    }

    /// Returns the verified target [`Chain`].
    #[must_use]
    pub const fn chain(&self) -> Chain {
        self.chain
    }

    /// Returns the verified sender EOA [`Address`].
    #[must_use]
    pub const fn sender(&self) -> Address {
        self.sender
    }

    /// Returns the count of sealed transactions authorized by this ticket.
    #[must_use]
    pub const fn tx_count(&self) -> u32 {
        self.tx_count
    }

    /// Returns the certificate expiration Unix timestamp in seconds.
    #[must_use]
    pub const fn expires_at_unix_secs(&self) -> u64 {
        self.expires_at_unix_secs
    }

    /// Returns the earliest required boundary approval expiration Unix timestamp, if any.
    #[must_use]
    pub const fn min_boundary_approval_expires_at(&self) -> Option<u64> {
        self.min_boundary_approval_expires_at
    }

    /// Re-verifies live expiry against BOTH the certificate deadline and any required cross-chain
    /// boundary approval deadline immediately before each RPC broadcast (`M1` + `B1`).
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::CertificateExpired`] or [`ExecError::InvalidBoundaryReservation`] if
    /// `now_unix_secs` has reached or passed any governing expiration timestamp.
    pub const fn verify_not_expired(&self, now_unix_secs: u64) -> Result<(), ExecError> {
        if now_unix_secs >= self.expires_at_unix_secs {
            return Err(ExecError::CertificateExpired {
                now_unix_secs,
                expires_at_unix_secs: self.expires_at_unix_secs,
            });
        }
        if let Some(boundary_exp) = self.min_boundary_approval_expires_at
            && now_unix_secs >= boundary_exp
        {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: BoundaryId(0),
                detail: Cow::Borrowed(
                    "post-async saga approval expired before transaction submission",
                ),
            });
        }
        Ok(())
    }
}

/// Structured authorization bundle passed to [`crate::Broadcaster`] (zero `bool` parameters).
#[derive(Clone, Copy, Debug)]
pub struct BroadcastAuthorization<'a> {
    /// Concrete lowered execution bundle.
    pub bundle: &'a LoweredBundle,
    /// Concrete REVM simulation certificate (`None` is rejected fail-closed!).
    pub certificate: Option<&'a SimulationCertificate>,
    /// Externally supplied operator-approved digest (NEVER read back from `certificate`!).
    pub expected_approval_digest: B256,
    /// Current wall-clock Unix timestamp in seconds.
    pub now_unix_secs: u64,
    /// Verified upstream cross-chain boundary reservation proofs (mandatory for `wave > 0` or
    /// non-empty `bundle.required_boundaries`).
    pub boundary_proofs: &'a [BoundaryReservationProof],
    /// Execution mode (`DryRunPreview` is rejected fail-closed before touching any signer or RPC!).
    pub mode: ExecutionMode,
}

/// Evaluates the full `FC-01` + `FC-07` pre-broadcast safety gate on a [`BroadcastAuthorization`]
/// at the authorization's `now_unix_secs`.
///
/// # Errors
///
/// Fails closed if `mode == ExecutionMode::DryRunPreview`, `certificate` is `None`, or any check
/// in [`verify_pre_broadcast_gate`] fails.
pub fn verify_broadcast_authorization(
    auth: &BroadcastAuthorization<'_>,
) -> Result<VerifiedExecutionTicket, ExecError> {
    verify_broadcast_authorization_at(auth, auth.now_unix_secs)
}

/// Evaluates the full `FC-01` + `FC-07` pre-broadcast safety gate on a [`BroadcastAuthorization`]
/// at an explicit `effective_now_unix_secs` (typically `live_clock_now.max(auth.now_unix_secs)`).
///
/// # Errors
///
/// Fails closed if `mode == ExecutionMode::DryRunPreview`, `certificate` is `None`, or any check
/// in [`verify_pre_broadcast_gate`] fails.
pub fn verify_broadcast_authorization_at(
    auth: &BroadcastAuthorization<'_>,
    effective_now_unix_secs: u64,
) -> Result<VerifiedExecutionTicket, ExecError> {
    match auth.mode {
        ExecutionMode::DryRunPreview => {
            return Err(ExecError::MissingCertificate {
                reason: "dry-run preview mode cannot broadcast transactions",
            });
        }
        ExecutionMode::LiveBroadcast => {}
    }
    let Some(cert) = auth.certificate else {
        return Err(ExecError::MissingCertificate {
            reason: "concrete SimulationCertificate is mandatory before broadcast",
        });
    };
    verify_pre_broadcast_gate(
        auth.bundle,
        cert,
        auth.expected_approval_digest,
        effective_now_unix_secs,
        auth.boundary_proofs,
    )
}

/// Evaluates the complete `FC-01` + `FC-07` pre-broadcast safety gate over concrete references:
///
/// 1. Recomputes `bundle.validate_sealed_invariants()` and `bundle.compute_execution_id()`.
/// 2. Checks `cert.verify_against_metadata(exec_id, expected_approval_digest, bundle.block_ref,
///    bundle.mandate_hash, bundle.expires_at_unix_secs)`.
/// 3. Strictly rejects expired certificates (`now_unix_secs >= cert.expires_at_unix_secs`).
/// 4. For `bundle.wave > 0` or non-empty `bundle.required_boundaries`, verifies every required
///    [`BoundaryId`] against a matching, live-unexpired, cryptographically valid
///    [`BoundaryReservationProof`] bound to `exec_id`, AND verifies the candidate bundle's actual
///    native/ERC-20 debits do not exceed approved spend bounds.
/// 5. Cross-checks authorization through Creusot-ready `hpm_kernel::evaluate_approval_gate`.
///
/// # Errors
///
/// Returns [`ExecError`] on any failed invariant, metadata mismatch, expiry, spend-bound
/// violation, or missing boundary proof.
pub fn verify_pre_broadcast_gate(
    bundle: &LoweredBundle,
    cert: &SimulationCertificate,
    expected_approval_digest: B256,
    now_unix_secs: u64,
    boundary_proofs: &[BoundaryReservationProof],
) -> Result<VerifiedExecutionTicket, ExecError> {
    bundle.validate_sealed_invariants()?;
    let exec_id = bundle.compute_execution_id();

    if !cert.verify_against_metadata(
        exec_id.0,
        expected_approval_digest,
        bundle.block_ref,
        bundle.mandate_hash,
        bundle.expires_at_unix_secs,
    ) {
        return Err(ExecError::CertificateMismatch {
            expected_execution_id: exec_id,
            certificate_execution_id: cert.execution_id,
        });
    }

    if now_unix_secs >= cert.expires_at_unix_secs {
        return Err(ExecError::CertificateExpired {
            now_unix_secs,
            expires_at_unix_secs: cert.expires_at_unix_secs,
        });
    }

    let (receipt_gate, min_boundary_approval_expires_at) = if bundle.wave > 0
        || !bundle.required_boundaries.is_empty()
    {
        let min_exp = verify_required_boundaries(bundle, exec_id, now_unix_secs, boundary_proofs)?;
        (ReceiptGate::Settled, min_exp)
    } else {
        (ReceiptGate::NotRequired, None)
    };

    let kernel_result = evaluate_approval_gate(
        exec_id.0.0,
        cert.execution_id.0,
        now_unix_secs,
        cert.expires_at_unix_secs,
        receipt_gate,
    );
    if kernel_result != ApprovalCheckResult::Approved {
        return Err(ExecError::ApprovalGateRejected {
            reason: kernel_result,
        });
    }

    let tx_count = u32::try_from(bundle.transactions.len())
        .map_err(|_| ExecError::IrValidation(hpm_execution_ir::IrError::CapacityExceeded))?;

    Ok(VerifiedExecutionTicket {
        execution_id: exec_id,
        approval_digest: expected_approval_digest,
        chain: bundle.chain,
        sender: bundle.sender,
        tx_count,
        expires_at_unix_secs: cert.expires_at_unix_secs,
        min_boundary_approval_expires_at,
    })
}

fn verify_required_boundaries(
    bundle: &LoweredBundle,
    exec_id: ExecutionId,
    now_unix_secs: u64,
    boundary_proofs: &[BoundaryReservationProof],
) -> Result<Option<u64>, ExecError> {
    if bundle.required_boundaries.is_empty() {
        return Err(ExecError::InvalidBoundaryReservation {
            boundary_id: BoundaryId(0),
            detail: Cow::Borrowed("wave > 0 bundle must declare required_boundaries"),
        });
    }

    let mut proof_map: BTreeMap<BoundaryId, &BoundaryReservationProof> = BTreeMap::new();
    for proof in boundary_proofs {
        if let Some(prev) = proof_map.insert(proof.boundary_id, proof)
            && *prev != *proof
        {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: proof.boundary_id,
                detail: Cow::Borrowed("conflicting duplicate BoundaryReservationProof entries"),
            });
        }
    }

    let mut min_expiry: Option<u64> = None;
    let mut required_proofs: Vec<&BoundaryReservationProof> =
        Vec::with_capacity(bundle.required_boundaries.len());
    for &required_id in &bundle.required_boundaries {
        let Some(&proof) = proof_map.get(&required_id) else {
            return Err(ExecError::MissingBoundaryReservation {
                boundary_id: required_id,
            });
        };
        proof.verify_for_execution(required_id, exec_id, bundle.chain, now_unix_secs)?;
        min_expiry = Some(
            min_expiry.map_or(proof.approval_expires_at_unix_secs, |cur| {
                cur.min(proof.approval_expires_at_unix_secs)
            }),
        );
        required_proofs.push(proof);
    }

    verify_bundle_debits_within_approved_spend(bundle, &required_proofs)?;
    Ok(min_expiry)
}

fn verify_bundle_debits_within_approved_spend(
    bundle: &LoweredBundle,
    proofs: &[&BoundaryReservationProof],
) -> Result<(), ExecError> {
    let mut approved_native = U256::ZERO;
    let mut has_native_boundary = false;
    let mut approved_erc20: BTreeMap<Address, (BoundaryId, U256)> = BTreeMap::new();

    for proof in proofs {
        match proof.dst_asset.kind {
            AssetKind::Native => {
                has_native_boundary = true;
                approved_native = approved_native
                    .checked_add(proof.approved_spend_amount)
                    .ok_or(ExecError::InvalidBoundaryReservation {
                        boundary_id: proof.boundary_id,
                        detail: Cow::Borrowed("approved native boundary spend sum overflow"),
                    })?;
            }
            AssetKind::Erc20(token) => {
                let entry = approved_erc20
                    .entry(token)
                    .or_insert((proof.boundary_id, U256::ZERO));
                entry.1 = entry.1.checked_add(proof.approved_spend_amount).ok_or(
                    ExecError::InvalidBoundaryReservation {
                        boundary_id: proof.boundary_id,
                        detail: Cow::Borrowed("approved ERC-20 boundary spend sum overflow"),
                    },
                )?;
            }
        }
    }

    if has_native_boundary {
        let native_debit = compute_bundle_native_debit(bundle)?;
        let first_boundary = proofs.first().map_or(BoundaryId(0), |p| p.boundary_id);
        if native_debit > approved_native {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: first_boundary,
                detail: Cow::Borrowed(
                    "bundle native ETH value debit exceeds approved boundary spend amount",
                ),
            });
        }
    }

    if !approved_erc20.is_empty() {
        verify_bundle_erc20_debits(bundle, &approved_erc20)?;
    }

    Ok(())
}

fn compute_bundle_native_debit(bundle: &LoweredBundle) -> Result<U256, ExecError> {
    let mut tx_sum = U256::ZERO;
    for tx in &bundle.transactions {
        tx_sum = tx_sum
            .checked_add(tx.value)
            .ok_or(ExecError::InvalidBoundaryReservation {
                boundary_id: BoundaryId(0),
                detail: Cow::Borrowed("bundle transaction native value sum overflow"),
            })?;
    }
    let payload_sum = match &bundle.payload {
        LoweredPayload::Multicall3 { calls } => {
            let mut acc = U256::ZERO;
            for call in calls {
                acc = acc
                    .checked_add(call.value)
                    .ok_or(ExecError::InvalidBoundaryReservation {
                        boundary_id: BoundaryId(0),
                        detail: Cow::Borrowed("bundle multicall native value sum overflow"),
                    })?;
            }
            acc
        }
        LoweredPayload::RawCalldata { txs } => {
            let mut acc = U256::ZERO;
            for tx in txs {
                acc = acc
                    .checked_add(tx.value)
                    .ok_or(ExecError::InvalidBoundaryReservation {
                        boundary_id: BoundaryId(0),
                        detail: Cow::Borrowed("bundle raw tx native value sum overflow"),
                    })?;
            }
            acc
        }
        _ => U256::ZERO,
    };
    Ok(tx_sum.max(payload_sum))
}

fn verify_bundle_erc20_debits(
    bundle: &LoweredBundle,
    approved_erc20: &BTreeMap<Address, (BoundaryId, U256)>,
) -> Result<(), ExecError> {
    let mut direct_tx_debits: BTreeMap<Address, U256> = BTreeMap::new();
    for tx in &bundle.transactions {
        check_single_erc20_call(
            tx.to,
            tx.data.as_ref(),
            approved_erc20,
            &mut direct_tx_debits,
        )?;
    }
    let mut payload_debits: BTreeMap<Address, U256> = BTreeMap::new();
    match &bundle.payload {
        LoweredPayload::Multicall3 { calls } => {
            for call in calls {
                check_single_erc20_call(
                    call.target,
                    call.call_data.as_ref(),
                    approved_erc20,
                    &mut payload_debits,
                )?;
            }
        }
        LoweredPayload::RawCalldata { txs } => {
            for tx in txs {
                check_single_erc20_call(
                    tx.to,
                    tx.call_data.as_ref(),
                    approved_erc20,
                    &mut payload_debits,
                )?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn check_single_erc20_call(
    target: Address,
    calldata: &[u8],
    approved_erc20: &BTreeMap<Address, (BoundaryId, U256)>,
    cumulative_transfers: &mut BTreeMap<Address, U256>,
) -> Result<(), ExecError> {
    let Some(&(boundary_id, max_approved)) = approved_erc20.get(&target) else {
        return Ok(());
    };
    let Some(sel) = calldata.get(..4) else {
        return Ok(());
    };
    if sel == ERC20_APPROVE_SELECTOR {
        if let Some(amt) = decode_abi_u256_word(calldata, 36)
            && amt > max_approved
        {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id,
                detail: Cow::Borrowed(
                    "bundle ERC-20 approve amount exceeds approved boundary spend",
                ),
            });
        }
    } else if sel == ERC20_TRANSFER_SELECTOR {
        if let Some(amt) = decode_abi_u256_word(calldata, 36) {
            accumulate_erc20_transfer(
                target,
                boundary_id,
                amt,
                max_approved,
                cumulative_transfers,
            )?;
        }
    } else if sel == ERC20_TRANSFER_FROM_SELECTOR
        && let Some(amt) = decode_abi_u256_word(calldata, 68)
    {
        accumulate_erc20_transfer(target, boundary_id, amt, max_approved, cumulative_transfers)?;
    }
    Ok(())
}

fn accumulate_erc20_transfer(
    token: Address,
    boundary_id: BoundaryId,
    amount: U256,
    max_approved: U256,
    cumulative_transfers: &mut BTreeMap<Address, U256>,
) -> Result<(), ExecError> {
    let entry = cumulative_transfers.entry(token).or_insert(U256::ZERO);
    *entry = entry
        .checked_add(amount)
        .ok_or(ExecError::InvalidBoundaryReservation {
            boundary_id,
            detail: Cow::Borrowed("bundle ERC-20 transfer sum overflow"),
        })?;
    if *entry > max_approved {
        return Err(ExecError::InvalidBoundaryReservation {
            boundary_id,
            detail: Cow::Borrowed("bundle ERC-20 transfer debit exceeds approved boundary spend"),
        });
    }
    Ok(())
}

fn decode_abi_u256_word(calldata: &[u8], offset: usize) -> Option<U256> {
    let end = offset.checked_add(32)?;
    let slice = calldata.get(offset..end)?;
    let arr: [u8; 32] = slice.try_into().ok()?;
    Some(U256::from_be_bytes(arr))
}
