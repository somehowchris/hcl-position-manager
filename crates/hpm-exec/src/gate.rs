//! Pre-Broadcast Safety Gate enforcing `FC-01` and `FC-07` (`R2-B2`).
//!
//! Verifies `ExecutionId` byte-identity, live `SimulationCertificate` freshness, and store-backed
//! serialized [`BoundarySubmissionClaim`] handles live against [`CrossChainSagaStore`].

use std::borrow::Cow;
use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, U256};
use hpm_bridge::{ActiveSubmissionClaimRecord, BoundarySubmissionClaim, CrossChainSagaStore};
use hpm_domain::{AssetKind, BoundaryId, Chain, ExecutionId, SimulationCertificate};
use hpm_execution_ir::{LoweredBundle, LoweredPayload};
use hpm_kernel::{ApprovalCheckResult, ReceiptGate, evaluate_approval_gate};
use serde::{Deserialize, Serialize};

use crate::error::ExecError;
use crate::journal::PersistedBoundaryClaimRef;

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

/// Sealed capability token produced ONLY after [`verify_pre_broadcast_gate`] succeeds.
///
/// Private fields guarantee no caller outside this module can forge an authorization ticket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedExecutionTicket {
    execution_id: ExecutionId,
    approval_digest: B256,
    chain: Chain,
    sender: Address,
    wave: u16,
    tx_count: u32,
    expires_at_unix_secs: u64,
    min_boundary_approval_expires_at: Option<u64>,
    required_boundaries: Vec<BoundaryId>,
    boundary_claim_refs: Vec<PersistedBoundaryClaimRef>,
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

    /// Returns the bundle execution wave (`0` for pre-async, `>= 1` for post-async).
    #[must_use]
    pub const fn wave(&self) -> u16 {
        self.wave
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

    /// Returns the governing effective approval expiry (`min(bundle_expiry, boundary_expiry)`).
    #[must_use]
    pub fn effective_approval_expires_at(&self) -> u64 {
        self.min_boundary_approval_expires_at
            .map_or(self.expires_at_unix_secs, |b| {
                b.min(self.expires_at_unix_secs)
            })
    }

    /// Borrows the verified required async boundary IDs (`R3-B1`).
    #[must_use]
    pub fn required_boundaries(&self) -> &[BoundaryId] {
        &self.required_boundaries
    }

    /// Borrows the verified store-backed boundary claim references persisted into `ExecutionJournal`
    /// (`R2-B1`, `R2-B2`).
    #[must_use]
    pub fn boundary_claim_refs(&self) -> &[PersistedBoundaryClaimRef] {
        &self.boundary_claim_refs
    }

    /// Re-verifies live expiry against BOTH the certificate deadline and any required cross-chain
    /// boundary approval deadline immediately before each RPC broadcast (`M1` + `R2-B1`).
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
    /// Durable live [`CrossChainSagaStore`] — MANDATORY (`Some`) whenever `bundle.wave > 0` or
    /// `bundle.required_boundaries` is non-empty (`R2-B2`: no caller-forged proofs accepted!).
    pub saga_store: Option<&'a CrossChainSagaStore>,
    /// Sealed store-minted [`BoundarySubmissionClaim`] handles acquired from `saga_store` for
    /// every required async boundary (`R2-B2`).
    pub boundary_claims: &'a [BoundarySubmissionClaim],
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
        auth.saga_store,
        auth.boundary_claims,
    )
}

/// Evaluates the complete `FC-01` + `FC-07` pre-broadcast safety gate over concrete references:
///
/// 1. Recomputes `bundle.validate_sealed_invariants()` and `bundle.compute_execution_id()`.
/// 2. Checks `cert.verify_against_metadata(exec_id, expected_approval_digest, bundle.block_ref,
///    bundle.mandate_hash, bundle.expires_at_unix_secs)`.
/// 3. Strictly rejects expired certificates (`now_unix_secs >= cert.expires_at_unix_secs`).
/// 4. For `bundle.wave > 0` or non-empty `bundle.required_boundaries`, requires a live
///    [`CrossChainSagaStore`] + store-minted [`BoundarySubmissionClaim`] for every required
///    [`BoundaryId`], verifies every claim LIVE in `redb` (`bridge_sagas` + `receipt_res` +
///    `submission_claims`), verifies `claim.simulation_outcome_digest() ==
///    cert.simulation_outcome_digest`, AND checks direct native/ERC-20 debits do not exceed
///    approved spend bounds (`R2-B2`).
/// 5. Cross-checks authorization through Creusot-ready `hpm_kernel::evaluate_approval_gate`.
///
/// # Errors
///
/// Returns [`ExecError`] on any failed invariant, metadata mismatch, expiry, spend-bound
/// violation, missing live store, or invalid boundary submission claim.
pub fn verify_pre_broadcast_gate(
    bundle: &LoweredBundle,
    cert: &SimulationCertificate,
    expected_approval_digest: B256,
    now_unix_secs: u64,
    saga_store: Option<&CrossChainSagaStore>,
    boundary_claims: &[BoundarySubmissionClaim],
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

    let (receipt_gate, min_boundary_approval_expires_at, claim_refs) =
        if bundle.wave > 0 || !bundle.required_boundaries.is_empty() {
            let Some(store) = saga_store else {
                let first_b = bundle
                    .required_boundaries
                    .first()
                    .copied()
                    .unwrap_or(BoundaryId(0));
                return Err(ExecError::MissingBoundaryReservation {
                    boundary_id: first_b,
                });
            };
            let (min_exp, refs) = verify_required_boundaries_live(
                bundle,
                cert,
                exec_id,
                now_unix_secs,
                store,
                boundary_claims,
            )?;
            (ReceiptGate::Settled, min_exp, refs)
        } else {
            (ReceiptGate::NotRequired, None, Vec::new())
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
        wave: bundle.wave,
        tx_count,
        expires_at_unix_secs: cert.expires_at_unix_secs,
        min_boundary_approval_expires_at,
        required_boundaries: Vec::from(bundle.required_boundaries.as_slice()),
        boundary_claim_refs: claim_refs,
    })
}

/// Re-verifies every persisted [`PersistedBoundaryClaimRef`] live against `saga_store` right
/// before `eth_sendRawTransaction` (used by BOTH normal broadcast and recovery, `R2-B1`, `R2-B2`).
///
/// # Errors
///
/// Controls whether [`verify_persisted_claims_live`] requires the active `submission_claims` row
/// to already have bound signed envelope hashes for a specific `(tx_index, expected_tx_hash)`
/// (`R4-M1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClaimBindingCheck {
    /// Used immediately BEFORE atomic journaling + authenticated envelope binding inside
    /// `Broadcaster::broadcast_bundle`.
    AllowUnbound,
    /// Used IMMEDIATELY BEFORE `eth_sendRawTransaction` (and inside `resume_pending_broadcast`)
    /// so an unbound Wave 1+ envelope can NEVER be submitted to RPC.
    RequireBoundTx {
        /// Zero-based transaction index within the bundle.
        tx_index: u32,
        /// Exact expected `keccak256(raw_eip2718)` hash bound onto the claim at `tx_index`.
        expected_tx_hash: B256,
    },
}

/// Re-verifies EVERY persisted [`PersistedBoundaryClaimRef`] live against `CrossChainSagaStore`
/// before submitting or resuming a Wave 1+ transaction (`R2-B1`, `R2-B2`, `R4-M1`).
///
/// # Errors
///
/// Returns [`ExecError`] if `saga_store` is absent when boundaries exist, or if any claim was
/// revoked, expired, unbound when `RequireBoundTx` is enforced, or its saga left
/// `PostAsyncApproved`.
pub(crate) fn verify_persisted_claims_live(
    execution_id: ExecutionId,
    wave: u16,
    required_boundaries: &[BoundaryId],
    claim_refs: &[PersistedBoundaryClaimRef],
    saga_store: Option<&CrossChainSagaStore>,
    now_unix_secs: u64,
    binding_check: ClaimBindingCheck,
) -> Result<(), ExecError> {
    if wave == 0 && required_boundaries.is_empty() && claim_refs.is_empty() {
        return Ok(());
    }
    if required_boundaries.is_empty() || claim_refs.len() != required_boundaries.len() {
        return Err(ExecError::InvalidBoundaryReservation {
            boundary_id: required_boundaries
                .first()
                .copied()
                .unwrap_or(BoundaryId(0)),
            detail: Cow::Borrowed(
                "persisted boundary claim refs missing or disagree with required_boundaries",
            ),
        });
    }
    let Some(store) = saga_store else {
        return Err(ExecError::MissingBoundaryReservation {
            boundary_id: required_boundaries
                .first()
                .copied()
                .unwrap_or(BoundaryId(0)),
        });
    };
    for &req_b in required_boundaries {
        let Some(claim_ref) = claim_refs.iter().find(|r| r.boundary_id == req_b) else {
            return Err(ExecError::MissingBoundaryReservation { boundary_id: req_b });
        };
        if now_unix_secs >= claim_ref.approval_expires_at_unix_secs {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: req_b,
                detail: Cow::Borrowed("persisted boundary approval expired prior to submission"),
            });
        }
        let live = store
            .verify_active_submission_claim(
                claim_ref.claim_id,
                claim_ref.saga_id,
                req_b,
                execution_id,
                now_unix_secs,
            )
            .map_err(|_| ExecError::InvalidBoundaryReservation {
                boundary_id: req_b,
                detail: Cow::Borrowed(
                    "live CrossChainSagaStore submission claim verification failed",
                ),
            })?;
        if live.approved_spend_amount != claim_ref.approved_spend_amount
            || live.approval_expires_at_unix_secs != claim_ref.approval_expires_at_unix_secs
        {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: req_b,
                detail: Cow::Borrowed(
                    "live CrossChainSagaStore claim disagrees with persisted journal metadata",
                ),
            });
        }
        if let ClaimBindingCheck::RequireBoundTx {
            tx_index,
            expected_tx_hash,
        } = binding_check
        {
            let idx = usize::try_from(tx_index).unwrap_or(usize::MAX);
            if !live.envelopes_authenticated
                || live.bound_tx_hashes.get(idx) != Some(&expected_tx_hash)
            {
                return Err(ExecError::InvalidBoundaryReservation {
                    boundary_id: req_b,
                    detail: Cow::Borrowed(
                        "Wave 1+ submission claim is not cryptographically bound to this exact signed envelope hash; bind or reauthenticate envelopes before sending/resuming",
                    ),
                });
            }
        }
    }
    Ok(())
}

fn verify_required_boundaries_live(
    bundle: &LoweredBundle,
    cert: &SimulationCertificate,
    exec_id: ExecutionId,
    now_unix_secs: u64,
    saga_store: &CrossChainSagaStore,
    boundary_claims: &[BoundarySubmissionClaim],
) -> Result<(Option<u64>, Vec<PersistedBoundaryClaimRef>), ExecError> {
    if bundle.required_boundaries.is_empty() {
        return Err(ExecError::InvalidBoundaryReservation {
            boundary_id: BoundaryId(0),
            detail: Cow::Borrowed("wave > 0 bundle must declare required_boundaries"),
        });
    }

    let mut claim_map: BTreeMap<BoundaryId, &BoundarySubmissionClaim> = BTreeMap::new();
    for claim in boundary_claims {
        if let Some(prev) = claim_map.insert(claim.boundary_id(), claim)
            && *prev != *claim
        {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: claim.boundary_id(),
                detail: Cow::Borrowed("conflicting duplicate BoundarySubmissionClaim entries"),
            });
        }
    }

    let mut min_expiry: Option<u64> = None;
    let mut live_claims: Vec<ActiveSubmissionClaimRecord> =
        Vec::with_capacity(bundle.required_boundaries.len());
    let mut claim_refs: Vec<PersistedBoundaryClaimRef> =
        Vec::with_capacity(bundle.required_boundaries.len());

    for &required_id in &bundle.required_boundaries {
        let Some(&claim) = claim_map.get(&required_id) else {
            return Err(ExecError::MissingBoundaryReservation {
                boundary_id: required_id,
            });
        };
        let live = saga_store
            .verify_active_submission_claim(
                claim.claim_id(),
                claim.saga_id(),
                required_id,
                exec_id,
                now_unix_secs,
            )
            .map_err(|_| ExecError::InvalidBoundaryReservation {
                boundary_id: required_id,
                detail: Cow::Borrowed(
                    "live CrossChainSagaStore submission claim verification failed",
                ),
            })?;
        if live.dst_asset.chain != bundle.chain {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: required_id,
                detail: Cow::Borrowed("boundary claim dst_asset.chain disagrees with bundle.chain"),
            });
        }
        if live.expected_sender != bundle.sender
            || usize::try_from(live.total_bundle_txs) != Ok(bundle.transactions.len())
        {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: required_id,
                detail: Cow::Borrowed(
                    "boundary claim REVM-attested sender or tx count disagrees with bundle",
                ),
            });
        }
        if live.simulation_outcome_digest != cert.simulation_outcome_digest {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: required_id,
                detail: Cow::Borrowed(
                    "boundary claim simulation_outcome_digest disagrees with SimulationCertificate",
                ),
            });
        }
        let exp = live.approval_expires_at_unix_secs;
        min_expiry = Some(min_expiry.map_or(exp, |cur| cur.min(exp)));
        claim_refs.push(PersistedBoundaryClaimRef {
            boundary_id: required_id,
            saga_id: live.saga_id,
            claim_id: live.claim_id,
            approval_expires_at_unix_secs: exp,
            approved_spend_amount: live.approved_spend_amount,
        });
        live_claims.push(live);
    }

    verify_bundle_debits_within_approved_spend(bundle, &live_claims)?;
    Ok((min_expiry, claim_refs))
}

fn verify_bundle_debits_within_approved_spend(
    bundle: &LoweredBundle,
    claims: &[ActiveSubmissionClaimRecord],
) -> Result<(), ExecError> {
    let mut approved_native = U256::ZERO;
    let mut has_native_boundary = false;
    let mut approved_erc20: BTreeMap<Address, (BoundaryId, U256)> = BTreeMap::new();

    for claim in claims {
        let boundary_id = claim.boundary_id;
        match claim.dst_asset.kind {
            AssetKind::Native => {
                has_native_boundary = true;
                approved_native = approved_native
                    .checked_add(claim.approved_spend_amount)
                    .ok_or(ExecError::InvalidBoundaryReservation {
                        boundary_id,
                        detail: Cow::Borrowed("approved native boundary spend sum overflow"),
                    })?;
            }
            AssetKind::Erc20(token) => {
                let entry = approved_erc20
                    .entry(token)
                    .or_insert((boundary_id, U256::ZERO));
                entry.1 = entry.1.checked_add(claim.approved_spend_amount).ok_or(
                    ExecError::InvalidBoundaryReservation {
                        boundary_id,
                        detail: Cow::Borrowed("approved ERC-20 boundary spend sum overflow"),
                    },
                )?;
            }
        }
    }

    if has_native_boundary {
        let native_debit = compute_bundle_native_debit(bundle)?;
        let first_boundary = claims
            .first()
            .map_or(BoundaryId(0), |claim| claim.boundary_id);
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
