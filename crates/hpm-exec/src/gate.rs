//! Pre-Broadcast Safety Gate enforcing `FC-01` and `FC-07` (`R2-B2`), and the executable gate of
//! the desired-state engine (design §5.10, §7.3).
//!
//! Verifies `ExecutionId` byte-identity, live `SimulationCertificate` freshness, and store-backed
//! serialized [`BoundarySubmissionClaim`] handles live against [`CrossChainSagaStore`]. For a
//! sealed executable of an approved plan, [`verify_executable_gate`] builds the
//! [`ExecutableAuthorization`] that `Broadcaster::submit_executable` requires, and
//! [`verify_reprice`] and [`verify_cancel`] build the [`ReplacementAuthorization`] of a re-price
//! or a cancel at the same nonce.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, U256};
use hpm_bridge::{
    ActiveSubmissionClaimRecord, BoundarySubmissionClaim, CrossChainSagaStore,
    SubmissionClaimVerificationQuery,
};
use hpm_domain::{
    AssetKind, BlockRef, BoundaryId, CanonicalWriter, Chain, ExecutableId, ExecutionId, IntentId,
    RunId, SimulationCertificate,
};
use hpm_execution_ir::model::{
    ApprovedExecutable, EoaTx, ExportNonce, FeeCeiling, GateCertificate, PendingRecord,
    PendingState, PlanApproval, SealedExecutable,
};
use hpm_execution_ir::{LoweredBundle, LoweredPayload};
use hpm_kernel::{
    ApprovalCheckResult, GateFreshness, ReceiptGate, evaluate_approval_gate,
    evaluate_gate_freshness,
};
use serde::{Deserialize, Serialize};

use crate::error::{
    ApprovalMismatchReason, CeilingBreach, EnvelopeField, ExecError, ExpiryWitness, FeeKind,
    GateFailureReason, OrderFailureReason,
};
use crate::journal::{
    AttemptKind, ExecutionJournal, PersistedBoundaryClaimRef, SupersededAttempt, TxJournalState,
    executable_row, min_replacement_fee_bump,
};
use crate::signer::{CANCEL_GAS_LIMIT, SignedEnvelope, TxFees, cancel_tx, eoa_tx};

const ERC20_APPROVE_SELECTOR: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3];
const ERC20_INCREASE_ALLOWANCE_SELECTOR: [u8; 4] = [0x39, 0x50, 0x93, 0x51];
const ERC20_TRANSFER_SELECTOR: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
const ERC20_TRANSFER_FROM_SELECTOR: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];

const ERC20_APPROVE_U32: u32 = u32::from_be_bytes(ERC20_APPROVE_SELECTOR);
const ERC20_INCREASE_ALLOWANCE_U32: u32 = u32::from_be_bytes(ERC20_INCREASE_ALLOWANCE_SELECTOR);
const ERC20_TRANSFER_U32: u32 = u32::from_be_bytes(ERC20_TRANSFER_SELECTOR);
const ERC20_TRANSFER_FROM_U32: u32 = u32::from_be_bytes(ERC20_TRANSFER_FROM_SELECTOR);

const PACKED_EMPTY_BUCKET: u32 = u32::MAX;
const PACKED_INDEX_MASK: u32 = 0x00FF_FFFF;
const PACKED_MAX_LEN: usize = 0x00FF_FFFE;
const STACK_SMALL_CAP: usize = 8;
const STACK_MED_CAP: usize = 32;
const STACK_BOUNDARY_SLOTS: usize = 64;
const STACK_EXEC_SLOTS: usize = 128;
const STACK_EMPTY_U8: u8 = u8::MAX;

#[inline]
const fn mix64(mut x: u64) -> u64 {
    x = x.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    x ^ (x >> 32)
}

#[inline]
const fn mix32(mut x: u32) -> u32 {
    x = x.wrapping_mul(0x9e37_79b1);
    x ^ (x >> 16)
}

#[inline]
fn packed_tag(hash: u64) -> u32 {
    u32::try_from(hash >> 56).unwrap_or(0).min(0xFE) << 24
}

#[inline]
fn eq_addr(a: Address, b: Address) -> bool {
    let (Some((a0, _)), Some((_, a1))) = (
        a.0.0.split_first_chunk::<16>(),
        a.0.0.split_last_chunk::<4>(),
    ) else {
        return a == b;
    };
    let (Some((b0, _)), Some((_, b1))) = (
        b.0.0.split_first_chunk::<16>(),
        b.0.0.split_last_chunk::<4>(),
    ) else {
        return a == b;
    };
    ((u128::from_ne_bytes(*a0) ^ u128::from_ne_bytes(*b0))
        | u128::from(u32::from_ne_bytes(*a1) ^ u32::from_ne_bytes(*b1)))
        == 0
}

#[inline]
fn hash_addr(addr: Address) -> u64 {
    let (chunks, rem) = addr.0.0.as_chunks::<8>();
    let w0 = chunks.first().copied().map_or(0, u64::from_ne_bytes);
    let w1 = chunks.get(1).copied().map_or(0, u64::from_ne_bytes);
    let w2 = rem
        .split_first_chunk::<4>()
        .map_or(0, |(c, _)| u64::from(u32::from_ne_bytes(*c)));
    mix64(w0 ^ w1.rotate_left(19) ^ w2.rotate_left(41))
}

#[inline]
fn hash_b256_head(id: B256) -> u64 {
    let (chunks, _) = id.0.as_chunks::<8>();
    let w0 = chunks.first().copied().map_or(0, u64::from_ne_bytes);
    let w1 = chunks.get(1).copied().map_or(0, u64::from_ne_bytes);
    mix64(w0 ^ w1.rotate_left(17))
}

#[inline]
fn probe_packed<E>(
    buckets: &[u32],
    entries: &[E],
    hash: u64,
    mut matches: impl FnMut(&E) -> bool,
) -> Option<Result<usize, usize>> {
    let mask = buckets.len().checked_sub(1)?;
    let tag = packed_tag(hash);
    let mut s = usize::try_from(hash & u64::try_from(mask).unwrap_or(0)).unwrap_or(0);
    for _ in 0..buckets.len() {
        let p = buckets.get(s).copied().unwrap_or(PACKED_EMPTY_BUCKET);
        if p == PACKED_EMPTY_BUCKET {
            return Some(Err(s));
        }
        if (p & !PACKED_INDEX_MASK) == tag {
            let idx = usize::try_from(p & PACKED_INDEX_MASK).unwrap_or(usize::MAX);
            if entries.get(idx).is_some_and(&mut matches) {
                return Some(Ok(idx));
            }
        }
        s = s.wrapping_add(1) & mask;
    }
    None
}

/// Zero-alloc (`<= 32`) / packed 4B `(tag8 | idx24)` (`> 32`) `BoundaryId` -> slice-index lookup.
enum BoundaryIndex {
    Inline,
    Stack64 { slots: [u8; STACK_BOUNDARY_SLOTS] },
    Packed { buckets: Vec<u32> },
}

impl BoundaryIndex {
    fn build<T>(
        items: &[T],
        mut key_of: impl FnMut(&T) -> BoundaryId,
        mut on_dup: impl FnMut(usize, &T) -> Result<(), ExecError>,
    ) -> Result<Self, ExecError> {
        let len = items.len();
        if len <= STACK_SMALL_CAP {
            for (i, item) in items.iter().enumerate() {
                let k = key_of(item);
                if let Some(prev_idx) = items
                    .get(..i)
                    .unwrap_or(&[])
                    .iter()
                    .position(|prev| key_of(prev) == k)
                {
                    on_dup(prev_idx, item)?;
                }
            }
            return Ok(Self::Inline);
        }
        if len <= STACK_MED_CAP {
            let mut slots = [STACK_EMPTY_U8; STACK_BOUNDARY_SLOTS];
            let mask = STACK_BOUNDARY_SLOTS.saturating_sub(1);
            for (i, item) in items.iter().enumerate() {
                let k = key_of(item);
                let mut s = usize::try_from(mix32(k.0)).unwrap_or(0) & mask;
                for _ in 0..STACK_BOUNDARY_SLOTS {
                    let cur = slots.get(s).copied().unwrap_or(STACK_EMPTY_U8);
                    if cur == STACK_EMPTY_U8 {
                        if let Some(dst) = slots.get_mut(s) {
                            *dst = u8::try_from(i).unwrap_or(STACK_EMPTY_U8);
                        }
                        break;
                    }
                    let prev_idx = usize::from(cur);
                    if items.get(prev_idx).is_some_and(|prev| key_of(prev) == k) {
                        on_dup(prev_idx, item)?;
                        break;
                    }
                    s = s.wrapping_add(1) & mask;
                }
            }
            return Ok(Self::Stack64 { slots });
        }
        let cap = len
            .saturating_mul(2)
            .max(STACK_BOUNDARY_SLOTS)
            .checked_next_power_of_two()
            .unwrap_or_else(|| len.saturating_mul(2));
        let mut buckets = vec![PACKED_EMPTY_BUCKET; cap];
        for (i, item) in items.iter().enumerate() {
            let k = key_of(item);
            let h = mix64(u64::from(k.0));
            match probe_packed(&buckets, items, h, |prev| key_of(prev) == k) {
                Some(Ok(prev_idx)) => on_dup(prev_idx, item)?,
                Some(Err(slot)) => {
                    if let (Ok(idx_u32), Some(dst)) = (u32::try_from(i), buckets.get_mut(slot)) {
                        *dst = packed_tag(h) | idx_u32;
                    }
                }
                None => {}
            }
        }
        Ok(Self::Packed { buckets })
    }

    #[inline]
    fn find<T>(
        &self,
        items: &[T],
        target: BoundaryId,
        key_of: impl Fn(&T) -> BoundaryId,
    ) -> Option<usize> {
        match self {
            Self::Inline => items.iter().position(|item| key_of(item) == target),
            Self::Stack64 { slots } => {
                let mask = STACK_BOUNDARY_SLOTS.saturating_sub(1);
                let mut s = usize::try_from(mix32(target.0)).unwrap_or(0) & mask;
                for _ in 0..STACK_BOUNDARY_SLOTS {
                    let cur = slots.get(s).copied().unwrap_or(STACK_EMPTY_U8);
                    if cur == STACK_EMPTY_U8 {
                        return None;
                    }
                    let idx = usize::from(cur);
                    if items.get(idx).is_some_and(|item| key_of(item) == target) {
                        return Some(idx);
                    }
                    s = s.wrapping_add(1) & mask;
                }
                None
            }
            Self::Packed { buckets } => {
                let h = mix64(u64::from(target.0));
                match probe_packed(buckets, items, h, |item| key_of(item) == target) {
                    Some(Ok(idx)) => Some(idx),
                    _ => None,
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
struct BoundarySpendErr {
    boundary_id: BoundaryId,
    detail: &'static str,
}

#[cold]
#[inline(never)]
const fn invalid_boundary_err(err: BoundarySpendErr) -> ExecError {
    ExecError::InvalidBoundaryReservation {
        boundary_id: err.boundary_id,
        detail: Cow::Borrowed(err.detail),
    }
}

#[derive(Clone, Copy)]
struct Erc20SpendEntry {
    token: Address,
    boundary_id: BoundaryId,
    max_approved: U256,
    debit: U256,
}

impl Erc20SpendEntry {
    const EMPTY: Self = Self {
        token: Address::ZERO,
        boundary_id: BoundaryId(0),
        max_approved: U256::ZERO,
        debit: U256::ZERO,
    };
}

#[inline]
fn update_min_token(
    min_tb: &mut Option<(Address, BoundaryId)>,
    token: Address,
    boundary_id: BoundaryId,
) {
    if min_tb.is_none_or(|(min_tok, _)| token < min_tok) {
        *min_tb = Some((token, boundary_id));
    }
}

#[inline]
fn add_approved_amount(
    dst: &mut U256,
    amount: U256,
    boundary_id: BoundaryId,
) -> Result<(), BoundarySpendErr> {
    *dst = dst.checked_add(amount).ok_or(BoundarySpendErr {
        boundary_id,
        detail: "approved ERC-20 boundary spend sum overflow",
    })?;
    Ok(())
}

/// Zero-heap-alloc open-addressed ERC-20 approved-spend & debit table for `<= CAP` claims.
struct StackErc20Ledger<const SLOTS: usize, const CAP: usize> {
    slots: [u8; SLOTS],
    entries: [Erc20SpendEntry; CAP],
    len: usize,
    min_token_boundary: Option<(Address, BoundaryId)>,
}

impl<const SLOTS: usize, const CAP: usize> StackErc20Ledger<SLOTS, CAP> {
    fn from_claims(claims: &[ActiveSubmissionClaimRecord]) -> Result<Self, BoundarySpendErr> {
        let mut ledger = Self {
            slots: [STACK_EMPTY_U8; SLOTS],
            entries: [Erc20SpendEntry::EMPTY; CAP],
            len: 0,
            min_token_boundary: None,
        };
        let mask = SLOTS.saturating_sub(1);
        for claim in claims {
            let AssetKind::Erc20(token) = claim.dst_asset.kind else {
                continue;
            };
            let boundary_id = claim.boundary_id;
            let mut s = usize::try_from(hash_addr(token)).unwrap_or(0) & mask;
            for _ in 0..SLOTS {
                let cur = ledger.slots.get(s).copied().unwrap_or(STACK_EMPTY_U8);
                if cur == STACK_EMPTY_U8 {
                    let idx = ledger.len;
                    if let (Some(dst_entry), Some(dst_slot), Ok(idx_u8)) = (
                        ledger.entries.get_mut(idx),
                        ledger.slots.get_mut(s),
                        u8::try_from(idx),
                    ) {
                        *dst_entry = Erc20SpendEntry {
                            token,
                            boundary_id,
                            max_approved: claim.approved_spend_amount,
                            debit: U256::ZERO,
                        };
                        *dst_slot = idx_u8;
                        ledger.len = idx.saturating_add(1);
                        update_min_token(&mut ledger.min_token_boundary, token, boundary_id);
                    }
                    break;
                }
                if let Some(entry) = ledger.entries.get_mut(usize::from(cur))
                    && eq_addr(entry.token, token)
                {
                    add_approved_amount(
                        &mut entry.max_approved,
                        claim.approved_spend_amount,
                        boundary_id,
                    )?;
                    break;
                }
                s = s.wrapping_add(1) & mask;
            }
        }
        Ok(ledger)
    }

    #[inline]
    fn find_entry_mut(&mut self, token: Address) -> Option<&mut Erc20SpendEntry> {
        let mask = SLOTS.saturating_sub(1);
        let mut s = usize::try_from(hash_addr(token)).unwrap_or(0) & mask;
        for _ in 0..SLOTS {
            let cur = self.slots.get(s).copied().unwrap_or(STACK_EMPTY_U8);
            if cur == STACK_EMPTY_U8 {
                return None;
            }
            let idx = usize::from(cur);
            if self
                .entries
                .get(idx)
                .is_some_and(|e| eq_addr(e.token, token))
            {
                return self.entries.get_mut(idx);
            }
            s = s.wrapping_add(1) & mask;
        }
        None
    }

    fn reset_debits(&mut self) {
        for e in self.entries.get_mut(..self.len).unwrap_or(&mut []) {
            e.debit = U256::ZERO;
        }
    }

    fn default_boundary(&self) -> BoundaryId {
        self.min_token_boundary.map_or(BoundaryId(0), |(_, id)| id)
    }
}

/// Pre-sized packed 4B `(tag8 | idx24)` ERC-20 ledger for `> 32` claims.
struct PackedErc20Ledger {
    buckets: Vec<u32>,
    entries: Vec<Erc20SpendEntry>,
    min_token_boundary: Option<(Address, BoundaryId)>,
}

impl PackedErc20Ledger {
    fn from_claims(
        claims: &[ActiveSubmissionClaimRecord],
        erc20_count: usize,
    ) -> Result<Option<Self>, BoundarySpendErr> {
        let Some(cap) = erc20_count
            .saturating_mul(2)
            .max(64)
            .checked_next_power_of_two()
        else {
            return Ok(None);
        };
        let mut ledger = Self {
            buckets: vec![PACKED_EMPTY_BUCKET; cap],
            entries: Vec::with_capacity(erc20_count),
            min_token_boundary: None,
        };
        for claim in claims {
            let AssetKind::Erc20(token) = claim.dst_asset.kind else {
                continue;
            };
            let boundary_id = claim.boundary_id;
            let h = hash_addr(token);
            match probe_packed(&ledger.buckets, &ledger.entries, h, |e| {
                eq_addr(e.token, token)
            }) {
                Some(Ok(idx)) => {
                    if let Some(entry) = ledger.entries.get_mut(idx) {
                        add_approved_amount(
                            &mut entry.max_approved,
                            claim.approved_spend_amount,
                            boundary_id,
                        )?;
                    }
                }
                Some(Err(slot)) => {
                    let Ok(idx_u32) = u32::try_from(ledger.entries.len()) else {
                        return Ok(None);
                    };
                    ledger.entries.push(Erc20SpendEntry {
                        token,
                        boundary_id,
                        max_approved: claim.approved_spend_amount,
                        debit: U256::ZERO,
                    });
                    if let Some(dst) = ledger.buckets.get_mut(slot) {
                        *dst = packed_tag(h) | idx_u32;
                    }
                    update_min_token(&mut ledger.min_token_boundary, token, boundary_id);
                }
                None => return Ok(None),
            }
        }
        Ok(Some(ledger))
    }

    #[inline]
    fn find_entry_mut(&mut self, token: Address) -> Option<&mut Erc20SpendEntry> {
        let h = hash_addr(token);
        let Ok(idx) = probe_packed(&self.buckets, &self.entries, h, |e| eq_addr(e.token, token))?
        else {
            return None;
        };
        self.entries.get_mut(idx)
    }

    fn reset_debits(&mut self) {
        for e in &mut self.entries {
            e.debit = U256::ZERO;
        }
    }

    fn default_boundary(&self) -> BoundaryId {
        self.min_token_boundary.map_or(BoundaryId(0), |(_, id)| id)
    }
}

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
    min_expiring_boundary_id: Option<BoundaryId>,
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
            let boundary_id = match self.min_expiring_boundary_id {
                Some(id) => id,
                None => BoundaryId(0),
            };
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id,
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

    let (receipt_gate, min_boundary_approval_expires_at, min_expiring_boundary_id, claim_refs) =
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
            let verified = verify_required_boundaries_live(
                bundle,
                cert,
                exec_id,
                now_unix_secs,
                store,
                boundary_claims,
            )?;
            let (exp_ts, exp_id) = match verified.min_expiry {
                Some((id, ts)) => (Some(ts), Some(id)),
                None => (None, None),
            };
            (ReceiptGate::Settled, exp_ts, exp_id, verified.claim_refs)
        } else {
            (ReceiptGate::NotRequired, None, None, Vec::new())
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
        min_expiring_boundary_id,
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
pub(crate) enum ClaimBindingCheck<'a> {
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
    /// Used IMMEDIATELY BEFORE an ordered JSON-RPC batch `eth_sendRawTransaction` submission so
    /// every `(tx_index, expected_tx_hash)` in the batch is verified bound in ONE live store read.
    RequireBoundTxs(&'a [(u32, B256)]),
    /// Used BEFORE re-binding a crash-interrupted `ReservedPendingBroadcast` fee-bump replacement
    /// in `Broadcaster::replace_unconfirmed_entry`: accepts the claim as pre-authenticated when
    /// EITHER `expected_tx_hash` OR a persisted `superseded_attempts` hash is already bound at
    /// `tx_index`. Post-bind verification STILL enforces strict [`Self::RequireBoundTx`].
    RequireBoundTxOrSuperseded {
        /// Zero-based transaction index within the bundle.
        tx_index: u32,
        /// Currently staged `keccak256(raw_eip2718)` hash in the journal entry.
        expected_tx_hash: B256,
        /// Previously attempted hashes superseded by `expected_tx_hash` on the same `(sender, nonce)`.
        superseded_attempts: &'a [SupersededAttempt],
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
    binding_check: ClaimBindingCheck<'_>,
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
    let (ordered_refs, queries) =
        build_persisted_claim_queries(required_boundaries, claim_refs, now_unix_secs)?;

    let live_claims = store
        .verify_active_submission_claims_batch(&queries, execution_id, now_unix_secs)
        .map_err(|err| ExecError::InvalidBoundaryReservation {
            boundary_id: err.boundary_id,
            detail: Cow::Borrowed("live CrossChainSagaStore submission claim verification failed"),
        })?;

    for (claim_ref, live) in ordered_refs.into_iter().zip(live_claims.iter()) {
        verify_persisted_claim_match(claim_ref, live, binding_check)?;
    }
    Ok(())
}

fn build_persisted_claim_queries<'a>(
    required_boundaries: &[BoundaryId],
    claim_refs: &'a [PersistedBoundaryClaimRef],
    now_unix_secs: u64,
) -> Result<
    (
        Vec<&'a PersistedBoundaryClaimRef>,
        Vec<SubmissionClaimVerificationQuery>,
    ),
    ExecError,
> {
    // Fast path: `claim_refs` is persisted in the exact order of `required_boundaries`, avoiding
    // any index build; otherwise use zero-alloc stack (`<= 32`) / packed 4B (`> 32`) lookup.
    let aligned = required_boundaries
        .iter()
        .zip(claim_refs.iter())
        .all(|(&req_b, claim_ref)| claim_ref.boundary_id == req_b);
    let ref_index = if aligned {
        None
    } else {
        Some(BoundaryIndex::build(
            claim_refs,
            |r| r.boundary_id,
            |_, _| Ok(()),
        )?)
    };

    let mut ordered_refs: Vec<&PersistedBoundaryClaimRef> =
        Vec::with_capacity(required_boundaries.len());
    let mut queries: Vec<SubmissionClaimVerificationQuery> =
        Vec::with_capacity(required_boundaries.len());

    for (idx, &req_b) in required_boundaries.iter().enumerate() {
        let claim_ref = ref_index.as_ref().map_or_else(
            || claim_refs.get(idx),
            |by_boundary| {
                by_boundary
                    .find(claim_refs, req_b, |r| r.boundary_id)
                    .and_then(|pos| claim_refs.get(pos))
            },
        );
        let Some(claim_ref) = claim_ref else {
            return Err(ExecError::MissingBoundaryReservation { boundary_id: req_b });
        };
        if now_unix_secs >= claim_ref.approval_expires_at_unix_secs {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: req_b,
                detail: Cow::Borrowed("persisted boundary approval expired prior to submission"),
            });
        }
        ordered_refs.push(claim_ref);
        queries.push(SubmissionClaimVerificationQuery {
            claim_id: claim_ref.claim_id,
            saga_id: claim_ref.saga_id,
            expected_boundary: req_b,
        });
    }
    Ok((ordered_refs, queries))
}

fn verify_persisted_claim_match(
    claim_ref: &PersistedBoundaryClaimRef,
    live: &ActiveSubmissionClaimRecord,
    binding_check: ClaimBindingCheck<'_>,
) -> Result<(), ExecError> {
    let req_b = claim_ref.boundary_id;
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
    match binding_check {
        ClaimBindingCheck::AllowUnbound => {}
        ClaimBindingCheck::RequireBoundTx {
            tx_index,
            expected_tx_hash,
        } => {
            if !live.is_tx_hash_bound_at(tx_index, expected_tx_hash) {
                return Err(ExecError::InvalidBoundaryReservation {
                    boundary_id: req_b,
                    detail: Cow::Borrowed(
                        "Wave 1+ submission claim is not cryptographically bound to this exact signed envelope hash; bind or reauthenticate envelopes before sending/resuming",
                    ),
                });
            }
        }
        ClaimBindingCheck::RequireBoundTxs(txs) => {
            for &(tx_index, expected_tx_hash) in txs {
                if !live.is_tx_hash_bound_at(tx_index, expected_tx_hash) {
                    return Err(ExecError::InvalidBoundaryReservation {
                        boundary_id: req_b,
                        detail: Cow::Borrowed(
                            "Wave 1+ submission claim is not cryptographically bound to this exact signed envelope hash; bind or reauthenticate envelopes before sending/resuming",
                        ),
                    });
                }
            }
        }
        ClaimBindingCheck::RequireBoundTxOrSuperseded {
            tx_index,
            expected_tx_hash,
            superseded_attempts,
        } => {
            let bound = live.is_tx_hash_bound_at(tx_index, expected_tx_hash)
                || superseded_attempts
                    .iter()
                    .any(|prev| live.is_tx_hash_bound_at(tx_index, prev.tx_hash));
            if !bound {
                return Err(ExecError::InvalidBoundaryReservation {
                    boundary_id: req_b,
                    detail: Cow::Borrowed(
                        "Wave 1+ submission claim is not bound to the staged replacement or any superseded attempt hash",
                    ),
                });
            }
        }
    }
    Ok(())
}

struct VerifiedBoundaryClaims {
    min_expiry: Option<(BoundaryId, u64)>,
    claim_refs: Vec<PersistedBoundaryClaimRef>,
}

fn verify_required_boundaries_live(
    bundle: &LoweredBundle,
    cert: &SimulationCertificate,
    exec_id: ExecutionId,
    now_unix_secs: u64,
    saga_store: &CrossChainSagaStore,
    boundary_claims: &[BoundarySubmissionClaim],
) -> Result<VerifiedBoundaryClaims, ExecError> {
    if bundle.required_boundaries.is_empty() {
        return Err(ExecError::InvalidBoundaryReservation {
            boundary_id: BoundaryId(0),
            detail: Cow::Borrowed("wave > 0 bundle must declare required_boundaries"),
        });
    }

    let claim_index = BoundaryIndex::build(
        boundary_claims,
        BoundarySubmissionClaim::boundary_id,
        |prev_idx, claim| {
            if boundary_claims
                .get(prev_idx)
                .is_some_and(|prev| prev != claim)
            {
                return Err(ExecError::InvalidBoundaryReservation {
                    boundary_id: claim.boundary_id(),
                    detail: Cow::Borrowed("conflicting duplicate BoundarySubmissionClaim entries"),
                });
            }
            Ok(())
        },
    )?;

    let mut queries: Vec<SubmissionClaimVerificationQuery> =
        Vec::with_capacity(bundle.required_boundaries.len());
    for &required_id in &bundle.required_boundaries {
        let Some(claim) = claim_index
            .find(
                boundary_claims,
                required_id,
                BoundarySubmissionClaim::boundary_id,
            )
            .and_then(|pos| boundary_claims.get(pos))
        else {
            return Err(ExecError::MissingBoundaryReservation {
                boundary_id: required_id,
            });
        };
        queries.push(SubmissionClaimVerificationQuery {
            claim_id: claim.claim_id(),
            saga_id: claim.saga_id(),
            expected_boundary: required_id,
        });
    }

    let live_claims = saga_store
        .verify_active_submission_claims_batch(&queries, exec_id, now_unix_secs)
        .map_err(|err| ExecError::InvalidBoundaryReservation {
            boundary_id: err.boundary_id,
            detail: Cow::Borrowed("live CrossChainSagaStore submission claim verification failed"),
        })?;

    let mut min_expiry: Option<(BoundaryId, u64)> = None;
    let mut claim_refs: Vec<PersistedBoundaryClaimRef> =
        Vec::with_capacity(bundle.required_boundaries.len());

    for (&required_id, live) in bundle.required_boundaries.iter().zip(live_claims.iter()) {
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
        min_expiry = Some(match min_expiry {
            Some((cur_id, cur_exp)) if cur_exp <= exp => (cur_id, cur_exp),
            _ => (required_id, exp),
        });
        claim_refs.push(PersistedBoundaryClaimRef {
            boundary_id: required_id,
            saga_id: live.saga_id,
            claim_id: live.claim_id,
            approval_expires_at_unix_secs: exp,
            approved_spend_amount: live.approved_spend_amount,
        });
    }

    verify_bundle_debits_within_approved_spend(bundle, &live_claims)?;
    Ok(VerifiedBoundaryClaims {
        min_expiry,
        claim_refs,
    })
}

fn verify_bundle_debits_within_approved_spend(
    bundle: &LoweredBundle,
    claims: &[ActiveSubmissionClaimRecord],
) -> Result<(), ExecError> {
    let mut approved_native = U256::ZERO;
    let mut has_native_boundary = false;
    let mut erc20_count = 0usize;
    let mut first_erc20: Option<(Address, BoundaryId, U256)> = None;
    let mut single_token = true;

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
                erc20_count = erc20_count.saturating_add(1);
                match first_erc20 {
                    None => first_erc20 = Some((token, boundary_id, claim.approved_spend_amount)),
                    Some((tok0, bid0, sum0)) if single_token && eq_addr(tok0, token) => {
                        let next = sum0.checked_add(claim.approved_spend_amount).ok_or(
                            ExecError::InvalidBoundaryReservation {
                                boundary_id,
                                detail: Cow::Borrowed(
                                    "approved ERC-20 boundary spend sum overflow",
                                ),
                            },
                        )?;
                        first_erc20 = Some((tok0, bid0, next));
                    }
                    Some(_) => single_token = false,
                }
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

    let Some((tok0, bid0, sum0)) = first_erc20 else {
        return Ok(());
    };
    if single_token {
        let mut entry = Erc20SpendEntry {
            token: tok0,
            boundary_id: bid0,
            max_approved: sum0,
            debit: U256::ZERO,
        };
        return verify_bundle_erc20_with(
            bundle,
            &mut entry,
            bid0,
            |e, target| eq_addr(target, e.token).then_some(e),
            |e| e.debit = U256::ZERO,
        )
        .map_err(invalid_boundary_err);
    }
    verify_bundle_erc20_multi(bundle, claims, erc20_count).map_err(invalid_boundary_err)
}

fn verify_bundle_erc20_multi(
    bundle: &LoweredBundle,
    claims: &[ActiveSubmissionClaimRecord],
    erc20_count: usize,
) -> Result<(), BoundarySpendErr> {
    if erc20_count <= STACK_SMALL_CAP {
        let mut ledger = StackErc20Ledger::<16, STACK_SMALL_CAP>::from_claims(claims)?;
        let default_boundary = ledger.default_boundary();
        return verify_bundle_erc20_with(
            bundle,
            &mut ledger,
            default_boundary,
            StackErc20Ledger::find_entry_mut,
            StackErc20Ledger::reset_debits,
        );
    }
    if erc20_count <= STACK_MED_CAP {
        let mut ledger = StackErc20Ledger::<64, STACK_MED_CAP>::from_claims(claims)?;
        let default_boundary = ledger.default_boundary();
        return verify_bundle_erc20_with(
            bundle,
            &mut ledger,
            default_boundary,
            StackErc20Ledger::find_entry_mut,
            StackErc20Ledger::reset_debits,
        );
    }
    if erc20_count <= PACKED_MAX_LEN
        && let Some(mut ledger) = PackedErc20Ledger::from_claims(claims, erc20_count)?
    {
        let default_boundary = ledger.default_boundary();
        return verify_bundle_erc20_with(
            bundle,
            &mut ledger,
            default_boundary,
            PackedErc20Ledger::find_entry_mut,
            PackedErc20Ledger::reset_debits,
        );
    }
    let mut approved_map: BTreeMap<Address, Erc20SpendEntry> = BTreeMap::new();
    for claim in claims {
        if let AssetKind::Erc20(token) = claim.dst_asset.kind {
            let entry = approved_map.entry(token).or_insert(Erc20SpendEntry {
                token,
                boundary_id: claim.boundary_id,
                max_approved: U256::ZERO,
                debit: U256::ZERO,
            });
            add_approved_amount(
                &mut entry.max_approved,
                claim.approved_spend_amount,
                claim.boundary_id,
            )?;
        }
    }
    let default_boundary = approved_map
        .values()
        .next()
        .map_or(BoundaryId(0), |e| e.boundary_id);
    verify_bundle_erc20_with(
        bundle,
        &mut approved_map,
        default_boundary,
        |map, target| map.get_mut(&target),
        |map| {
            for e in map.values_mut() {
                e.debit = U256::ZERO;
            }
        },
    )
}

fn compute_bundle_native_debit(bundle: &LoweredBundle) -> Result<U256, ExecError> {
    let tx_sum = sum_native(
        bundle.transactions.iter().map(|tx| tx.value),
        "bundle transaction native value sum overflow",
    )?;
    Ok(tx_sum.max(payload_native_value(&bundle.payload)?))
}

/// Native value the calls of a sealed payload forward.
///
/// Every payload kind is named, so a new kind cannot skip the debit check (design §5.10). The
/// commands of a program payload run inside one contract call and their values are not decoded
/// here; the transaction values still count in [`compute_bundle_native_debit`].
#[deny(clippy::wildcard_enum_match_arm)]
fn payload_native_value(payload: &LoweredPayload) -> Result<U256, ExecError> {
    match payload {
        LoweredPayload::Multicall3 { calls } => sum_native(
            calls.iter().map(|call| call.value),
            "bundle multicall native value sum overflow",
        ),
        LoweredPayload::RawCalldata { txs } => sum_native(
            txs.iter().map(|tx| tx.value),
            "bundle raw tx native value sum overflow",
        ),
        LoweredPayload::Weiroll { .. } | LoweredPayload::Makina { .. } => Ok(U256::ZERO),
    }
}

fn sum_native(
    mut values: impl Iterator<Item = U256>,
    overflow: &'static str,
) -> Result<U256, ExecError> {
    values.try_fold(U256::ZERO, |acc, value| {
        acc.checked_add(value)
            .ok_or(ExecError::InvalidBoundaryReservation {
                boundary_id: BoundaryId(0),
                detail: Cow::Borrowed(overflow),
            })
    })
}

#[deny(clippy::wildcard_enum_match_arm)]
fn verify_bundle_erc20_with<L>(
    bundle: &LoweredBundle,
    ledger: &mut L,
    default_boundary: BoundaryId,
    mut find_mut: impl FnMut(&mut L, Address) -> Option<&mut Erc20SpendEntry>,
    mut reset: impl FnMut(&mut L),
) -> Result<(), BoundarySpendErr> {
    if !bundle.transactions.is_empty() {
        for tx in &bundle.transactions {
            if let Some(entry) = find_mut(ledger, tx.to) {
                check_erc20_calldata(
                    tx.data.as_ref(),
                    entry.boundary_id,
                    entry.max_approved,
                    &mut entry.debit,
                )?;
            }
        }
        reset(ledger);
    }
    match &bundle.payload {
        LoweredPayload::Multicall3 { calls } => {
            for call in calls {
                if let Some(entry) = find_mut(ledger, call.target) {
                    check_erc20_calldata(
                        call.call_data.as_ref(),
                        entry.boundary_id,
                        entry.max_approved,
                        &mut entry.debit,
                    )?;
                }
            }
            Ok(())
        }
        LoweredPayload::RawCalldata { txs } => {
            for tx in txs {
                if let Some(entry) = find_mut(ledger, tx.to) {
                    check_erc20_calldata(
                        tx.call_data.as_ref(),
                        entry.boundary_id,
                        entry.max_approved,
                        &mut entry.debit,
                    )?;
                }
            }
            Ok(())
        }
        LoweredPayload::Weiroll { commands, state }
        | LoweredPayload::Makina {
            commands, state, ..
        } => verify_weiroll_erc20_commands_with(
            commands,
            state,
            ledger,
            default_boundary,
            |l, target| {
                let e = find_mut(l, target)?;
                Some((e.boundary_id, e.max_approved, &mut e.debit))
            },
        ),
    }
}

fn verify_weiroll_erc20_commands_with<L>(
    commands: &[B256],
    state: &[bytes::Bytes],
    ledger: &mut L,
    default_boundary: BoundaryId,
    mut find_mut: impl FnMut(&mut L, Address) -> Option<(BoundaryId, U256, &mut U256)>,
) -> Result<(), BoundarySpendErr> {
    const WEIROLL_FORBIDDEN_UNPINNED_BITS_MASK: u8 = 0x3C;
    const WEIROLL_EXTENDED_FLAG: u8 = 0x40;
    const WEIROLL_NO_OUTPUT: u8 = 0xFF;

    let mut mutated_slots_mask: u128 = 0;
    let mut cmd_idx = 0usize;

    while let Some(cmd) = commands.get(cmd_idx) {
        let [s0, s1, s2, s3, flags, ..] = cmd.0;
        let is_extended = (flags & WEIROLL_EXTENDED_FLAG) != 0;
        let next_idx = if is_extended {
            cmd_idx.saturating_add(2)
        } else {
            cmd_idx.saturating_add(1)
        };
        if (flags & WEIROLL_FORBIDDEN_UNPINNED_BITS_MASK) != 0 {
            return Err(BoundarySpendErr {
                boundary_id: default_boundary,
                detail: "Weiroll/Makina command sets forbidden unpinned-calldata flag bits (0x3C)",
            });
        }
        if is_extended && commands.get(cmd_idx.saturating_add(1)).is_none() {
            return Err(BoundarySpendErr {
                boundary_id: default_boundary,
                detail: "extended Weiroll/Makina command is missing its trailing descriptor word",
            });
        }

        if let Some(abi_amount_arg_index) =
            erc20_amount_arg_index_u32(u32::from_be_bytes([s0, s1, s2, s3]))
            && let Some((_, target_bytes)) = cmd.0.split_last_chunk::<20>()
            && let Some((boundary_id, max_approved, debit)) =
                find_mut(ledger, Address::from(*target_bytes))
        {
            let amount = decode_weiroll_erc20_amount(
                cmd.as_slice(),
                flags,
                abi_amount_arg_index,
                mutated_slots_mask,
                state,
                boundary_id,
            )?;
            accumulate_debit_slot(
                debit,
                boundary_id,
                amount,
                max_approved,
                "bundle Weiroll/Makina ERC-20 debit exceeds approved boundary spend",
            )?;
        }

        let out_slot = cmd.0.get(11).copied().unwrap_or(WEIROLL_NO_OUTPUT);
        if out_slot != WEIROLL_NO_OUTPUT {
            let slot_index = out_slot & 0x7F;
            if slot_index < 127 {
                mutated_slots_mask |= 1u128 << slot_index;
            }
        }
        cmd_idx = next_idx;
    }
    Ok(())
}

fn decode_weiroll_erc20_amount(
    raw: &[u8],
    flags: u8,
    abi_amount_arg_index: usize,
    mutated_slots_mask: u128,
    state: &[bytes::Bytes],
    boundary_id: BoundaryId,
) -> Result<U256, BoundarySpendErr> {
    const WEIROLL_CALLTYPE_MASK: u8 = 0x03;
    const WEIROLL_CALLTYPE_CALL_WITH_VALUE: u8 = 0x03;
    const WEIROLL_EXTENDED_FLAG: u8 = 0x40;
    const WEIROLL_DYNAMIC_FLAG: u8 = 0x80;
    const WEIROLL_END_OF_ARGS: u8 = 0xFF;
    const WEIROLL_RESERVED_SLOT: u8 = 0x7F;
    const INLINE_ARGS_OFFSET: usize = 5;

    if (flags & WEIROLL_EXTENDED_FLAG) != 0 {
        return Err(BoundarySpendErr {
            boundary_id,
            detail: "extended Weiroll/Makina ERC-20 debit command cannot be statically bounded",
        });
    }
    // Match `hpm-lowering/src/weiroll.rs::encode_weiroll_call_args`: `CallWithValue` (`0x03`)
    // prepends a native-value slot descriptor at descriptor index 0 (byte 5), shifting every ABI
    // argument descriptor right by 1 byte (`Call`/`DelegateCall`/`StaticCall` do not).
    let value_slot_offset =
        usize::from((flags & WEIROLL_CALLTYPE_MASK) == WEIROLL_CALLTYPE_CALL_WITH_VALUE);
    let amount_arg_byte = INLINE_ARGS_OFFSET
        .saturating_add(value_slot_offset)
        .saturating_add(abi_amount_arg_index);
    let slot_byte = raw
        .get(amount_arg_byte)
        .copied()
        .unwrap_or(WEIROLL_END_OF_ARGS);
    if slot_byte == WEIROLL_END_OF_ARGS || slot_byte == WEIROLL_RESERVED_SLOT {
        return Err(BoundarySpendErr {
            boundary_id,
            detail: "Weiroll/Makina ERC-20 debit command is missing its amount argument slot",
        });
    }
    if (slot_byte & WEIROLL_DYNAMIC_FLAG) != 0 {
        return Err(BoundarySpendErr {
            boundary_id,
            detail: "dynamic Weiroll/Makina ERC-20 debit slot cannot be statically bounded",
        });
    }
    if (mutated_slots_mask & (1u128 << slot_byte)) != 0 {
        return Err(BoundarySpendErr {
            boundary_id,
            detail: "Weiroll/Makina ERC-20 debit reads runtime-mutated return slot",
        });
    }
    let Some(slot_bytes) = state.get(usize::from(slot_byte)) else {
        return Err(BoundarySpendErr {
            boundary_id,
            detail: "Weiroll/Makina ERC-20 debit references out-of-bounds state slot",
        });
    };
    let Ok(word): Result<[u8; 32], _> = slot_bytes.as_ref().try_into() else {
        return Err(BoundarySpendErr {
            boundary_id,
            detail: "Weiroll/Makina ERC-20 debit state slot is not a 32-byte U256 word",
        });
    };
    Ok(U256::from_be_bytes(word))
}

#[inline]
const fn erc20_amount_arg_index_u32(sel: u32) -> Option<usize> {
    match sel {
        ERC20_APPROVE_U32 | ERC20_INCREASE_ALLOWANCE_U32 | ERC20_TRANSFER_U32 => Some(1),
        ERC20_TRANSFER_FROM_U32 => Some(2),
        _ => None,
    }
}

#[inline]
fn check_erc20_calldata(
    calldata: &[u8],
    boundary_id: BoundaryId,
    max_approved: U256,
    debit: &mut U256,
) -> Result<(), BoundarySpendErr> {
    let Some((sel_bytes, _)) = calldata.split_first_chunk::<4>() else {
        return Ok(());
    };
    let (offset, short_err, exceed_err) = match u32::from_be_bytes(*sel_bytes) {
        ERC20_APPROVE_U32 | ERC20_INCREASE_ALLOWANCE_U32 => (
            36,
            "truncated ERC-20 approve/increaseAllowance calldata (< 68 bytes)",
            "bundle ERC-20 approve/debit exceeds approved boundary spend",
        ),
        ERC20_TRANSFER_U32 => (
            36,
            "truncated ERC-20 transfer calldata (< 68 bytes)",
            "bundle ERC-20 transfer debit exceeds approved boundary spend",
        ),
        ERC20_TRANSFER_FROM_U32 => (
            68,
            "truncated ERC-20 transferFrom calldata (< 100 bytes)",
            "bundle ERC-20 transfer debit exceeds approved boundary spend",
        ),
        _ => return Ok(()),
    };
    let Some(amt) = decode_abi_u256_word(calldata, offset) else {
        return Err(BoundarySpendErr {
            boundary_id,
            detail: short_err,
        });
    };
    accumulate_debit_slot(debit, boundary_id, amt, max_approved, exceed_err)
}

#[inline]
fn accumulate_debit_slot(
    debit: &mut U256,
    boundary_id: BoundaryId,
    amount: U256,
    max_approved: U256,
    exceeded_detail: &'static str,
) -> Result<(), BoundarySpendErr> {
    *debit = debit.checked_add(amount).ok_or(BoundarySpendErr {
        boundary_id,
        detail: "bundle ERC-20 spend/approval sum overflow",
    })?;
    if *debit > max_approved {
        return Err(BoundarySpendErr {
            boundary_id,
            detail: exceeded_detail,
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

/// Most seconds a gate block's timestamp may be away from the clock, on either side (design §7.3
/// step 3).
pub const MAX_GATE_AGE_SECS: u64 = 120;

/// One transaction at an approved executable's nonce that a gate authorised (design §5.10): what
/// `Broadcaster::submit_executable` and `Broadcaster::submit_replacement` journal and send.
///
/// The fields are private and only the gates of this module build one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorisedAttempt {
    run: RunId,
    intent: IntentId,
    executable: ExecutableId,
    step: u16,
    chain: Chain,
    sender: Address,
    nonce: u64,
    kind: AttemptKind,
    expires_at_unix: u64,
    signed_tx_hash: B256,
    approved_fee_ceiling: FeeCeiling,
}

impl AuthorisedAttempt {
    /// Attempt `kind` at `tx`'s nonce, sending `signed`, for `exe` of `approval`.
    const fn new(
        approval: &PlanApproval,
        exe: &SealedExecutable,
        tx: &EoaTx,
        kind: AttemptKind,
        signed: &SignedEnvelope,
        approved_fee_ceiling: FeeCeiling,
    ) -> Self {
        Self {
            run: approval.digest,
            intent: approval.intent_id,
            executable: exe.id,
            step: exe.step,
            chain: exe.chain,
            sender: tx.from,
            nonce: tx.nonce,
            kind,
            expires_at_unix: approval.expires_at_unix,
            signed_tx_hash: signed.tx_hash(),
            approved_fee_ceiling,
        }
    }

    /// Approved EIP-1559 fee ceiling persisted alongside this attempt.
    #[must_use]
    pub const fn approved_fee_ceiling(&self) -> FeeCeiling {
        self.approved_fee_ceiling
    }

    /// The run: the approval digest (DD-38).
    #[must_use]
    pub const fn run(&self) -> RunId {
        self.run
    }

    /// The intent id of the approved plan.
    #[must_use]
    pub const fn intent(&self) -> IntentId {
        self.intent
    }

    /// The executable.
    #[must_use]
    pub const fn executable(&self) -> ExecutableId {
        self.executable
    }

    /// Its step in the run.
    #[must_use]
    pub const fn step(&self) -> u16 {
        self.step
    }

    /// Its chain.
    #[must_use]
    pub const fn chain(&self) -> Chain {
        self.chain
    }

    /// Its sender.
    #[must_use]
    pub const fn sender(&self) -> Address {
        self.sender
    }

    /// Its account nonce.
    #[must_use]
    pub const fn nonce(&self) -> u64 {
        self.nonce
    }

    /// A submit, a re-price or a cancel.
    #[must_use]
    pub const fn kind(&self) -> AttemptKind {
        self.kind
    }

    /// When the approval expires.
    #[must_use]
    pub const fn expires_at_unix(&self) -> u64 {
        self.expires_at_unix
    }

    /// Hash of the signed bytes authorised.
    #[must_use]
    pub const fn signed_tx_hash(&self) -> B256 {
        self.signed_tx_hash
    }

    /// The time at or after which the attempt is not sent: the expiry for a submit or a
    /// re-price; none for a cancel, which is only ever sent after it (DD-42).
    #[must_use]
    pub const fn send_before(&self) -> Option<u64> {
        match self.kind {
            AttemptKind::Submit | AttemptKind::Reprice => Some(self.expires_at_unix),
            AttemptKind::Cancel => None,
        }
    }
}

/// Computes the canonical domain-separated BLAKE3 digest committing every field of a
/// [`GateCertificate`] (`executable`, `intent`, `plan_block`, `gate_block`, `signed_tx_hash`,
/// `gas_used`, and `outcome_digest`).
#[must_use]
pub fn compute_gate_certificate_digest(cert: &GateCertificate) -> B256 {
    let mut w = CanonicalWriter::new("hpm.dev/v1/gate-certificate-digest");
    w.write_b256(cert.executable.0)
        .write_b256(cert.intent.0)
        .write_u64(cert.plan_block.chain.chain_id().0)
        .write_u64(cert.plan_block.number)
        .write_b256(cert.plan_block.hash)
        .write_b256(cert.plan_block.parent_hash)
        .write_b256(cert.plan_block.state_root)
        .write_u64(cert.plan_block.timestamp)
        .write_u64(cert.gate_block.chain.chain_id().0)
        .write_u64(cert.gate_block.number)
        .write_b256(cert.gate_block.hash)
        .write_b256(cert.gate_block.parent_hash)
        .write_b256(cert.gate_block.state_root)
        .write_u64(cert.gate_block.timestamp)
        .write_u64(u64::from(cert.signed_tx_hash.is_some()))
        .write_b256(cert.signed_tx_hash.unwrap_or(B256::ZERO))
        .write_u64(cert.gas_used)
        .write_b256(cert.outcome_digest);
    w.finalize()
}

/// Proof that one approved EOA executable passed its gate with these exact signed bytes (design
/// §5.10, §7.3 step 7).
///
/// Only [`verify_executable_gate`] builds one, so `Broadcaster::submit_executable` journals and
/// sends nothing the gate did not authorise.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutableAuthorization {
    attempt: AuthorisedAttempt,
    gate_block: u64,
    gate_timestamp: u64,
    certificate_digest: B256,
}

impl ExecutableAuthorization {
    /// The submit authorised.
    #[must_use]
    pub const fn attempt(&self) -> &AuthorisedAttempt {
        &self.attempt
    }

    /// Number of the gate block.
    #[must_use]
    pub const fn gate_block(&self) -> u64 {
        self.gate_block
    }

    /// Timestamp of the gate block. `Broadcaster::submit_executable` refuses to send once the
    /// clock is more than [`MAX_GATE_AGE_SECS`] from it, as the gate did.
    #[must_use]
    pub const fn gate_timestamp(&self) -> u64 {
        self.gate_timestamp
    }

    /// Authenticated BLAKE3 digest over all [`GateCertificate`] fields bound by the gate.
    #[must_use]
    pub const fn certificate_digest(&self) -> B256 {
        self.certificate_digest
    }
}

/// Proof that a re-price or a cancel may replace an executable's transaction at its nonce
/// (design §5.10, DD-42), built only by [`verify_reprice`] and [`verify_cancel`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplacementAuthorization {
    attempt: AuthorisedAttempt,
}

impl ReplacementAuthorization {
    /// The replacement authorised: an [`AttemptKind::Reprice`] or an [`AttemptKind::Cancel`],
    /// never a submit.
    #[must_use]
    pub const fn attempt(&self) -> &AuthorisedAttempt {
        &self.attempt
    }
}

/// What replaces an executable's transaction at its nonce, so a [`ReplacementAuthorization`]
/// cannot hold a submit.
enum ReplacementKind {
    Reprice,
    Cancel,
}

impl ReplacementKind {
    const fn attempt_kind(self) -> AttemptKind {
        match self {
            Self::Reprice => AttemptKind::Reprice,
            Self::Cancel => AttemptKind::Cancel,
        }
    }
}

/// The gate before the signature of executable `exe` of an approved run takes effect (design
/// §5.10, §7.3).
///
/// `signed` is the envelope `cert` certifies (`simulate_signed` of §7.3 step 6). The gate checks,
/// refusing with:
/// - `E8100`: `exe` is the approval's executable at its step, every approved id is unique, `exe`
///   has the approved gas ceiling and the approval's expiry as its deadline; `cert` certifies
///   `exe` for the approved intent on `exe`'s chain; `signed` carries `exe`'s exact bytes; the
///   chain has a fee ceiling and a cancel fee ceiling;
/// - `E8101`: neither `now_secs` nor the gate block's timestamp reached the approval's expiry;
/// - `E8103`: `exe` was never submitted, and every earlier executable of the run is confirmed in
///   `journal` by a successful receipt of its own bytes (not its cancel), at or before the gate
///   block when it runs on `exe`'s chain;
/// - `E8102`: the gate block is at or after the plan block and within [`MAX_GATE_AGE_SECS`] of
///   `now_secs` (`evaluate_gate_freshness`), and `cert` certifies `signed`'s hash;
/// - `E8104`: `signed`'s fees are within the chain's fee ceiling and leave a cancel room within
///   its cancel fee ceiling (DD-42); its gas limit and the gate's gas used are within the
///   executable's gas ceiling, and the gas used within the signed gas limit.
///
/// It does not recompute the executable ids or the approval digest (`hpm-exec` does not depend on
/// `hpm-lowering`): `apply` recomputes them from the artefact first (DD-36). Nor does it read the
/// chain: `apply` reconciles earlier executables until they are canonical and
/// `proceed_confirmations` deep before it gates the next (§7.3 step 2), and this gate re-checks
/// what the journal holds.
///
/// # Errors
///
/// Returns [`ExecError::ApprovalMismatch`], [`ExecError::ApprovalExpired`],
/// [`ExecError::GateFailed`], [`ExecError::OutOfOrder`] or [`ExecError::AboveCeiling`] as listed,
/// and [`ExecError::JournalStorage`] if the journal cannot be read.
/// Controls whether [`check_run_order`] permits retrying an unbroadcasted
/// `ReservedPendingBroadcast` private PBS executable row (`C2-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PendingPbsRetryPolicy {
    /// Standard strict executable gate: any existing row fails with `AlreadySubmitted`.
    Deny,
    /// Guardian L1 PBS retry: an unbroadcasted `ReservedPendingBroadcast` row whose persisted
    /// `submission_rail` is `PrivatePbsBundle` and whose `(chain, sender, nonce, envelope)` match
    /// `exe` may be retried without hitting spurious `AlreadySubmitted`.
    AllowUnbroadcastedPbs,
}

/// Pre-broadcast gate for a sealed executable (design §11.1, DD-40).
///
/// Validates approval membership, envelope/sender/nonce/fee/gas/deadline bounds, gate certificate
/// binding, and run-order/journal invariants before issuing an [`ExecutableAuthorization`].
///
/// # Errors
///
/// Returns [`ExecError`] on any approval, envelope, fee, deadline, certificate, or run-order
/// violation.
pub fn verify_executable_gate(
    approval: &PlanApproval,
    exe: &SealedExecutable,
    cert: &GateCertificate,
    journal: &ExecutionJournal,
    now_secs: u64,
    signed: &SignedEnvelope,
) -> Result<ExecutableAuthorization, ExecError> {
    verify_executable_gate_with_pbs_policy(
        approval,
        exe,
        cert,
        journal,
        now_secs,
        signed,
        PendingPbsRetryPolicy::Deny,
    )
}

/// Guardian-internal executable gate supporting crash-safe retry of unbroadcasted
/// `ReservedPendingBroadcast` `PrivatePbsBundle` rows (`C2-11`).
pub(crate) fn verify_executable_gate_with_pbs_policy(
    approval: &PlanApproval,
    exe: &SealedExecutable,
    cert: &GateCertificate,
    journal: &ExecutionJournal,
    now_secs: u64,
    signed: &SignedEnvelope,
    pbs_retry: PendingPbsRetryPolicy,
) -> Result<ExecutableAuthorization, ExecError> {
    let tx = eoa_tx(exe)?;
    let gas_ceiling = approved_slot(approval, exe)?.gas_ceiling;
    check_certificate_binding(approval, exe, cert)?;
    check_signed_bytes(exe, tx, signed)?;
    let fee_ceiling = fee_ceiling(approval, exe)?;
    let cancel_ceiling = cancel_fee_ceiling(approval, exe)?;
    check_not_expired(approval, exe, now_secs, ExpiryWitness::LocalClock)?;
    check_not_expired(
        approval,
        exe,
        cert.gate_block.timestamp,
        ExpiryWitness::GateBlock,
    )?;
    check_run_order(
        approval,
        exe,
        tx,
        journal,
        cert.gate_block.number,
        pbs_retry,
    )?;
    check_gate_fresh(exe, cert, now_secs)?;
    check_certified_bytes(exe, cert, signed)?;
    check_ceilings(exe, signed, fee_ceiling, gas_ceiling)?;
    check_cancel_headroom(exe, signed.fees(), cancel_ceiling)?;
    check_gas_used(exe, cert.gas_used, gas_ceiling, signed.gas_limit())?;
    let certificate_digest = compute_gate_certificate_digest(cert);
    Ok(ExecutableAuthorization {
        attempt: AuthorisedAttempt::new(
            approval,
            exe,
            tx,
            AttemptKind::Submit,
            signed,
            *fee_ceiling,
        ),
        gate_block: cert.gate_block.number,
        gate_timestamp: cert.gate_block.timestamp,
        certificate_digest,
    })
}

/// Runs [`verify_executable_gate`] and additionally authenticates `cert` against an externally
/// held `expected_certificate_digest` computed by [`compute_gate_certificate_digest`].
///
/// # Errors
///
/// Returns every error of [`verify_executable_gate`], plus [`ExecError::GateFailed`] with
/// [`GateFailureReason::CertificateDigestMismatch`] if `cert` was tampered with.
pub fn verify_executable_gate_with_digest(
    approval: &PlanApproval,
    exe: &SealedExecutable,
    cert: &GateCertificate,
    expected_certificate_digest: B256,
    journal: &ExecutionJournal,
    now_secs: u64,
    signed: &SignedEnvelope,
) -> Result<ExecutableAuthorization, ExecError> {
    let auth = verify_executable_gate(approval, exe, cert, journal, now_secs, signed)?;
    if auth.certificate_digest() != expected_certificate_digest {
        return Err(gate_failed(
            exe,
            GateFailureReason::CertificateDigestMismatch {
                expected: expected_certificate_digest,
                observed: auth.certificate_digest(),
            },
        ));
    }
    Ok(auth)
}

/// The gate of a re-price: the same bytes and nonce as `exe`, sent with higher fees within the
/// approval's ceilings and without a fresh approval (design §5.10, DD-05).
///
/// `exe`'s row in `journal` must hold an unconfirmed submit or re-price and no cancel; `signed`
/// keeps its gas limit, and the journal itself requires both fees to rise by
/// `min_replacement_fee_bump`.
///
/// # Errors
///
/// [`ExecError::ApprovalMismatch`] (`E8100`) when `exe` is not approved at its step or `signed`
/// changes its bytes or gas limit, [`ExecError::ApprovalExpired`] (`E8101`) at or after the
/// expiry by `now_secs`, [`ExecError::GateFailed`] (`E8102`) when nothing of `exe` is
/// outstanding or it was cancelled, [`ExecError::AboveCeiling`] (`E8104`) for fees above the
/// ceiling or without room for a cancel, and the decoding errors of [`SignedEnvelope::decode`]
/// for journaled bytes that do not decode.
pub fn verify_reprice(
    approval: &PlanApproval,
    exe: &SealedExecutable,
    journal: &ExecutionJournal,
    now_secs: u64,
    signed: &SignedEnvelope,
) -> Result<ReplacementAuthorization, ExecError> {
    let tx = eoa_tx(exe)?;
    let gas_ceiling = approved_slot(approval, exe)?.gas_ceiling;
    check_signed_bytes(exe, tx, signed)?;
    let fee_ceiling = fee_ceiling(approval, exe)?;
    let cancel_ceiling = cancel_fee_ceiling(approval, exe)?;
    check_not_expired(approval, exe, now_secs, ExpiryWitness::LocalClock)?;
    let (id, index) = executable_row(exe.id);
    let Some(gated) = journal.load_entry(id, index)?.filter(|entry| {
        entry.state.is_pending_reconciliation()
            && entry
                .executable
                .as_ref()
                .is_some_and(|record| !record.was_cancelled())
    }) else {
        return Err(gate_failed(exe, GateFailureReason::NotOutstanding));
    };
    let gated = SignedEnvelope::decode(exe.chain, bytes::Bytes::from(gated.raw_eip2718))?;
    if signed.gas_limit() != gated.gas_limit() {
        return Err(mismatch(
            exe,
            ApprovalMismatchReason::Bytes {
                field: EnvelopeField::GasLimit,
            },
        ));
    }
    check_ceilings(exe, signed, fee_ceiling, gas_ceiling)?;
    check_cancel_headroom(exe, signed.fees(), cancel_ceiling)?;
    Ok(replacement(
        approval,
        exe,
        tx,
        ReplacementKind::Reprice,
        signed,
        *fee_ceiling,
    ))
}

/// The gate of the zero-value self-send that cancels `exe` at its nonce once its approval
/// expired (design §5.10 "EOA cancel", DD-42).
///
/// A cancel moves nothing, so it needs no fresh approval; it is authorised only when `head`'s
/// timestamp (chain time) has passed the expiry, only while `pending`, `exe`'s pending record in
/// this run, is `Broadcast` or `Exported` at its nonce, and only within the approval's cancel fee
/// ceiling and [`CANCEL_GAS_LIMIT`]. The journal then requires both fees to rise by
/// `min_replacement_fee_bump` over the attempt it replaces; the gate keeps that room for every
/// submit and re-price.
///
/// # Errors
///
/// [`ExecError::ApprovalMismatch`] (`E8100`) when `exe` is not approved at its step, `pending`
/// is another executable's record, `head` is on another chain, `signed` is not the self-send or
/// the chain has no cancel fee ceiling; [`ExecError::GateFailed`] (`E8102`) before the expiry or
/// when nothing is outstanding; and [`ExecError::AboveCeiling`] (`E8104`) above the cancel
/// ceilings.
pub fn verify_cancel(
    approval: &PlanApproval,
    exe: &SealedExecutable,
    pending: &PendingRecord,
    head: &BlockRef,
    signed: &SignedEnvelope,
) -> Result<ReplacementAuthorization, ExecError> {
    let tx = eoa_tx(exe)?;
    approved_slot(approval, exe)?;
    check_pending_record(approval, exe, pending)?;
    if head.chain != exe.chain {
        return Err(mismatch(
            exe,
            ApprovalMismatchReason::Chain {
                expected: exe.chain,
                found: head.chain,
            },
        ));
    }
    check_signed_bytes(exe, &cancel_tx(tx), signed)?;
    let cancel_ceiling = cancel_fee_ceiling(approval, exe)?;
    if head.timestamp <= approval.expires_at_unix {
        return Err(gate_failed(
            exe,
            GateFailureReason::CancelBeforeExpiry {
                chain_unix: head.timestamp,
                expires_at_unix: approval.expires_at_unix,
            },
        ));
    }
    if !is_outstanding(&pending.state, tx.nonce) {
        return Err(gate_failed(exe, GateFailureReason::NotOutstanding));
    }
    check_ceilings(exe, signed, cancel_ceiling, CANCEL_GAS_LIMIT)?;
    Ok(replacement(
        approval,
        exe,
        tx,
        ReplacementKind::Cancel,
        signed,
        *cancel_ceiling,
    ))
}

/// `pending` is `exe`'s pending record in the run `approval` approved.
fn check_pending_record(
    approval: &PlanApproval,
    exe: &SealedExecutable,
    pending: &PendingRecord,
) -> Result<(), ExecError> {
    let ours = pending.executable == exe.id
        && pending.run == approval.digest
        && pending.intent == approval.intent_id
        && pending.step == exe.step
        && pending.chain == exe.chain;
    if ours {
        Ok(())
    } else {
        Err(mismatch(exe, ApprovalMismatchReason::PendingRecord))
    }
}

/// Whether `pending` holds a transaction at `nonce` that may still land: sent (`Broadcast`) or
/// handed to an external wallet (`Exported`).
const fn is_outstanding(pending: &PendingState, nonce: u64) -> bool {
    match *pending {
        PendingState::Broadcast {
            nonce: pending_nonce,
            ..
        }
        | PendingState::Exported {
            nonce: ExportNonce::Eoa(pending_nonce),
            ..
        } => pending_nonce == nonce,
        PendingState::Exported {
            nonce: ExportNonce::Safe(_),
            ..
        }
        | PendingState::Written { .. }
        | PendingState::Included { .. }
        | PendingState::Settled { .. }
        | PendingState::Reverted { .. }
        | PendingState::Dropped { .. }
        | PendingState::Abandoned => false,
    }
}

const fn replacement(
    approval: &PlanApproval,
    exe: &SealedExecutable,
    tx: &EoaTx,
    kind: ReplacementKind,
    signed: &SignedEnvelope,
    approved_fee_ceiling: FeeCeiling,
) -> ReplacementAuthorization {
    ReplacementAuthorization {
        attempt: AuthorisedAttempt::new(
            approval,
            exe,
            tx,
            kind.attempt_kind(),
            signed,
            approved_fee_ceiling,
        ),
    }
}

const fn mismatch(exe: &SealedExecutable, reason: ApprovalMismatchReason) -> ExecError {
    ExecError::ApprovalMismatch {
        executable: exe.id,
        reason,
    }
}

const fn gate_failed(exe: &SealedExecutable, reason: GateFailureReason) -> ExecError {
    ExecError::GateFailed {
        executable: exe.id,
        reason,
    }
}

const fn out_of_order(exe: &SealedExecutable, reason: OrderFailureReason) -> ExecError {
    ExecError::OutOfOrder {
        executable: exe.id,
        step: exe.step,
        reason,
    }
}

const fn above_ceiling(exe: &SealedExecutable, breach: CeilingBreach) -> ExecError {
    ExecError::AboveCeiling {
        executable: exe.id,
        breach,
    }
}

/// The approval's slot of `exe`, once `exe` is the approval's executable at its step, no approved
/// id repeats (so no slot of the run can be skipped), and `exe` is sealed with the slot's gas
/// ceiling and the approval's expiry as its deadline.
fn approved_slot<'a>(
    approval: &'a PlanApproval,
    exe: &SealedExecutable,
) -> Result<&'a ApprovedExecutable, ExecError> {
    let Some(slot) = approval
        .executables
        .get(usize::from(exe.step))
        .filter(|slot| slot.id == exe.id)
    else {
        return Err(mismatch(
            exe,
            ApprovalMismatchReason::NotAtStep { step: exe.step },
        ));
    };
    if has_duplicate_executable_id(&approval.executables) {
        return Err(mismatch(exe, ApprovalMismatchReason::Duplicated));
    }
    if slot.gas_ceiling != exe.gas_ceiling {
        return Err(mismatch(
            exe,
            ApprovalMismatchReason::GasCeiling {
                sealed: exe.gas_ceiling,
                approved: slot.gas_ceiling,
            },
        ));
    }
    if exe.deadline != approval.expires_at_unix {
        return Err(mismatch(
            exe,
            ApprovalMismatchReason::Deadline {
                sealed: exe.deadline,
                approved: approval.expires_at_unix,
            },
        ));
    }
    Ok(slot)
}

/// `cert` certifies `exe`, for the approved intent, at pinned non-zero blocks of `exe`'s chain
/// with a non-zero `outcome_digest`.
fn check_certificate_binding(
    approval: &PlanApproval,
    exe: &SealedExecutable,
    cert: &GateCertificate,
) -> Result<(), ExecError> {
    if cert.executable != exe.id {
        return Err(mismatch(
            exe,
            ApprovalMismatchReason::CertificateExecutable {
                certified: cert.executable,
            },
        ));
    }
    if cert.intent != approval.intent_id {
        return Err(mismatch(
            exe,
            ApprovalMismatchReason::CertificateIntent {
                certified: cert.intent,
            },
        ));
    }
    if cert.outcome_digest.is_zero() {
        return Err(gate_failed(exe, GateFailureReason::EmptyOutcomeDigest));
    }
    if cert.plan_block.hash.is_zero() || cert.gate_block.hash.is_zero() {
        return Err(gate_failed(exe, GateFailureReason::EmptyBlockHash));
    }
    [cert.plan_block.chain, cert.gate_block.chain]
        .into_iter()
        .find(|&chain| chain != exe.chain)
        .map_or(Ok(()), |found| {
            Err(mismatch(
                exe,
                ApprovalMismatchReason::Chain {
                    expected: exe.chain,
                    found,
                },
            ))
        })
}

/// `signed` carries `expected`'s exact bytes on `exe`'s chain (INV-DS-11).
fn check_signed_bytes(
    exe: &SealedExecutable,
    expected: &EoaTx,
    signed: &SignedEnvelope,
) -> Result<(), ExecError> {
    signed
        .differs_from(exe.chain, expected)
        .map_or(Ok(()), |field| {
            Err(mismatch(exe, ApprovalMismatchReason::Bytes { field }))
        })
}

/// The approval's fee ceiling on `exe`'s chain.
fn fee_ceiling<'a>(
    approval: &'a PlanApproval,
    exe: &SealedExecutable,
) -> Result<&'a FeeCeiling, ExecError> {
    approval.fee_ceilings.get(&exe.chain).ok_or_else(|| {
        mismatch(
            exe,
            ApprovalMismatchReason::NoFeeCeiling { chain: exe.chain },
        )
    })
}

/// The approval's cancel fee ceiling on `exe`'s chain (DD-42).
fn cancel_fee_ceiling<'a>(
    approval: &'a PlanApproval,
    exe: &SealedExecutable,
) -> Result<&'a FeeCeiling, ExecError> {
    approval.cancel_fee_ceilings.get(&exe.chain).ok_or_else(|| {
        mismatch(
            exe,
            ApprovalMismatchReason::NoCancelFeeCeiling { chain: exe.chain },
        )
    })
}

/// `at_unix` has not reached the approval's expiry (§7.2).
const fn check_not_expired(
    approval: &PlanApproval,
    exe: &SealedExecutable,
    at_unix: u64,
    witness: ExpiryWitness,
) -> Result<(), ExecError> {
    if at_unix >= approval.expires_at_unix {
        return Err(ExecError::ApprovalExpired {
            executable: exe.id,
            expires_at_unix: approval.expires_at_unix,
            observed_unix: at_unix,
            witness,
        });
    }
    Ok(())
}

/// `exe` has no journal row yet and every earlier executable of the run is confirmed at or before
/// `gate_block` (§7.3 step 2). Loads `exe` and all predecessor rows in ONE shared `redb` read
/// transaction (`#74`).
fn check_run_order(
    approval: &PlanApproval,
    exe: &SealedExecutable,
    tx: &EoaTx,
    journal: &ExecutionJournal,
    gate_block: u64,
    pbs_retry: PendingPbsRetryPolicy,
) -> Result<(), ExecError> {
    let entries = if exe.step == 0 {
        journal.load_executable_entries_batch(std::slice::from_ref(&exe.id))?
    } else {
        let step_count = usize::from(exe.step);
        let mut ids = Vec::with_capacity(step_count.saturating_add(1));
        ids.push(exe.id);
        for earlier in approval.executables.iter().take(step_count) {
            ids.push(earlier.id);
        }
        journal.load_executable_entries_batch(&ids)?
    };
    if let Some(existing) = entries.first().and_then(Option::as_ref) {
        #[expect(
            clippy::suspicious_operation_groupings,
            reason = "EoaTx sender field is named `from` while JournalEntry field is named `sender`"
        )]
        let same_envelope = existing.chain == exe.chain
            && existing.sender == tx.from
            && existing.nonce == tx.nonce
            && existing.tx_envelope_hash == exe.id.0;
        let resumable_pbs = pbs_retry == PendingPbsRetryPolicy::AllowUnbroadcastedPbs
            && existing.state == TxJournalState::ReservedPendingBroadcast
            && existing.submission_rail.is_private_pbs()
            && same_envelope
            && existing
                .executable
                .as_ref()
                .is_some_and(|rec| !rec.was_cancelled());
        if !resumable_pbs {
            return Err(out_of_order(exe, OrderFailureReason::AlreadySubmitted));
        }
    }
    let predecessor_entries = entries.get(1..).unwrap_or_default();
    for (entry_opt, step) in predecessor_entries.iter().zip(0..exe.step) {
        check_predecessor_entry(exe, entry_opt.as_ref(), step, gate_block)?;
    }
    Ok(())
}

/// Checks for duplicate [`ExecutableId`]s in `executables`: zero-alloc pairwise scan (`<= 16`),
/// zero-alloc 128-slot stack open table (`<= 64`), and 4B `(tag8 | idx24)` packed table (`> 64`).
fn has_duplicate_executable_id(executables: &[ApprovedExecutable]) -> bool {
    let len = executables.len();
    if len <= 16 {
        for (idx, a) in executables.iter().enumerate() {
            if let Some(rest) = executables.get(idx.saturating_add(1)..)
                && rest.iter().any(|b| b.id == a.id)
            {
                return true;
            }
        }
        return false;
    }
    if len <= 64 {
        let mut slots = [STACK_EMPTY_U8; STACK_EXEC_SLOTS];
        let mask = STACK_EXEC_SLOTS.saturating_sub(1);
        for (i, item) in executables.iter().enumerate() {
            let mut s = usize::try_from(hash_b256_head(item.id.0)).unwrap_or(0) & mask;
            for _ in 0..STACK_EXEC_SLOTS {
                let cur = slots.get(s).copied().unwrap_or(STACK_EMPTY_U8);
                if cur == STACK_EMPTY_U8 {
                    if let Some(dst) = slots.get_mut(s) {
                        *dst = u8::try_from(i).unwrap_or(STACK_EMPTY_U8);
                    }
                    break;
                }
                if executables
                    .get(usize::from(cur))
                    .is_some_and(|prev| prev.id == item.id)
                {
                    return true;
                }
                s = s.wrapping_add(1) & mask;
            }
        }
        return false;
    }
    if len <= PACKED_MAX_LEN
        && let Some(cap) = len.saturating_mul(2).checked_next_power_of_two()
    {
        let mut buckets = vec![PACKED_EMPTY_BUCKET; cap];
        for (i, item) in executables.iter().enumerate() {
            let h = hash_b256_head(item.id.0);
            match probe_packed(&buckets, executables, h, |prev| prev.id == item.id) {
                Some(Ok(_)) => return true,
                Some(Err(slot)) => {
                    if let (Ok(idx_u32), Some(dst)) = (u32::try_from(i), buckets.get_mut(slot)) {
                        *dst = packed_tag(h) | idx_u32;
                    }
                }
                None => {}
            }
        }
        return false;
    }
    let mut seen = BTreeSet::new();
    executables.iter().any(|approved| !seen.insert(approved.id))
}

/// Earlier executable at `step` is confirmed by a successful receipt of its own bytes
/// (not its cancel), in a block at or before `gate_block` when it runs on `exe`'s chain. Block
/// numbers of two chains do not compare: a predecessor on another chain is ordered by its
/// confirmation alone, and `apply` waits for its depth on its own chain (§7.3 step 2).
fn check_predecessor_entry(
    exe: &SealedExecutable,
    entry: Option<&crate::journal::JournalEntry>,
    step: u16,
    gate_block: u64,
) -> Result<(), ExecError> {
    let Some(entry) = entry.filter(|entry| entry.executable.is_some()) else {
        return Err(out_of_order(
            exe,
            OrderFailureReason::PredecessorNotSent { step },
        ));
    };
    let TxJournalState::Confirmed {
        tx_hash,
        block_number,
        execution_status,
        ..
    } = entry.state
    else {
        return Err(out_of_order(
            exe,
            OrderFailureReason::PredecessorPending { step },
        ));
    };
    let reason = if entry.attempt_of(tx_hash) == Some(AttemptKind::Cancel) {
        OrderFailureReason::PredecessorCancelled { step }
    } else if !execution_status.is_succeeded() {
        OrderFailureReason::PredecessorReverted { step }
    } else if entry.chain == exe.chain && block_number > gate_block {
        OrderFailureReason::PredecessorAfterGate {
            step,
            block: block_number,
        }
    } else {
        return Ok(());
    };
    Err(out_of_order(exe, reason))
}

/// The gate block is at or after the plan block and within [`MAX_GATE_AGE_SECS`] of `now_secs`.
const fn check_gate_fresh(
    exe: &SealedExecutable,
    cert: &GateCertificate,
    now_secs: u64,
) -> Result<(), ExecError> {
    let (plan_block, gate_block) = (cert.plan_block.number, cert.gate_block.number);
    let gate_unix = cert.gate_block.timestamp;
    match evaluate_gate_freshness(
        plan_block,
        gate_block,
        gate_unix,
        now_secs,
        MAX_GATE_AGE_SECS,
    ) {
        GateFreshness::Fresh => Ok(()),
        GateFreshness::BeforePlanBlock => Err(gate_failed(
            exe,
            GateFailureReason::GateBeforePlanBlock {
                plan_block,
                gate_block,
            },
        )),
        GateFreshness::Stale => Err(gate_failed(
            exe,
            GateFailureReason::GateStale {
                gate_unix,
                now_unix: now_secs,
                max_age_secs: MAX_GATE_AGE_SECS,
            },
        )),
    }
}

/// `cert` certifies the signed bytes of `signed`.
fn check_certified_bytes(
    exe: &SealedExecutable,
    cert: &GateCertificate,
    signed: &SignedEnvelope,
) -> Result<(), ExecError> {
    match cert.signed_tx_hash {
        None => Err(gate_failed(exe, GateFailureReason::UnsignedCertificate)),
        Some(certified) if certified != signed.tx_hash() => Err(gate_failed(
            exe,
            GateFailureReason::CertifiedOtherBytes {
                certified,
                signed: signed.tx_hash(),
            },
        )),
        Some(_) => Ok(()),
    }
}

/// `signed`'s fees are within `fee_ceiling` and its gas limit within `gas_ceiling`.
fn check_ceilings(
    exe: &SealedExecutable,
    signed: &SignedEnvelope,
    fee_ceiling: &FeeCeiling,
    gas_ceiling: u64,
) -> Result<(), ExecError> {
    signed
        .fees()
        .within(fee_ceiling)
        .map_err(|breach| above_ceiling(exe, breach))?;
    if signed.gas_limit() > gas_ceiling {
        return Err(above_ceiling(
            exe,
            CeilingBreach::GasLimit {
                offered: signed.gas_limit(),
                ceiling: gas_ceiling,
            },
        ));
    }
    Ok(())
}

/// A cancel within `cancel_ceiling` can still replace a transaction offering `fees`: both fees
/// bumped by [`min_replacement_fee_bump`] fit it (DD-42).
fn check_cancel_headroom(
    exe: &SealedExecutable,
    fees: TxFees,
    cancel_ceiling: &FeeCeiling,
) -> Result<(), ExecError> {
    for (fee, offered, ceiling) in [
        (
            FeeKind::MaxFee,
            fees.max_fee_per_gas,
            cancel_ceiling.max_fee_per_gas,
        ),
        (
            FeeKind::PriorityFee,
            fees.max_priority_fee_per_gas,
            cancel_ceiling.max_priority_fee_per_gas,
        ),
    ] {
        let bumped = min_replacement_fee_bump(offered)?;
        if bumped > ceiling {
            return Err(above_ceiling(
                exe,
                CeilingBreach::NoCancelHeadroom {
                    fee,
                    bumped,
                    ceiling,
                },
            ));
        }
    }
    Ok(())
}

/// The gate simulation's `used` gas is within the executable's `gas_ceiling` and the signed
/// `gas_limit`.
const fn check_gas_used(
    exe: &SealedExecutable,
    used: u64,
    gas_ceiling: u64,
    gas_limit: u64,
) -> Result<(), ExecError> {
    if used > gas_ceiling {
        return Err(above_ceiling(
            exe,
            CeilingBreach::GasUsed {
                used,
                ceiling: gas_ceiling,
            },
        ));
    }
    if used > gas_limit {
        return Err(above_ceiling(
            exe,
            CeilingBreach::GasUsedAboveLimit { used, gas_limit },
        ));
    }
    Ok(())
}

#[cfg(test)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "fixtures shared with the journal tests; `pub` would trip unreachable_pub"
)]
pub(crate) mod tests {
    use alloy_primitives::{Bytes, address};
    use hpm_domain::{DiagCode, MakinaDialect};
    use hpm_execution_ir::model::{Envelope, PendingKind, RECORD_SCHEMA_VERSION, ReceiptRules};
    use hpm_execution_ir::{Multicall3Call, RawCallTx};

    use super::*;
    use crate::error::EnvelopeField;
    use crate::journal::tests::{executable_entry, put_entry};
    use crate::journal::{ExecutableRecord, JournalEntry, ReceiptExecutionStatus};
    use crate::signer::tests::{FEES, eoa_executable, local_signer};
    use crate::signer::{ExecutionSigner, TxFees, sign_cancel, sign_eoa_executable};

    const INTENT: IntentId = IntentId(B256::repeat_byte(0x1d));
    const PLAN_TS: u64 = 1_794_000_000;
    /// The deadline `eoa_executable` seals.
    const EXPIRES: u64 = 1_794_001_800;
    const NOW: u64 = PLAN_TS + 600;
    const GAS_LIMIT: u64 = 160_000;

    #[deny(clippy::wildcard_enum_match_arm)]
    fn for_each_payload_call(
        payload: &LoweredPayload,
        mut visit: impl FnMut(Address, &[u8]) -> Result<(), ExecError>,
    ) -> Result<(), ExecError> {
        match payload {
            LoweredPayload::Multicall3 { calls } => calls
                .iter()
                .try_for_each(|call| visit(call.target, call.call_data.as_ref())),
            LoweredPayload::RawCalldata { txs } => txs
                .iter()
                .try_for_each(|tx| visit(tx.to, tx.call_data.as_ref())),
            LoweredPayload::Weiroll { .. } | LoweredPayload::Makina { .. } => Ok(()),
        }
    }

    fn verify_weiroll_erc20_commands(
        commands: &[B256],
        state: &[bytes::Bytes],
        approved_erc20: &BTreeMap<Address, (BoundaryId, U256)>,
        cumulative_debits: &mut BTreeMap<Address, U256>,
    ) -> Result<(), ExecError> {
        let default_boundary = approved_erc20
            .values()
            .next()
            .map_or(BoundaryId(0), |&(id, _)| id);
        verify_weiroll_erc20_commands_with(
            commands,
            state,
            cumulative_debits,
            default_boundary,
            |debits, target| {
                let &(bid, cap) = approved_erc20.get(&target)?;
                let debit = debits.entry(target).or_insert(U256::ZERO);
                Some((bid, cap, debit))
            },
        )
        .map_err(invalid_boundary_err)
    }

    fn check_single_erc20_call(
        target: Address,
        calldata: &[u8],
        approved_erc20: &BTreeMap<Address, (BoundaryId, U256)>,
        cumulative_debits: &mut BTreeMap<Address, U256>,
    ) -> Result<(), ExecError> {
        let Some(&(boundary_id, max_approved)) = approved_erc20.get(&target) else {
            return Ok(());
        };
        let debit = cumulative_debits.entry(target).or_insert(U256::ZERO);
        check_erc20_calldata(calldata, boundary_id, max_approved, debit)
            .map_err(invalid_boundary_err)
    }

    struct Run {
        signer: ExecutionSigner,
        exes: Vec<SealedExecutable>,
        approval: PlanApproval,
        journal: ExecutionJournal,
        _dir: tempfile::TempDir,
    }

    fn ceiling(max_fee_per_gas: u128, max_priority_fee_per_gas: u128) -> FeeCeiling {
        FeeCeiling {
            max_fee_per_gas,
            max_priority_fee_per_gas,
        }
    }

    /// A two-step EOA run (an approve, then a supply) with an empty journal.
    fn run() -> Run {
        let signer = local_signer(5);
        let exes = vec![
            eoa_executable(signer.address(), 0, 9),
            eoa_executable(signer.address(), 1, 10),
        ];
        let approval = PlanApproval {
            intent_id: INTENT,
            executables: exes
                .iter()
                .map(|exe| ApprovedExecutable {
                    id: exe.id,
                    gas_ceiling: exe.gas_ceiling,
                })
                .collect(),
            fee_ceilings: BTreeMap::from([(Chain::Base, ceiling(3_000_000_000, 2_000_000))]),
            cancel_fee_ceilings: BTreeMap::from([(Chain::Base, ceiling(6_000_000_000, 4_000_000))]),
            expires_at_unix: EXPIRES,
            digest: RunId(B256::repeat_byte(0xa9)),
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let journal = ExecutionJournal::open(dir.path().join("journal.redb")).expect("open");
        Run {
            signer,
            exes,
            approval,
            journal,
            _dir: dir,
        }
    }

    /// Attempt `kind` sending `signed` for `executable` at step 0 of a run of `INTENT` that
    /// expires at `EXPIRES`.
    pub(crate) const fn attempt(
        executable: ExecutableId,
        kind: AttemptKind,
        signed: &SignedEnvelope,
    ) -> AuthorisedAttempt {
        AuthorisedAttempt {
            run: RunId(B256::repeat_byte(0xa9)),
            intent: INTENT,
            executable,
            step: 0,
            chain: signed.chain(),
            sender: signed.sender(),
            nonce: signed.nonce(),
            kind,
            expires_at_unix: EXPIRES,
            signed_tx_hash: signed.tx_hash(),
            approved_fee_ceiling: FeeCeiling {
                max_fee_per_gas: 5_000_000_000,
                max_priority_fee_per_gas: 5_000_000,
            },
        }
    }

    fn block(number: u64, timestamp: u64) -> BlockRef {
        BlockRef {
            chain: Chain::Base,
            number,
            hash: B256::with_last_byte(1),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp,
        }
    }

    impl Run {
        fn exe(&self, step: usize) -> &SealedExecutable {
            self.exes.get(step).expect("step")
        }

        fn sign(&self, exe: &SealedExecutable) -> SignedEnvelope {
            sign_eoa_executable(&self.signer, exe, &FEES, GAS_LIMIT).expect("sign")
        }

        /// The gate certificate of `signed` at block 110, ten seconds before `NOW`.
        fn certificate(exe: &SealedExecutable, signed: &SignedEnvelope) -> GateCertificate {
            GateCertificate {
                executable: exe.id,
                intent: INTENT,
                plan_block: block(100, PLAN_TS),
                gate_block: block(110, NOW - 10),
                signed_tx_hash: Some(signed.tx_hash()),
                gas_used: 150_000,
                outcome_digest: B256::repeat_byte(0x0d),
            }
        }

        fn gate(
            &self,
            exe: &SealedExecutable,
            cert: &GateCertificate,
            now: u64,
            signed: &SignedEnvelope,
        ) -> Result<ExecutableAuthorization, ExecError> {
            verify_executable_gate(&self.approval, exe, cert, &self.journal, now, signed)
        }

        /// Gates step `step` with its own signed bytes and certificate, adjusted by `edit`.
        fn gate_step(
            &self,
            step: usize,
            edit: impl FnOnce(&mut GateCertificate),
        ) -> Result<ExecutableAuthorization, ExecError> {
            let exe = self.exe(step);
            let signed = self.sign(exe);
            let mut cert = Self::certificate(exe, &signed);
            edit(&mut cert);
            self.gate(exe, &cert, NOW, &signed)
        }

        /// Journals step `step` in `state`, sent by attempt `attempt`.
        fn journal_step(
            &self,
            step: usize,
            state: TxJournalState,
            attempt: AttemptKind,
        ) -> JournalEntry {
            let exe = self.exe(step);
            let tx = eoa_tx(exe).expect("EOA");
            let signed = self.sign(exe);
            let tx_hash = signed.tx_hash();
            let state = match state {
                TxJournalState::Confirmed {
                    block_hash,
                    block_number,
                    execution_status,
                    logs,
                    ..
                } => TxJournalState::Confirmed {
                    tx_hash,
                    block_hash,
                    block_number,
                    execution_status,
                    logs,
                },
                other => other,
            };
            let (execution_id, tx_index) = executable_row(exe.id);
            let entry = JournalEntry {
                execution_id,
                tx_index,
                sender: tx.from,
                nonce: tx.nonce,
                tx_envelope_hash: exe.id.0,
                raw_tx_digest: tx_hash,
                raw_eip2718: signed.raw_eip2718().to_vec(),
                state,
                executable: Some(ExecutableRecord {
                    intent_id: INTENT,
                    step: exe.step,
                    attempt,
                    superseded: Vec::new(),
                }),
                ..executable_entry()
            };
            put_entry(&self.journal, &entry);
            entry
        }
    }

    impl Run {
        /// The pending record of step `step` of this run in `state`.
        fn pending(&self, step: usize, state: PendingState) -> PendingRecord {
            let exe = self.exe(step);
            PendingRecord {
                schema_version: RECORD_SCHEMA_VERSION,
                executable: exe.id,
                run: self.approval.digest,
                intent: INTENT,
                step: exe.step,
                chain: exe.chain,
                holder: self.signer.address(),
                kind: PendingKind::Approval,
                rules: ReceiptRules::default(),
                spends: Vec::new(),
                state,
            }
        }
    }

    fn confirmed(block_number: u64, execution_status: ReceiptExecutionStatus) -> TxJournalState {
        TxJournalState::Confirmed {
            tx_hash: B256::ZERO,
            block_hash: B256::repeat_byte(0xb1),
            block_number,
            execution_status,
            logs: Vec::new(),
        }
    }

    fn assert_code(result: &Result<ExecutableAuthorization, ExecError>, code: DiagCode) {
        let err = result.as_ref().expect_err("refused");
        assert_eq!(err.diag_code(), code, "{err}");
    }

    #[test]
    fn executable_gate_authorises_the_certified_signed_bytes_in_run_order() {
        let run = run();
        let first = run
            .gate_step(0, |_| {})
            .expect("step 0 needs no predecessor");
        let attempt = first.attempt();
        assert_eq!(attempt.run(), run.approval.digest);
        assert_eq!(attempt.intent(), INTENT);
        assert_eq!(attempt.executable(), run.exe(0).id);
        assert_eq!(
            (attempt.step(), attempt.nonce(), first.gate_block()),
            (0, 9, 110)
        );
        assert_eq!(first.gate_timestamp(), NOW - 10);
        assert_eq!(attempt.chain(), Chain::Base);
        assert_eq!(attempt.sender(), run.signer.address());
        assert_eq!(attempt.kind(), AttemptKind::Submit);
        assert_eq!(attempt.send_before(), Some(EXPIRES));
        assert_eq!(attempt.signed_tx_hash(), run.sign(run.exe(0)).tx_hash());

        let _row = run.journal_step(
            0,
            confirmed(108, ReceiptExecutionStatus::Succeeded),
            AttemptKind::Submit,
        );
        let second = run
            .gate_step(1, |_| {})
            .expect("step 1 after a confirmed step 0");
        assert_eq!(second.attempt().step(), 1);
    }

    #[test]
    fn executable_gate_refuses_with_e8100_when_the_approval_does_not_match() {
        let run = run();
        let exe = run.exe(1);
        let signed = run.sign(exe);
        let cert = Run::certificate(exe, &signed);
        let refused = |result: Result<ExecutableAuthorization, ExecError>| match result {
            Err(ExecError::ApprovalMismatch { reason, .. }) => Some(reason),
            Ok(_) | Err(_) => None,
        };

        let mut misplaced = exe.clone();
        misplaced.step = 0;
        assert_eq!(
            refused(run.gate(&misplaced, &cert, NOW, &signed)),
            Some(ApprovalMismatchReason::NotAtStep { step: 0 })
        );
        let mut duplicated = run.approval.clone();
        let copy = *duplicated.executables.get(1).expect("step 1");
        duplicated.executables.push(copy);
        assert_eq!(
            refused(verify_executable_gate(
                &duplicated,
                exe,
                &cert,
                &run.journal,
                NOW,
                &signed
            )),
            Some(ApprovalMismatchReason::Duplicated)
        );
        let mut heavier = exe.clone();
        heavier.gas_ceiling = 1;
        assert!(matches!(
            refused(run.gate(&heavier, &cert, NOW, &signed)),
            Some(ApprovalMismatchReason::GasCeiling { sealed: 1, .. })
        ));
        let mut later = exe.clone();
        later.deadline = EXPIRES + 1;
        assert!(matches!(
            refused(run.gate(&later, &cert, NOW, &signed)),
            Some(ApprovalMismatchReason::Deadline { .. })
        ));
        let other_exe = GateCertificate {
            executable: run.exe(0).id,
            ..cert
        };
        assert!(matches!(
            refused(run.gate(exe, &other_exe, NOW, &signed)),
            Some(ApprovalMismatchReason::CertificateExecutable { .. })
        ));
        let other_intent = GateCertificate {
            intent: IntentId(B256::ZERO),
            ..cert
        };
        assert!(matches!(
            refused(run.gate(exe, &other_intent, NOW, &signed)),
            Some(ApprovalMismatchReason::CertificateIntent { .. })
        ));
        let other_chain = GateCertificate {
            gate_block: BlockRef {
                chain: Chain::Optimism,
                ..cert.gate_block
            },
            ..cert
        };
        assert!(matches!(
            refused(run.gate(exe, &other_chain, NOW, &signed)),
            Some(ApprovalMismatchReason::Chain {
                found: Chain::Optimism,
                ..
            })
        ));
        let mut moved = exe.clone();
        if let Envelope::Eoa(tx) = &mut moved.envelope {
            tx.value = U256::from(8_u8);
        }
        let edited = sign_eoa_executable(&run.signer, &moved, &FEES, GAS_LIMIT).expect("sign");
        assert_eq!(
            refused(run.gate(exe, &cert, NOW, &edited)),
            Some(ApprovalMismatchReason::Bytes {
                field: EnvelopeField::Value
            })
        );
        let mut no_ceiling = run.approval.clone();
        no_ceiling.fee_ceilings.clear();
        assert_eq!(
            refused(verify_executable_gate(
                &no_ceiling,
                exe,
                &cert,
                &run.journal,
                NOW,
                &signed
            )),
            Some(ApprovalMismatchReason::NoFeeCeiling { chain: Chain::Base })
        );
        assert_code(&run.gate(&misplaced, &cert, NOW, &signed), DiagCode::E8100);
    }

    #[test]
    fn executable_gate_refuses_with_e8101_at_expiry_by_either_clock() {
        let run = run();
        let exe = run.exe(0);
        let signed = run.sign(exe);
        let cert = Run::certificate(exe, &signed);
        let local = run.gate(exe, &cert, EXPIRES, &signed);
        assert_code(&local, DiagCode::E8101);
        assert!(
            matches!(
                local,
                Err(ExecError::ApprovalExpired {
                    executable,
                    witness: ExpiryWitness::LocalClock,
                    ..
                }) if executable == exe.id
            ),
            "the refusal names the executable: {local:?}"
        );
        let gate_block = run.gate_step(0, |cert| cert.gate_block.timestamp = EXPIRES);
        assert_code(&gate_block, DiagCode::E8101);
        assert!(matches!(
            gate_block,
            Err(ExecError::ApprovalExpired {
                witness: ExpiryWitness::GateBlock,
                ..
            })
        ));
    }

    #[test]
    fn executable_gate_refuses_with_e8102_when_the_gate_or_its_certificate_fails() {
        let run = run();
        let failure = |result: Result<ExecutableAuthorization, ExecError>| {
            assert_code(&result, DiagCode::E8102);
            match result {
                Err(ExecError::GateFailed { reason, .. }) => Some(reason),
                Ok(_) | Err(_) => None,
            }
        };
        assert_eq!(
            failure(run.gate_step(0, |cert| cert.gate_block.number = 99)),
            Some(GateFailureReason::GateBeforePlanBlock {
                plan_block: 100,
                gate_block: 99
            })
        );
        assert_eq!(
            failure(run.gate_step(0, |cert| cert.gate_block.timestamp =
                NOW - MAX_GATE_AGE_SECS - 1)),
            Some(GateFailureReason::GateStale {
                gate_unix: NOW - MAX_GATE_AGE_SECS - 1,
                now_unix: NOW,
                max_age_secs: MAX_GATE_AGE_SECS
            })
        );
        assert_eq!(
            failure(run.gate_step(0, |cert| cert.gate_block.timestamp =
                NOW + MAX_GATE_AGE_SECS + 1)),
            Some(GateFailureReason::GateStale {
                gate_unix: NOW + MAX_GATE_AGE_SECS + 1,
                now_unix: NOW,
                max_age_secs: MAX_GATE_AGE_SECS
            }),
            "a gate block from the future fails closed too"
        );
        assert_eq!(
            failure(run.gate_step(0, |cert| cert.signed_tx_hash = None)),
            Some(GateFailureReason::UnsignedCertificate)
        );
        assert!(matches!(
            failure(run.gate_step(0, |cert| cert.signed_tx_hash = Some(B256::ZERO))),
            Some(GateFailureReason::CertifiedOtherBytes { .. })
        ));
    }

    #[test]
    fn executable_gate_refuses_with_e8103_until_every_earlier_step_is_confirmed() {
        let order = |run: &Run| match run.gate_step(1, |_| {}) {
            Err(ExecError::OutOfOrder { reason, step, .. }) => {
                assert_eq!(step, 1, "the refused step is reported");
                Some(reason)
            }
            Ok(_) | Err(_) => None,
        };
        let never_sent = run();
        assert_eq!(
            order(&never_sent),
            Some(OrderFailureReason::PredecessorNotSent { step: 0 })
        );
        assert_code(&never_sent.gate_step(1, |_| {}), DiagCode::E8103);

        let cases = [
            (
                TxJournalState::Broadcasted {
                    tx_hash: B256::ZERO,
                },
                AttemptKind::Submit,
                OrderFailureReason::PredecessorPending { step: 0 },
            ),
            (
                confirmed(108, ReceiptExecutionStatus::Reverted),
                AttemptKind::Submit,
                OrderFailureReason::PredecessorReverted { step: 0 },
            ),
            (
                confirmed(108, ReceiptExecutionStatus::Succeeded),
                AttemptKind::Cancel,
                OrderFailureReason::PredecessorCancelled { step: 0 },
            ),
            (
                confirmed(111, ReceiptExecutionStatus::Succeeded),
                AttemptKind::Submit,
                OrderFailureReason::PredecessorAfterGate {
                    step: 0,
                    block: 111,
                },
            ),
        ];
        for (state, attempt, expected) in cases {
            let run = run();
            let _row = run.journal_step(0, state, attempt);
            assert_eq!(order(&run), Some(expected));
        }

        let resent = run();
        let _row = resent.journal_step(
            0,
            TxJournalState::ReservedPendingBroadcast,
            AttemptKind::Submit,
        );
        assert!(matches!(
            resent.gate_step(0, |_| {}),
            Err(ExecError::OutOfOrder {
                reason: OrderFailureReason::AlreadySubmitted,
                ..
            })
        ));
    }

    #[test]
    fn executable_gate_compares_receipt_blocks_only_on_the_same_chain() {
        let mut run = run();
        let on_mainnet = |block: BlockRef| BlockRef {
            chain: Chain::EthereumMainnet,
            ..block
        };
        if let Some(exe) = run.exes.get_mut(1) {
            exe.chain = Chain::EthereumMainnet;
        }
        for ceilings in [
            &mut run.approval.fee_ceilings,
            &mut run.approval.cancel_fee_ceilings,
        ] {
            let base = *ceilings.get(&Chain::Base).expect("a Base ceiling");
            let _none = ceilings.insert(Chain::EthereumMainnet, base);
        }
        let _row = run.journal_step(
            0,
            confirmed(26_515_168, ReceiptExecutionStatus::Succeeded),
            AttemptKind::Submit,
        );
        let exe = run.exe(1);
        let signed = run.sign(exe);
        let cert = Run::certificate(exe, &signed);
        let cert = GateCertificate {
            plan_block: on_mainnet(cert.plan_block),
            gate_block: on_mainnet(cert.gate_block),
            ..cert
        };
        let auth = run
            .gate(exe, &cert, NOW, &signed)
            .expect("a Base receipt block does not order a mainnet gate block");
        assert_eq!(auth.attempt().chain(), Chain::EthereumMainnet);
    }

    #[test]
    fn executable_gate_refuses_with_e8104_above_the_fee_and_gas_ceilings() {
        let run = run();
        let exe = run.exe(0);
        let breach = |fees: TxFees, gas_limit: u64, gas_used: u64| {
            let signed = sign_eoa_executable(&run.signer, exe, &fees, gas_limit).expect("sign");
            let cert = GateCertificate {
                gas_used,
                ..Run::certificate(exe, &signed)
            };
            let result = run.gate(exe, &cert, NOW, &signed);
            assert_code(&result, DiagCode::E8104);
            match result {
                Err(ExecError::AboveCeiling { breach, .. }) => Some(breach),
                Ok(_) | Err(_) => None,
            }
        };
        let dear = TxFees {
            max_fee_per_gas: 3_000_000_001,
            ..FEES
        };
        assert!(matches!(
            breach(dear, GAS_LIMIT, 1),
            Some(CeilingBreach::MaxFee { .. })
        ));
        let eager = TxFees {
            max_priority_fee_per_gas: 2_000_001,
            ..FEES
        };
        assert!(matches!(
            breach(eager, GAS_LIMIT, 1),
            Some(CeilingBreach::PriorityFee { .. })
        ));
        assert_eq!(
            breach(FEES, 180_001, 1),
            Some(CeilingBreach::GasLimit {
                offered: 180_001,
                ceiling: 180_000
            })
        );
        assert_eq!(
            breach(FEES, GAS_LIMIT, 180_001),
            Some(CeilingBreach::GasUsed {
                used: 180_001,
                ceiling: 180_000
            })
        );
        assert_eq!(
            breach(FEES, 21_000, 150_000),
            Some(CeilingBreach::GasUsedAboveLimit {
                used: 150_000,
                gas_limit: 21_000
            }),
            "the certified run does not fit the signed gas limit"
        );
    }

    #[test]
    fn executable_gate_keeps_room_for_a_cancel_above_every_submit_and_reprice() {
        let mut run = run();
        let exe = run.exe(0).clone();
        let signed = run.sign(&exe);
        let cert = Run::certificate(&exe, &signed);
        let cases = [
            (
                ceiling(2_200_000_000, 4_000_000),
                CeilingBreach::NoCancelHeadroom {
                    fee: FeeKind::MaxFee,
                    bumped: 2_250_000_000,
                    ceiling: 2_200_000_000,
                },
            ),
            (
                ceiling(6_000_000_000, 1_100_000),
                CeilingBreach::NoCancelHeadroom {
                    fee: FeeKind::PriorityFee,
                    bumped: 1_125_000,
                    ceiling: 1_100_000,
                },
            ),
        ];
        for (cancel_ceiling, expected) in cases {
            let _old = run
                .approval
                .cancel_fee_ceilings
                .insert(Chain::Base, cancel_ceiling);
            let refused = run.gate(&exe, &cert, NOW, &signed);
            assert_code(&refused, DiagCode::E8104);
            assert!(
                matches!(refused, Err(ExecError::AboveCeiling { breach, .. }) if breach == expected),
                "{refused:?}"
            );
        }
        let _row = run.journal_step(
            0,
            TxJournalState::Broadcasted {
                tx_hash: B256::ZERO,
            },
            AttemptKind::Submit,
        );
        let repriced = sign_eoa_executable(
            &run.signer,
            &exe,
            &TxFees {
                max_fee_per_gas: 2_250_000_000,
                max_priority_fee_per_gas: 1_125_000,
            },
            GAS_LIMIT,
        )
        .expect("sign");
        assert!(
            matches!(
                verify_reprice(&run.approval, &exe, &run.journal, NOW, &repriced),
                Err(ExecError::AboveCeiling {
                    breach: CeilingBreach::NoCancelHeadroom {
                        fee: FeeKind::PriorityFee,
                        ..
                    },
                    ..
                })
            ),
            "a re-price keeps the same room"
        );

        run.approval.cancel_fee_ceilings.clear();
        assert!(matches!(
            run.gate(&exe, &cert, NOW, &signed),
            Err(ExecError::ApprovalMismatch {
                reason: ApprovalMismatchReason::NoCancelFeeCeiling { chain: Chain::Base },
                ..
            })
        ));
    }

    #[test]
    fn executable_gate_refuses_an_approval_that_repeats_any_id() {
        let mut run = run();
        let later = eoa_executable(run.signer.address(), 2, 11);
        let first = *run.approval.executables.first().expect("step 0");
        run.approval.executables = vec![
            first,
            first,
            ApprovedExecutable {
                id: later.id,
                gas_ceiling: later.gas_ceiling,
            },
        ];
        let _row = run.journal_step(
            0,
            confirmed(108, ReceiptExecutionStatus::Succeeded),
            AttemptKind::Submit,
        );
        let signed = run.sign(&later);
        let refused = run.gate(&later, &Run::certificate(&later, &signed), NOW, &signed);
        assert!(
            matches!(
                refused,
                Err(ExecError::ApprovalMismatch {
                    reason: ApprovalMismatchReason::Duplicated,
                    ..
                })
            ),
            "step 1 never ran, so step 2 is refused: {refused:?}"
        );
    }

    #[test]
    fn executable_gate_authorises_a_cancel_only_after_expiry_for_an_outstanding_nonce() {
        let run = run();
        let exe = run.exe(0);
        let cancel = sign_cancel(&run.signer, exe, &FEES).expect("sign cancel");
        let after = block(140, EXPIRES + 1);
        let broadcast = run.pending(
            0,
            PendingState::Broadcast {
                tx_hash: B256::ZERO,
                nonce: 9,
            },
        );
        let exported = run.pending(
            0,
            PendingState::Exported {
                nonce: ExportNonce::Eoa(9),
                exported_at_block: 105,
            },
        );
        for pending in [&broadcast, &exported] {
            let auth = verify_cancel(&run.approval, exe, pending, &after, &cancel)
                .expect("an outstanding nonce after expiry is cancelled");
            let attempt = auth.attempt();
            assert_eq!(attempt.kind(), AttemptKind::Cancel);
            assert_eq!(attempt.send_before(), None, "a cancel has no send deadline");
            assert_eq!((attempt.nonce(), attempt.step()), (9, 0));
            assert_eq!(attempt.signed_tx_hash(), cancel.tx_hash());
        }

        let at_expiry = block(139, EXPIRES);
        assert!(matches!(
            verify_cancel(&run.approval, exe, &broadcast, &at_expiry, &cancel),
            Err(ExecError::GateFailed {
                reason: GateFailureReason::CancelBeforeExpiry { .. },
                ..
            })
        ));
        for idle in [
            PendingState::Written {
                signed_tx_hash: None,
            },
            PendingState::Broadcast {
                tx_hash: B256::ZERO,
                nonce: 8,
            },
            PendingState::Exported {
                nonce: ExportNonce::Safe(U256::from(9_u8)),
                exported_at_block: 105,
            },
            PendingState::Included {
                tx_hash: B256::ZERO,
                block: 120,
                block_hash: B256::ZERO,
                success: true,
            },
            PendingState::Abandoned,
        ] {
            let refused = verify_cancel(&run.approval, exe, &run.pending(0, idle), &after, &cancel);
            assert!(
                matches!(
                    refused,
                    Err(ExecError::GateFailed {
                        reason: GateFailureReason::NotOutstanding,
                        ..
                    })
                ),
                "{idle:?}: {refused:?}"
            );
        }

        let elsewhere = BlockRef {
            chain: Chain::Optimism,
            ..after
        };
        assert!(matches!(
            verify_cancel(&run.approval, exe, &broadcast, &elsewhere, &cancel),
            Err(ExecError::ApprovalMismatch {
                reason: ApprovalMismatchReason::Chain { .. },
                ..
            })
        ));
        let other_step = run.pending(1, broadcast.state);
        assert!(
            matches!(
                verify_cancel(&run.approval, exe, &other_step, &after, &cancel),
                Err(ExecError::ApprovalMismatch {
                    reason: ApprovalMismatchReason::PendingRecord,
                    ..
                })
            ),
            "another executable's record at the same nonce authorises nothing"
        );
        let earlier_run = PendingRecord {
            run: RunId(B256::repeat_byte(0x01)),
            ..broadcast
        };
        assert!(matches!(
            verify_cancel(&run.approval, exe, &earlier_run, &after, &cancel),
            Err(ExecError::ApprovalMismatch {
                reason: ApprovalMismatchReason::PendingRecord,
                ..
            })
        ));
    }

    #[test]
    fn executable_gate_cancel_stays_within_the_cancel_ceiling_and_the_self_send() {
        let run = run();
        let exe = run.exe(0);
        let after = block(140, EXPIRES + 1);
        let broadcast = run.pending(
            0,
            PendingState::Broadcast {
                tx_hash: B256::ZERO,
                nonce: 9,
            },
        );
        let cancel_with = |fees: TxFees| {
            let cancel = sign_cancel(&run.signer, exe, &fees).expect("sign cancel");
            verify_cancel(&run.approval, exe, &broadcast, &after, &cancel)
        };
        let breach = |result: Result<ReplacementAuthorization, ExecError>| match result {
            Err(ExecError::AboveCeiling { breach, .. }) => Some(breach),
            Ok(_) | Err(_) => None,
        };

        let above_fee_ceiling = cancel_with(TxFees {
            max_fee_per_gas: 5_000_000_000,
            max_priority_fee_per_gas: 3_000_000,
        });
        assert!(
            above_fee_ceiling.is_ok(),
            "a cancel is held to the cancel ceiling, not the fee ceiling: {above_fee_ceiling:?}"
        );
        assert_eq!(
            breach(cancel_with(TxFees {
                max_fee_per_gas: 6_000_000_001,
                ..FEES
            })),
            Some(CeilingBreach::MaxFee {
                offered: 6_000_000_001,
                ceiling: 6_000_000_000
            })
        );
        assert_eq!(
            breach(cancel_with(TxFees {
                max_fee_per_gas: 5_000_000_000,
                max_priority_fee_per_gas: 4_000_001,
            })),
            Some(CeilingBreach::PriorityFee {
                offered: 4_000_001,
                ceiling: 4_000_000
            })
        );

        let mut cancel_exe = exe.clone();
        cancel_exe.envelope = Envelope::Eoa(cancel_tx(eoa_tx(exe).expect("EOA")));
        let heavy = sign_eoa_executable(&run.signer, &cancel_exe, &FEES, 21_001).expect("sign");
        assert_eq!(
            breach(verify_cancel(
                &run.approval,
                exe,
                &broadcast,
                &after,
                &heavy
            )),
            Some(CeilingBreach::GasLimit {
                offered: 21_001,
                ceiling: CANCEL_GAS_LIMIT
            })
        );
        let not_a_cancel = run.sign(exe);
        let refused = verify_cancel(&run.approval, exe, &broadcast, &after, &not_a_cancel);
        assert!(
            matches!(
                refused,
                Err(ExecError::ApprovalMismatch {
                    reason: ApprovalMismatchReason::Bytes {
                        field: EnvelopeField::To
                    },
                    ..
                })
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn executable_gate_reprice_keeps_the_bytes_within_the_ceiling() {
        let run = run();
        let exe = run.exe(0);
        let dear = TxFees {
            max_fee_per_gas: 2_500_000_000,
            max_priority_fee_per_gas: 1_500_000,
        };
        let repriced = sign_eoa_executable(&run.signer, exe, &dear, GAS_LIMIT).expect("sign");
        assert!(
            matches!(
                verify_reprice(&run.approval, exe, &run.journal, NOW, &repriced),
                Err(ExecError::GateFailed {
                    reason: GateFailureReason::NotOutstanding,
                    ..
                })
            ),
            "nothing submitted, nothing to re-price"
        );
        let _row = run.journal_step(
            0,
            TxJournalState::Broadcasted {
                tx_hash: B256::ZERO,
            },
            AttemptKind::Submit,
        );
        let auth = verify_reprice(&run.approval, exe, &run.journal, NOW, &repriced)
            .expect("a stuck submit is re-priced");
        assert_eq!(auth.attempt().kind(), AttemptKind::Reprice);
        assert_eq!(
            auth.attempt().executable(),
            exe.id,
            "the executable id is unchanged"
        );
        assert_eq!(auth.attempt().expires_at_unix(), EXPIRES);

        assert!(matches!(
            verify_reprice(&run.approval, exe, &run.journal, EXPIRES, &repriced),
            Err(ExecError::ApprovalExpired { .. })
        ));
        let over = sign_eoa_executable(
            &run.signer,
            exe,
            &TxFees {
                max_fee_per_gas: 3_000_000_001,
                ..dear
            },
            GAS_LIMIT,
        )
        .expect("sign");
        assert!(matches!(
            verify_reprice(&run.approval, exe, &run.journal, NOW, &over),
            Err(ExecError::AboveCeiling { .. })
        ));
        let mut moved = exe.clone();
        if let Envelope::Eoa(tx) = &mut moved.envelope {
            tx.data = Bytes::from_static(&[0x01]);
        }
        let edited = sign_eoa_executable(&run.signer, &moved, &dear, GAS_LIMIT).expect("sign");
        assert!(matches!(
            verify_reprice(&run.approval, exe, &run.journal, NOW, &edited),
            Err(ExecError::ApprovalMismatch {
                reason: ApprovalMismatchReason::Bytes {
                    field: EnvelopeField::Input
                },
                ..
            })
        ));
        let shorter = sign_eoa_executable(&run.signer, exe, &dear, 21_000).expect("sign");
        assert!(
            matches!(
                verify_reprice(&run.approval, exe, &run.journal, NOW, &shorter),
                Err(ExecError::ApprovalMismatch {
                    reason: ApprovalMismatchReason::Bytes {
                        field: EnvelopeField::GasLimit
                    },
                    ..
                })
            ),
            "a re-price keeps the gas limit the gate certified"
        );

        let _row = run.journal_step(
            0,
            TxJournalState::Broadcasted {
                tx_hash: B256::ZERO,
            },
            AttemptKind::Cancel,
        );
        assert!(
            matches!(
                verify_reprice(&run.approval, exe, &run.journal, NOW, &repriced),
                Err(ExecError::GateFailed {
                    reason: GateFailureReason::NotOutstanding,
                    ..
                })
            ),
            "a cancelled nonce is never re-priced"
        );
    }

    #[test]
    fn executable_gate_refuses_safe_executables_until_the_safe_flow_lands() {
        let run = run();
        let mut safe = run.exe(0).clone();
        safe.envelope = Envelope::Safe(Box::new(hpm_execution_ir::model::SafeExecutable {
            safe: hpm_domain::SafePin {
                address: address!("0x3333333333333333333333333333333333333333"),
                version: hpm_domain::SafeVersion::V1_4_1,
                singleton: Address::ZERO,
                singleton_codehash: B256::ZERO,
                proxy_codehash: B256::ZERO,
                owners: BTreeMap::new(),
                threshold: 1,
                tx_guard: Address::ZERO,
                modules: BTreeSet::new(),
                fallback_handler: Address::ZERO,
                nonce: U256::ZERO,
            },
            submitter: run.signer.address(),
            tx: hpm_execution_ir::model::SafeTx::Rejection,
            safe_tx_hash: B256::ZERO,
            inner: Vec::new(),
        }));
        let signed = run.sign(run.exe(0));
        let cert = Run::certificate(&safe, &signed);
        assert!(matches!(
            run.gate(&safe, &cert, NOW, &signed),
            Err(ExecError::ApprovalMismatch {
                reason: ApprovalMismatchReason::SafeEnvelope,
                ..
            })
        ));
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(48))]

        #[test]
        fn executable_gate_authorises_exactly_the_envelopes_within_every_ceiling(
            max_fee in 2_999_999_998_u128..=3_000_000_002,
            priority in 1_999_998_u128..=2_000_002,
            gas_limit in 179_998_u64..=180_002,
            gas_used in 179_998_u64..=180_002,
        ) {
            let run = run();
            let exe = run.exe(0);
            let fees = TxFees { max_fee_per_gas: max_fee, max_priority_fee_per_gas: priority };
            let signed = sign_eoa_executable(&run.signer, exe, &fees, gas_limit).expect("sign");
            let cert = GateCertificate { gas_used, ..Run::certificate(exe, &signed) };
            let within = max_fee <= 3_000_000_000
                && priority <= 2_000_000
                && gas_limit <= 180_000
                && gas_used <= 180_000
                && gas_used <= gas_limit;
            let result = run.gate(exe, &cert, NOW, &signed);
            proptest::prop_assert_eq!(result.is_ok(), within, "{:?}", result);
            if let Err(err) = result {
                proptest::prop_assert_eq!(err.diag_code(), DiagCode::E8104);
            }
        }

        #[test]
        fn executable_gate_expiry_precedes_freshness_and_both_bound_the_clock(
            now in EXPIRES - 200..EXPIRES + 10,
            gate_ts in EXPIRES - 400..EXPIRES + 10,
        ) {
            let run = run();
            let exe = run.exe(0);
            let signed = run.sign(exe);
            let cert = GateCertificate {
                gate_block: block(110, gate_ts),
                ..Run::certificate(exe, &signed)
            };
            let expected = if now >= EXPIRES || gate_ts >= EXPIRES {
                Some(DiagCode::E8101)
            } else if now.abs_diff(gate_ts) > MAX_GATE_AGE_SECS {
                Some(DiagCode::E8102)
            } else {
                None
            };
            let result = run.gate(exe, &cert, now, &signed);
            proptest::prop_assert_eq!(result.err().map(|err| err.diag_code()), expected);
        }
    }

    #[test]
    fn executable_gate_debit_checks_cover_every_payload_variant() {
        let token = address!("0x00000000000000000000000000000000000000a1");
        let transfer = Bytes::from_static(&[0xa9, 0x05, 0x9c, 0xbb]);
        let payloads = [
            LoweredPayload::Weiroll {
                commands: Vec::new(),
                state: Vec::new(),
            },
            LoweredPayload::Makina {
                dialect: MakinaDialect::MakinaCoreV2,
                commands: Vec::new(),
                state: Vec::new(),
                checked_bitmap: 0,
                merkle_leaf: B256::ZERO,
                merkle_proof: Vec::new(),
                expected_root: B256::ZERO,
                dispatch: None,
            },
            LoweredPayload::Multicall3 {
                calls: vec![Multicall3Call {
                    target: token,
                    allow_failure: false,
                    value: U256::from(3_u8),
                    call_data: Bytes::clone(&transfer).into(),
                }],
            },
            LoweredPayload::RawCalldata {
                txs: vec![
                    RawCallTx {
                        to: token,
                        value: U256::from(4_u8),
                        call_data: Bytes::clone(&transfer).into(),
                    },
                    RawCallTx {
                        to: token,
                        value: U256::from(5_u8),
                        call_data: transfer.into(),
                    },
                ],
            },
        ];
        let mut seen = Vec::new();
        for payload in &payloads {
            let mut calls = 0_u8;
            for_each_payload_call(payload, |target, calldata| {
                assert_eq!(target, token, "every call's target is visited");
                assert_eq!(calldata.get(..4), Some(&[0xa9, 0x05, 0x9c, 0xbb][..]));
                calls = calls.saturating_add(1);
                Ok(())
            })
            .expect("visit");
            seen.push((payload_native_value(payload).expect("sum"), calls));
        }
        assert_eq!(
            seen,
            [
                (U256::ZERO, 0),
                (U256::ZERO, 0),
                (U256::from(3_u8), 1),
                (U256::from(9_u8), 2)
            ]
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers approve/increaseAllowance/transfer accumulation, truncated calldata, and Weiroll/Makina checks"
    )]
    fn wave1_erc20_static_gate_accumulates_approvals_rejects_short_calldata_and_weiroll() {
        let token = address!("0x00000000000000000000000000000000000000a1");
        let spender = address!("0x00000000000000000000000000000000000000b2");
        let max_approved = U256::from(1_000u64);
        let approved = BTreeMap::from([(token, (BoundaryId(7), max_approved))]);

        let encode_2arg = |sel: [u8; 4], amt: U256| -> Vec<u8> {
            let mut cd = Vec::with_capacity(68);
            cd.extend_from_slice(&sel);
            cd.extend_from_slice(&[0u8; 12]);
            cd.extend_from_slice(spender.as_slice());
            cd.extend_from_slice(&amt.to_be_bytes::<32>());
            cd
        };

        // 1. Multiple approve() calls summing above max_approved MUST fail closed!
        let mut cum = BTreeMap::new();
        check_single_erc20_call(
            token,
            &encode_2arg(ERC20_APPROVE_SELECTOR, U256::from(600u64)),
            &approved,
            &mut cum,
        )
        .expect("first approve <= 1000");
        assert!(
            check_single_erc20_call(
                token,
                &encode_2arg(ERC20_APPROVE_SELECTOR, U256::from(500u64)),
                &approved,
                &mut cum,
            )
            .is_err(),
            "split approve(600) + approve(500) must exceed 1000 cap"
        );

        // 2. approve(600) + transfer(500) MUST accumulate together and fail closed!
        let mut cum2 = BTreeMap::new();
        check_single_erc20_call(
            token,
            &encode_2arg(ERC20_APPROVE_SELECTOR, U256::from(600u64)),
            &approved,
            &mut cum2,
        )
        .expect("approve 600");
        assert!(
            check_single_erc20_call(
                token,
                &encode_2arg(ERC20_TRANSFER_SELECTOR, U256::from(500u64)),
                &approved,
                &mut cum2,
            )
            .is_err(),
            "approve(600) + transfer(500) must accumulate and exceed 1000 cap"
        );

        // 3. increaseAllowance (0x39509351) MUST accumulate and fail closed above cap!
        let mut cum3 = BTreeMap::new();
        assert!(
            check_single_erc20_call(
                token,
                &encode_2arg(ERC20_INCREASE_ALLOWANCE_SELECTOR, U256::from(1_001u64)),
                &approved,
                &mut cum3,
            )
            .is_err(),
            "increaseAllowance(1001) must exceed 1000 cap"
        );

        // 4. Truncated <68B approve/transfer/increaseAllowance & <100B transferFrom MUST fail closed!
        for short_cd in [
            vec![0x09, 0x5e, 0xa7, 0xb3, 0x00, 0x01],
            vec![0x39, 0x50, 0x93, 0x51, 0x00],
            vec![0xa9, 0x05, 0x9c, 0xbb, 0x00],
            vec![0x23, 0xb8, 0x72, 0xdd, 0x00, 0x01, 0x02],
        ] {
            let mut c = BTreeMap::new();
            assert!(
                check_single_erc20_call(token, &short_cd, &approved, &mut c).is_err(),
                "truncated ERC-20 calldata must fail closed"
            );
        }

        // 5. Benign zero-reset approve(0) + approve(1000) passes cleanly!
        let mut cum_ok = BTreeMap::new();
        check_single_erc20_call(
            token,
            &encode_2arg(ERC20_APPROVE_SELECTOR, U256::ZERO),
            &approved,
            &mut cum_ok,
        )
        .expect("approve(0)");
        check_single_erc20_call(
            token,
            &encode_2arg(ERC20_APPROVE_SELECTOR, U256::from(1_000u64)),
            &approved,
            &mut cum_ok,
        )
        .expect("approve(1000)");

        // 6. Weiroll/Makina ERC-20 static command > cap AND dynamic slot BOTH fail closed!
        let mut cmd_bytes = [0xffu8; 32];
        cmd_bytes[0..4].copy_from_slice(&ERC20_APPROVE_SELECTOR);
        cmd_bytes[4] = 0x01; // plain CALL
        cmd_bytes[5] = 0; // arg0 = state[0] (spender)
        cmd_bytes[6] = 1; // arg1 = state[1] (amount)
        cmd_bytes[12..32].copy_from_slice(token.as_slice());
        let state_over = vec![
            bytes::Bytes::from(vec![0u8; 32]),
            bytes::Bytes::copy_from_slice(&U256::from(1_500u64).to_be_bytes::<32>()),
        ];
        let mut w_cum = BTreeMap::new();
        assert!(
            verify_weiroll_erc20_commands(
                &[B256::from(cmd_bytes)],
                &state_over,
                &approved,
                &mut w_cum,
            )
            .is_err(),
            "Weiroll ERC-20 approve(1500) must fail closed"
        );
        let mut dyn_cmd = cmd_bytes;
        dyn_cmd[6] = 0x81; // dynamic slot
        assert!(
            verify_weiroll_erc20_commands(
                &[B256::from(dyn_cmd)],
                &state_over,
                &approved,
                &mut BTreeMap::new(),
            )
            .is_err(),
            "Weiroll dynamic ERC-20 amount slot must fail closed"
        );
    }

    #[test]
    fn executable_gate_rejects_zero_outcome_digest_zero_block_hash_and_tampered_digest() {
        let run = run();
        let exe = run.exe(0);
        let signed = run.sign(exe);

        // Zero outcome_digest MUST fail closed with EmptyOutcomeDigest.
        let zero_outcome = run.gate_step(0, |cert| cert.outcome_digest = B256::ZERO);
        assert!(matches!(
            zero_outcome,
            Err(ExecError::GateFailed {
                reason: GateFailureReason::EmptyOutcomeDigest,
                ..
            })
        ));

        // Zero plan/gate block hash MUST fail closed with EmptyBlockHash.
        let zero_block = run.gate_step(0, |cert| cert.gate_block.hash = B256::ZERO);
        assert!(matches!(
            zero_block,
            Err(ExecError::GateFailed {
                reason: GateFailureReason::EmptyBlockHash,
                ..
            })
        ));

        // Valid certificate binds canonical BLAKE3 digest; tampering fails verify_executable_gate_with_digest.
        let cert = Run::certificate(exe, &signed);
        let expected_digest = compute_gate_certificate_digest(&cert);
        assert!(!expected_digest.is_zero());
        let auth = verify_executable_gate_with_digest(
            &run.approval,
            exe,
            &cert,
            expected_digest,
            &run.journal,
            NOW,
            &signed,
        )
        .expect("matching digest passes");
        assert_eq!(auth.certificate_digest(), expected_digest);

        let mut tampered = cert;
        tampered.outcome_digest = B256::repeat_byte(0xee);
        let mismatch = verify_executable_gate_with_digest(
            &run.approval,
            exe,
            &tampered,
            expected_digest,
            &run.journal,
            NOW,
            &signed,
        );
        assert!(matches!(
            mismatch,
            Err(ExecError::GateFailed {
                reason: GateFailureReason::CertificateDigestMismatch { .. },
                ..
            })
        ));
    }

    #[test]
    fn w5_weiroll_call_with_value_reads_amount_slot_not_recipient_slot() {
        let token = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
        let mut approved = BTreeMap::new();
        approved.insert(token, (BoundaryId(1), U256::from(1_000u64)));

        // Build a CallWithValue (flags = 0x03) calling ERC20::transfer(recipient, amount) with
        // native value = 0 prepended at byte 5 (slot 0), recipient at byte 6 (slot 1), and amount
        // at byte 7 (slot 2) — matching `hpm-lowering/src/weiroll.rs::encode_weiroll_call_args`.
        let mut cwv_transfer = [0xffu8; 32];
        cwv_transfer[0..4].copy_from_slice(&ERC20_TRANSFER_SELECTOR);
        cwv_transfer[4] = 0x03; // CallWithValue
        cwv_transfer[5] = 0; // native value slot (= 0)
        cwv_transfer[6] = 1; // arg0 = recipient
        cwv_transfer[7] = 2; // arg1 = amount
        cwv_transfer[12..32].copy_from_slice(token.as_slice());

        // Case 1: Numerically small recipient (1 <= 1000) + over-cap amount (5000 > 1000) MUST FAIL!
        let state_over_cap = vec![
            bytes::Bytes::copy_from_slice(&U256::ZERO.to_be_bytes::<32>()),
            bytes::Bytes::copy_from_slice(&U256::from(1u64).to_be_bytes::<32>()),
            bytes::Bytes::copy_from_slice(&U256::from(5_000u64).to_be_bytes::<32>()),
        ];
        assert!(
            verify_weiroll_erc20_commands(
                &[B256::from(cwv_transfer)],
                &state_over_cap,
                &approved,
                &mut BTreeMap::new(),
            )
            .is_err(),
            "CallWithValue ERC20::transfer with small recipient and over-cap amount must fail closed"
        );

        // Case 2: Numerically huge recipient (0xfff...fff >> 1000) + in-cap amount (500 <= 1000) MUST PASS!
        let mut large_recipient_word = [0u8; 32];
        large_recipient_word[12..32].fill(0xff);
        let state_in_cap = vec![
            bytes::Bytes::copy_from_slice(&U256::ZERO.to_be_bytes::<32>()),
            bytes::Bytes::copy_from_slice(&large_recipient_word),
            bytes::Bytes::copy_from_slice(&U256::from(500u64).to_be_bytes::<32>()),
        ];
        let mut cum = BTreeMap::new();
        verify_weiroll_erc20_commands(
            &[B256::from(cwv_transfer)],
            &state_in_cap,
            &approved,
            &mut cum,
        )
        .expect("CallWithValue ERC20::transfer with large recipient and in-cap amount must pass");
        assert_eq!(cum.get(&token), Some(&U256::from(500u64)));

        // Case 3: CallWithValue ERC20::transferFrom(from, to, amount) reads byte 8 (slot 3).
        let mut cwv_transfer_from = [0xffu8; 32];
        cwv_transfer_from[0..4].copy_from_slice(&ERC20_TRANSFER_FROM_SELECTOR);
        cwv_transfer_from[4] = 0x03; // CallWithValue
        cwv_transfer_from[5] = 0; // native value
        cwv_transfer_from[6] = 1; // from
        cwv_transfer_from[7] = 2; // to (small)
        cwv_transfer_from[8] = 3; // amount (over cap)
        cwv_transfer_from[12..32].copy_from_slice(token.as_slice());
        let state_tf_over = vec![
            bytes::Bytes::copy_from_slice(&U256::ZERO.to_be_bytes::<32>()),
            bytes::Bytes::copy_from_slice(&U256::from(1u64).to_be_bytes::<32>()),
            bytes::Bytes::copy_from_slice(&U256::from(2u64).to_be_bytes::<32>()),
            bytes::Bytes::copy_from_slice(&U256::from(1_001u64).to_be_bytes::<32>()),
        ];
        assert!(
            verify_weiroll_erc20_commands(
                &[B256::from(cwv_transfer_from)],
                &state_tf_over,
                &approved,
                &mut BTreeMap::new(),
            )
            .is_err(),
            "CallWithValue ERC20::transferFrom over cap must fail closed"
        );

        // Case 4: Preceding non-ERC20 extended command (flags = 0x41) + descriptor word does not
        // desync command scanning for a subsequent CallWithValue over-cap ERC20::transfer.
        let mut ext_non_erc20 = [0xffu8; 32];
        ext_non_erc20[0..4].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
        ext_non_erc20[4] = 0x41; // CALL + EXTENDED
        ext_non_erc20[12..32]
            .copy_from_slice(address!("0x000000000000000000000000000000000000cafe").as_slice());
        let ext_descriptor = B256::repeat_byte(0xff);
        assert!(
            verify_weiroll_erc20_commands(
                &[
                    B256::from(ext_non_erc20),
                    ext_descriptor,
                    B256::from(cwv_transfer)
                ],
                &state_over_cap,
                &approved,
                &mut BTreeMap::new(),
            )
            .is_err(),
            "over-cap CallWithValue ERC20::transfer after extended command must fail closed"
        );
    }

    fn test_addr_w44(i: u64) -> Address {
        let mut b = [0u8; 20];
        b[12..20].copy_from_slice(&0x1000_0000_0000_0000u64.saturating_add(i).to_be_bytes());
        Address::from(b)
    }

    fn test_erc20_claim_w44(id: u32, token: Address, cap: U256) -> ActiveSubmissionClaimRecord {
        ActiveSubmissionClaimRecord {
            claim_id: B256::repeat_byte(u8::try_from(id & 0xFF).unwrap_or(0)),
            saga_id: B256::repeat_byte(u8::try_from((id.wrapping_add(1)) & 0xFF).unwrap_or(0)),
            boundary_id: BoundaryId(id),
            receipt_key: B256::ZERO,
            exec_id: ExecutionId(B256::ZERO),
            expected_sender: test_addr_w44(0),
            total_bundle_txs: 1,
            sealed_bundle_digest: B256::ZERO,
            bound_tx_hashes: Vec::new(),
            bound_nonces: Vec::new(),
            bound_replacement_tx_hashes: Vec::new(),
            envelopes_authenticated: true,
            dst_asset: hpm_domain::AssetId::erc20(Chain::Base, token),
            recipient: test_addr_w44(0),
            verified_delivered_amount: cap,
            approved_spend_amount: cap,
            certified_debit_amount: U256::ZERO,
            simulation_outcome_digest: B256::ZERO,
            approval_version: 1,
            approval_expires_at_unix_secs: 2_000_000_000,
            claimed_at_unix_secs: 1_999_000_000,
            dst_block_hash: B256::ZERO,
            dst_block_number: 1,
        }
    }

    fn test_approve_cd_w44(amt: u128) -> bytes::Bytes {
        let mut cd = [0u8; 68];
        cd[0..4].copy_from_slice(&ERC20_APPROVE_SELECTOR);
        cd[36..68].copy_from_slice(&U256::from(amt).to_be_bytes::<32>());
        bytes::Bytes::copy_from_slice(&cd)
    }

    fn test_bundle_w44(
        txs: Vec<hpm_execution_ir::SealedTxEnvelope>,
        payload: LoweredPayload,
    ) -> LoweredBundle {
        LoweredBundle {
            bundle_id: 1,
            program_id: hpm_domain::ProgramId(B256::ZERO),
            wave: 1,
            chain: Chain::Base,
            target: hpm_domain::ExecutionTarget::Multicall3,
            sender: test_addr_w44(0),
            executor: test_addr_w44(1),
            target_address: test_addr_w44(1),
            native_value: U256::ZERO,
            nonce: 1,
            max_fee_per_gas: 1_000_000,
            max_priority_fee_per_gas: 1_000,
            gas_limit: 500_000,
            block_ref: BlockRef {
                chain: Chain::Base,
                number: 1,
                hash: B256::repeat_byte(1),
                parent_hash: B256::ZERO,
                state_root: B256::ZERO,
                timestamp: 1_999_000_000,
            },
            verified_codehashes: BTreeMap::new(),
            verified_impl_codehashes: BTreeMap::new(),
            mandate_hash: B256::ZERO,
            expires_at_unix_secs: 2_000_000_000,
            transactions: txs,
            required_boundaries: vec![BoundaryId(1)],
            sealed_code_pins: Vec::new(),
            postcondition_commitment: None,
            payload,
        }
    }

    #[test]
    fn fused_erc20_ledger_single_tier_parity() {
        use hpm_execution_ir::SealedTxEnvelope;

        let tok0 = test_addr_w44(10);
        let single_claims = vec![
            test_erc20_claim_w44(7, tok0, U256::from(300u64)),
            test_erc20_claim_w44(11, tok0, U256::from(200u64)),
        ];
        let single_txs = vec![SealedTxEnvelope {
            to: tok0,
            value: U256::ZERO,
            nonce: 0,
            data: test_approve_cd_w44(500),
        }];
        let ok_single = test_bundle_w44(
            single_txs.clone(),
            LoweredPayload::Multicall3 {
                calls: vec![
                    Multicall3Call {
                        target: tok0,
                        allow_failure: false,
                        value: U256::ZERO,
                        call_data: test_approve_cd_w44(250),
                    },
                    Multicall3Call {
                        target: tok0,
                        allow_failure: false,
                        value: U256::ZERO,
                        call_data: test_approve_cd_w44(250),
                    },
                ],
            },
        );
        verify_bundle_debits_within_approved_spend(&ok_single, &single_claims)
            .expect("exact cap on both tx list and payload must pass after reset");

        let bad_single = test_bundle_w44(
            single_txs,
            LoweredPayload::Multicall3 {
                calls: vec![Multicall3Call {
                    target: tok0,
                    allow_failure: false,
                    value: U256::ZERO,
                    call_data: test_approve_cd_w44(501),
                }],
            },
        );
        let err = verify_bundle_debits_within_approved_spend(&bad_single, &single_claims)
            .expect_err("cap + 1 must fail");
        assert!(
            matches!(
                err,
                ExecError::InvalidBoundaryReservation {
                    boundary_id: BoundaryId(7),
                    ..
                }
            ),
            "expected first claim boundary_id=7, got {err:?}"
        );

        let overflow_claims = vec![
            test_erc20_claim_w44(7, tok0, U256::MAX),
            test_erc20_claim_w44(99, tok0, U256::from(1u64)),
        ];
        let ov_err = verify_bundle_debits_within_approved_spend(&ok_single, &overflow_claims)
            .expect_err("U256 sum overflow must fail");
        assert!(matches!(
            ov_err,
            ExecError::InvalidBoundaryReservation {
                boundary_id: BoundaryId(99),
                ..
            }
        ));
    }

    #[test]
    fn fused_erc20_ledger_multi_tier_and_default_boundary_parity() {
        for (distinct, total_claims) in [(4usize, 6usize), (16, 24), (40, 48)] {
            let claims: Vec<ActiveSubmissionClaimRecord> = (0..total_claims)
                .rev()
                .map(|i| {
                    let tok_idx = u64::try_from(i % distinct).unwrap_or(0);
                    let bid = u32::try_from(i.saturating_add(100)).unwrap_or(0);
                    test_erc20_claim_w44(
                        bid,
                        test_addr_w44(500u64.saturating_add(tok_idx)),
                        U256::from(100u64),
                    )
                })
                .collect();
            let calls: Vec<Multicall3Call> = (0..distinct)
                .map(|i| {
                    let tok_idx = u64::try_from(i).unwrap_or(0);
                    Multicall3Call {
                        target: test_addr_w44(500u64.saturating_add(tok_idx)),
                        allow_failure: false,
                        value: U256::ZERO,
                        call_data: test_approve_cd_w44(100),
                    }
                })
                .collect();
            let ok_bundle = test_bundle_w44(Vec::new(), LoweredPayload::Multicall3 { calls });
            verify_bundle_debits_within_approved_spend(&ok_bundle, &claims)
                .expect("within-cap multi-token bundle must pass");

            let bad_bundle = test_bundle_w44(
                Vec::new(),
                LoweredPayload::Multicall3 {
                    calls: vec![Multicall3Call {
                        target: test_addr_w44(500),
                        allow_failure: false,
                        value: U256::ZERO,
                        call_data: test_approve_cd_w44(10_000),
                    }],
                },
            );
            assert!(
                verify_bundle_debits_within_approved_spend(&bad_bundle, &claims).is_err(),
                "exceeding cap in tier ({distinct}, {total_claims}) must fail"
            );

            let mut min_tok_expected = None;
            for c in &claims {
                if let AssetKind::Erc20(tok) = c.dst_asset.kind {
                    let replace = match min_tok_expected {
                        None => true,
                        Some((best_tok, _)) => tok < best_tok,
                    };
                    if replace {
                        min_tok_expected = Some((tok, c.boundary_id));
                    }
                }
            }
            let expected_default_bid = min_tok_expected.map_or(BoundaryId(0), |(_, bid)| bid);
            let mut forbidden_cmd = [0u8; 32];
            forbidden_cmd[4] = 0x04;
            let weiroll_bad = test_bundle_w44(
                Vec::new(),
                LoweredPayload::Weiroll {
                    commands: vec![B256::from(forbidden_cmd)],
                    state: Vec::new(),
                },
            );
            let w_err = verify_bundle_debits_within_approved_spend(&weiroll_bad, &claims)
                .expect_err("forbidden Weiroll flag must fail");
            assert!(
                matches!(
                    w_err,
                    ExecError::InvalidBoundaryReservation { boundary_id, .. }
                        if boundary_id == expected_default_bid
                ),
                "tier ({distinct}, {total_claims}) default_boundary mismatch: expected {expected_default_bid:?}, got {w_err:?}"
            );
        }
    }

    #[test]
    fn boundary_index_and_duplicate_executable_id_cover_all_tiers() {
        // BoundaryIndex: aligned fast path, Inline (<= 8), Stack64 (9..=32), Packed (> 32).
        for n in [4u32, 24, 48] {
            let reqs: Vec<BoundaryId> = (0..n).map(BoundaryId).collect();
            let refs_rev: Vec<PersistedBoundaryClaimRef> = (0..n)
                .rev()
                .map(|i| PersistedBoundaryClaimRef {
                    boundary_id: BoundaryId(i),
                    saga_id: B256::repeat_byte(u8::try_from(i & 0xFF).unwrap_or(0)),
                    claim_id: B256::repeat_byte(
                        u8::try_from(i.saturating_add(1) & 0xFF).unwrap_or(0),
                    ),
                    approval_expires_at_unix_secs: 2_000_000_000,
                    approved_spend_amount: U256::from(1_000u64),
                })
                .collect();
            let (ordered, queries) = build_persisted_claim_queries(&reqs, &refs_rev, 1_999_000_000)
                .expect("reordered claims must resolve");
            assert_eq!(ordered.len(), usize::try_from(n).unwrap_or(0));
            assert_eq!(queries.len(), usize::try_from(n).unwrap_or(0));
            for (idx, (r, q)) in ordered.iter().zip(queries.iter()).enumerate() {
                let expected = BoundaryId(u32::try_from(idx).unwrap_or(0));
                assert_eq!(r.boundary_id, expected);
                assert_eq!(q.expected_boundary, expected);
            }
            let missing_reqs: Vec<BoundaryId> = (1..=n).map(BoundaryId).collect();
            assert!(matches!(
                build_persisted_claim_queries(&missing_reqs, &refs_rev, 1_999_000_000),
                Err(ExecError::MissingBoundaryReservation { boundary_id }) if boundary_id == BoundaryId(n)
            ));
        }

        // has_duplicate_executable_id: <= 16 (pairwise), 17..=64 (Stack128), > 64 (Packed).
        for n in [8usize, 48, 96] {
            let mut exes: Vec<ApprovedExecutable> = (0..n)
                .map(|i| {
                    let mut b = [0u8; 32];
                    let v = u64::try_from(i)
                        .unwrap_or(0)
                        .wrapping_mul(0x9e37_79b9_7f4a_7c15);
                    b[0..8].copy_from_slice(&v.to_le_bytes());
                    ApprovedExecutable {
                        id: ExecutableId(B256::from(b)),
                        gas_ceiling: 200_000,
                    }
                })
                .collect();
            assert!(!has_duplicate_executable_id(&exes));
            if let (Some(first), Some(last)) = (exes.first().copied(), exes.last_mut()) {
                last.id = first.id;
            }
            assert!(has_duplicate_executable_id(&exes));
        }
    }
}
