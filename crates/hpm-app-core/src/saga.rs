//! Cross-chain Bridge Saga state machine (`NAT-006`, `SPEC-07`, `SPEC-17 §2.4`).
//!
//! Enforces:
//! - Deterministic forward lifecycle:
//!   `Wave0Pending -> SourceConfirmed -> DestObservedUnfinalized -> SettledReserved -> Wave1ResimRequired -> Wave1Approved -> Completed`
//! - Explicit reorg rollback: `DestObservedUnfinalized -> SourceConfirmed`
//! - Fail-closed Wave-1 guard refusing `Wave1Approved` unless a fresh local `evm2` re-simulation
//!   bound to the exact `actual_delivered_amount` and finalized `dst_block_hash` exists and is
//!   unexpired!

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Self-parking cutoff in seconds (`7h30m` = `27,000 s`) for iOS `ActivityKit` Live Activities.
///
/// Ensures handoff to Widgets + local milestone notifications happens cleanly **before** Apple's
/// 8-hour OS kill limit (and before Android ongoing-chip fatigue).
pub const ACTIVITY_KIT_SELF_PARK_SECS: u64 = 27_000;

/// Multi-day widget horizon threshold in seconds (`24 h` = `86,400 s`).
pub const MULTI_DAY_HORIZON_SECS: u64 = 86_400;

/// Canonical OP Stack L2 -> L1 withdrawal challenge window (`7 days` = `604,800 s`).
pub const OP_STACK_CHALLENGE_WINDOW_SECS: u64 = 604_800;

/// Live Activity parking classification for long-running bridges and withdrawals (`SPEC-17 §2.4`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 3-band Live Activity horizon contract respecting 8h ActivityKit limit"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "horizon", rename_all = "snake_case")]
pub enum LiveActivityHorizon {
    /// Fits cleanly inside the active `7h30m` Dynamic Island / ongoing live-update window.
    ActiveIsland,
    /// Exceeds `7h30m` (up to `24h`) or has already elapsed `>= 7h30m`; self-park cleanly before
    /// the OS 8-hour cutoff into a Widget + scheduled offline milestone notification.
    ParkBeforeCutoff {
        /// Deterministic Unix ms timestamp at which the Live Activity should self-park.
        park_at_unix_ms: u64,
        /// Calm plain-English explanation surfaced when parking the Live Activity.
        park_reason: String,
    },
    /// Multi-day settlement (`> 24h`, e.g., OP Stack 7-day canonical withdrawal); skip Live
    /// Activity completely and render a Widget day-ring + local milestone notification.
    MultiDayWidget {
        /// Projected milestone timestamp (Unix ms) for the next required operator action.
        milestone_unix_ms: u64,
    },
}

/// Classifies a bridge saga or withdrawal into [`LiveActivityHorizon`] using pure integer math.
///
/// - Remaining ETA `> 86,400 s` (`24 h`) -> [`LiveActivityHorizon::MultiDayWidget`]
/// - Elapsed runtime `>= 27,000 s` (`7h30m`) -> immediate [`LiveActivityHorizon::ParkBeforeCutoff`]
/// - Elapsed + remaining ETA `> 27,000 s` (`7h30m`) -> [`LiveActivityHorizon::ParkBeforeCutoff`]
///   scheduled at `started_at_unix_ms + 27_000_000 ms`
/// - Otherwise -> [`LiveActivityHorizon::ActiveIsland`]
#[must_use]
pub fn classify_live_activity_horizon(
    started_at_unix_ms: u64,
    now_unix_ms: u64,
    remaining_eta_secs: u64,
) -> LiveActivityHorizon {
    if remaining_eta_secs > MULTI_DAY_HORIZON_SECS {
        let milestone_unix_ms =
            now_unix_ms.saturating_add(remaining_eta_secs.saturating_mul(1_000));
        return LiveActivityHorizon::MultiDayWidget { milestone_unix_ms };
    }
    let elapsed_secs = now_unix_ms.saturating_sub(started_at_unix_ms) / 1_000;
    if elapsed_secs >= ACTIVITY_KIT_SELF_PARK_SECS {
        return LiveActivityHorizon::ParkBeforeCutoff {
            park_at_unix_ms: now_unix_ms,
            park_reason: String::from(
                "Parked at 7h30m before the 8-hour Live Activity limit; tracking continues in your widget and offline reminder.",
            ),
        };
    }
    let total_projected_secs = elapsed_secs.saturating_add(remaining_eta_secs);
    if total_projected_secs > ACTIVITY_KIT_SELF_PARK_SECS {
        let park_at_unix_ms =
            started_at_unix_ms.saturating_add(ACTIVITY_KIT_SELF_PARK_SECS.saturating_mul(1_000));
        return LiveActivityHorizon::ParkBeforeCutoff {
            park_at_unix_ms,
            park_reason: String::from(
                "Scheduled to park at 7h30m before the 8-hour Live Activity limit; funds remain safely tracked in your widget.",
            ),
        };
    }
    LiveActivityHorizon::ActiveIsland
}

/// OP Stack canonical L2 -> L1 **3-signature** withdrawal lifecycle (`SPEC-17 §2.4`).
///
/// Models all three distinct operator signatures (`Initiate` on L2, `Prove` on L1, `Finalize` on
/// L1 after the 7-day challenge window) plus fault-dispute recovery via `ProofInvalidated -> Prove`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 4-state OP Stack 3-signature withdrawal phase machine"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpStackWithdrawalPhase {
    /// Signature 1 (L2): initiate withdrawal on `L2ToL1MessagePasser`.
    Initiate,
    /// Signature 2 (L1): submit Merkle proof against proposed output root on `OptimismPortal2`.
    Prove,
    /// Signature 3 (L1): finalize withdrawal after the 7-day challenge window passes.
    Finalize,
    /// Fault-dispute game invalidated the proven root; operator must re-submit `Prove` (Sig 2).
    ProofInvalidated,
}

/// Invalid transition error emitted by [`OpStackWithdrawalPhase::transition_to`].
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("invalid OP Stack withdrawal transition from {from:?} to {to:?}")]
pub struct OpStackTransitionError {
    /// Current OP Stack withdrawal phase.
    pub from: OpStackWithdrawalPhase,
    /// Rejected next phase.
    pub to: OpStackWithdrawalPhase,
}

impl OpStackWithdrawalPhase {
    /// Validates and returns the next canonical OP Stack withdrawal phase.
    ///
    /// Legal edges:
    /// - `Initiate -> Prove`
    /// - `Prove -> Finalize`
    /// - `Prove -> ProofInvalidated`
    /// - `ProofInvalidated -> Prove` (re-prove after invalidated root)
    ///
    /// # Errors
    ///
    /// Returns [`OpStackTransitionError`] for any skipped or backwards illegal jump.
    pub const fn transition_to(self, next: Self) -> Result<Self, OpStackTransitionError> {
        match (self, next) {
            (Self::Initiate | Self::ProofInvalidated, Self::Prove)
            | (Self::Prove, Self::Finalize | Self::ProofInvalidated) => Ok(next),
            _ => Err(OpStackTransitionError {
                from: self,
                to: next,
            }),
        }
    }

    /// 1-based signature step index (`1` = Initiate, `2` = Prove / Re-Prove, `3` = Finalize).
    #[must_use]
    pub const fn signature_step(self) -> u8 {
        match self {
            Self::Initiate => 1,
            Self::Prove | Self::ProofInvalidated => 2,
            Self::Finalize => 3,
        }
    }

    /// Plain-English phase label for cards, widgets, and Dynamic Island / `ProgressStyle`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Initiate => "Step 1 of 3: Start withdrawal (L2)",
            Self::Prove => "Step 2 of 3: Prove withdrawal (L1)",
            Self::Finalize => "Step 3 of 3: Claim funds (L1)",
            Self::ProofInvalidated => "Proof invalidated \u{2014} re-prove on L1",
        }
    }

    /// Canonical OP Stack dispute challenge window duration (`7 days` = `604,800 s`).
    #[must_use]
    pub const fn challenge_window_secs() -> u64 {
        OP_STACK_CHALLENGE_WINDOW_SECS
    }
}

/// Sums active USDC smallest-unit amounts split into `(in_transit_raw, awaiting_wave1_raw)` so
/// Net Realizable never visually drops mid-bridge (`SPEC-17 §2.4`).
#[must_use]
pub fn summarize_usdc_saga_balances(sagas: &[BridgeSagaRecord]) -> (u128, u128) {
    let mut in_transit: u128 = 0;
    let mut awaiting_wave1: u128 = 0;
    for saga in sagas {
        if saga.asset_decimals != 6
            || saga.state == BridgeSagaState::Completed
            || !saga.asset_symbol.eq_ignore_ascii_case("USDC")
        {
            continue;
        }
        let amt = saga
            .actual_delivered_amount_raw
            .unwrap_or(saga.expected_amount_raw);
        match saga.state {
            BridgeSagaState::Wave0Pending
            | BridgeSagaState::SourceConfirmed
            | BridgeSagaState::DestObservedUnfinalized => {
                in_transit = in_transit.saturating_add(amt);
            }
            BridgeSagaState::SettledReserved
            | BridgeSagaState::Wave1ResimRequired
            | BridgeSagaState::Wave1Approved
            | BridgeSagaState::RecoverableCustodyHold => {
                awaiting_wave1 = awaiting_wave1.saturating_add(amt);
            }
            BridgeSagaState::Completed => {}
        }
    }
    (in_transit, awaiting_wave1)
}

/// Appends decimal ASCII digits of `value` directly into `out` without `core::fmt` overhead.
#[inline]
fn push_u64_decimal(out: &mut String, mut value: u64) {
    if value < 100 {
        if value >= 10 {
            let tens = u8::try_from(value / 10).unwrap_or(0);
            out.push(char::from(b'0'.saturating_add(tens)));
        }
        let ones = u8::try_from(value % 10).unwrap_or(0);
        out.push(char::from(b'0'.saturating_add(ones)));
        return;
    }
    let mut buf = [0_u8; 20];
    let mut idx = buf.len();
    loop {
        let digit = u8::try_from(value % 10).unwrap_or(0);
        value /= 10;
        idx = idx.saturating_sub(1);
        if let Some(slot) = buf.get_mut(idx) {
            *slot = b'0'.saturating_add(digit);
        }
        if value == 0 {
            break;
        }
    }
    if let Some(digits) = buf.get(idx..)
        && let Ok(text) = core::str::from_utf8(digits)
    {
        out.push_str(text);
    }
}

/// Fast ASCII case-insensitive equality that checks exact byte equality (`memcmp`) first before
/// falling back to byte-wise `eq_ignore_ascii_case`.
#[inline]
fn eq_hex_ascii_ci(a: &str, b: &str) -> bool {
    a == b || a.eq_ignore_ascii_case(b)
}

/// Replaces `dst`'s contents with `src` while reusing its existing heap capacity.
#[inline]
fn assign_str_reusing_capacity(dst: &mut String, src: &str) {
    dst.clear();
    dst.push_str(src);
}

/// Replaces an optional `String` in place when already `Some`, avoiding a fresh heap allocation.
#[inline]
fn assign_opt_str_reusing_capacity(dst: &mut Option<String>, src: &str) {
    match dst {
        Some(existing) => {
            if existing.as_str() != src {
                existing.clear();
                existing.push_str(src);
            }
        }
        None => *dst = Some(String::from(src)),
    }
}

/// Pre-formatted static eligibility block reasons for all non-`Wave1ResimRequired` states,
/// avoiding `format!` allocation overhead on closed-enum eligibility projections.
const fn non_resim_block_reason(state: BridgeSagaState) -> &'static str {
    match state {
        BridgeSagaState::Wave0Pending => {
            "Saga is in `Wave 0 Pending` — Wave 1 approval is available only after destination settlement and fresh re-simulation."
        }
        BridgeSagaState::SourceConfirmed => {
            "Saga is in `Bridge Transit` — Wave 1 approval is available only after destination settlement and fresh re-simulation."
        }
        BridgeSagaState::DestObservedUnfinalized => {
            "Saga is in `Awaiting Finality` — Wave 1 approval is available only after destination settlement and fresh re-simulation."
        }
        BridgeSagaState::SettledReserved => {
            "Saga is in `Credit Reserved` — Wave 1 approval is available only after destination settlement and fresh re-simulation."
        }
        BridgeSagaState::Wave1ResimRequired => {
            "Saga is in `Approve Wave 1` — Wave 1 approval is available only after destination settlement and fresh re-simulation."
        }
        BridgeSagaState::Wave1Approved => {
            "Saga is in `Wave 1 Executing` — Wave 1 approval is available only after destination settlement and fresh re-simulation."
        }
        BridgeSagaState::Completed => {
            "Saga is in `Completed` — Wave 1 approval is available only after destination settlement and fresh re-simulation."
        }
        BridgeSagaState::RecoverableCustodyHold => {
            "Saga is in `Custody Hold` — Wave 1 approval is available only after destination settlement and fresh re-simulation."
        }
    }
}

/// Closed cross-chain Bridge Saga lifecycle state (`NAT-006`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed cross-chain bridge saga state machine per SPEC-17 NAT-006"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeSagaState {
    /// Wave 0 transaction submitted on source chain; awaiting source confirmation.
    Wave0Pending,
    /// Source chain bridge deposit confirmed; awaiting destination fill via `erpc`.
    SourceConfirmed,
    /// Destination fill observed at `(dst_block_number, dst_block_hash)` pending finality depth.
    DestObservedUnfinalized,
    /// Destination fill finalized and credit reserved with exact `actual_delivered_amount`.
    SettledReserved,
    /// Paused awaiting operator review & explicit approval of a fresh Wave-1 re-simulation.
    Wave1ResimRequired,
    /// Operator explicitly approved the fresh Wave-1 plan bound to `actual_delivered_amount`.
    Wave1Approved,
    /// Wave 1 executed and finalized on the destination chain.
    Completed,
    /// Safe custody hold when Wave 1 was declined or expired (delivered funds remain with holder).
    RecoverableCustodyHold,
}

impl BridgeSagaState {
    /// `0..=4` phase index for Dynamic Island / Android `ProgressStyle` / `PearlChain` rendering.
    #[must_use]
    pub const fn phase_index(self) -> u8 {
        match self {
            Self::Wave0Pending => 0,
            Self::SourceConfirmed => 1,
            Self::DestObservedUnfinalized => 2,
            Self::SettledReserved | Self::Wave1ResimRequired | Self::Wave1Approved => 3,
            Self::Completed | Self::RecoverableCustodyHold => 4,
        }
    }

    /// Returns `true` for non-terminal states requiring active tracking.
    #[must_use]
    pub const fn is_active(self) -> bool {
        !matches!(self, Self::Completed | Self::RecoverableCustodyHold)
    }

    /// Short human-readable phase label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Wave0Pending => "Wave 0 Pending",
            Self::SourceConfirmed => "Bridge Transit",
            Self::DestObservedUnfinalized => "Awaiting Finality",
            Self::SettledReserved => "Credit Reserved",
            Self::Wave1ResimRequired => "Approve Wave 1",
            Self::Wave1Approved => "Wave 1 Executing",
            Self::Completed => "Completed",
            Self::RecoverableCustodyHold => "Custody Hold",
        }
    }
}

/// Fresh destination-chain `evm2` re-simulation receipt bound to `actual_delivered_amount`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wave1ResimReceipt {
    /// Destination block number where Wave 1 was freshly simulated.
    pub dst_block_number: u64,
    /// Destination block hash matching finalized `SettledReserved` pin.
    pub dst_block_hash: String,
    /// Exact input amount simulated (decimal smallest units); MUST equal `actual_delivered_amount`.
    #[serde(with = "crate::serde_int128::u128_flex")]
    pub simulated_input_amount_raw: u128,
    /// Canonical `0x...` `ExecutionId` for the resized Wave-1 bundle.
    pub execution_id: String,
    /// Canonical `0x...` `approval_digest` for operator confirmation.
    pub approval_digest: String,
    /// Observed market drift in signed integer basis points relative to Wave-0 plan quote.
    pub market_drift_bps: i64,
    /// Fresh simulation certificate expiration timestamp (Unix ms).
    pub expires_at_unix_ms: u64,
}

/// Explicit operator approval payload transitioning `Wave1ResimRequired -> Wave1Approved`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wave1Approval {
    /// Approval digest confirmed by the operator (MUST match [`Wave1ResimReceipt::approval_digest`]).
    pub approval_digest: String,
    /// Explicit timestamp of approval (Unix ms).
    pub now_unix_ms: u64,
}

/// Durable view-model record for a single cross-chain Bridge Saga (`NAT-006`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeSagaRecord {
    /// Unique saga identifier (e.g., `"saga_9f3a8c"`).
    pub saga_id: String,
    /// Short 6-hex display tail.
    pub saga_id_short: String,
    /// Bridge protocol name (e.g., `"Across v3"`, `"CCTP v2"`, `"SuperchainERC20"`).
    pub bridge_protocol: String,
    /// Source chain ID.
    pub src_chain_id: u64,
    /// Source chain short label (e.g., `"ETH"`).
    pub src_chain_label: String,
    /// Destination chain ID.
    pub dst_chain_id: u64,
    /// Destination chain short label (e.g., `"Base"`).
    pub dst_chain_label: String,
    /// Bridged asset ticker (e.g., `"USDC"`).
    pub asset_symbol: String,
    /// Asset decimal precision.
    pub asset_decimals: u8,
    /// Expected bridged amount in raw smallest units.
    #[serde(with = "crate::serde_int128::u128_flex")]
    pub expected_amount_raw: u128,
    /// Exact delivered destination amount once observed/reserved in raw smallest units.
    #[serde(default, with = "crate::serde_int128::opt_u128_flex")]
    pub actual_delivered_amount_raw: Option<u128>,
    /// Current saga lifecycle state.
    pub state: BridgeSagaState,
    /// Source transaction hash (`0x...`).
    pub src_tx_hash: String,
    /// Source confirmation block height once `SourceConfirmed`.
    pub src_confirmed_block: Option<u64>,
    /// Observed destination fill block height.
    pub dst_block_number: Option<u64>,
    /// Observed destination fill block hash (`0x...`).
    pub dst_block_hash: Option<String>,
    /// Current canonical destination confirmations observed.
    pub current_confirmations: u32,
    /// Required adapter finality confirmation depth (e.g., `6` Base blocks).
    pub target_confirmations: u32,
    /// Count of destination reorg rollbacks survived (`DestObservedUnfinalized -> SourceConfirmed`).
    pub reorg_rollback_count: u32,
    /// Fresh Wave-1 re-simulation receipt (mandatory before `Wave1Approved`).
    pub wave1_resim: Option<Wave1ResimReceipt>,
    /// Approved Wave-1 execution digest once operator approves.
    pub wave1_approved_digest: Option<String>,
    /// Final Wave-1 destination tx hash once `Completed`.
    pub wave1_tx_hash: Option<String>,
    /// Conservative p50 ETA in seconds (0 once settled/ready).
    pub eta_p50_secs: u64,
    /// Conservative p95 ETA in seconds (0 once settled/ready).
    pub eta_p95_secs: u64,
    /// Immutable saga creation/start timestamp (Unix ms) used for 7h30m Live Activity parking (`P2-11`).
    #[serde(default)]
    pub started_at_unix_ms: u64,
    /// Last state mutation timestamp (Unix ms).
    pub updated_at_unix_ms: u64,
    /// Calm human-readable status message (zero alarming false positives on reorg).
    pub status_note: String,
    /// Optional OP Stack 3-signature L2 -> L1 canonical withdrawal phase (`None` for fast bridges).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_stack_phase: Option<OpStackWithdrawalPhase>,
    /// Timestamp (Unix ms) when OP Stack `Prove` (Sig 2) was confirmed on L1 (anchors 7-day challenge window).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_stack_proven_at_unix_ms: Option<u64>,
    /// Verified L2 transaction hash for OP Stack Signature 1 (`Initiate`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_stack_initiate_tx_hash: Option<String>,
    /// Verified L1 transaction hash for OP Stack Signature 2 (`Prove`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_stack_prove_tx_hash: Option<String>,
    /// Verified L1 transaction hash for OP Stack Signature 3 (`Finalize`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_stack_finalize_tx_hash: Option<String>,
}

/// Core-computed Wave-1 approval eligibility projection consumed identically by every shell (`P1-14`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wave1ApprovalEligibility {
    /// `true` iff a fresh, unexpired, amount- and block-hash-matched Wave-1 receipt exists.
    pub eligible: bool,
    /// Whether the operator can currently request a fresh destination re-simulation.
    pub can_request_resim: bool,
    /// Bound Wave-1 `ExecutionId`, if a valid receipt is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_execution_id: Option<String>,
    /// Bound Wave-1 `approval_digest`, if a valid receipt is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_approval_digest: Option<String>,
    /// Receipt expiration timestamp (Unix ms), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
    /// Exact delivered amount in raw smallest units, if observed/reserved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_delivered_amount_raw: Option<u128>,
    /// Explicit recovery / lock reason when `eligible == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_reason: Option<String>,
}

/// Typed state-machine errors emitted when a saga transition violates `NAT-006`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Bridge Saga state machine error contract"
)]
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SagaError {
    /// Transition is illegal from the saga's current state.
    #[error("invalid bridge saga transition from {from:?} to {to:?}")]
    InvalidTransition {
        /// Current saga state.
        from: BridgeSagaState,
        /// Attempted target state.
        to: BridgeSagaState,
    },
    /// Delivered destination amount was zero or missing.
    #[error("actual_delivered_amount must be strictly positive")]
    ZeroDeliveredAmount,
    /// Confirmation depth has not yet reached `target_confirmations`.
    #[error("insufficient destination confirmations: {current}/{required}")]
    InsufficientConfirmations {
        /// Observed confirmations.
        current: u32,
        /// Required finality depth.
        required: u32,
    },
    /// Attempted to approve Wave 1 without a fresh local `evm2` re-simulation receipt.
    #[error("Wave 1 approval refused: fresh re-simulation on actual_delivered_amount is required")]
    Wave1ResimulationRequired,
    /// Wave-1 re-simulation input amount does not equal `actual_delivered_amount`.
    #[error(
        "Wave 1 re-sim input mismatch: simulated {simulated_raw}, actual delivered {delivered_raw}"
    )]
    DeliveredAmountMismatch {
        /// Simulated input amount in raw smallest units.
        simulated_raw: u128,
        /// Reserved destination delivered amount in raw smallest units.
        delivered_raw: u128,
    },
    /// Destination block hash changed or mismatched the settled pin.
    #[error("destination block hash mismatch: expected {expected}, got {actual}")]
    BlockHashMismatch {
        /// Expected block hash.
        expected: String,
        /// Supplied block hash.
        actual: String,
    },
    /// Operator approval digest does not match the fresh Wave-1 re-simulation receipt.
    #[error("Wave 1 approval digest mismatch (E8100)")]
    ApprovalDigestMismatch,
    /// Wave-1 re-simulation certificate already expired (`now_unix_ms >= expires_at_unix_ms`).
    #[error("Wave 1 re-simulation certificate expired (E8101) — re-simulate before approving")]
    ApprovalExpired,
    /// OP Stack phase transition failed verification (illegal transition, missing tx evidence, or
    /// 7-day challenge window still open).
    #[error("OP Stack withdrawal transition refused: {reason}")]
    OpStackVerificationFailed {
        /// Plain-English explanation of why the phase advance was refused.
        reason: String,
    },
}

impl BridgeSagaRecord {
    /// Transitions `Wave0Pending -> SourceConfirmed`.
    ///
    /// # Errors
    ///
    /// Returns [`SagaError::InvalidTransition`] if the saga is not in [`BridgeSagaState::Wave0Pending`].
    pub fn confirm_source(
        &mut self,
        src_confirmed_block: u64,
        now_unix_ms: u64,
    ) -> Result<(), SagaError> {
        if self.state != BridgeSagaState::Wave0Pending {
            return Err(SagaError::InvalidTransition {
                from: self.state,
                to: BridgeSagaState::SourceConfirmed,
            });
        }
        self.state = BridgeSagaState::SourceConfirmed;
        self.src_confirmed_block = Some(src_confirmed_block);
        self.updated_at_unix_ms = now_unix_ms;
        self.status_note.clear();
        self.status_note.reserve(
            "Source deposit confirmed at  # — awaiting destination fill via eRPC."
                .len()
                .saturating_add(self.src_chain_label.len())
                .saturating_add(20),
        );
        self.status_note.push_str("Source deposit confirmed at ");
        self.status_note.push_str(&self.src_chain_label);
        self.status_note.push_str(" #");
        push_u64_decimal(&mut self.status_note, src_confirmed_block);
        self.status_note
            .push_str(" — awaiting destination fill via eRPC.");
        Ok(())
    }

    /// Transitions `SourceConfirmed -> DestObservedUnfinalized` (or updates confirmation depth while
    /// still `DestObservedUnfinalized` on the same canonical block hash).
    ///
    /// # Errors
    ///
    /// Returns [`SagaError`] on invalid state, zero amount, or conflicting block hash (call
    /// [`Self::rollback_dest_reorg`] first when a destination reorg occurs).
    pub fn observe_dest_unfinalized(
        &mut self,
        dst_block_number: u64,
        dst_block_hash: &str,
        actual_delivered_amount_raw: u128,
        confirmations: u32,
        now_unix_ms: u64,
    ) -> Result<(), SagaError> {
        if actual_delivered_amount_raw == 0 {
            return Err(SagaError::ZeroDeliveredAmount);
        }
        match self.state {
            BridgeSagaState::SourceConfirmed => {
                self.state = BridgeSagaState::DestObservedUnfinalized;
                self.dst_block_number = Some(dst_block_number);
                assign_opt_str_reusing_capacity(&mut self.dst_block_hash, dst_block_hash);
                self.actual_delivered_amount_raw = Some(actual_delivered_amount_raw);
                self.current_confirmations = confirmations;
                self.updated_at_unix_ms = now_unix_ms;
                self.status_note.clear();
                self.status_note.reserve(
                    "Destination fill observed at  # (/ confirmations)."
                        .len()
                        .saturating_add(self.dst_chain_label.len())
                        .saturating_add(40),
                );
                self.status_note.push_str("Destination fill observed at ");
                self.status_note.push_str(&self.dst_chain_label);
                self.status_note.push_str(" #");
                push_u64_decimal(&mut self.status_note, dst_block_number);
                self.status_note.push_str(" (");
                push_u64_decimal(&mut self.status_note, u64::from(confirmations));
                self.status_note.push('/');
                push_u64_decimal(&mut self.status_note, u64::from(self.target_confirmations));
                self.status_note.push_str(" confirmations).");
                Ok(())
            }
            BridgeSagaState::DestObservedUnfinalized => {
                if let Some(existing_hash) = self.dst_block_hash.as_deref()
                    && !eq_hex_ascii_ci(existing_hash, dst_block_hash)
                {
                    return Err(SagaError::BlockHashMismatch {
                        expected: String::from(existing_hash),
                        actual: String::from(dst_block_hash),
                    });
                }
                self.current_confirmations = confirmations;
                self.updated_at_unix_ms = now_unix_ms;
                self.status_note.clear();
                self.status_note.push_str("Confirming ");
                self.status_note.push_str(&self.dst_chain_label);
                self.status_note.push_str(" finality (");
                push_u64_decimal(&mut self.status_note, u64::from(confirmations));
                self.status_note.push('/');
                push_u64_decimal(&mut self.status_note, u64::from(self.target_confirmations));
                self.status_note.push_str(").");
                Ok(())
            }
            other => Err(SagaError::InvalidTransition {
                from: other,
                to: BridgeSagaState::DestObservedUnfinalized,
            }),
        }
    }

    /// Explicit destination chain reorg rollback: `DestObservedUnfinalized -> SourceConfirmed`.
    ///
    /// Clears unfinalized destination block/amount and invalidates any stale Wave-1 re-sim state
    /// without double-bridging.
    ///
    /// # Errors
    ///
    /// Returns [`SagaError::InvalidTransition`] if not currently in
    /// [`BridgeSagaState::DestObservedUnfinalized`].
    pub fn rollback_dest_reorg(
        &mut self,
        reorg_reason: &str,
        now_unix_ms: u64,
    ) -> Result<(), SagaError> {
        if self.state != BridgeSagaState::DestObservedUnfinalized {
            return Err(SagaError::InvalidTransition {
                from: self.state,
                to: BridgeSagaState::SourceConfirmed,
            });
        }
        self.state = BridgeSagaState::SourceConfirmed;
        self.dst_block_number = None;
        self.dst_block_hash = None;
        self.actual_delivered_amount_raw = None;
        self.current_confirmations = 0;
        self.wave1_resim = None;
        self.wave1_approved_digest = None;
        self.reorg_rollback_count = self.reorg_rollback_count.saturating_add(1);
        self.updated_at_unix_ms = now_unix_ms;
        if reorg_reason.trim().is_empty() {
            assign_str_reusing_capacity(
                &mut self.status_note,
                "Destination reorg detected — awaiting canonical fill.",
            );
        } else {
            self.status_note.clear();
            self.status_note.reserve(
                "Destination reorg detected () — awaiting canonical fill."
                    .len()
                    .saturating_add(reorg_reason.len()),
            );
            self.status_note.push_str("Destination reorg detected (");
            self.status_note.push_str(reorg_reason);
            self.status_note.push_str(") — awaiting canonical fill.");
        }
        Ok(())
    }

    /// Finalizes `DestObservedUnfinalized -> SettledReserved` once `confirmations >= target_confirmations`.
    ///
    /// # Errors
    ///
    /// Returns [`SagaError`] on invalid state, insufficient confirmations, missing amount, or block-hash mismatch.
    pub fn settle_and_reserve(
        &mut self,
        dst_block_hash: &str,
        actual_delivered_amount_raw: u128,
        confirmations: u32,
        now_unix_ms: u64,
    ) -> Result<(), SagaError> {
        if self.state != BridgeSagaState::DestObservedUnfinalized {
            return Err(SagaError::InvalidTransition {
                from: self.state,
                to: BridgeSagaState::SettledReserved,
            });
        }
        if actual_delivered_amount_raw == 0 {
            return Err(SagaError::ZeroDeliveredAmount);
        }
        if confirmations < self.target_confirmations {
            return Err(SagaError::InsufficientConfirmations {
                current: confirmations,
                required: self.target_confirmations,
            });
        }
        if let Some(observed_hash) = self.dst_block_hash.as_deref()
            && !eq_hex_ascii_ci(observed_hash, dst_block_hash)
        {
            return Err(SagaError::BlockHashMismatch {
                expected: String::from(observed_hash),
                actual: String::from(dst_block_hash),
            });
        }
        self.state = BridgeSagaState::SettledReserved;
        assign_opt_str_reusing_capacity(&mut self.dst_block_hash, dst_block_hash);
        self.actual_delivered_amount_raw = Some(actual_delivered_amount_raw);
        self.current_confirmations = confirmations;
        self.eta_p50_secs = 0;
        self.eta_p95_secs = 0;
        self.wave1_resim = None;
        self.updated_at_unix_ms = now_unix_ms;
        self.status_note.clear();
        self.status_note.reserve(
            "  arrived and reserved — fresh Wave 1 evm2 re-simulation required."
                .len()
                .saturating_add(self.dst_chain_label.len())
                .saturating_add(self.asset_symbol.len()),
        );
        self.status_note.push_str(&self.dst_chain_label);
        self.status_note.push(' ');
        self.status_note.push_str(&self.asset_symbol);
        self.status_note
            .push_str(" arrived and reserved — fresh Wave 1 evm2 re-simulation required.");
        Ok(())
    }

    /// Moves `SettledReserved -> Wave1ResimRequired` (prior to receiving the fresh `evm2` receipt;
    /// `approve_wave1` still refuses until [`Self::record_wave1_resim`] supplies a valid receipt!).
    ///
    /// # Errors
    ///
    /// Returns [`SagaError::InvalidTransition`] if not in [`BridgeSagaState::SettledReserved`].
    pub fn require_wave1_resim(&mut self, now_unix_ms: u64) -> Result<(), SagaError> {
        if self.state != BridgeSagaState::SettledReserved {
            return Err(SagaError::InvalidTransition {
                from: self.state,
                to: BridgeSagaState::Wave1ResimRequired,
            });
        }
        self.state = BridgeSagaState::Wave1ResimRequired;
        self.wave1_resim = None;
        self.wave1_approved_digest = None;
        self.updated_at_unix_ms = now_unix_ms;
        assign_str_reusing_capacity(
            &mut self.status_note,
            "Awaiting fresh Wave 1 evm2 re-simulation sized to actual delivered amount.",
        );
        Ok(())
    }

    /// Binds a fresh local `evm2` Wave-1 re-simulation receipt sized strictly to
    /// `actual_delivered_amount` and enters [`BridgeSagaState::Wave1ResimRequired`].
    ///
    /// Wave 1 **NEVER** auto-approves — the operator must explicitly call [`Self::approve_wave1`].
    ///
    /// # Errors
    ///
    /// Returns [`SagaError`] if not in `SettledReserved` / `Wave1ResimRequired`, if the simulated
    /// input differs from `actual_delivered_amount`, or if `dst_block_hash` mismatches the settled pin.
    pub fn record_wave1_resim(
        &mut self,
        receipt: Wave1ResimReceipt,
        now_unix_ms: u64,
    ) -> Result<(), SagaError> {
        if !matches!(
            self.state,
            BridgeSagaState::SettledReserved | BridgeSagaState::Wave1ResimRequired
        ) {
            return Err(SagaError::InvalidTransition {
                from: self.state,
                to: BridgeSagaState::Wave1ResimRequired,
            });
        }
        let delivered = self
            .actual_delivered_amount_raw
            .filter(|&amt| amt > 0)
            .ok_or(SagaError::ZeroDeliveredAmount)?;
        if receipt.simulated_input_amount_raw != delivered {
            return Err(SagaError::DeliveredAmountMismatch {
                simulated_raw: receipt.simulated_input_amount_raw,
                delivered_raw: delivered,
            });
        }
        if let Some(settled_hash) = self.dst_block_hash.as_deref()
            && !eq_hex_ascii_ci(settled_hash, &receipt.dst_block_hash)
        {
            return Err(SagaError::BlockHashMismatch {
                expected: String::from(settled_hash),
                actual: receipt.dst_block_hash,
            });
        }
        if now_unix_ms >= receipt.expires_at_unix_ms {
            return Err(SagaError::ApprovalExpired);
        }
        self.state = BridgeSagaState::Wave1ResimRequired;
        self.wave1_resim = Some(receipt);
        self.wave1_approved_digest = None;
        self.updated_at_unix_ms = now_unix_ms;
        self.status_note.clear();
        self.status_note.reserve(
            "  arrived — review & approve fresh Wave 1 re-simulation."
                .len()
                .saturating_add(self.dst_chain_label.len())
                .saturating_add(self.asset_symbol.len()),
        );
        self.status_note.push_str(&self.dst_chain_label);
        self.status_note.push(' ');
        self.status_note.push_str(&self.asset_symbol);
        self.status_note
            .push_str(" arrived — review & approve fresh Wave 1 re-simulation.");
        Ok(())
    }

    /// Fail-closed transition `Wave1ResimRequired -> Wave1Approved`.
    ///
    /// Refuses unless a fresh [`Wave1ResimReceipt`] exists matching `actual_delivered_amount`,
    /// the finalized `dst_block_hash`, the operator's `approval_digest`, and an unexpired clock!
    ///
    /// # Errors
    ///
    /// Returns [`SagaError`] on any guard violation.
    pub fn approve_wave1(&mut self, approval: &Wave1Approval) -> Result<(), SagaError> {
        if self.state != BridgeSagaState::Wave1ResimRequired {
            return Err(SagaError::InvalidTransition {
                from: self.state,
                to: BridgeSagaState::Wave1Approved,
            });
        }
        let Some(resim) = self.wave1_resim.as_ref() else {
            return Err(SagaError::Wave1ResimulationRequired);
        };
        let delivered = self
            .actual_delivered_amount_raw
            .filter(|&amt| amt > 0)
            .ok_or(SagaError::ZeroDeliveredAmount)?;
        if resim.simulated_input_amount_raw != delivered {
            return Err(SagaError::DeliveredAmountMismatch {
                simulated_raw: resim.simulated_input_amount_raw,
                delivered_raw: delivered,
            });
        }
        if let Some(settled_hash) = self.dst_block_hash.as_deref()
            && !eq_hex_ascii_ci(settled_hash, &resim.dst_block_hash)
        {
            return Err(SagaError::BlockHashMismatch {
                expected: String::from(settled_hash),
                actual: String::from(resim.dst_block_hash.as_str()),
            });
        }
        if approval.now_unix_ms >= resim.expires_at_unix_ms {
            return Err(SagaError::ApprovalExpired);
        }
        if !eq_hex_ascii_ci(&resim.approval_digest, approval.approval_digest.trim()) {
            return Err(SagaError::ApprovalDigestMismatch);
        }

        self.state = BridgeSagaState::Wave1Approved;
        self.wave1_approved_digest = Some(String::from(resim.approval_digest.as_str()));
        self.updated_at_unix_ms = approval.now_unix_ms;
        assign_str_reusing_capacity(
            &mut self.status_note,
            "Wave 1 explicitly approved on fresh re-simulation — ready for external signing.",
        );
        Ok(())
    }

    /// Finalizes `Wave1Approved -> Completed` after canonical destination settlement.
    ///
    /// # Errors
    ///
    /// Returns [`SagaError::InvalidTransition`] if not in [`BridgeSagaState::Wave1Approved`].
    pub fn complete(&mut self, wave1_tx_hash: &str, now_unix_ms: u64) -> Result<(), SagaError> {
        if self.state != BridgeSagaState::Wave1Approved {
            return Err(SagaError::InvalidTransition {
                from: self.state,
                to: BridgeSagaState::Completed,
            });
        }
        self.state = BridgeSagaState::Completed;
        assign_opt_str_reusing_capacity(&mut self.wave1_tx_hash, wave1_tx_hash);
        self.updated_at_unix_ms = now_unix_ms;
        self.status_note.clear();
        self.status_note.reserve(
            "Bridge saga settled on  — final sealed."
                .len()
                .saturating_add(self.dst_chain_label.len()),
        );
        self.status_note.push_str("Bridge saga settled on ");
        self.status_note.push_str(&self.dst_chain_label);
        self.status_note.push_str(" — final sealed.");
        Ok(())
    }

    /// Moves a finalized saga whose Wave 1 was declined or expired safely into
    /// [`BridgeSagaState::RecoverableCustodyHold`].
    ///
    /// # Errors
    ///
    /// Returns [`SagaError::InvalidTransition`] if not in `SettledReserved` or `Wave1ResimRequired`.
    pub fn enter_custody_hold(&mut self, reason: &str, now_unix_ms: u64) -> Result<(), SagaError> {
        if !matches!(
            self.state,
            BridgeSagaState::SettledReserved | BridgeSagaState::Wave1ResimRequired
        ) {
            return Err(SagaError::InvalidTransition {
                from: self.state,
                to: BridgeSagaState::RecoverableCustodyHold,
            });
        }
        self.state = BridgeSagaState::RecoverableCustodyHold;
        self.updated_at_unix_ms = now_unix_ms;
        self.status_note.clear();
        self.status_note.reserve(
            "Funds held safely in holder custody: "
                .len()
                .saturating_add(reason.len()),
        );
        self.status_note
            .push_str("Funds held safely in holder custody: ");
        self.status_note.push_str(reason);
        Ok(())
    }

    /// Classifies this saga's Live Activity horizon using conservative `max(eta_p50, eta_p95)`.
    #[must_use]
    pub fn classify_horizon(
        &self,
        started_at_unix_ms: u64,
        now_unix_ms: u64,
    ) -> LiveActivityHorizon {
        let anchor = if started_at_unix_ms > 0 {
            started_at_unix_ms
        } else if self.started_at_unix_ms > 0 {
            self.started_at_unix_ms
        } else {
            self.updated_at_unix_ms
        };
        let eta = self.eta_p95_secs.max(self.eta_p50_secs);
        classify_live_activity_horizon(anchor, now_unix_ms, eta)
    }

    /// Computes authoritative Wave-1 approval eligibility (`P1-14`) for all native shells.
    #[must_use]
    pub fn wave1_approval_eligibility(&self, now_unix_ms: u64) -> Wave1ApprovalEligibility {
        let can_request_resim = matches!(
            self.state,
            BridgeSagaState::SettledReserved | BridgeSagaState::Wave1ResimRequired
        );
        if self.state != BridgeSagaState::Wave1ResimRequired {
            return Wave1ApprovalEligibility {
                eligible: false,
                can_request_resim,
                receipt_execution_id: None,
                receipt_approval_digest: None,
                expires_at_unix_ms: None,
                actual_delivered_amount_raw: self.actual_delivered_amount_raw,
                block_reason: Some(String::from(non_resim_block_reason(self.state))),
            };
        }
        let Some(delivered) = self.actual_delivered_amount_raw.filter(|&a| a > 0) else {
            return Wave1ApprovalEligibility {
                eligible: false,
                can_request_resim,
                receipt_execution_id: None,
                receipt_approval_digest: None,
                expires_at_unix_ms: None,
                actual_delivered_amount_raw: None,
                block_reason: Some(String::from(
                    "Delivered destination amount not yet verified on-chain.",
                )),
            };
        };
        let Some(resim) = self.wave1_resim.as_ref() else {
            return Wave1ApprovalEligibility {
                eligible: false,
                can_request_resim: true,
                receipt_execution_id: None,
                receipt_approval_digest: None,
                expires_at_unix_ms: None,
                actual_delivered_amount_raw: Some(delivered),
                block_reason: Some(String::from(
                    "Run fresh local evm2 Wave-1 re-simulation sized to the actual delivered amount first.",
                )),
            };
        };
        if resim.simulated_input_amount_raw != delivered {
            return Wave1ApprovalEligibility {
                eligible: false,
                can_request_resim: true,
                receipt_execution_id: None,
                receipt_approval_digest: None,
                expires_at_unix_ms: Some(resim.expires_at_unix_ms),
                actual_delivered_amount_raw: Some(delivered),
                block_reason: Some(String::from(
                    "Wave-1 re-simulation amount does not match actual delivered funds — re-simulate.",
                )),
            };
        }
        if let Some(settled_hash) = self.dst_block_hash.as_deref()
            && !eq_hex_ascii_ci(settled_hash, &resim.dst_block_hash)
        {
            return Wave1ApprovalEligibility {
                eligible: false,
                can_request_resim: true,
                receipt_execution_id: None,
                receipt_approval_digest: None,
                expires_at_unix_ms: Some(resim.expires_at_unix_ms),
                actual_delivered_amount_raw: Some(delivered),
                block_reason: Some(String::from(
                    "Destination block hash changed after re-simulation — run a fresh Wave-1 re-simulation.",
                )),
            };
        }
        if now_unix_ms >= resim.expires_at_unix_ms {
            return Wave1ApprovalEligibility {
                eligible: false,
                can_request_resim: true,
                receipt_execution_id: None,
                receipt_approval_digest: None,
                expires_at_unix_ms: Some(resim.expires_at_unix_ms),
                actual_delivered_amount_raw: Some(delivered),
                block_reason: Some(String::from(
                    "Wave-1 re-simulation receipt expired — re-simulate before approving.",
                )),
            };
        }
        Wave1ApprovalEligibility {
            eligible: true,
            can_request_resim: true,
            receipt_execution_id: Some(String::from(resim.execution_id.as_str())),
            receipt_approval_digest: Some(String::from(resim.approval_digest.as_str())),
            expires_at_unix_ms: Some(resim.expires_at_unix_ms),
            actual_delivered_amount_raw: Some(delivered),
            block_reason: None,
        }
    }

    /// Advances [`Self::op_stack_phase`] using the validated OP Stack 3-signature transition graph.
    ///
    /// # Errors
    ///
    /// Returns [`OpStackTransitionError`] if the transition is illegal (or if `op_stack_phase` was
    /// `None` and `next != OpStackWithdrawalPhase::Initiate`).
    pub fn advance_op_stack_phase(
        &mut self,
        next: OpStackWithdrawalPhase,
        now_unix_ms: u64,
    ) -> Result<(), OpStackTransitionError> {
        let updated = match self.op_stack_phase {
            None if next == OpStackWithdrawalPhase::Initiate => OpStackWithdrawalPhase::Initiate,
            None => {
                return Err(OpStackTransitionError {
                    from: OpStackWithdrawalPhase::Initiate,
                    to: next,
                });
            }
            Some(current) => current.transition_to(next)?,
        };
        self.op_stack_phase = Some(updated);
        if updated == OpStackWithdrawalPhase::Prove {
            self.op_stack_proven_at_unix_ms = Some(now_unix_ms);
        } else if updated == OpStackWithdrawalPhase::ProofInvalidated {
            self.op_stack_proven_at_unix_ms = None;
            self.op_stack_prove_tx_hash = None;
            self.op_stack_finalize_tx_hash = None;
            self.wave1_resim = None;
            self.wave1_approved_digest = None;
        }
        self.updated_at_unix_ms = now_unix_ms;
        self.status_note = String::from(updated.label());
        Ok(())
    }

    /// Advances [`Self::op_stack_phase`] with strict chain-evidence and 7-day challenge-window
    /// enforcement (`P1-15`).
    ///
    /// - `Initiate`, `Prove`, and `Finalize` require a canonical `0x` + 64-hex `tx_hash`.
    /// - `Finalize` additionally requires the `OP_STACK_CHALLENGE_WINDOW_SECS` (`7 days`) elapsed
    ///   since `op_stack_proven_at_unix_ms` (and refuses if `op_stack_prove_tx_hash` is absent).
    /// - `ProofInvalidated` clears proven timestamps, proof tx hashes, and dependent Wave-1 state.
    ///
    /// # Errors
    ///
    /// Returns [`SagaError::OpStackVerificationFailed`] on illegal edge, missing tx hash, or
    /// premature finalization inside the 7-day dispute window.
    pub fn advance_op_stack_phase_verified(
        &mut self,
        next: OpStackWithdrawalPhase,
        tx_hash: Option<&str>,
        now_unix_ms: u64,
    ) -> Result<(), SagaError> {
        let target = match self.op_stack_phase {
            None if next == OpStackWithdrawalPhase::Initiate => OpStackWithdrawalPhase::Initiate,
            None => {
                return Err(SagaError::OpStackVerificationFailed {
                    reason: format!("OP Stack withdrawal must start at Initiate, not {next:?}"),
                });
            }
            Some(current) => {
                current
                    .transition_to(next)
                    .map_err(|err| SagaError::OpStackVerificationFailed {
                        reason: format!("{err}"),
                    })?
            }
        };

        match target {
            OpStackWithdrawalPhase::Initiate => {
                let hash = tx_hash
                    .filter(|h| crate::format::is_valid_canonical_b256_hex(h))
                    .ok_or_else(|| SagaError::OpStackVerificationFailed {
                        reason: String::from(
                            "Initiate (Sig 1) requires a verified L2 transaction hash.",
                        ),
                    })?;
                self.op_stack_initiate_tx_hash = Some(String::from(hash));
                self.op_stack_phase = Some(target);
                self.updated_at_unix_ms = now_unix_ms;
                self.status_note = String::from(target.label());
            }
            OpStackWithdrawalPhase::Prove => {
                let hash = tx_hash
                    .filter(|h| crate::format::is_valid_canonical_b256_hex(h))
                    .ok_or_else(|| SagaError::OpStackVerificationFailed {
                        reason: String::from(
                            "Prove (Sig 2) requires a verified L1 OptimismPortal2 transaction hash.",
                        ),
                    })?;
                self.op_stack_prove_tx_hash = Some(String::from(hash));
                self.op_stack_proven_at_unix_ms = Some(now_unix_ms);
                self.op_stack_finalize_tx_hash = None;
                self.eta_p50_secs = OP_STACK_CHALLENGE_WINDOW_SECS;
                self.eta_p95_secs = OP_STACK_CHALLENGE_WINDOW_SECS;
                self.op_stack_phase = Some(target);
                self.updated_at_unix_ms = now_unix_ms;
                self.status_note = String::from(target.label());
            }
            OpStackWithdrawalPhase::Finalize => {
                let Some(proven_at) = self.op_stack_proven_at_unix_ms else {
                    return Err(SagaError::OpStackVerificationFailed {
                        reason: String::from(
                            "Finalize (Sig 3) refused: no verified L1 Prove timestamp on record.",
                        ),
                    });
                };
                if self.op_stack_prove_tx_hash.is_none() {
                    return Err(SagaError::OpStackVerificationFailed {
                        reason: String::from(
                            "Finalize (Sig 3) refused: missing verified L1 Prove transaction hash.",
                        ),
                    });
                }
                let elapsed_secs = now_unix_ms.saturating_sub(proven_at) / 1_000;
                if elapsed_secs < OP_STACK_CHALLENGE_WINDOW_SECS {
                    let remaining = OP_STACK_CHALLENGE_WINDOW_SECS.saturating_sub(elapsed_secs);
                    return Err(SagaError::OpStackVerificationFailed {
                        reason: format!(
                            "OP Stack 7-day challenge window still active ({remaining}s remaining before Finalize)."
                        ),
                    });
                }
                let hash = tx_hash
                    .filter(|h| crate::format::is_valid_canonical_b256_hex(h))
                    .ok_or_else(|| SagaError::OpStackVerificationFailed {
                        reason: String::from(
                            "Finalize (Sig 3) requires a verified L1 claim transaction hash.",
                        ),
                    })?;
                self.op_stack_finalize_tx_hash = Some(String::from(hash));
                self.op_stack_phase = Some(target);
                self.state = BridgeSagaState::Completed;
                self.wave1_tx_hash = Some(String::from(hash));
                self.eta_p50_secs = 0;
                self.eta_p95_secs = 0;
                self.updated_at_unix_ms = now_unix_ms;
                self.status_note = String::from(target.label());
            }
            OpStackWithdrawalPhase::ProofInvalidated => {
                self.op_stack_phase = Some(target);
                self.op_stack_proven_at_unix_ms = None;
                self.op_stack_prove_tx_hash = None;
                self.op_stack_finalize_tx_hash = None;
                self.wave1_resim = None;
                self.wave1_approved_digest = None;
                self.reorg_rollback_count = self.reorg_rollback_count.saturating_add(1);
                self.updated_at_unix_ms = now_unix_ms;
                assign_str_reusing_capacity(&mut self.status_note, target.label());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod saga_fast_path_tests {
    use super::{
        BridgeSagaRecord, BridgeSagaState, Wave1Approval, Wave1ResimReceipt,
        non_resim_block_reason, summarize_usdc_saga_balances,
    };

    fn sample_saga(state: BridgeSagaState) -> BridgeSagaRecord {
        BridgeSagaRecord {
            saga_id: String::from("saga_01"),
            saga_id_short: String::from("010203"),
            bridge_protocol: String::from("Across v3"),
            src_chain_id: 1,
            src_chain_label: String::from("Ethereum"),
            dst_chain_id: 8453,
            dst_chain_label: String::from("Base"),
            asset_symbol: String::from("USDC"),
            asset_decimals: 6,
            expected_amount_raw: 1_000_000,
            actual_delivered_amount_raw: None,
            state,
            src_tx_hash: format!("0x{}", "1".repeat(64)),
            src_confirmed_block: None,
            dst_block_number: None,
            dst_block_hash: None,
            target_confirmations: 64,
            current_confirmations: 0,
            reorg_rollback_count: 0,
            eta_p50_secs: 60,
            eta_p95_secs: 180,
            started_at_unix_ms: 1_700_000_000_000,
            updated_at_unix_ms: 1_700_000_000_000,
            wave1_resim: None,
            wave1_approved_digest: None,
            wave1_tx_hash: None,
            op_stack_phase: None,
            op_stack_proven_at_unix_ms: None,
            op_stack_initiate_tx_hash: None,
            op_stack_prove_tx_hash: None,
            op_stack_finalize_tx_hash: None,
            status_note: String::new(),
        }
    }

    #[test]
    fn static_eligibility_reasons_match_state_labels_for_all_variants() {
        let all = [
            BridgeSagaState::Wave0Pending,
            BridgeSagaState::SourceConfirmed,
            BridgeSagaState::DestObservedUnfinalized,
            BridgeSagaState::SettledReserved,
            BridgeSagaState::Wave1ResimRequired,
            BridgeSagaState::Wave1Approved,
            BridgeSagaState::Completed,
            BridgeSagaState::RecoverableCustodyHold,
        ];
        for state in all {
            let expected = format!(
                "Saga is in `{}` — Wave 1 approval is available only after destination settlement and fresh re-simulation.",
                state.label()
            );
            assert_eq!(non_resim_block_reason(state), expected);
            if state != BridgeSagaState::Wave1ResimRequired {
                let rec = sample_saga(state);
                assert_eq!(
                    rec.wave1_approval_eligibility(1_700_000_000_000)
                        .block_reason
                        .as_deref(),
                    Some(expected.as_str())
                );
            }
        }
    }

    #[test]
    fn status_note_buffer_reuse_matches_exact_text_across_full_lifecycle() {
        let block_hash = format!("0x{}", "a".repeat(64));
        let digest = format!("0x{}", "b".repeat(64));
        let exec_id = format!("0x{}", "c".repeat(64));
        let tx_hash = format!("0x{}", "d".repeat(64));

        let mut saga = sample_saga(BridgeSagaState::Wave0Pending);
        assert!(saga.confirm_source(21_000_042, 100).is_ok());
        assert_eq!(
            saga.status_note,
            "Source deposit confirmed at Ethereum #21000042 — awaiting destination fill via eRPC."
        );

        assert!(
            saga.observe_dest_unfinalized(25_000_099, &block_hash, 999_500, 1, 200)
                .is_ok()
        );
        assert_eq!(
            saga.status_note,
            "Destination fill observed at Base #25000099 (1/64 confirmations)."
        );

        let cap_before = saga.status_note.capacity();
        for conf in 2_u32..=64 {
            assert!(
                saga.observe_dest_unfinalized(25_000_099, &block_hash, 999_500, conf, 300)
                    .is_ok()
            );
            assert_eq!(
                saga.status_note,
                format!("Confirming Base finality ({conf}/64).")
            );
        }
        assert_eq!(
            saga.status_note.capacity(),
            cap_before,
            "repeated confirmation ticks must reuse existing status_note buffer with zero reallocs"
        );

        assert!(saga.rollback_dest_reorg("fork", 350).is_ok());
        assert_eq!(
            saga.status_note,
            "Destination reorg detected (fork) — awaiting canonical fill."
        );
        assert!(
            saga.observe_dest_unfinalized(25_000_100, &block_hash, 999_500, 64, 400)
                .is_ok()
        );
        assert!(
            saga.settle_and_reserve(&block_hash, 999_500, 64, 500)
                .is_ok()
        );
        assert_eq!(
            saga.status_note,
            "Base USDC arrived and reserved — fresh Wave 1 evm2 re-simulation required."
        );
        assert!(
            saga.record_wave1_resim(
                Wave1ResimReceipt {
                    dst_block_number: 25_000_100,
                    dst_block_hash: block_hash,
                    simulated_input_amount_raw: 999_500,
                    execution_id: exec_id,
                    approval_digest: digest.clone(),
                    market_drift_bps: 0,
                    expires_at_unix_ms: 999_999,
                },
                600,
            )
            .is_ok()
        );
        assert_eq!(
            saga.status_note,
            "Base USDC arrived — review & approve fresh Wave 1 re-simulation."
        );
        assert!(
            saga.approve_wave1(&Wave1Approval {
                approval_digest: digest,
                now_unix_ms: 700,
            })
            .is_ok()
        );
        assert_eq!(
            saga.status_note,
            "Wave 1 explicitly approved on fresh re-simulation — ready for external signing."
        );
        assert!(saga.complete(&tx_hash, 800).is_ok());
        assert_eq!(
            saga.status_note,
            "Bridge saga settled on Base — final sealed."
        );

        let mut held = sample_saga(BridgeSagaState::SettledReserved);
        assert!(held.enter_custody_hold("declined", 900).is_ok());
        assert_eq!(
            held.status_note,
            "Funds held safely in holder custody: declined"
        );

        let (in_transit, awaiting) = summarize_usdc_saga_balances(&[
            sample_saga(BridgeSagaState::SourceConfirmed),
            held,
            saga,
        ]);
        assert_eq!((in_transit, awaiting), (1_000_000, 1_000_000));
    }
}
