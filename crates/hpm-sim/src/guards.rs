//! Evaluation of all 7 mandatory scam/drain & safety invariant guards (`SPEC-03 §3.2`, `E5010`).
//!
//! Uses `hpm-kernel`'s checked cross-multiplied drain, slippage, spread, and health-factor guards
//! (zero integer-division truncation bypasses!).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, KECCAK256_EMPTY, U256};
use hpm_domain::{
    AlertSeverity, AnomalyAlert, AnomalyKind, ApprovalDeltaDto, AssetId, DualValuation,
    InefficiencyStatus, RiskMandate,
};
use hpm_kernel::{
    BPS_DENOMINATOR, Rounding, checked_mul_div_u256, exceeds_drain_guard_u128,
    exceeds_slippage_guard_u128, health_ratio_ge_bps, inefficiency_gap_bps_u128,
};

use crate::decode::DecodedErc20Transfer;
use crate::error::SimError;
use crate::inspector::{
    CallFrame, CallFrameKind, Erc20SilentFalseReturn, HpmInspector, SafeModuleFailure,
    SelfDestructRecord,
};

/// Threshold at or above which an ERC-20 allowance is classified as unlimited (`>= U256::MAX / 2`).
const UNLIMITED_ALLOWANCE_THRESHOLD: U256 = U256::from_limbs([
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
]);

/// Exact decimal representation of [`UNLIMITED_ALLOWANCE_THRESHOLD`] (`2^255 - 1`, 77 digits).
const UNLIMITED_THRESHOLD_DECIMAL: &[u8] =
    b"57896044618658097711785492504343953926634992332820282019728792003956564819967";

/// Maximum slot capacity retained in thread-local guard lookup scratch tables (bounds per-thread
/// memory while covering up to 4,096 addresses/contracts at <=50% load factor).
const MAX_SCRATCH_SLOTS: usize = 8_192;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ApprovalMagnitude {
    Zero,
    BoundedNonZero,
    Unlimited,
}

#[inline]
fn all_ascii_digits_swar(bytes: &[u8]) -> bool {
    const HIGH_BITS: u64 = 0x8080_8080_8080_8080;
    const ADD_UPPER: u64 = 0x4646_4646_4646_4646; // 0x7F - b'9'
    const ADD_LOWER: u64 = 0x5050_5050_5050_5050; // 0x80 - b'0'

    let (chunks, remainder) = bytes.as_chunks::<8>();
    for &arr in chunks {
        let w = u64::from_ne_bytes(arr);
        if (w & HIGH_BITS) != 0
            || (w.wrapping_add(ADD_UPPER) & HIGH_BITS) != 0
            || (w.wrapping_add(ADD_LOWER) & HIGH_BITS) != HIGH_BITS
        {
            return false;
        }
    }
    remainder.iter().all(u8::is_ascii_digit)
}

#[inline]
fn classify_approval_decimal(raw: &str) -> ApprovalMagnitude {
    let bytes = raw.as_bytes();
    if let Some(&first) = bytes.first() {
        if (b'1'..=b'9').contains(&first) && bytes.len() < UNLIMITED_THRESHOLD_DECIMAL.len() {
            if all_ascii_digits_swar(bytes) {
                return ApprovalMagnitude::BoundedNonZero;
            }
        } else if bytes == b"0" {
            return ApprovalMagnitude::Zero;
        }
    }
    classify_approval_decimal_slow(raw)
}

#[cold]
fn classify_approval_decimal_slow(raw: &str) -> ApprovalMagnitude {
    let bytes = raw.as_bytes();
    if !bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit) {
        let Some(start) = bytes.iter().position(|&b| b != b'0') else {
            return ApprovalMagnitude::Zero;
        };
        let Some(trimmed) = bytes.get(start..) else {
            return ApprovalMagnitude::Zero;
        };
        return match trimmed.len().cmp(&UNLIMITED_THRESHOLD_DECIMAL.len()) {
            std::cmp::Ordering::Less => ApprovalMagnitude::BoundedNonZero,
            std::cmp::Ordering::Greater => ApprovalMagnitude::Unlimited,
            std::cmp::Ordering::Equal => {
                if trimmed >= UNLIMITED_THRESHOLD_DECIMAL {
                    ApprovalMagnitude::Unlimited
                } else {
                    ApprovalMagnitude::BoundedNonZero
                }
            }
        };
    }
    let val = U256::from_str_radix(raw, 10).unwrap_or(U256::MAX);
    if val.is_zero() {
        ApprovalMagnitude::Zero
    } else if val >= UNLIMITED_ALLOWANCE_THRESHOLD {
        ApprovalMagnitude::Unlimited
    } else {
        ApprovalMagnitude::BoundedNonZero
    }
}

#[inline]
fn mix_address_u64(addr: Address) -> u64 {
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
        b16,
        b17,
        b18,
        b19,
    ] = addr.into_array();
    let w0 = u64::from_ne_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    let w1 = u64::from_ne_bytes([b8, b9, b10, b11, b12, b13, b14, b15]);
    let w2 = u64::from(u32::from_ne_bytes([b16, b17, b18, b19]));
    let h = (w2 ^ w0.rotate_left(17) ^ w1.rotate_left(33)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    h ^ (h >> 32)
}

#[inline]
fn scratch_slot_index(addr: Address, mask: usize) -> usize {
    usize::try_from(mix_address_u64(addr) & 0xFFFF_FFFF).unwrap_or(0) & mask
}

/// Borrowed slice-bound view into a populated [`GenAddressTable`] keeping `slots`, `mask`, and
/// `generation` in registers across an entire hot loop.
#[derive(Clone, Copy)]
struct FlatAddrView<'a> {
    slots: &'a [(Address, u32)],
    mask: usize,
    generation: u32,
}

impl FlatAddrView<'_> {
    #[inline]
    fn contains(self, addr: Address) -> bool {
        let mut idx = scratch_slot_index(addr, self.mask);
        while let Some(&(slot_addr, slot_gen)) = self.slots.get(idx) {
            if slot_gen != self.generation {
                return false;
            }
            if slot_addr == addr {
                return true;
            }
            idx = idx.wrapping_add(1) & self.mask;
        }
        false
    }
}

/// Generation-stamped open-addressed `Address` membership table with O(1) zero-memset clearing
/// and zero per-call heap allocations after thread warm-up.
struct GenAddressTable {
    slots: Vec<(Address, u32)>,
    generation: u32,
}

impl GenAddressTable {
    const fn new() -> Self {
        Self {
            slots: Vec::new(),
            generation: 0,
        }
    }

    fn populate_btree(&mut self, set: &BTreeSet<Address>) -> Option<FlatAddrView<'_>> {
        let cap = set
            .len()
            .checked_add(set.len() >> 1)
            .and_then(|n| n.checked_add(1))
            .and_then(usize::checked_next_power_of_two)?
            .max(16);
        if cap > MAX_SCRATCH_SLOTS {
            return None;
        }
        if self.slots.len() < cap {
            self.slots.resize(cap, (Address::ZERO, 0));
        }
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.slots.fill((Address::ZERO, 0));
            self.generation = 1;
        }
        let mask = cap.saturating_sub(1);
        let generation = self.generation;
        let slots = self.slots.get_mut(..=mask)?;
        for &addr in set {
            let mut idx = scratch_slot_index(addr, mask);
            while let Some(slot) = slots.get_mut(idx) {
                if slot.1 != generation {
                    *slot = (addr, generation);
                    break;
                }
                idx = idx.wrapping_add(1) & mask;
            }
        }
        let view_slots = self.slots.get(..=mask)?;
        Some(FlatAddrView {
            slots: view_slots,
            mask,
            generation,
        })
    }
}

/// Borrowed slice-bound view into a populated [`GenCodehashTable`].
#[derive(Clone, Copy)]
struct FlatCodehashView<'a> {
    slots: &'a [(Address, B256, u32)],
    mask: usize,
    generation: u32,
}

impl FlatCodehashView<'_> {
    #[inline]
    fn get(self, addr: Address) -> Option<B256> {
        let mut idx = scratch_slot_index(addr, self.mask);
        while let Some(&(slot_addr, slot_hash, slot_gen)) = self.slots.get(idx) {
            if slot_gen != self.generation {
                return None;
            }
            if slot_addr == addr {
                return Some(slot_hash);
            }
            idx = idx.wrapping_add(1) & self.mask;
        }
        None
    }
}

/// Generation-stamped open-addressed `Address -> B256` table fusing `verified_codehashes` and
/// `verified_eip7702_delegates` for collision-free O(1) call-frame codehash verification.
struct GenCodehashTable {
    slots: Vec<(Address, B256, u32)>,
    generation: u32,
}

impl GenCodehashTable {
    const fn new() -> Self {
        Self {
            slots: Vec::new(),
            generation: 0,
        }
    }

    fn populate(
        &mut self,
        verified_codehashes: &BTreeMap<Address, B256>,
        verified_eip7702_delegates: &BTreeMap<Address, B256>,
    ) -> Option<FlatCodehashView<'_>> {
        let total = verified_codehashes
            .len()
            .saturating_add(verified_eip7702_delegates.len());
        let cap = total
            .checked_add(total >> 1)
            .and_then(|n| n.checked_add(1))
            .and_then(usize::checked_next_power_of_two)?
            .max(16);
        if cap > MAX_SCRATCH_SLOTS {
            return None;
        }
        if self.slots.len() < cap {
            self.slots.resize(cap, (Address::ZERO, B256::ZERO, 0));
        }
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.slots.fill((Address::ZERO, B256::ZERO, 0));
            self.generation = 1;
        }
        let mask = cap.saturating_sub(1);
        let generation = self.generation;
        let slots = self.slots.get_mut(..=mask)?;
        for (&addr, &hash) in verified_codehashes {
            let mut idx = scratch_slot_index(addr, mask);
            while let Some(slot) = slots.get_mut(idx) {
                if slot.2 != generation {
                    *slot = (addr, hash, generation);
                    break;
                }
                idx = idx.wrapping_add(1) & mask;
            }
        }
        for (&addr, &hash) in verified_eip7702_delegates {
            let mut idx = scratch_slot_index(addr, mask);
            while let Some(slot) = slots.get_mut(idx) {
                if slot.2 != generation || slot.0 == addr {
                    *slot = (addr, hash, generation);
                    break;
                }
                idx = idx.wrapping_add(1) & mask;
            }
        }
        let view_slots = self.slots.get(..=mask)?;
        Some(FlatCodehashView {
            slots: view_slots,
            mask,
            generation,
        })
    }
}

struct GuardScratch {
    custody: GenAddressTable,
    secondary: GenAddressTable,
    codehashes: GenCodehashTable,
    eth_frames: Vec<usize>,
}

impl GuardScratch {
    const fn new() -> Self {
        Self {
            custody: GenAddressTable::new(),
            secondary: GenAddressTable::new(),
            codehashes: GenCodehashTable::new(),
            eth_frames: Vec::new(),
        }
    }
}

thread_local! {
    static GUARD_SCRATCH: RefCell<GuardScratch> = const { RefCell::new(GuardScratch::new()) };
}

/// Lifecycle stage at which a lending health reading was captured (`FC-10`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed health-factor evaluation stage ontology (intermediate vs final band)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HealthCheckStage {
    /// Intermediate step inside a multi-step batch (enforces `mandate.health.intermediate_floor_bps()`).
    Intermediate,
    /// Terminal post-execution portfolio state (enforces the final band lower bound
    /// `max(target_bps - tolerance_bps, intermediate_floor_bps)`).
    Final,
}

/// Observed post-simulation lending health reading for an account/protocol (`FC-10`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthReading {
    /// Protocol name (e.g., `"aave_v3"`, `"moonwell_core"`).
    pub protocol: String,
    /// Collateral value in smallest base units.
    pub collateral_base: u128,
    /// Debt value in smallest base units (`0` means `Health::NoDebt`).
    pub debt_base: u128,
    /// Protocol liquidation threshold in basis points (`0..=10_000`; e.g., `8_000` for 80% LT so
    /// effective risk-adjusted collateral = `floor(collateral_base * 8_000 / 10_000)`).
    pub liquidation_threshold_bps: u32,
    /// Intermediate-step vs. terminal final-band evaluation stage.
    pub stage: HealthCheckStage,
}

/// Expected minimum output or post-condition balance-delta assertion checked offchain in REVM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpectedOutputCheck {
    /// Expected asset received.
    pub asset: AssetId,
    /// Recipient account whose post-minus-pre gain is checked.
    pub recipient: Address,
    /// Expected output amount in smallest asset units.
    pub expected_output: u128,
    /// Actual post-minus-pre positive gain in smallest asset units (`0` if decreased).
    pub actual_output: u128,
}

/// Reconciled transfer-log vs actual `balanceOf` delta entry for hidden-tax detection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BalanceReconciliationEntry {
    /// Account whose balance changed.
    pub account: Address,
    /// ERC-20 token asset identifier.
    pub asset: AssetId,
    /// Net signed delta implied by emitted `Transfer` logs (`in - out`).
    pub logged_net_in: U256,
    /// Actual post-minus-pre positive gain measured by `balanceOf`.
    pub actual_net_in: U256,
}

/// Observed mandatory sub-call failure or a non-reverting ERC-20
/// `transfer`, `transferFrom` or `approve` call returning `false`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Multicall3SubcallFailure {
    /// Zero-based index of the failing sub-call or committed call frame.
    pub call_index: usize,
    /// Target contract address of the failing sub-call.
    pub target: Address,
    /// Optional 4-byte function selector of the failing sub-call.
    pub selector: Option<[u8; 4]>,
    /// Human-readable failure description.
    pub reason: String,
}

impl From<Erc20SilentFalseReturn> for Multicall3SubcallFailure {
    fn from(silent: Erc20SilentFalseReturn) -> Self {
        Self {
            call_index: silent.frame_index,
            target: silent.token,
            selector: Some(silent.selector),
            reason: format!(
                "ERC-20 call (0x{}) to {} silently returned false",
                hex::encode(silent.selector),
                silent.token
            ),
        }
    }
}

/// Whether the simulation state backend carries an explicitly pinned [`hpm_rpc::SnapshotHeader`]
/// (`FC-08` / `M13`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed witness pinning status ontology for FC-08 certification gating"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WitnessPinningStatus {
    /// State backend is pinned to a verified header matching `req.header` & `bundle.block_ref`.
    Pinned,
    /// Offline witness snapshot was constructed without a pinned header — certification is denied!
    Unpinned,
}

/// All inputs required to run the 7 mandatory scam/drain & invariant guards (`SPEC-03 §3.2`).
#[derive(Clone, Debug)]
pub struct GuardEvalContext<'a> {
    /// Governing operator [`RiskMandate`].
    pub mandate: &'a RiskMandate,
    /// Pre-simulation portfolio value in smallest units of `base_currency`.
    pub pre_base_value: u128,
    /// Post-simulation portfolio value in smallest units of `base_currency`.
    pub post_base_value: u128,
    /// Post-simulation [`DualValuation`].
    pub dual_valuation: &'a DualValuation,
    /// Observed ERC-20 allowance mutations.
    pub approval_deltas: &'a [ApprovalDeltaDto],
    /// Allowlisted spenders permitted to retain non-zero bounded allowance (empty = zero residual
    /// approval policy).
    pub allowed_spenders: &'a BTreeSet<Address>,
    /// Allowlisted recipients permitted to receive positive token/ETH outflows.
    pub allowed_recipients: &'a BTreeSet<Address>,
    /// Verified runtime codehashes for called targets (`address -> expected codehash`).
    pub verified_codehashes: &'a BTreeMap<Address, B256>,
    /// Verified EIP-7702 delegated EOA runtime delegate codehashes
    /// (`eoa_address -> expected_delegate_runtime_codehash`) so REVM frames targeting an EIP-7702
    /// EOA validate against the delegate bytecode hash rather than the 23-byte designator hash.
    pub verified_eip7702_delegates: &'a BTreeMap<Address, B256>,
    /// When `true` (e.g. under `RegistryEnforcement::RequireManifestForCertification`), an empty
    /// `verified_codehashes` map NEVER skips `CALL`/`STATICCALL` frame verification.
    pub require_all_contract_frames_verified: bool,
    /// Captured REVM call frames.
    pub call_frames: &'a [CallFrame],
    /// Detected Gnosis Safe `ExecutionFromModuleFailure` logs.
    pub safe_module_failures: &'a [SafeModuleFailure],
    /// Detected silent `Multicall3` sub-call / ERC-20 `false`-return failures.
    pub multicall3_failures: &'a [Multicall3SubcallFailure],
    /// Detected runtime `SELFDESTRUCT` records.
    pub selfdestructs: &'a [SelfDestructRecord],
    /// Decoded ERC-20 `Transfer` logs.
    pub erc20_transfers: &'a [DecodedErc20Transfer],
    /// Optional balance-vs-log reconciliation entries for hidden fee-on-transfer detection.
    pub reconciliations: &'a [BalanceReconciliationEntry],
    /// Optional post-simulation lending health readings.
    pub health_readings: &'a [HealthReading],
    /// Optional expected swap/post-condition output checks.
    pub expected_outputs: &'a [ExpectedOutputCheck],
    /// Transaction chain used to construct canonical [`AssetId`]s for transfer logs.
    pub chain: hpm_domain::Chain,
    /// Transaction sender address.
    pub sender: Address,
    /// Transaction executor address.
    pub executor: Address,
    /// Full protected custody account set (`{sender, executor} ∪ managed_accounts`) used to scope
    /// outbound transfer & ETH recipient checks accurately.
    pub custody_accounts: &'a BTreeSet<Address>,
    /// Any held assets on managed custody accounts that lacked valuation evidence in `asset_prices`
    /// (MUST block certification — zero silent `$0` pricing!).
    pub unpriced_custody_assets: &'a [AssetId],
    /// Pre-state verified contracts whose proxy/implementation drift set `requires_reapproval = true`
    /// (`FC-02`: MUST block certification until resealed & reapproved!).
    pub reapproval_required_addresses: &'a [Address],
    /// Live post-simulation protocol health probe failures (e.g., Compound v2 shortfall > 0 or
    /// reverted `getUserAccountData` / `getAccountLiquidity` probe).
    pub protocol_probe_failures: &'a [(String, String)],
    /// Mandatory onchain post-condition guard enforcement failures (`FC-10` / Blocker #4).
    pub postcondition_failures: &'a [String],
    /// Custody ERC-20 `balanceOf` verification failures on tokens touched by committed `Transfer`
    /// logs (`M14`: fail closed, never substitute log totals!).
    pub balance_of_failures: &'a [(Address, Address, String)],
    /// Custody ERC-20 `allowance` verification failures on `(owner, token, spender)` triples
    /// touched by committed `Approval` logs or `approve`/`increaseAllowance`/`permit` frames
    /// (fail closed, never fall back to `0` or `last_logged`!).
    pub allowance_failures: &'a [(Address, Address, Address, String)],
    /// Whether the simulation state DB carries an explicit pinned header (`FC-08` / `M13`).
    pub witness_pinning: WitnessPinningStatus,
}

/// Evaluates all 7 `AnomalyKind` scam/drain guards plus slippage and Safe silent-failure checks.
///
/// # Errors
///
/// Returns [`SimError::Math`] if checked kernel basis-point math encounters an invalid parameter.
pub fn evaluate_all_guards(ctx: &GuardEvalContext<'_>) -> Result<Vec<AnomalyAlert>, SimError> {
    evaluate_all_guards_with_precomputed(ctx, None, None)
}

/// Evaluates all guards while reusing pre-collected [`Erc20SilentFalseReturn`] records and
/// numeric `U256` approval allowances from the simulation pipeline to avoid redundant
/// `call_frames` scans and decimal string round-trips.
pub(crate) fn evaluate_all_guards_with_precomputed(
    ctx: &GuardEvalContext<'_>,
    precomputed_erc20_false: Option<&[Erc20SilentFalseReturn]>,
    approval_next_values: Option<&[U256]>,
) -> Result<Vec<AnomalyAlert>, SimError> {
    let mut alerts = Vec::new();
    let mut alert_seq: u32 = 1;

    check_witness_pinning(ctx, &mut alerts, &mut alert_seq);
    check_balance_of_failures(ctx, &mut alerts, &mut alert_seq);
    check_allowance_failures(ctx, &mut alerts, &mut alert_seq);
    check_net_base_drain(ctx, &mut alerts, &mut alert_seq)?;
    check_unpriced_custody_assets(ctx, &mut alerts, &mut alert_seq);
    check_postcondition_enforcement(ctx, &mut alerts, &mut alert_seq);
    check_valuation_spread(ctx, &mut alerts, &mut alert_seq);

    GUARD_SCRATCH.with(|cell| {
        let mut scratch = cell.try_borrow_mut().ok();
        let custody_lookups = ctx
            .approval_deltas
            .len()
            .saturating_add(ctx.erc20_transfers.len())
            .saturating_add(ctx.call_frames.len());
        let custody = match scratch.as_deref_mut() {
            Some(s) => {
                let set = FastAddressSet::from_btree(
                    ctx.custody_accounts,
                    custody_lookups,
                    Some(&mut s.custody),
                );
                check_unexpected_approvals(
                    ctx,
                    &set,
                    approval_next_values,
                    Some(&mut s.secondary),
                    &mut alerts,
                    &mut alert_seq,
                );
                s.eth_frames.clear();
                let collect_eth = !ctx.custody_accounts.is_empty();
                let eth_collected = check_untrusted_code_and_safe_failures(
                    ctx,
                    precomputed_erc20_false,
                    Some(&mut s.codehashes),
                    if collect_eth {
                        Some(&mut s.eth_frames)
                    } else {
                        None
                    },
                    &mut alerts,
                    &mut alert_seq,
                );
                check_recipient_mismatch(
                    ctx,
                    &set,
                    Some(&mut s.secondary),
                    if eth_collected {
                        Some(s.eth_frames.as_slice())
                    } else {
                        None
                    },
                    &mut alerts,
                    &mut alert_seq,
                );
                if s.eth_frames.capacity() > MAX_SCRATCH_SLOTS {
                    s.eth_frames = Vec::new();
                }
                return;
            }
            None => FastAddressSet::from_btree(ctx.custody_accounts, custody_lookups, None),
        };
        check_unexpected_approvals(
            ctx,
            &custody,
            approval_next_values,
            None,
            &mut alerts,
            &mut alert_seq,
        );
        check_untrusted_code_and_safe_failures(
            ctx,
            precomputed_erc20_false,
            None,
            None,
            &mut alerts,
            &mut alert_seq,
        );
        check_recipient_mismatch(ctx, &custody, None, None, &mut alerts, &mut alert_seq);
    });

    check_health_factors(ctx, &mut alerts, &mut alert_seq)?;
    check_hidden_transfer_tax(ctx, &mut alerts, &mut alert_seq)?;
    check_expected_output_slippage(ctx, &mut alerts, &mut alert_seq)?;

    Ok(alerts)
}

fn check_allowance_failures(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    for (owner, token, spender, detail) in ctx.allowance_failures {
        alerts.push(AnomalyAlert {
            alert_id: next_id("E5010-ALLOWANCE-FAILED", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::UnexpectedApproval {
                token: AssetId::erc20(ctx.chain, *token),
                spender: *spender,
                allowance_raw: U256::MAX.to_string(),
                is_unlimited: true,
            },
            summary: format!(
                "ERC-20 allowance({owner}, {spender}) failed on token {token} ({detail}); refusing fail-open fallback"
            ),
            blocks_approval: true,
        });
    }
}

fn check_balance_of_failures(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    for (account, token, detail) in ctx.balance_of_failures {
        alerts.push(AnomalyAlert {
            alert_id: next_id("E5010-BALANCEOF-FAILED", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::UntrustedCodeExecution {
                target: *token,
                call_type: "ERC20_BALANCEOF_FAILED".to_owned(),
                observed_codehash: B256::ZERO,
            },
            summary: format!(
                "M14: ERC-20 balanceOf failed for custody account {account} on token {token} touched by committed Transfer log ({detail}); refusing Transfer-log fallback"
            ),
            blocks_approval: true,
        });
    }
}

fn check_witness_pinning(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    if ctx.witness_pinning == WitnessPinningStatus::Unpinned {
        alerts.push(AnomalyAlert {
            alert_id: next_id("E5010-FC08-UNPINNED", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::UntrustedCodeExecution {
                target: ctx.executor,
                call_type: "UNPINNED_OFFLINE_WITNESS".to_owned(),
                observed_codehash: B256::ZERO,
            },
            summary: "FC-08: unpinned OfflineWitnessSnapshot cannot certify a bundle; pin snapshot with OfflineWitnessSnapshot::pinned_to(header)".to_owned(),
            blocks_approval: true,
        });
    }
}

fn check_postcondition_enforcement(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    for detail in ctx.postcondition_failures {
        alerts.push(AnomalyAlert {
            alert_id: next_id("E5010-FC10-GUARD", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::UntrustedCodeExecution {
                target: ctx.executor,
                call_type: "MISSING_OR_UNEXECUTED_POSTCONDITION_GUARD".to_owned(),
                observed_codehash: B256::ZERO,
            },
            summary: detail.clone(),
            blocks_approval: true,
        });
    }
}

fn check_unpriced_custody_assets(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    let threshold_bps = ctx.mandate.max_drain_bps.raw();
    for asset in ctx.unpriced_custody_assets {
        alerts.push(AnomalyAlert {
            alert_id: next_id("E5010-UNPRICED", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::ValuationSpreadAnomaly {
                onchain_mark_base_raw: "0".to_owned(),
                swap_realizable_base_raw: "0".to_owned(),
                spread_bps: BPS_DENOMINATOR,
                threshold_bps,
            },
            summary: format!(
                "managed custody holds non-zero balance of unpriced asset {asset}; certification denied due to missing valuation evidence"
            ),
            blocks_approval: true,
        });
    }
}

fn next_id(prefix: &str, seq: &mut u32) -> String {
    let id = format!("{prefix}-{seq:04}");
    *seq = seq.saturating_add(1);
    id
}

fn check_net_base_drain(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) -> Result<(), SimError> {
    let threshold_bps = ctx.mandate.max_drain_bps.raw();
    let breached =
        exceeds_drain_guard_u128(ctx.pre_base_value, ctx.post_base_value, threshold_bps)?;
    if breached {
        let loss = ctx.pre_base_value.saturating_sub(ctx.post_base_value);
        let loss_bps = inefficiency_gap_bps_u128(ctx.pre_base_value, ctx.post_base_value)?;
        alerts.push(AnomalyAlert {
            alert_id: next_id("E5010-DRAIN", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::NetBaseValueDrain {
                pre_base_raw: ctx.pre_base_value.to_string(),
                post_base_raw: ctx.post_base_value.to_string(),
                loss_base_raw: loss.to_string(),
                loss_bps,
                threshold_bps,
            },
            summary: format!(
                "net base-currency value dropped by {loss_bps} bps (exceeds mandate max_drain_bps={threshold_bps})"
            ),
            blocks_approval: true,
        });
    }
    Ok(())
}

fn check_valuation_spread(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    let threshold_bps = ctx.mandate.max_drain_bps.raw();
    let spread_breached = ctx
        .dual_valuation
        .inefficiency_gap_bps
        .is_some_and(|bps| bps > threshold_bps || bps > 500);
    let is_trap = ctx.dual_valuation.status == InefficiencyStatus::CriticalAnomalyOrTrap;

    if spread_breached || is_trap {
        let mark = ctx
            .dual_valuation
            .onchain_mark_base
            .as_deref()
            .unwrap_or("0")
            .to_owned();
        let realizable = ctx
            .dual_valuation
            .swap_realizable_base
            .as_deref()
            .unwrap_or("0")
            .to_owned();
        let spread_bps = ctx
            .dual_valuation
            .inefficiency_gap_bps
            .unwrap_or(BPS_DENOMINATOR);
        alerts.push(AnomalyAlert {
            alert_id: next_id("E5010-SPREAD", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::ValuationSpreadAnomaly {
                onchain_mark_base_raw: mark,
                swap_realizable_base_raw: realizable,
                spread_bps,
                threshold_bps,
            },
            summary: format!(
                "dual-valuation exit spread {spread_bps} bps exceeds safe threshold {threshold_bps} bps (potential exit trap/illiquidity)"
            ),
            blocks_approval: true,
        });
    }
}

#[cold]
fn push_unexpected_approval_alert(
    delta: &ApprovalDeltaDto,
    magnitude: ApprovalMagnitude,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    let is_unlimited = magnitude == ApprovalMagnitude::Unlimited;
    let reason = if is_unlimited {
        "residual unlimited ERC-20 approval"
    } else {
        "non-zero residual ERC-20 approval to unallowlisted spender"
    };
    alerts.push(AnomalyAlert {
        alert_id: next_id("E5010-APPROVAL", seq),
        severity: AlertSeverity::Critical,
        kind: AnomalyKind::UnexpectedApproval {
            token: delta.token,
            spender: delta.spender,
            allowance_raw: delta.next_raw.clone(),
            is_unlimited,
        },
        summary: format!(
            "{reason}: token={}, spender={}, allowance={}",
            delta.token, delta.spender, delta.next_raw
        ),
        blocks_approval: true,
    });
}

#[inline]
fn scan_approvals<F, G>(
    ctx: &GuardEvalContext<'_>,
    approval_next_values: Option<&[U256]>,
    is_custody: F,
    is_allowed_spender: G,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) where
    F: Fn(Address) -> bool,
    G: Fn(Address) -> bool,
{
    for (idx, delta) in ctx.approval_deltas.iter().enumerate() {
        if !is_custody(delta.owner) {
            continue;
        }
        let magnitude = match approval_next_values.and_then(|vals| vals.get(idx)) {
            Some(&val) if val.is_zero() => ApprovalMagnitude::Zero,
            Some(&val) if val >= UNLIMITED_ALLOWANCE_THRESHOLD => ApprovalMagnitude::Unlimited,
            Some(_) => ApprovalMagnitude::BoundedNonZero,
            None => classify_approval_decimal(&delta.next_raw),
        };
        if magnitude == ApprovalMagnitude::Zero {
            continue;
        }
        if magnitude == ApprovalMagnitude::Unlimited || !is_allowed_spender(delta.spender) {
            push_unexpected_approval_alert(delta, magnitude, alerts, seq);
        }
    }
}

fn check_unexpected_approvals(
    ctx: &GuardEvalContext<'_>,
    custody: &FastAddressSet<'_>,
    approval_next_values: Option<&[U256]>,
    spenders_scratch: Option<&mut GenAddressTable>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    if ctx.approval_deltas.is_empty() || ctx.custody_accounts.is_empty() {
        return;
    }
    let allowed_spenders = FastAddressSet::from_btree(
        ctx.allowed_spenders,
        ctx.approval_deltas.len(),
        spenders_scratch,
    );
    if let (FastAddressSet::Flat(custody_view), FastAddressSet::Flat(spenders_view)) =
        (custody, &allowed_spenders)
    {
        let custody_v = *custody_view;
        let spenders_v = *spenders_view;
        scan_approvals(
            ctx,
            approval_next_values,
            |addr| custody_v.contains(addr),
            |addr| spenders_v.contains(addr),
            alerts,
            seq,
        );
    } else {
        scan_approvals(
            ctx,
            approval_next_values,
            |addr| custody.contains(addr),
            |addr| allowed_spenders.contains(addr),
            alerts,
            seq,
        );
    }
}

#[inline]
fn frame_may_be_erc20_silent_false(frame: &CallFrame) -> bool {
    let out = frame.output.as_ref();
    frame.committed
        && out.len() == 32
        && out.get(31) == Some(&0)
        && !frame.kind.is_read_only()
        && !matches!(frame.kind, CallFrameKind::Create | CallFrameKind::Create2)
        && out == [0u8; 32]
}

fn check_untrusted_code_and_safe_failures(
    ctx: &GuardEvalContext<'_>,
    precomputed_erc20_false: Option<&[Erc20SilentFalseReturn]>,
    codehash_scratch: Option<&mut GenCodehashTable>,
    mut eth_frames_out: Option<&mut Vec<usize>>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) -> bool {
    // 1. Gnosis Safe silent ExecutionFromModuleFailure (never let outer success=true mask it!)
    for failure in ctx.safe_module_failures {
        alerts.push(AnomalyAlert {
            alert_id: next_id("E7001-SAFE-MOD", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::UntrustedCodeExecution {
                target: failure.safe_address,
                call_type: "SAFE_EXECUTION_FROM_MODULE_FAILURE".to_owned(),
                observed_codehash: B256::ZERO,
            },
            summary: format!(
                "Gnosis Safe {} emitted ExecutionFromModuleFailure for module {}",
                failure.safe_address, failure.module_address
            ),
            blocks_approval: true,
        });
    }

    // 1b. Silent Multicall3 sub-call failures / non-reverting ERC-20 `false` returns
    for failure in ctx.multicall3_failures {
        alerts.push(AnomalyAlert {
            alert_id: next_id("E7002-MC3-FALSE", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::UntrustedCodeExecution {
                target: failure.target,
                call_type: "MULTICALL3_SUBCALL_FAILURE".to_owned(),
                observed_codehash: B256::ZERO,
            },
            summary: failure.reason.clone(),
            blocks_approval: true,
        });
    }

    // Fast fused single-pass over `ctx.call_frames` when using `GenCodehashTable`: checks
    // ERC-20 silent-false candidates, codehash verification, and committed ETH-value frames in
    // one sequential L1 scan while preserving exact alert ordering.
    let total_entries = ctx
        .verified_codehashes
        .len()
        .saturating_add(ctx.verified_eip7702_delegates.len());
    if !ctx.call_frames.is_empty()
        && total_entries > 32
        && ctx.call_frames.len() >= total_entries / 2
        && let Some(table) = codehash_scratch
        && let Some(code_view) =
            table.populate(ctx.verified_codehashes, ctx.verified_eip7702_delegates)
    {
        let mut any_erc20_false_candidate = false;
        let mut deferred_codehash: Vec<(usize, Option<B256>)> = Vec::new();
        let check_erc20 = precomputed_erc20_false.is_none();

        for (idx, frame) in ctx.call_frames.iter().enumerate() {
            if check_erc20 && frame_may_be_erc20_silent_false(frame) {
                any_erc20_false_candidate = true;
            }
            if let Some(eth_out) = eth_frames_out.as_deref_mut()
                && frame.committed
                && !frame.value.is_zero()
            {
                eth_out.push(idx);
            }
            if frame.codehash == B256::ZERO || frame.codehash == KECCAK256_EMPTY {
                continue;
            }
            if is_standard_evm_precompile(frame.bytecode_address) {
                continue;
            }
            match code_view.get(frame.bytecode_address) {
                Some(expected) if expected == frame.codehash => {}
                other => deferred_codehash.push((idx, other)),
            }
        }

        if precomputed_erc20_false.is_some() || any_erc20_false_candidate {
            check_erc20_silent_false_returns(ctx, precomputed_erc20_false, alerts, seq);
        }
        push_reapproval_and_selfdestruct_alerts(ctx, alerts, seq);
        for (idx, expected_opt) in deferred_codehash {
            if let Some(frame) = ctx.call_frames.get(idx) {
                match expected_opt {
                    Some(expected) => push_codehash_drift_alert(frame, expected, alerts, seq),
                    None => push_unverified_call_alert(frame, alerts, seq),
                }
            }
        }
        return eth_frames_out.is_some();
    }

    // 1b-ii. Committed ERC-20 silent `false` returns directly from `CallFrame`s (defense-in-depth
    // when `evaluate_all_guards` is invoked outside the Multicall3 return decoder).
    check_erc20_silent_false_returns(ctx, precomputed_erc20_false, alerts, seq);
    push_reapproval_and_selfdestruct_alerts(ctx, alerts, seq);

    // 3. Unverified code execution / DELEGATECALL / codehash drift
    check_call_frame_codehashes(ctx, alerts, seq);
    false
}

fn push_reapproval_and_selfdestruct_alerts(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    // 1c. Proxy/implementation drift requiring operator reapproval (`FC-02`)
    for &addr in ctx.reapproval_required_addresses {
        alerts.push(AnomalyAlert {
            alert_id: next_id("E3032-REAPPROVAL", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::UntrustedCodeExecution {
                target: addr,
                call_type: "PROXY_REAPPROVAL_REQUIRED".to_owned(),
                observed_codehash: B256::ZERO,
            },
            summary: format!(
                "pre-state contract {addr} detected proxy/implementation drift requiring resealing and reapproval (FC-02)"
            ),
            blocks_approval: true,
        });
    }

    // 2. Runtime SELFDESTRUCT observation
    for sd in ctx.selfdestructs {
        alerts.push(AnomalyAlert {
            alert_id: next_id("E3033-SELFDESTRUCT", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::UntrustedCodeExecution {
                target: sd.contract,
                call_type: "SELFDESTRUCT".to_owned(),
                observed_codehash: B256::ZERO,
            },
            summary: format!(
                "runtime SELFDESTRUCT executed by {} sending {} wei to {}",
                sd.contract, sd.value, sd.beneficiary
            ),
            blocks_approval: true,
        });
    }
}

fn check_erc20_silent_false_returns(
    ctx: &GuardEvalContext<'_>,
    precomputed_erc20_false: Option<&[Erc20SilentFalseReturn]>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    let erc20_false_slice: std::borrow::Cow<'_, [Erc20SilentFalseReturn]> = precomputed_erc20_false
        .map_or_else(
            || {
                std::borrow::Cow::Owned(HpmInspector::detect_erc20_silent_false_returns(
                    ctx.call_frames,
                ))
            },
            std::borrow::Cow::Borrowed,
        );
    let erc20_false_items = erc20_false_slice.as_ref();
    if erc20_false_items.is_empty() {
        return;
    }
    let reported_large: Option<BTreeSet<(usize, Address)>> = if ctx.multicall3_failures.len() > 8 {
        Some(
            ctx.multicall3_failures
                .iter()
                .map(|f| (f.call_index, f.target))
                .collect(),
        )
    } else {
        None
    };
    for silent in erc20_false_items {
        let already_reported = reported_large.as_ref().map_or_else(
            || {
                ctx.multicall3_failures
                    .iter()
                    .any(|f| f.call_index == silent.frame_index && f.target == silent.token)
            },
            |set| set.contains(&(silent.frame_index, silent.token)),
        );
        if already_reported {
            continue;
        }
        alerts.push(AnomalyAlert {
            alert_id: next_id("E7002-ERC20-FALSE", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::UntrustedCodeExecution {
                target: silent.token,
                call_type: "ERC20_SILENT_FALSE_RETURN".to_owned(),
                observed_codehash: B256::ZERO,
            },
            summary: format!(
                "committed ERC-20 call (0x{}) from {} to {} silently returned bool(false)",
                hex::encode(silent.selector),
                silent.caller,
                silent.token
            ),
            blocks_approval: true,
        });
    }
}

#[inline]
fn codehash_cache_slot(addr: Address, mask: u8) -> usize {
    let [b0, .., b11, _, _, _, _, _, _, b18, b19] = addr.into_array();
    let mix = b0 ^ b11 ^ b18.rotate_left(3) ^ b19;
    usize::from(mix & mask)
}

fn check_call_frame_codehashes_cached<const SLOTS: usize>(
    ctx: &GuardEvalContext<'_>,
    mask: u8,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    let has_eip7702 = !ctx.verified_eip7702_delegates.is_empty();
    // Direct-mapped stack cache of verified `(bytecode_address, expected_codehash)` pairs.
    // Collision-free because empty slots hold `B256::ZERO`, and `frame.codehash == B256::ZERO` is
    // rejected before probing.
    let mut cache = [(Address::ZERO, B256::ZERO); SLOTS];
    for frame in ctx.call_frames {
        // Plain ETH transfers to EOAs have empty codehash; skip if no bytecode executed.
        if frame.codehash == B256::ZERO || frame.codehash == KECCAK256_EMPTY {
            continue;
        }
        // Skip Ethereum precompile range 0x01..=0x13 and RIP-7212/EIP-7951 P256VERIFY (0x0100).
        if is_standard_evm_precompile(frame.bytecode_address) {
            continue;
        }
        let slot_idx = codehash_cache_slot(frame.bytecode_address, mask);
        if let Some(&(cached_addr, cached_hash)) = cache.get(slot_idx)
            && cached_addr == frame.bytecode_address
            && cached_hash == frame.codehash
        {
            continue;
        }
        // In `evm2`, calls to verified EIP-7702 delegated EOAs resolve `bytecode_address` to the
        // delegate implementation address (verified in `verified_codehashes`) while setting
        // `codehash = keccak256(delegate_runtime_code)`. We also check `verified_eip7702_delegates`
        // first so frames keying on the delegated EOA address validate against the delegate
        // runtime hash rather than the 23-byte `0xef0100 || delegate` designator hash.
        let expected_hash = if has_eip7702 {
            ctx.verified_eip7702_delegates
                .get(&frame.bytecode_address)
                .or_else(|| ctx.verified_codehashes.get(&frame.bytecode_address))
                .copied()
        } else {
            ctx.verified_codehashes
                .get(&frame.bytecode_address)
                .copied()
        };
        match expected_hash {
            Some(expected) if expected == frame.codehash => {
                if let Some(slot) = cache.get_mut(slot_idx) {
                    *slot = (frame.bytecode_address, expected);
                }
            }
            Some(expected) => {
                push_codehash_drift_alert(frame, expected, alerts, seq);
            }
            None => {
                push_unverified_call_alert(frame, alerts, seq);
            }
        }
    }
}

fn push_unverified_call_alert(frame: &CallFrame, alerts: &mut Vec<AnomalyAlert>, seq: &mut u32) {
    // DELEGATECALL/CALLCODE to unverified code is ALWAYS critical; regular calls to
    // unverified contracts when a verification map was supplied are also blocked.
    let label = if matches!(
        frame.kind,
        CallFrameKind::DelegateCall | CallFrameKind::CallCode
    ) {
        "E3032-UNVERIFIED-DELEGATE"
    } else {
        "E3031-UNVERIFIED-CALL"
    };
    alerts.push(AnomalyAlert {
        alert_id: next_id(label, seq),
        severity: AlertSeverity::Critical,
        kind: AnomalyKind::UntrustedCodeExecution {
            target: frame.bytecode_address,
            call_type: frame.kind.as_str().to_owned(),
            observed_codehash: frame.codehash,
        },
        summary: format!(
            "{} invoked unverified contract {} (codehash {})",
            frame.kind.as_str(),
            frame.bytecode_address,
            frame.codehash
        ),
        blocks_approval: true,
    });
}

fn push_codehash_drift_alert(
    frame: &CallFrame,
    expected: B256,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    alerts.push(AnomalyAlert {
        alert_id: next_id("E3031-DRIFT", seq),
        severity: AlertSeverity::Critical,
        kind: AnomalyKind::UntrustedCodeExecution {
            target: frame.bytecode_address,
            call_type: frame.kind.as_str().to_owned(),
            observed_codehash: frame.codehash,
        },
        summary: format!(
            "{} to {} observed codehash {} (expected {expected})",
            frame.kind.as_str(),
            frame.bytecode_address,
            frame.codehash
        ),
        blocks_approval: true,
    });
}

fn check_call_frame_codehashes(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    if ctx.call_frames.is_empty() {
        return;
    }
    let has_eip7702 = !ctx.verified_eip7702_delegates.is_empty();
    let has_verified_maps = has_eip7702 || !ctx.verified_codehashes.is_empty();

    if !has_verified_maps {
        // Note: DELEGATECALL/CALLCODE to an unverified target is ALWAYS blocked even when
        // `verified_codehashes` is empty!
        for frame in ctx.call_frames {
            if frame.codehash == B256::ZERO || frame.codehash == KECCAK256_EMPTY {
                continue;
            }
            if is_standard_evm_precompile(frame.bytecode_address) {
                continue;
            }
            let is_delegate = matches!(
                frame.kind,
                CallFrameKind::DelegateCall | CallFrameKind::CallCode
            );
            if !ctx.require_all_contract_frames_verified && !is_delegate {
                continue;
            }
            push_unverified_call_alert(frame, alerts, seq);
        }
        return;
    }

    if ctx.call_frames.len() <= 32 {
        check_call_frame_codehashes_cached::<8>(ctx, 0x07, alerts, seq);
    } else {
        check_call_frame_codehashes_cached::<64>(ctx, 0x3F, alerts, seq);
    }
}

/// Fast `Address` membership set backed by an inline stack array (`<= 8`), a generation-stamped
/// open-addressed scratch table (large sets with sufficient lookup demand), or a borrowed
/// `BTreeSet` fallback.
#[expect(
    clippy::large_enum_variant,
    reason = "stack-local zero-allocation inline buffer for <=8 addresses; never stored in collections"
)]
enum FastAddressSet<'a> {
    Empty,
    Inline { addrs: [Address; 8], len: usize },
    Flat(FlatAddrView<'a>),
    BTree(&'a BTreeSet<Address>),
}

impl<'a> FastAddressSet<'a> {
    #[inline]
    fn from_btree(
        set: &'a BTreeSet<Address>,
        estimated_lookups: usize,
        scratch: Option<&'a mut GenAddressTable>,
    ) -> Self {
        let len = set.len();
        if len == 0 {
            Self::Empty
        } else if len <= 8 {
            let mut addrs = [Address::ZERO; 8];
            for (slot, &addr) in addrs.iter_mut().zip(set.iter()) {
                *slot = addr;
            }
            Self::Inline { addrs, len }
        } else if estimated_lookups >= len / 2
            && let Some(table) = scratch
            && let Some(view) = table.populate_btree(set)
        {
            Self::Flat(view)
        } else {
            Self::BTree(set)
        }
    }

    #[inline]
    fn contains(&self, target: Address) -> bool {
        match self {
            Self::Empty => false,
            Self::Inline { addrs, len } => addrs.get(..*len).is_some_and(|s| s.contains(&target)),
            Self::Flat(view) => view.contains(target),
            Self::BTree(set) => set.contains(&target),
        }
    }
}

#[cold]
fn push_erc20_recipient_alert(
    ctx: &GuardEvalContext<'_>,
    xfer: &DecodedErc20Transfer,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    alerts.push(AnomalyAlert {
        alert_id: next_id("E5010-RECIPIENT", seq),
        severity: AlertSeverity::Critical,
        kind: AnomalyKind::RecipientMismatch {
            asset: AssetId::erc20(ctx.chain, xfer.token),
            expected_recipient: xfer.from,
            actual_recipient: xfer.to,
            amount_raw: xfer.amount.to_string(),
        },
        summary: format!(
            "ERC-20 token {} transferred {} from managed custody {} to undeclared recipient {}",
            xfer.token, xfer.amount, xfer.from, xfer.to
        ),
        blocks_approval: true,
    });
}

#[cold]
fn push_eth_recipient_alert(
    ctx: &GuardEvalContext<'_>,
    frame: &CallFrame,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    alerts.push(AnomalyAlert {
        alert_id: next_id("E5010-ETH-RECIP", seq),
        severity: AlertSeverity::Critical,
        kind: AnomalyKind::RecipientMismatch {
            asset: AssetId::native(ctx.chain),
            expected_recipient: frame.caller,
            actual_recipient: frame.target,
            amount_raw: frame.value.to_string(),
        },
        summary: format!(
            "native ETH value {} wei exited managed custody {} to undeclared recipient {}",
            frame.value, frame.caller, frame.target
        ),
        blocks_approval: true,
    });
}

#[inline]
fn scan_recipients<F, G>(
    ctx: &GuardEvalContext<'_>,
    precollected_eth_frames: Option<&[usize]>,
    is_custody: F,
    is_allowed_recipient: G,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) where
    F: Fn(Address) -> bool,
    G: Fn(Address) -> bool,
{
    for xfer in ctx.erc20_transfers {
        if xfer.amount.is_zero() || xfer.to.is_zero() {
            continue;
        }
        if !is_custody(xfer.from) {
            continue;
        }
        if !is_allowed_recipient(xfer.to) && !is_custody(xfer.to) {
            push_erc20_recipient_alert(ctx, xfer, alerts, seq);
        }
    }
    if let Some(indices) = precollected_eth_frames {
        for &idx in indices {
            if let Some(frame) = ctx.call_frames.get(idx)
                && is_custody(frame.caller)
                && !is_allowed_recipient(frame.target)
                && !is_custody(frame.target)
            {
                push_eth_recipient_alert(ctx, frame, alerts, seq);
            }
        }
    } else {
        for frame in ctx.call_frames {
            if frame.value.is_zero() || !frame.committed {
                continue;
            }
            if !is_custody(frame.caller) {
                continue;
            }
            if !is_allowed_recipient(frame.target) && !is_custody(frame.target) {
                push_eth_recipient_alert(ctx, frame, alerts, seq);
            }
        }
    }
}

fn check_recipient_mismatch(
    ctx: &GuardEvalContext<'_>,
    custody: &FastAddressSet<'_>,
    dest_scratch: Option<&mut GenAddressTable>,
    precollected_eth_frames: Option<&[usize]>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) {
    if ctx.custody_accounts.is_empty()
        || (ctx.erc20_transfers.is_empty() && ctx.call_frames.is_empty())
    {
        return;
    }
    let eth_lookup_est = if let Some(indices) = precollected_eth_frames {
        if ctx.erc20_transfers.is_empty() && indices.is_empty() {
            return;
        }
        indices.len()
    } else {
        let has_eth_frames = ctx
            .call_frames
            .iter()
            .any(|f| f.committed && !f.value.is_zero());
        if ctx.erc20_transfers.is_empty() && !has_eth_frames {
            return;
        }
        if has_eth_frames {
            ctx.call_frames.len() / 4
        } else {
            0
        }
    };
    let estimated_lookups = ctx.erc20_transfers.len().saturating_add(eth_lookup_est);
    let allowed_recipients =
        FastAddressSet::from_btree(ctx.allowed_recipients, estimated_lookups, dest_scratch);

    // Check outbound ERC-20 and committed ETH transfers FROM managed custody accounts to
    // destinations outside `custody_accounts ∪ allowed_recipients` (NEVER skipping when
    // `allowed_recipients` is empty, and NEVER false-flagging third-party AMM internal transfers!).
    if let (FastAddressSet::Flat(custody_view), FastAddressSet::Flat(recip_view)) =
        (custody, &allowed_recipients)
    {
        let custody_v = *custody_view;
        let recip_v = *recip_view;
        scan_recipients(
            ctx,
            precollected_eth_frames,
            |addr| custody_v.contains(addr),
            |addr| recip_v.contains(addr),
            alerts,
            seq,
        );
    } else {
        scan_recipients(
            ctx,
            precollected_eth_frames,
            |addr| custody.contains(addr),
            |addr| allowed_recipients.contains(addr),
            alerts,
            seq,
        );
    }
}

fn check_health_factors(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) -> Result<(), SimError> {
    let intermediate_floor = ctx.mandate.health.intermediate_floor_bps();
    let final_floor = ctx
        .mandate
        .health
        .target_bps()
        .saturating_sub(ctx.mandate.health.tolerance_bps())
        .max(intermediate_floor);

    for (protocol, detail) in ctx.protocol_probe_failures {
        alerts.push(AnomalyAlert {
            alert_id: next_id("E5001-HEALTH-PROBE", seq),
            severity: AlertSeverity::Critical,
            kind: AnomalyKind::HealthFactorViolation {
                protocol: protocol.clone(),
                observed_hf_bps: 0,
                required_min_bps: final_floor,
            },
            summary: format!("post-simulation lending health probe failed on {protocol}: {detail}"),
            blocks_approval: true,
        });
    }

    for reading in ctx.health_readings {
        if reading.liquidation_threshold_bps > BPS_DENOMINATOR {
            return Err(SimError::Math(hpm_kernel::KernelMathError::InvalidInput));
        }
        let required_min_bps = match reading.stage {
            HealthCheckStage::Intermediate => intermediate_floor,
            HealthCheckStage::Final => final_floor,
        };
        let risk_adjusted_collateral = hpm_kernel::checked_mul_div_u128(
            reading.collateral_base,
            u128::from(reading.liquidation_threshold_bps),
            u128::from(BPS_DENOMINATOR),
            Rounding::Down,
        )?;
        let healthy = health_ratio_ge_bps(
            risk_adjusted_collateral,
            reading.debt_base,
            required_min_bps,
        )?;
        if !healthy {
            let observed_hf_bps = if reading.debt_base == 0 {
                u32::MAX
            } else {
                let raw = hpm_kernel::checked_mul_div_u128(
                    risk_adjusted_collateral,
                    u128::from(BPS_DENOMINATOR),
                    reading.debt_base,
                    Rounding::Down,
                )?;
                u32::try_from(raw).unwrap_or(u32::MAX)
            };
            alerts.push(AnomalyAlert {
                alert_id: next_id("E5001-HEALTH", seq),
                severity: AlertSeverity::Critical,
                kind: AnomalyKind::HealthFactorViolation {
                    protocol: reading.protocol.clone(),
                    observed_hf_bps,
                    required_min_bps,
                },
                summary: format!(
                    "protocol {} risk-adjusted health factor {} bps (LT={} bps, stage={:?}) fell below required floor {} bps",
                    reading.protocol,
                    observed_hf_bps,
                    reading.liquidation_threshold_bps,
                    reading.stage,
                    required_min_bps
                ),
                blocks_approval: true,
            });
        }
    }
    Ok(())
}

fn compute_unexplained_tax_bps(missing: U256, logged_net_in: U256) -> Result<u32, SimError> {
    if let (Ok(missing_u128), Ok(logged_u128)) =
        (u128::try_from(missing), u128::try_from(logged_net_in))
    {
        if let Some(prod) = missing_u128.checked_mul(u128::from(BPS_DENOMINATOR))
            && let Some(q) = prod.checked_div(logged_u128)
        {
            let ceil_q = if prod.checked_rem(logged_u128) == Some(0) {
                q
            } else {
                q.saturating_add(1)
            };
            return Ok(u32::try_from(ceil_q).unwrap_or(u32::MAX));
        }
        let raw = hpm_kernel::checked_mul_div_u128(
            missing_u128,
            u128::from(BPS_DENOMINATOR),
            logged_u128,
            Rounding::Up,
        )?;
        return Ok(u32::try_from(raw).unwrap_or(u32::MAX));
    }
    let bps_limbs = checked_mul_div_u256(
        *missing.as_limbs(),
        [u64::from(BPS_DENOMINATOR), 0, 0, 0],
        *logged_net_in.as_limbs(),
        Rounding::Up,
    )?;
    Ok(u32::try_from(U256::from_limbs(bps_limbs)).unwrap_or(u32::MAX))
}

fn check_hidden_transfer_tax(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) -> Result<(), SimError> {
    for entry in ctx.reconciliations {
        if entry.logged_net_in.is_zero() || entry.actual_net_in >= entry.logged_net_in {
            continue;
        }
        let missing = entry.logged_net_in.saturating_sub(entry.actual_net_in);
        let unexplained_bps = compute_unexplained_tax_bps(missing, entry.logged_net_in)?;
        if unexplained_bps > 0 {
            let severe = unexplained_bps > ctx.mandate.max_slippage_bps.raw();
            alerts.push(AnomalyAlert {
                alert_id: next_id("E5010-TAX", seq),
                severity: if severe {
                    AlertSeverity::Critical
                } else {
                    AlertSeverity::Warning
                },
                kind: AnomalyKind::HiddenTransferTax {
                    asset: entry.asset,
                    logged_delta_raw: entry.logged_net_in.to_string(),
                    actual_delta_raw: entry.actual_net_in.to_string(),
                    unexplained_bps,
                },
                summary: format!(
                    "balanceOf gain ({}) fell short of ERC-20 Transfer logs ({}) by {unexplained_bps} bps on {}",
                    entry.actual_net_in, entry.logged_net_in, entry.asset
                ),
                blocks_approval: severe,
            });
        }
    }
    Ok(())
}

fn check_expected_output_slippage(
    ctx: &GuardEvalContext<'_>,
    alerts: &mut Vec<AnomalyAlert>,
    seq: &mut u32,
) -> Result<(), SimError> {
    let max_slip_bps = ctx.mandate.max_slippage_bps.raw();
    for check in ctx.expected_outputs {
        let breached =
            exceeds_slippage_guard_u128(check.expected_output, check.actual_output, max_slip_bps)?;
        if breached {
            let loss = check.expected_output.saturating_sub(check.actual_output);
            let loss_bps = inefficiency_gap_bps_u128(check.expected_output, check.actual_output)?;
            alerts.push(AnomalyAlert {
                alert_id: next_id("E5010-SLIPPAGE", seq),
                severity: AlertSeverity::Critical,
                kind: AnomalyKind::NetBaseValueDrain {
                    pre_base_raw: check.expected_output.to_string(),
                    post_base_raw: check.actual_output.to_string(),
                    loss_base_raw: loss.to_string(),
                    loss_bps,
                    threshold_bps: max_slip_bps,
                },
                summary: format!(
                    "post-condition output for {} on {} slipped by {loss_bps} bps (max_slippage_bps={max_slip_bps})",
                    check.asset, check.recipient
                ),
                blocks_approval: true,
            });
        }
    }
    Ok(())
}

#[inline]
const fn is_standard_evm_precompile(addr: Address) -> bool {
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
        b16,
        b17,
        b18,
        b19,
    ] = addr.into_array();
    let w0 = u64::from_ne_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    let w1 = u64::from_ne_bytes([b8, b9, b10, b11, b12, b13, b14, b15]);
    let tail = u16::from_ne_bytes([b16, b17]);
    (w0 | w1) == 0 && tail == 0 && ((b18 == 0 && matches!(b19, 1..=0x13)) || (b18 == 1 && b19 == 0))
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256, address};
    use hpm_domain::{
        AnomalyKind, ApprovalDeltaDto, AssetId, BorrowAuthority, Bps, Chain, DualValuation,
        FrictionBreakdown, HealthBand, InefficiencyStatus, MandateMode, MetamorphicPolicy,
        ProtocolId, RawCalldataPolicy, RiskMandate, ValuationCompleteness, ValuationOutcome,
    };
    use hpm_kernel::{BPS_DENOMINATOR, Rounding, checked_mul_div_u256};

    use super::{
        ApprovalMagnitude, BalanceReconciliationEntry, FastAddressSet, GenAddressTable,
        GuardEvalContext, Multicall3SubcallFailure, UNLIMITED_ALLOWANCE_THRESHOLD,
        WitnessPinningStatus, classify_approval_decimal, compute_unexplained_tax_bps,
        evaluate_all_guards, evaluate_all_guards_with_precomputed, is_standard_evm_precompile,
    };
    use crate::decode::DecodedErc20Transfer;
    use crate::inspector::{CallFrame, CallFrameKind, Erc20SilentFalseReturn, SelfDestructRecord};

    const SENDER: Address = address!("0x1000000000000000000000000000000000000001");
    const RECEIVER: Address = address!("0x2000000000000000000000000000000000000002");
    const ATTACKER: Address = address!("0x9000000000000000000000000000000000000009");

    fn addr_with_u16(v: u16) -> Address {
        let mut bytes = [0u8; 20];
        let be = v.to_be_bytes();
        if let Some(tail) = bytes.get_mut(18..20) {
            tail.copy_from_slice(&be);
        }
        Address::from(bytes)
    }

    fn test_mandate() -> RiskMandate {
        let mut chains = BTreeSet::new();
        chains.insert(Chain::EthereumMainnet);
        let mut protocols = BTreeSet::new();
        protocols.insert(ProtocolId::Weth);
        let health =
            HealthBand::new(15_000, 500, 12_000, BorrowAuthority::Forbidden).expect("health");
        RiskMandate {
            name: "unit".to_owned(),
            chains,
            protocols,
            max_slippage_bps: Bps::new(50).expect("bps"),
            max_drain_bps: Bps::new(500).expect("bps"),
            health,
            mode: MandateMode::Passive,
            raw_calldata: RawCalldataPolicy::Allowed,
            metamorphic: MetamorphicPolicy::RejectSelfDestruct,
        }
    }

    fn nominal_dual_val() -> DualValuation {
        DualValuation {
            base_currency: AssetId::native(Chain::EthereumMainnet),
            mark_outcome: ValuationOutcome::Valued,
            unwind_outcome: ValuationOutcome::Valued,
            onchain_mark_base: Some("1000".to_owned()),
            swap_realizable_base: Some("1000".to_owned()),
            joint_realizable_base: Some("1000".to_owned()),
            inefficiency_gap_base: Some("0".to_owned()),
            inefficiency_gap_bps: Some(0),
            friction_breakdown: FrictionBreakdown {
                slippage_base: "0".to_owned(),
                protocol_exit_fees_base: "0".to_owned(),
                gas_cost_base: "0".to_owned(),
                unexplained_leak_base: "0".to_owned(),
            },
            status: InefficiencyStatus::Nominal,
            completeness: ValuationCompleteness::Complete,
        }
    }

    fn make_frame(kind: CallFrameKind, bytecode_address: Address, codehash: B256) -> CallFrame {
        CallFrame {
            depth: 1,
            kind,
            caller: SENDER,
            target: bytecode_address,
            bytecode_address,
            codehash,
            value: U256::ZERO,
            gas_limit: 50_000,
            gas_used: 1_000,
            input: Bytes::new(),
            output: Bytes::new(),
            succeeded: true,
            committed: true,
        }
    }

    #[test]
    fn is_standard_evm_precompile_matches_exact_address_set() {
        assert!(
            !is_standard_evm_precompile(Address::ZERO),
            "0x00 is not a precompile"
        );
        for i in 1u16..=0x13 {
            assert!(
                is_standard_evm_precompile(addr_with_u16(i)),
                "0x{i:04x} must be a standard precompile"
            );
        }
        assert!(
            !is_standard_evm_precompile(addr_with_u16(0x14)),
            "0x14 is outside 0x01..=0x13"
        );
        assert!(
            !is_standard_evm_precompile(addr_with_u16(0x00ff)),
            "0x00ff is not a precompile"
        );
        assert!(
            is_standard_evm_precompile(addr_with_u16(0x0100)),
            "0x0100 (P256VERIFY) must be a precompile"
        );
        assert!(
            !is_standard_evm_precompile(addr_with_u16(0x0101)),
            "0x0101 is not a precompile"
        );
        // Any non-zero byte in bytes 0..18 disqualifies the address.
        for byte_pos in 0..18 {
            let mut raw = [0u8; 20];
            if let Some(slot) = raw.get_mut(byte_pos) {
                *slot = 1;
            }
            if let Some(last) = raw.last_mut() {
                *last = 1;
            }
            assert!(
                !is_standard_evm_precompile(Address::from(raw)),
                "non-zero byte at index {byte_pos} must not be a precompile"
            );
        }
    }

    #[test]
    fn fast_address_set_matches_btree_for_empty_inline_and_spilled() {
        let mut scratch = GenAddressTable::new();
        for count in [0usize, 1, 4, 8, 9, 20] {
            let mut set = BTreeSet::new();
            for i in 1..=count {
                set.insert(addr_with_u16(u16::try_from(i).expect("u16")));
            }
            let fast_btree = FastAddressSet::from_btree(&set, 64, None);
            let fast_flat = FastAddressSet::from_btree(&set, 64, Some(&mut scratch));
            for probe in 0u16..=25 {
                let addr = addr_with_u16(probe);
                assert_eq!(
                    fast_btree.contains(addr),
                    set.contains(&addr),
                    "FastAddressSet(btree) mismatch for count={count}, probe={probe}"
                );
                assert_eq!(
                    fast_flat.contains(addr),
                    set.contains(&addr),
                    "FastAddressSet(flat) mismatch for count={count}, probe={probe}"
                );
            }
        }
    }

    fn empty_guard_ctx<'a>(
        mandate: &'a RiskMandate,
        dual_valuation: &'a DualValuation,
        empty_set: &'a BTreeSet<Address>,
        empty_map: &'a BTreeMap<Address, B256>,
    ) -> GuardEvalContext<'a> {
        GuardEvalContext {
            mandate,
            pre_base_value: 1_000,
            post_base_value: 1_000,
            dual_valuation,
            approval_deltas: &[],
            allowed_spenders: empty_set,
            allowed_recipients: empty_set,
            verified_codehashes: empty_map,
            verified_eip7702_delegates: empty_map,
            require_all_contract_frames_verified: false,
            call_frames: &[],
            safe_module_failures: &[],
            multicall3_failures: &[],
            selfdestructs: &[],
            erc20_transfers: &[],
            reconciliations: &[],
            health_readings: &[],
            expected_outputs: &[],
            chain: Chain::EthereumMainnet,
            sender: SENDER,
            executor: SENDER,
            custody_accounts: empty_set,
            unpriced_custody_assets: &[],
            reapproval_required_addresses: &[],
            protocol_probe_failures: &[],
            postcondition_failures: &[],
            balance_of_failures: &[],
            allowance_failures: &[],
            witness_pinning: WitnessPinningStatus::Pinned,
        }
    }

    #[test]
    fn codehash_stack_cache_rejects_zero_hash_drift_collisions_and_honors_eip7702() {
        let mandate = test_mandate();
        let dual_val = nominal_dual_val();
        let empty_set = BTreeSet::new();
        let empty_map = BTreeMap::new();

        let (hash_a, hash_b, hash_drift, hash_7702) = (
            B256::repeat_byte(0xAA),
            B256::repeat_byte(0xBB),
            B256::repeat_byte(0xDD),
            B256::repeat_byte(0x77),
        );

        let mut verified = BTreeMap::new();
        verified.insert(Address::ZERO, hash_a);
        let addrs: Vec<Address> = (0u16..70)
            .map(|i| {
                let mut raw = [0u8; 20];
                if let Some(first) = raw.first_mut() {
                    *first = 0xCC;
                }
                if let Some(tail) = raw.get_mut(18..20) {
                    tail.copy_from_slice(&i.to_be_bytes());
                }
                Address::from(raw)
            })
            .collect();
        for &addr in &addrs {
            verified.insert(addr, hash_b);
        }

        let eoa_7702 = addr_with_u16(0x7702);
        verified.insert(eoa_7702, hash_a);
        let mut eip7702 = BTreeMap::new();
        eip7702.insert(eoa_7702, hash_7702);

        let mut frames = vec![
            make_frame(CallFrameKind::Call, ATTACKER, B256::ZERO),
            make_frame(CallFrameKind::Call, ATTACKER, KECCAK256_EMPTY),
            make_frame(CallFrameKind::StaticCall, addr_with_u16(0x0100), hash_drift),
            make_frame(CallFrameKind::Call, Address::ZERO, hash_a),
            make_frame(CallFrameKind::Call, Address::ZERO, hash_a),
            make_frame(CallFrameKind::Call, Address::ZERO, hash_drift),
        ];
        for _ in 0..2 {
            frames.extend(
                addrs
                    .iter()
                    .map(|&a| make_frame(CallFrameKind::Call, a, hash_b)),
            );
        }
        if let Some(&first_addr) = addrs.first() {
            frames.push(make_frame(CallFrameKind::Call, first_addr, hash_drift));
        }
        frames.push(make_frame(CallFrameKind::Call, eoa_7702, hash_7702));
        frames.push(make_frame(CallFrameKind::Call, eoa_7702, hash_a));
        frames.push(make_frame(CallFrameKind::DelegateCall, ATTACKER, hash_a));

        let mut ctx = empty_guard_ctx(&mandate, &dual_val, &empty_set, &empty_map);
        ctx.verified_codehashes = &verified;
        ctx.verified_eip7702_delegates = &eip7702;
        ctx.require_all_contract_frames_verified = true;
        ctx.call_frames = &frames;

        let alerts = evaluate_all_guards(&ctx).expect("guard eval");
        let prefixes: Vec<&str> = alerts
            .iter()
            .map(|a| a.alert_id.rsplit_once('-').map_or("", |(p, _)| p))
            .collect();
        assert_eq!(
            prefixes,
            vec![
                "E3031-DRIFT",
                "E3031-DRIFT",
                "E3031-DRIFT",
                "E3032-UNVERIFIED-DELEGATE",
            ],
            "expected 3 drift + 1 unverified delegate alerts"
        );
    }

    #[test]
    fn multicall3_and_erc20_false_dedup_matches_for_small_and_large_failure_lists() {
        let mandate = test_mandate();
        let dual_val = nominal_dual_val();
        let empty_set = BTreeSet::new();
        let empty_map = BTreeMap::new();

        for mc3_count in [0usize, 3, 8, 12] {
            let mc3_failures: Vec<Multicall3SubcallFailure> = (0..mc3_count)
                .map(|i| Multicall3SubcallFailure {
                    call_index: i,
                    target: addr_with_u16(u16::try_from(i + 100).expect("u16")),
                    selector: None,
                    reason: format!("fail {i}"),
                })
                .collect();
            let dup_token = addr_with_u16(100);
            let fresh_token = addr_with_u16(999);
            let precomputed = vec![
                Erc20SilentFalseReturn {
                    frame_index: 0,
                    caller: SENDER,
                    token: dup_token,
                    selector: [0xa9, 0x05, 0x9c, 0xbb],
                },
                Erc20SilentFalseReturn {
                    frame_index: 50,
                    caller: SENDER,
                    token: fresh_token,
                    selector: [0xa9, 0x05, 0x9c, 0xbb],
                },
            ];
            let ctx = GuardEvalContext {
                mandate: &mandate,
                pre_base_value: 1_000,
                post_base_value: 1_000,
                dual_valuation: &dual_val,
                approval_deltas: &[],
                allowed_spenders: &empty_set,
                allowed_recipients: &empty_set,
                verified_codehashes: &empty_map,
                verified_eip7702_delegates: &empty_map,
                require_all_contract_frames_verified: false,
                call_frames: &[],
                safe_module_failures: &[],
                multicall3_failures: &mc3_failures,
                selfdestructs: &[],
                erc20_transfers: &[],
                reconciliations: &[],
                health_readings: &[],
                expected_outputs: &[],
                chain: Chain::EthereumMainnet,
                sender: SENDER,
                executor: SENDER,
                custody_accounts: &empty_set,
                unpriced_custody_assets: &[],
                reapproval_required_addresses: &[],
                protocol_probe_failures: &[],
                postcondition_failures: &[],
                balance_of_failures: &[],
                allowance_failures: &[],
                witness_pinning: WitnessPinningStatus::Pinned,
            };
            let alerts =
                evaluate_all_guards_with_precomputed(&ctx, Some(&precomputed), None).expect("eval");
            let expected_erc20_alerts = if mc3_count == 0 { 2 } else { 1 };
            assert_eq!(
                alerts.len(),
                mc3_count + expected_erc20_alerts,
                "dedup mismatch for mc3_count={mc3_count}"
            );
        }
    }

    #[test]
    fn recipient_mismatch_inline_and_spilled_custody_sets_match() {
        let mandate = test_mandate();
        let dual_val = nominal_dual_val();
        let empty_set = BTreeSet::new();
        let empty_map = BTreeMap::new();

        for custody_extra in [0usize, 10] {
            let mut custody = BTreeSet::new();
            custody.insert(SENDER);
            for i in 0..custody_extra {
                custody.insert(addr_with_u16(u16::try_from(500 + i).expect("u16")));
            }
            let mut allowed = BTreeSet::new();
            allowed.insert(RECEIVER);
            let xfers = vec![
                DecodedErc20Transfer {
                    token: addr_with_u16(0x42),
                    from: SENDER,
                    to: RECEIVER,
                    amount: U256::from(100u64),
                },
                DecodedErc20Transfer {
                    token: addr_with_u16(0x42),
                    from: SENDER,
                    to: ATTACKER,
                    amount: U256::from(250u64),
                },
                // Non-custody third-party transfer must not trigger alert
                DecodedErc20Transfer {
                    token: addr_with_u16(0x42),
                    from: RECEIVER,
                    to: ATTACKER,
                    amount: U256::from(999u64),
                },
            ];
            let ctx = GuardEvalContext {
                mandate: &mandate,
                pre_base_value: 1_000,
                post_base_value: 1_000,
                dual_valuation: &dual_val,
                approval_deltas: &[],
                allowed_spenders: &empty_set,
                allowed_recipients: &allowed,
                verified_codehashes: &empty_map,
                verified_eip7702_delegates: &empty_map,
                require_all_contract_frames_verified: false,
                call_frames: &[],
                safe_module_failures: &[],
                multicall3_failures: &[],
                selfdestructs: &[],
                erc20_transfers: &xfers,
                reconciliations: &[],
                health_readings: &[],
                expected_outputs: &[],
                chain: Chain::EthereumMainnet,
                sender: SENDER,
                executor: SENDER,
                custody_accounts: &custody,
                unpriced_custody_assets: &[],
                reapproval_required_addresses: &[],
                protocol_probe_failures: &[],
                postcondition_failures: &[],
                balance_of_failures: &[],
                allowance_failures: &[],
                witness_pinning: WitnessPinningStatus::Pinned,
            };
            let alerts = evaluate_all_guards(&ctx).expect("eval");
            assert_eq!(alerts.len(), 1, "expected 1 recipient mismatch alert");
            assert!(
                matches!(
                    alerts.first().map(|a| &a.kind),
                    Some(AnomalyKind::RecipientMismatch {
                        actual_recipient,
                        ..
                    }) if *actual_recipient == ATTACKER
                ),
                "alert must flag ATTACKER"
            );
        }
    }

    #[test]
    fn hidden_transfer_tax_u128_fast_path_matches_u256_reference() {
        let cases = [
            // Standard u128 exact & rounding-up remainders
            (U256::from(1u64), U256::from(10_000u64)),
            (U256::from(1u64), U256::from(10_001u64)),
            (U256::from(500u64), U256::from(10_000u64)),
            (U256::from(1u64), U256::from(1_000_000_000_000_000_000u128)),
            // missing * 10_000 overflows u128 (exercises checked_mul_div_u128 fallback)
            (U256::from(u128::MAX / 2), U256::from(u128::MAX)),
            (U256::from(u128::MAX), U256::from(u128::MAX)),
            // Full U256 (> u128::MAX) fallback
            (
                U256::from_limbs([1, 0, 1, 0]),
                U256::from_limbs([0, 0, 100, 0]),
            ),
            (U256::MAX / U256::from(3u64), U256::MAX),
            (U256::MAX, U256::MAX),
        ];
        for (missing, logged) in cases {
            let actual = compute_unexplained_tax_bps(missing, logged).expect("fast tax bps");
            let ref_limbs = checked_mul_div_u256(
                *missing.as_limbs(),
                [u64::from(BPS_DENOMINATOR), 0, 0, 0],
                *logged.as_limbs(),
                Rounding::Up,
            )
            .expect("ref tax bps");
            let expected = u32::try_from(U256::from_limbs(ref_limbs)).unwrap_or(u32::MAX);
            assert_eq!(
                actual, expected,
                "tax bps mismatch for missing={missing}, logged={logged}"
            );
        }

        // End-to-end guard check for full U256 tax entry
        let mandate = test_mandate();
        let dual_val = nominal_dual_val();
        let empty_set = BTreeSet::new();
        let empty_map = BTreeMap::new();
        let recons = [BalanceReconciliationEntry {
            account: SENDER,
            asset: AssetId::erc20(Chain::EthereumMainnet, addr_with_u16(0x55)),
            logged_net_in: U256::from_limbs([0, 0, 1_000, 0]),
            actual_net_in: U256::from_limbs([0, 0, 900, 0]),
        }];
        let ctx = GuardEvalContext {
            mandate: &mandate,
            pre_base_value: 1_000,
            post_base_value: 1_000,
            dual_valuation: &dual_val,
            approval_deltas: &[],
            allowed_spenders: &empty_set,
            allowed_recipients: &empty_set,
            verified_codehashes: &empty_map,
            verified_eip7702_delegates: &empty_map,
            require_all_contract_frames_verified: false,
            call_frames: &[],
            safe_module_failures: &[],
            multicall3_failures: &[],
            selfdestructs: &[],
            erc20_transfers: &[],
            reconciliations: &recons,
            health_readings: &[],
            expected_outputs: &[],
            chain: Chain::EthereumMainnet,
            sender: SENDER,
            executor: SENDER,
            custody_accounts: &empty_set,
            unpriced_custody_assets: &[],
            reapproval_required_addresses: &[],
            protocol_probe_failures: &[],
            postcondition_failures: &[],
            balance_of_failures: &[],
            allowance_failures: &[],
            witness_pinning: WitnessPinningStatus::Pinned,
        };
        let alerts = evaluate_all_guards(&ctx).expect("eval");
        assert_eq!(alerts.len(), 1, "expected 1 hidden tax alert");
        assert!(
            matches!(
                alerts.first().map(|a| &a.kind),
                Some(AnomalyKind::HiddenTransferTax {
                    unexplained_bps: 1_000,
                    ..
                })
            ),
            "10% U256 tax must report 1000 bps"
        );
    }

    #[test]
    fn classify_approval_decimal_matches_u256_radix_across_boundaries() {
        let below_threshold = (UNLIMITED_ALLOWANCE_THRESHOLD - U256::from(1u64)).to_string();
        let at_threshold = UNLIMITED_ALLOWANCE_THRESHOLD.to_string();
        let above_threshold = (UNLIMITED_ALLOWANCE_THRESHOLD + U256::from(1u64)).to_string();
        let padded_at = format!("0000{at_threshold}");
        let padded_below = format!("0000{below_threshold}");
        let max_u256 = U256::MAX.to_string();
        let overflow_80 = "9".repeat(80);
        let cases = [
            "",
            "0",
            "00000000",
            "1",
            "1000000000000000000",
            "9999999999999999999999999999999999999999999999999999999999999999999999999999",
            below_threshold.as_str(),
            at_threshold.as_str(),
            above_threshold.as_str(),
            padded_at.as_str(),
            padded_below.as_str(),
            max_u256.as_str(),
            overflow_80.as_str(),
            "-1",
            "+0",
            "+10",
            "1_000",
            "0x10",
            "not_a_number",
            "00000000abc",
            "1234567890123456789!",
        ];
        for raw in cases {
            let expected_val = U256::from_str_radix(raw, 10).unwrap_or(U256::MAX);
            let expected = if expected_val.is_zero() {
                ApprovalMagnitude::Zero
            } else if expected_val >= UNLIMITED_ALLOWANCE_THRESHOLD {
                ApprovalMagnitude::Unlimited
            } else {
                ApprovalMagnitude::BoundedNonZero
            };
            assert!(
                classify_approval_decimal(raw) == expected,
                "mismatch for decimal input {raw:?}"
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies large flat-table paths, EIP-7702 precedence, Address::ZERO, and exact alert order"
    )]
    fn flat_guard_tables_preserve_alert_order_eip7702_precedence_and_zero_addr() {
        let mk_addr = |hi: u8, idx: u16| -> Address {
            let mut b = [0u8; 20];
            b[0] = hi;
            let [h, l] = idx.to_be_bytes();
            b[18] = h;
            b[19] = l;
            Address::from(b)
        };
        let mut custody: BTreeSet<Address> = (0u16..64).map(|i| mk_addr(0x10, i)).collect();
        custody.insert(Address::ZERO);
        let spenders: BTreeSet<Address> = (0u16..64).map(|i| mk_addr(0x20, i)).collect();
        let recipients: BTreeSet<Address> = (0u16..64).map(|i| mk_addr(0x30, i)).collect();
        let mut verified_codehashes = BTreeMap::new();
        for i in 0u16..64 {
            let mut h = [0u8; 32];
            h[0] = 0x77;
            let [hi, lo] = i.to_be_bytes();
            h[30] = hi;
            h[31] = lo;
            verified_codehashes.insert(mk_addr(0x40, i), B256::from(h));
        }
        // EIP-7702 delegate hash overrides verified_codehashes for mk_addr(0x40, 1).
        let eip7702_addr = mk_addr(0x40, 1);
        let eip7702_hash = B256::repeat_byte(0x7e);
        let mut verified_eip7702 = BTreeMap::new();
        verified_eip7702.insert(eip7702_addr, eip7702_hash);

        let mut call_frames = Vec::new();
        for i in 0u16..64 {
            let target = mk_addr(0x40, i);
            let ch = if target == eip7702_addr {
                eip7702_hash
            } else {
                *verified_codehashes.get(&target).expect("hash")
            };
            call_frames.push(CallFrame {
                depth: 0,
                kind: CallFrameKind::Call,
                caller: mk_addr(0x10, i),
                target,
                bytecode_address: target,
                codehash: ch,
                value: U256::ZERO,
                gas_limit: 50_000,
                gas_used: 10_000,
                input: Bytes::new(),
                output: Bytes::new(),
                succeeded: true,
                committed: true,
            });
        }
        // Frame 64: drifted codehash (must emit AFTER ERC-20 silent false, reapproval, selfdestruct).
        call_frames.push(CallFrame {
            depth: 1,
            kind: CallFrameKind::Call,
            caller: mk_addr(0x10, 0),
            target: mk_addr(0x40, 2),
            bytecode_address: mk_addr(0x40, 2),
            codehash: B256::repeat_byte(0xee),
            value: U256::ZERO,
            gas_limit: 50_000,
            gas_used: 10_000,
            input: Bytes::new(),
            output: Bytes::new(),
            succeeded: true,
            committed: true,
        });
        // Frame 65: ERC-20 transfer returning bool(false) (must emit BEFORE reapproval/selfdestruct/drift).
        call_frames.push(CallFrame {
            depth: 1,
            kind: CallFrameKind::Call,
            caller: mk_addr(0x10, 0),
            target: mk_addr(0x40, 3),
            bytecode_address: mk_addr(0x40, 3),
            codehash: *verified_codehashes.get(&mk_addr(0x40, 3)).expect("hash"),
            value: U256::from(5u64),
            gas_limit: 50_000,
            gas_used: 10_000,
            input: Bytes::from_static(&[0xa9, 0x05, 0x9c, 0xbb, 0, 0, 0, 0]),
            output: Bytes::from(vec![0u8; 32]),
            succeeded: true,
            committed: true,
        });

        let approvals = vec![
            ApprovalDeltaDto {
                token: AssetId::erc20(Chain::EthereumMainnet, mk_addr(0x50, 1)),
                owner: Address::ZERO,
                spender: mk_addr(0x20, 0),
                previous_raw: "0".to_owned(),
                next_raw: U256::MAX.to_string(),
            },
            ApprovalDeltaDto {
                token: AssetId::erc20(Chain::EthereumMainnet, mk_addr(0x50, 2)),
                owner: mk_addr(0x10, 0),
                spender: mk_addr(0x20, 0),
                previous_raw: "0".to_owned(),
                next_raw: "1000".to_owned(),
            },
        ];
        let transfers: Vec<DecodedErc20Transfer> = (0u16..64)
            .map(|i| DecodedErc20Transfer {
                token: mk_addr(0x50, 1),
                from: mk_addr(0x10, i),
                to: mk_addr(0x30, i),
                amount: U256::from(100u64),
            })
            .collect();
        let reapproval = [mk_addr(0x90, 1)];
        let sds = [SelfDestructRecord {
            contract: mk_addr(0x90, 2),
            beneficiary: mk_addr(0x90, 3),
            value: U256::ZERO,
        }];
        let mandate = test_mandate();
        let dual = nominal_dual_val();
        let ctx = GuardEvalContext {
            mandate: &mandate,
            pre_base_value: 1_000,
            post_base_value: 1_000,
            dual_valuation: &dual,
            approval_deltas: &approvals,
            allowed_spenders: &spenders,
            allowed_recipients: &recipients,
            verified_codehashes: &verified_codehashes,
            verified_eip7702_delegates: &verified_eip7702,
            require_all_contract_frames_verified: true,
            call_frames: &call_frames,
            safe_module_failures: &[],
            multicall3_failures: &[],
            selfdestructs: &sds,
            erc20_transfers: &transfers,
            reconciliations: &[],
            health_readings: &[],
            expected_outputs: &[],
            chain: Chain::EthereumMainnet,
            sender: mk_addr(0x10, 0),
            executor: mk_addr(0x10, 0),
            custody_accounts: &custody,
            unpriced_custody_assets: &[],
            reapproval_required_addresses: &reapproval,
            protocol_probe_failures: &[],
            postcondition_failures: &[],
            balance_of_failures: &[],
            allowance_failures: &[],
            witness_pinning: WitnessPinningStatus::Pinned,
        };
        let alerts = evaluate_all_guards(&ctx).expect("eval");
        let ids: Vec<&str> = alerts.iter().map(|a| a.alert_id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "E5010-APPROVAL-0001",
                "E7002-ERC20-FALSE-0002",
                "E3032-REAPPROVAL-0003",
                "E3033-SELFDESTRUCT-0004",
                "E3031-DRIFT-0005",
                "E5010-ETH-RECIP-0006",
            ]
        );
    }
}
